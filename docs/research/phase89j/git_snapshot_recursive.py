#!/usr/bin/env python3
"""Recursive, fail-closed Git tree + Git LFS snapshot provider."""
import os,pathlib,subprocess,hashlib,json,tempfile,re
class SnapshotError(Exception): pass
def run(repo,*args,check=True):
 p=subprocess.run(["git","-C",str(repo),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if check and p.returncode: raise SnapshotError("git-"+args[0]+":"+p.stderr.decode(errors="replace")[:200])
 return p
def head(repo):
 h=run(repo,"rev-parse","--verify","HEAD^{commit}").stdout.decode().strip()
 t=run(repo,"rev-parse","--verify",h+"^{tree}").stdout.decode().strip()
 return h,t
def clean(repo):
 if run(repo,"status","--porcelain=v1","--untracked-files=all","--ignore-submodules=none").stdout: raise SnapshotError("dirty-worktree")
def entries(repo,commit):
 raw=run(repo,"ls-tree","-r","-z","--full-tree",commit).stdout; out={}
 for rec in raw.split(b"\0"):
  if not rec:continue
  meta,path=rec.split(b"\t",1);mode,kind,oid=meta.decode().split(" ")
  name=path.decode("utf-8","strict")
  if name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts:raise SnapshotError("unsafe-tree-path")
  if mode=="160000":
   if kind!="commit":raise SnapshotError("bad-gitlink")
   out[name]={"mode":mode,"commit":oid,"kind":"submodule"}
  else:
   if mode not in ("100644","100755","120000") or kind!="blob":raise SnapshotError("unsupported-tree-entry")
   out[name]={"mode":mode,"blob":oid,"kind":"blob"}
 return out
def modules(repo,commit):
 r=run(repo,"show",commit+":.gitmodules",check=False)
 if r.returncode:return {}
 fd,tmp=tempfile.mkstemp(prefix="gitmodules-")
 try:
  with os.fdopen(fd,"wb") as f:f.write(r.stdout)
  x=run(repo,"config","--file",tmp,"--get-regexp",r"^submodule\..*\.(path|url)$",check=False)
  result={}
  for line in x.stdout.decode().splitlines():
   key,value=line.split(None,1);section=key.split(".")[1];field=key.rsplit(".",1)[1]
   result.setdefault(section,{})[field]=value
  out={}
  for v in result.values():
   if "path" not in v or "url" not in v:raise SnapshotError("incomplete-gitmodules")
   p=v["path"]
   if p.startswith("/") or ".." in pathlib.PurePosixPath(p).parts:raise SnapshotError("unsafe-submodule-path")
   if p in out:raise SnapshotError("duplicate-submodule-path")
   out[p]=v["url"]
  return out
 finally:os.unlink(tmp)
def gitdir(repo):
 return pathlib.Path(run(repo,"rev-parse","--absolute-git-dir").stdout.decode().strip())
def lfs_pointer(data):
 try:s=data.decode("ascii")
 except UnicodeDecodeError:return None
 m=re.fullmatch(r"version https://git-lfs.github.com/spec/v1\noid sha256:([0-9a-f]{64})\nsize ([0-9]+)\n?",s)
 return (m.group(1),int(m.group(2))) if m else None
def put_object(root,data):
 sha=hashlib.sha256(data).hexdigest();d=pathlib.Path(root)/"objects";d.mkdir(parents=True,exist_ok=True);p=d/sha
 if p.exists():
  if hashlib.sha256(p.read_bytes()).hexdigest()!=sha:raise SnapshotError("object-collision")
 else:
  fd,tmp=tempfile.mkstemp(prefix=".obj-",dir=d)
  try:
   with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
   os.replace(tmp,p)
  finally:
   if os.path.exists(tmp):os.unlink(tmp)
 return sha
def same_url(a,b):
 if "://" not in a and "://" not in b:return os.path.realpath(a)==os.path.realpath(b)
 return a.rstrip("/") == b.rstrip("/")
def capture(repo,dest,include_paths=None,max_file=64<<20,max_total=512<<20,depth=8,_seen=None):
 repo=pathlib.Path(repo).resolve();dest=pathlib.Path(dest);dest.mkdir(parents=True,exist_ok=True)
 _seen=set() if _seen is None else _seen
 clean(repo);commit,tree=head(repo)
 if commit in _seen:raise SnapshotError("submodule-cycle")
 _seen.add(commit)
 all_entries=entries(repo,commit);selected=sorted(set(include_paths or ["."]))
 if selected==["."]:chosen=all_entries
 else:
  for p in selected:
   if p.startswith("/") or ".." in pathlib.PurePosixPath(p).parts:raise SnapshotError("unsafe-include")
  chosen={n:v for n,v in all_entries.items() if any(n==p or n.startswith(p.rstrip("/")+"/") for p in selected)}
  if not chosen:raise SnapshotError("empty-selection")
 gitmodules=modules(repo,commit);subpaths=sorted(n for n,v in chosen.items() if v["kind"]=="submodule")
 if subpaths and depth<=0:raise SnapshotError("submodule-depth-limit")
 declared={p:u for p,u in gitmodules.items() if p in subpaths}
 if set(declared)!=set(subpaths):raise SnapshotError("gitlink-missing-gitmodules")
 records=[];subrecords=[];total=0
 for name,v in sorted(chosen.items()):
  if v["kind"]=="submodule":
   child=(repo/name).resolve()
   if not child.exists():raise SnapshotError("submodule-not-initialized")
   clean(child);ch,ct=head(child)
   if ch!=v["commit"]:raise SnapshotError("submodule-commit-mismatch")
   origin=run(child,"remote","get-url","origin",check=False)
   if origin.returncode or not same_url(declared[name],origin.stdout.decode().strip()):raise SnapshotError("submodule-origin-mismatch")
   nested=capture(child,dest/"submodules"/name,None,max_file,max_total-total,depth-1,_seen.copy())
   total+=nested["bytes"]
   subrecords.append({"path":name,"url":declared[name],"commit":ch,"tree":ct,"manifest_sha256":hashlib.sha256(json.dumps(nested,sort_keys=True,separators=(",",":")).encode()).hexdigest()})
   for ns in nested.get("submodules",[]): subrecords.append({**ns,"path":name+"/"+ns["path"]})
   for r in nested["records"]:records.append({**r,"path":name+"/"+r["path"],"object_store":"submodules/"+name+"/"+r.get("object_store","objects")})
   continue
  blob=run(repo,"cat-file","blob",v["blob"]).stdout
  algo="sha1" if len(v["blob"])==40 else "sha256"
  gh=hashlib.new(algo);gh.update(f"blob {len(blob)}\0".encode());gh.update(blob)
  if gh.hexdigest()!=v["blob"]:raise SnapshotError("git-blob-mismatch")
  pointer=lfs_pointer(blob)
  if pointer:
   oid,size=pointer
   if size>max_file:raise SnapshotError("lfs-size-limit")
   obj=gitdir(repo)/"lfs"/"objects"/oid[:2]/oid[2:4]/oid
   if not obj.is_file():raise SnapshotError("lfs-object-missing")
   data=obj.read_bytes()
   if len(data)!=size or hashlib.sha256(data).hexdigest()!=oid:raise SnapshotError("lfs-object-corrupt")
   kind="git-lfs";git_blob=v["blob"];lfs_oid=oid
  else:data=blob;kind="symlink-text" if v["mode"]=="120000" else "file";git_blob=v["blob"];lfs_oid=None
  if len(data)>max_file:raise SnapshotError("file-size-limit")
  total+=len(data)
  if total>max_total:raise SnapshotError("tree-size-limit")
  sha=put_object(dest,data)
  records.append({"path":name,"sha256":sha,"bytes":len(data),"git_blob":git_blob,"mode":v["mode"],"kind":kind,"lfs_oid":lfs_oid,"object_store":"objects"})
 clean(repo);h2,t2=head(repo)
 if (h2,t2)!=(commit,tree):raise SnapshotError("checkout-revision-changed")
 manifest={"schema":"phase89j-recursive-git-lfs-v1","commit":commit,"tree":tree,"include_paths":selected,"files":len(records),"bytes":total,"records":records,"submodules":subrecords,"multi_file_atomic_view":True,"production_authorized":False}
 raw=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()
 fd,tmp=tempfile.mkstemp(prefix=".manifest-",dir=dest)
 try:
  with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
  os.replace(tmp,dest/"manifest.json")
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
 return manifest
def verify(repo,dest):
 repo=pathlib.Path(repo).resolve();dest=pathlib.Path(dest)
 def walk(current,store):
  m=json.loads((store/"manifest.json").read_text())
  h,t=head(current)
  if (h,t)!=(m["commit"],m["tree"]):raise SnapshotError("source-revision-drift")
  all_entries=entries(current,h);selected=m.get("include_paths",["."])
  chosen=all_entries if selected==["."] else {n:v for n,v in all_entries.items() if any(n==p or n.startswith(p.rstrip("/")+"/") for p in selected)}
  mods=modules(current,h);expected_records={};expected_subs={}
  for name,v in sorted(chosen.items()):
   if v["kind"]=="submodule":
    url=mods.get(name)
    if not url:raise SnapshotError("submodule-url-missing")
    child=current/name
    if not child.exists():raise SnapshotError("submodule-not-initialized")
    ch,ct=head(child)
    if ch!=v["commit"]:raise SnapshotError("submodule-revision-drift")
    origin=run(child,"remote","get-url","origin",check=False)
    if origin.returncode or not same_url(url,origin.stdout.decode().strip()):raise SnapshotError("submodule-origin-mismatch")
    child_store=store/"submodules"/name
    child_manifest=child_store/"manifest.json"
    if not child_manifest.is_file():raise SnapshotError("submodule-manifest-missing")
    raw_manifest=child_manifest.read_bytes()
    child_summary=walk(child,child_store)
    expected_subs[name]={"path":name,"url":url,"commit":ch,"tree":ct,"manifest_sha256":hashlib.sha256(json.dumps(child_summary["manifest"],sort_keys=True,separators=(",",":")).encode()).hexdigest()}
    for k,vv in child_summary["records"].items():
     expected_records[name+"/"+k]={**vv,"path":name+"/"+k,"object_store":"submodules/"+name+"/"+vv.get("object_store","objects")}
    for k,vv in child_summary["submodules"].items():
     expected_subs[name+"/"+k]={**vv,"path":name+"/"+k}
    continue
   if v["kind"]!="blob":raise SnapshotError("unsupported-tree-entry")
   raw=run(current,"cat-file","blob",v["blob"]).stdout
   ptr=lfs_pointer(raw)
   if ptr:
    oid,size=ptr
    if size>64<<20:raise SnapshotError("lfs-size-limit")
    lp=gitdir(current)/"lfs"/"objects"/oid[:2]/oid[2:4]/oid
    if not lp.is_file():raise SnapshotError("lfs-object-missing")
    data=lp.read_bytes()
    if len(data)!=size or hashlib.sha256(data).hexdigest()!=oid:raise SnapshotError("lfs-object-corrupt")
    kind="git-lfs";lfs_oid=oid
   else:
    data=raw;kind="symlink-text" if v["mode"]=="120000" else "file";lfs_oid=None
   sha=hashlib.sha256(data).hexdigest()
   record={"path":name,"sha256":sha,"bytes":len(data),"git_blob":v["blob"],"mode":v["mode"],"kind":kind,"lfs_oid":lfs_oid,"object_store":"objects"}
   obj=(store/"objects"/sha)
   if not obj.is_file():raise SnapshotError("snapshot-object-missing")
   saved=obj.read_bytes()
   if saved!=data or len(saved)!=len(data) or hashlib.sha256(saved).hexdigest()!=sha:raise SnapshotError("snapshot-object-corrupt")
   expected_records[name]=record
  actual_records={r["path"]:r for r in m.get("records",[])}
  if len(actual_records)!=len(m.get("records",[])) or actual_records!=expected_records:raise SnapshotError("snapshot-membership-or-record-drift")
  actual_subs={r["path"]:r for r in m.get("submodules",[])}
  if len(actual_subs)!=len(m.get("submodules",[])) or actual_subs!=expected_subs:raise SnapshotError("submodule-membership-or-record-drift")
  if m.get("files")!=len(m.get("records",[])):raise SnapshotError("snapshot-file-count-drift")
  return {"manifest":m,"records":expected_records,"submodules":expected_subs}
 return walk(repo,dest)["manifest"]
