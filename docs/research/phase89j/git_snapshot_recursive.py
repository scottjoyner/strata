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
 repo=pathlib.Path(repo).resolve();dest=pathlib.Path(dest);m=json.loads((dest/"manifest.json").read_text())
 h,t=head(repo)
 if (h,t)!=(m["commit"],m["tree"]):raise SnapshotError("root-revision-drift")
 exp=entries(repo,h);sub={x["path"]:x for x in m["submodules"]}
 # Verify every gitlink independently, including submodules with no files in the selected payload.
 for sp,sr in sub.items():
  ancestors=sorted((x for x in sub if sp.startswith(x+"/")),key=len,reverse=True)
  parent_prefix=ancestors[0] if ancestors else ""
  parent_repo=repo/parent_prefix if parent_prefix else repo
  rel_path=sp[len(parent_prefix)+1:] if parent_prefix else sp
  parent_head,_=head(parent_repo); link=entries(parent_repo,parent_head).get(rel_path)
  if not link or link.get("kind")!="submodule" or link["commit"]!=sr["commit"]:raise SnapshotError("gitlink-pin-drift")
  child=repo/sp; ch,ct=head(child)
  if (ch,ct)!=(sr["commit"],sr["tree"]):raise SnapshotError("submodule-revision-drift")
  mm=modules(parent_repo,parent_head)
  if rel_path not in mm:raise SnapshotError("submodule-url-missing")
  origin=run(child,"remote","get-url","origin",check=False)
  if origin.returncode or not same_url(mm[rel_path],origin.stdout.decode().strip()):raise SnapshotError("submodule-origin-mismatch")
  nested_manifest=(dest/"submodules"/parent_prefix/"submodules"/rel_path/"manifest.json") if parent_prefix else (dest/"submodules"/sp/"manifest.json")
  if not nested_manifest.is_file() or hashlib.sha256(json.dumps(json.loads(nested_manifest.read_text()),sort_keys=True,separators=(",",":")).encode()).hexdigest()!=sr["manifest_sha256"]:raise SnapshotError("submodule-manifest-drift")
 for r in m["records"]:
  obj=(dest/r.get("object_store","objects")/r["sha256"]).read_bytes()
  if len(obj)!=r["bytes"] or hashlib.sha256(obj).hexdigest()!=r["sha256"]:raise SnapshotError("snapshot-object-corrupt")
  path=r["path"];root=repo;name=path
  matches=sorted((sp for sp in sub if path.startswith(sp+"/")),key=len,reverse=True)
  if matches:
   sp=matches[0];s=sub[sp];root=repo/sp;name=path[len(sp)+1:]
   ch,ct=head(root)
   if (ch,ct)!=(s["commit"],s["tree"]):raise SnapshotError("submodule-revision-drift")
  v=entries(root,head(root)[0]).get(name)
  if not v or v["kind"]!="blob" or v["blob"]!=r["git_blob"]:raise SnapshotError("git-blob-pin-drift")
  raw=run(root,"cat-file","blob",r["git_blob"]).stdout
  if r["kind"]=="git-lfs":
   po=lfs_pointer(raw)
   if not po or po[0]!=r["lfs_oid"] or po[1]!=r["bytes"]:raise SnapshotError("lfs-pointer-drift")
   lp=gitdir(root)/"lfs"/"objects"/po[0][:2]/po[0][2:4]/po[0]
   if not lp.is_file() or lp.read_bytes()!=obj:raise SnapshotError("lfs-payload-drift")
  elif r["kind"]=="symlink-text":
   if raw!=obj:raise SnapshotError("symlink-text-drift")
  elif raw!=obj:raise SnapshotError("git-blob-content-drift")
 return m