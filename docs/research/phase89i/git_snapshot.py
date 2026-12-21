#!/usr/bin/env python3
"""Immutable Git-tree snapshot provider. No working-tree edits or index writes."""
import hashlib,json,os,pathlib,subprocess,tarfile,tempfile
class SnapshotError(Exception): pass
def git(repo,*args):
    p=subprocess.run(["git","-C",str(repo),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if p.returncode: raise SnapshotError("git-"+args[0]+": "+p.stderr.decode(errors="replace")[:300])
    return p.stdout
def head_tree(repo):
    head=git(repo,"rev-parse","--verify","HEAD^{commit}").decode().strip()
    tree=git(repo,"rev-parse","--verify",head+"^{tree}").decode().strip()
    return head,tree
def clean_status(repo):
    if git(repo,"status","--porcelain=v1","--untracked-files=all","--ignore-submodules=none"):
        raise SnapshotError("working-tree-not-clean")
def tree_entries(repo,head):
    raw=git(repo,"ls-tree","-r","-z","--full-tree",head); out={}
    for rec in raw.split(b"\0"):
        if not rec: continue
        meta,path=rec.split(b"\t",1); mode,kind,oid=meta.decode().split(" ")
        name=path.decode("utf-8","strict")
        if name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts: raise SnapshotError("unsafe-tree-path")
        if mode=="160000" or kind=="commit": raise SnapshotError("unpinned-submodule")
        if mode not in ("100644","100755","120000") or kind!="blob": raise SnapshotError("unsupported-tree-entry")
        out[name]={"mode":mode,"blob":oid}
    return out
def safe_name(n):
    p=pathlib.PurePosixPath(n)
    return not p.is_absolute() and bool(p.parts) and all(x not in ("",".","..") for x in p.parts)
def snapshot(repo,dest,include_paths=None,max_file=8<<20,max_total=128<<20,hook=None):
    repo=pathlib.Path(repo).resolve();dest=pathlib.Path(dest);dest.mkdir(parents=True,exist_ok=True)
    clean_status(repo); head,tree=head_tree(repo); all_entries=tree_entries(repo,head)
    include_paths=sorted(set(include_paths or ["."]))
    if include_paths==["."]: entries=all_entries
    else:
        for path in include_paths:
            if path.startswith("/") or ".." in pathlib.PurePosixPath(path).parts: raise SnapshotError("unsafe-include-path")
        entries={n:v for n,v in all_entries.items() if any(n==p or n.startswith(p.rstrip("/") + "/") for p in include_paths)}
        if not entries: raise SnapshotError("empty-selection")
    fd,tmp=tempfile.mkstemp(prefix=".git-tree-",suffix=".tar",dir=dest);os.close(fd)
    try:
        with open(tmp,"wb") as f:
            cmd=["git","-C",str(repo),"archive","--format=tar",head]
            if include_paths!=["."]: cmd += ["--",*include_paths]
            p=subprocess.Popen(cmd,stdout=f,stderr=subprocess.PIPE)
            err=p.communicate()[1]
            if p.returncode: raise SnapshotError("git-archive-failed")
            f.flush();os.fsync(f.fileno())
        objects=dest/"objects";objects.mkdir(exist_ok=True);seen={};total=0
        with tarfile.open(tmp,"r:") as tar:
            for m in tar:
                if not safe_name(m.name): raise SnapshotError("unsafe-archive-path")
                if m.isdir(): continue
                if not (m.isfile() or m.issym()): raise SnapshotError("nonregular-archive-entry")
                name=m.name
                if name not in entries or name in seen: raise SnapshotError("archive-tree-mismatch")
                if m.issym():
                    # Preserve link text as data; never create or follow a symlink.
                    data=m.linkname.encode("utf-8")
                else:
                    if m.size>max_file: raise SnapshotError("file-size-limit")
                    src=tar.extractfile(m)
                    if src is None: raise SnapshotError("archive-read-failed")
                    data=src.read(max_file+1)
                    if len(data)!=m.size or len(data)>max_file: raise SnapshotError("archive-size-mismatch")
                total+=len(data)
                if total>max_total: raise SnapshotError("tree-size-limit")
                sha=hashlib.sha256(data).hexdigest(); blob=entries[name]["blob"]
                algo="sha1" if len(blob)==40 else "sha256"
                h=hashlib.new(algo);h.update(f"blob {len(data)}\0".encode());h.update(data)
                if h.hexdigest()!=blob: raise SnapshotError("git-blob-mismatch")
                obj=objects/sha
                if obj.exists():
                    if hashlib.sha256(obj.read_bytes()).hexdigest()!=sha: raise SnapshotError("object-collision")
                else:
                    tfd,part=tempfile.mkstemp(prefix=".object-",dir=objects)
                    try:
                        with os.fdopen(tfd,"wb") as out: out.write(data);out.flush();os.fsync(out.fileno())
                        os.replace(part,obj)
                    finally:
                        if os.path.exists(part):os.unlink(part)
                seen[name]={"path":name,"sha256":sha,"bytes":len(data),"git_blob":blob,"entry_type":"symlink-text" if m.issym() else "file","mode":entries[name]["mode"]}
                if hook: hook(name)
        if set(seen)!=set(entries): raise SnapshotError("missing-archive-members")
        clean_status(repo);final_head,final_tree=head_tree(repo)
        if (final_head,final_tree)!=(head,tree): raise SnapshotError("checkout-revision-changed")
        manifest={"schema":"phase89i-git-tree-snapshot-v1","provider":"immutable-git-tree","commit":head,"tree":tree,"include_paths":include_paths,"files":len(seen),"bytes":total,"records":[seen[k] for k in sorted(seen)],"working_tree_clean_at_finalization":True,"multi_file_atomic_view":True,"basis":"single immutable Git tree object"}
        raw=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()
        fd,part=tempfile.mkstemp(prefix=".manifest-",dir=dest)
        try:
            with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(part,dest/"manifest.json")
        finally:
            if os.path.exists(part):os.unlink(part)
        return manifest
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def verify(repo,dest):
    dest=pathlib.Path(dest);m=json.loads((dest/"manifest.json").read_text());head,tree=head_tree(repo)
    if (head,tree)!=(m["commit"],m["tree"]):raise SnapshotError("source-revision-drift")
    expected=tree_entries(repo,m["commit"])
    paths=m.get("include_paths",["."])
    if paths!=["."]: expected={n:v for n,v in expected.items() if any(n==p or n.startswith(p.rstrip("/") + "/") for p in paths)}
    if set(r["path"] for r in m["records"])!=set(expected): raise SnapshotError("snapshot-membership-drift")
    for r in m["records"]:
        if expected[r["path"]]["blob"]!=r["git_blob"]: raise SnapshotError("snapshot-blob-pin-drift")
        b=(dest/"objects"/r["sha256"]).read_bytes()
        if len(b)!=r["bytes"] or hashlib.sha256(b).hexdigest()!=r["sha256"]:raise SnapshotError("snapshot-object-corrupt")
        if git(repo,"cat-file","blob",r["git_blob"])!=b:raise SnapshotError("git-object-mismatch")
    return m