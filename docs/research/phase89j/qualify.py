#!/usr/bin/env python3
import pathlib,tempfile,subprocess,os,hashlib,json
from git_snapshot_recursive import capture,verify,SnapshotError
def cmd(cwd,*a,env=None):subprocess.run(["git","-C",str(cwd),*a],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
def repo(p):
 p.mkdir(parents=True);cmd(p,"init","-q");cmd(p,"config","user.email","phase89j@example.invalid");cmd(p,"config","user.name","Phase 89J");return p
def commit(p,msg):
 cmd(p,"add","-A");cmd(p,"commit","-qm",msg)
def check(v,m):
 if not v:raise AssertionError(m)
def trial(root):
 passed=0
 child=repo(root/"child");(child/"lib").mkdir();(child/"lib/x.rs").write_text("nested\n");commit(child,"child")
 parent=repo(root/"parent");env=os.environ.copy();env["GIT_ALLOW_PROTOCOL"]="file"
 subprocess.run(["git","-C",str(parent),"submodule","add","-q",str(child),"deps/child"],check=True,env=env)
 (parent/"src.rs").write_text("root\n")
 payload=b"L"*8192;oid=hashlib.sha256(payload).hexdigest();lfs=repo(root/"lfs-parent")
 gdir=subprocess.check_output(["git","-C",str(lfs),"rev-parse","--absolute-git-dir"],text=True).strip()
 obj=pathlib.Path(gdir)/"lfs/objects"/oid[:2]/oid[2:4]/oid;obj.parent.mkdir(parents=True);obj.write_bytes(payload)
 (lfs/"large.bin").write_text(f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {len(payload)}\n")
 leaf=repo(root/"leaf");(leaf/"leaf.txt").write_text("recursive child\n");commit(leaf,"leaf")
 subprocess.run(["git","-C",str(lfs),"submodule","add","-q",str(leaf),"deps/leaf"],check=True,env=env)
 commit(lfs,"lfs fixture with nested submodule")
 # Add nested submodule and LFS payload to a single parent fixture.
 subprocess.run(["git","-C",str(parent),"submodule","add","-q",str(lfs),"deps/lfs"],check=True,env=env)
 lclone=parent/"deps/lfs"
 subprocess.run(["git","-C",str(lclone),"-c","protocol.file.allow=always","submodule","update","--init","--recursive","-q"],check=True)
 # A submodule clone has its own Git LFS object store; provision the exact pinned payload there.
 lclone_git=pathlib.Path(subprocess.check_output(["git","-C",str(lclone),"rev-parse","--absolute-git-dir"],text=True).strip())
 lclone_obj=lclone_git/"lfs/objects"/oid[:2]/oid[2:4]/oid; lclone_obj.parent.mkdir(parents=True,exist_ok=True); lclone_obj.write_bytes(payload)
 commit(parent,"parent with submodule and lfs")
 dest=root/"snapshot";m=capture(parent,dest)
 check({x["path"] for x in m["submodules"]}=={"deps/child","deps/lfs","deps/lfs/deps/leaf"} and any(r["kind"]=="git-lfs" for r in m["records"]),"recursive nested modules and LFS");passed+=1
 check(any(r["path"]=="deps/lfs/deps/leaf/leaf.txt" for r in m["records"]),"nested submodule file");passed+=1
 verify(parent,dest);passed+=1
 # Child worktree drift is refused.
 with open(parent/"deps/child/lib/x.rs","a") as f:f.write("dirty\n")
 try:capture(parent,root/"dirty")
 except SnapshotError as e:check(str(e)=="dirty-worktree","dirty submodule");passed+=1
 else:raise AssertionError("dirty child accepted")
 cmd(parent/"deps/child","checkout","--","lib/x.rs")
 # Wrong submodule origin must not be treated as the same source.
 child_url=subprocess.check_output(["git","-C",str(parent/"deps/child"),"remote","get-url","origin"],text=True).strip()
 cmd(parent/"deps/child","remote","set-url","origin","https://example.invalid/wrong.git")
 try:capture(parent,root/"wrong-origin")
 except SnapshotError as e:check(str(e)=="submodule-origin-mismatch","submodule origin");passed+=1
 else:raise AssertionError("wrong submodule origin accepted")
 cmd(parent/"deps/child","remote","set-url","origin",child_url)
 try:capture(parent,root/"lfs-limit",max_file=4096)
 except SnapshotError as e:check(str(e)=="lfs-size-limit","LFS size cap");passed+=1
 else:raise AssertionError("oversized LFS accepted")
 # LFS corruption must be rejected independently in the initialized submodule's own object store.
 lroot=lclone_obj
 lroot.write_bytes(b"bad")
 try:capture(parent,root/"bad-lfs")
 except SnapshotError as e:check(str(e)=="lfs-object-corrupt","corrupt lfs");passed+=1
 else:raise AssertionError("corrupt LFS accepted")
 # Missing LFS objects must fail closed.
 lroot.unlink()
 try:capture(parent,root/"missing-lfs")
 except SnapshotError as e:check(str(e)=="lfs-object-missing","missing lfs");passed+=1
 else:raise AssertionError("missing LFS accepted")
 return passed,{"files":m["files"],"bytes":m["bytes"],"submodules":len(m["submodules"]),"lfs_objects":sum(r["kind"]=="git-lfs" for r in m["records"]),"manifest_verify":"PASS"}
def main():
 rows=[]
 for i in range(10):
  root=pathlib.Path(tempfile.mkdtemp(prefix="phase89j-",dir="/home/scott"))
  passed,meta=trial(root);rows.append({"assertions":passed,**meta})
 assert all(x["assertions"]==8 for x in rows)
 pathlib.Path("repeated_runs.json").write_text(json.dumps(rows,indent=2)+"\n")
 print(json.dumps({"runs":len(rows),"assertions":sum(x["assertions"] for x in rows),"nested_submodules":"PASS","lfs_payload":"PASS","missing_lfs":"REJECTED","corrupt_lfs":"REJECTED","lfs_size_limit":"REJECTED","wrong_submodule_origin":"REJECTED","dirty_submodule":"REJECTED","production_authorized":False,"promotion":"HOLD"},indent=2))
if __name__=="__main__":main()