#!/usr/bin/env python3
import os,pathlib,tempfile,subprocess,json
from git_snapshot import snapshot,verify,SnapshotError
def git(p,*a):subprocess.run(["git","-C",str(p),*a],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
def check(x,m):
    if not x:raise AssertionError(m)
def make_repo(root,submodule=False):
    r=root/"repo";r.mkdir(parents=True);git(r,"init","-q");git(r,"config","user.email","phase89i@example.invalid");git(r,"config","user.name","Phase 89I")
    (r/"src").mkdir();(r/"src/a.rs").write_text("alpha\n");(r/"src/b.rs").write_text("beta\n");(r/"README.md").write_text("fixture\n");(r/"link").symlink_to("README.md")
    git(r,"add",".");git(r,"commit","-qm","fixture");return r
def run():
    passed=0;root=pathlib.Path(tempfile.mkdtemp(prefix="phase89i-",dir="/home/scott"))
    r=make_repo(root);dest=root/"snapshot";m=snapshot(r,dest)
    check(m["multi_file_atomic_view"] and m["files"]==4,"immutable tree snapshot");passed+=1
    link=next(x for x in m["records"] if x["path"]=="link")
    check(link["entry_type"]=="symlink-text" and (dest/"objects"/link["sha256"]).read_bytes()==b"README.md","symlink captured as inert text");passed+=1
    verify(r,dest);passed+=1;old=m["commit"];oldtree=m["tree"]
    (r/"src/a.rs").write_text("mutated\n")
    check((dest/"objects"/next(x["sha256"] for x in m["records"] if x["path"]=="src/a.rs")).read_text()=="alpha\n","snapshot immutable after worktree edit");passed+=1
    try:snapshot(r,root/"dirty")
    except SnapshotError as e:check(str(e)=="working-tree-not-clean","dirty reason");passed+=1
    else:raise AssertionError("dirty worktree accepted")
    git(r,"add",".");git(r,"commit","-qm","second");m2=snapshot(r,root/"snapshot2")
    check(m2["commit"]!=old and m2["tree"]!=oldtree,"new commit gets new snapshot");passed+=1
    q=make_repo(root/"race")
    def mutate(name):
        if name=="src/a.rs":(q/"src/a.rs").write_text("racing\n")
    try:snapshot(q,root/"race-snapshot",hook=mutate)
    except SnapshotError as e:check(str(e)=="working-tree-not-clean","concurrent edit reason");passed+=1
    else:raise AssertionError("racing worktree marked current")
    s=make_repo(root/"sub")
    ext=root/"external-source";ext.mkdir();git(ext,"init","-q");git(ext,"config","user.email","phase89i@example.invalid");git(ext,"config","user.name","Phase 89I")
    (ext/"module.txt").write_text("submodule\n");git(ext,"add",".");git(ext,"commit","-qm","submodule")
    env=os.environ.copy();env["GIT_ALLOW_PROTOCOL"]="file"
    subprocess.run(["git","-C",str(s),"submodule","add","-q",str(ext),"external"],check=True,env=env)
    git(s,"add",".gitmodules","external");git(s,"commit","-qm","gitlink fixture")
    try:snapshot(s,root/"sub-snapshot")
    except SnapshotError as e:check(str(e)=="unpinned-submodule","submodule reason");passed+=1
    else:raise AssertionError("unpinned submodule accepted")
    rec=m2["records"][0];obj=root/"snapshot2"/"objects"/rec["sha256"];obj.write_bytes(b"tampered")
    try:verify(r,root/"snapshot2")
    except SnapshotError as e:check(str(e)=="snapshot-object-corrupt","tamper reason");passed+=1
    else:raise AssertionError("tampered object accepted")
    print(json.dumps({"assertions":passed,"immutable_commit_tree":"PASS","post_capture_worktree_mutation":"isolated","dirty_checkout":"REJECTED","new_commit":"new snapshot identity","concurrent_worktree_mutation":"REJECTED_AS_CURRENT","unpinned_submodule":"REJECTED","object_tampering":"REJECTED","production_authorized":False,"promotion":"HOLD"},indent=2))
if __name__=="__main__":run()