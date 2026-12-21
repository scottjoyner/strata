#!/usr/bin/env python3
import os, pathlib, tempfile, hashlib, json
from capture import capture_one,capture_group,verify_manifest,read_snapshot,CaptureError
def check(x,m):
    if not x: raise AssertionError(m)
def run():
    total=0; root=pathlib.Path(tempfile.mkdtemp(prefix="phase89g-",dir="/nas/backups/machine-sdk-handoff-20261221"))
    src=root/"src"; src.mkdir(); store=root/"store"; store.mkdir()
    p=src/"a.py"; p.write_bytes(b"alpha\n"*1000)
    r=capture_one(p,store); check(hashlib.sha256((store/r["sha256"]).read_bytes()).hexdigest()==r["sha256"],"stable-hash"); total+=1
    changed=[False]
    def mutate_same(path,fd,n):
        if n and not changed[0]:
            changed[0]=True
            with open(path,"ab") as f: f.write(b"MUTATION")
    try: capture_one(p,store,hook=mutate_same)
    except CaptureError as e:
        check(str(e)=="source-changed-during-capture","same inode reason"); total+=1
    else: raise AssertionError("same inode writer not rejected")
    p.write_bytes(b"original"); replaced=[False]
    def replace_path(path,fd,n):
        if n and not replaced[0]:
            replaced[0]=True
            q=path.with_suffix(".replacement"); q.write_bytes(b"replacement"); os.replace(q,path)
    try: capture_one(p,store,hook=replace_path)
    except CaptureError as e:
        check(str(e)=="source-changed-during-capture","replacement reason"); total+=1
    else: raise AssertionError("replacement not interrupted")
    p.unlink(); symlink_supported=True
    try:
        p.symlink_to(src/"target"); (src/"target").write_bytes(b"target")
        try: capture_one(p,store)
        except CaptureError as e: check(str(e)=="symlink","symlink reason"); total+=1
        else: raise AssertionError("symlink accepted")
    except OSError as e:
        if e.errno not in (95,38,1): raise
        symlink_supported=False
        print("SYMLINK_CONTROL=UNSUPPORTED_ON_SMB (NOT QUALIFIED)")
    if p.is_symlink(): p.unlink()
    p.write_bytes(b"x"*4097)
    try: capture_one(p,store,limit=4096)
    except CaptureError as e: check(str(e)=="size-limit","size reason"); total+=1
    else: raise AssertionError("oversize accepted")
    p.write_bytes(b"one"); q=src/"b.py"; q.write_bytes(b"two")
    m=capture_group([p,q],root/"group"); check(len(m["records"])==2 and not m["atomic_snapshot"],"group capture")
    verify_manifest(root/"group"); check(read_snapshot(root/"group",m["records"][0])==b"one","snapshot readback"); total+=1
    obj=root/"group"/"objects"/m["records"][0]["sha256"]
    tamper=obj.with_name("tamper.tmp"); tamper.write_bytes(b"tampered"); os.replace(tamper,obj)
    try: verify_manifest(root/"group")
    except CaptureError as e:
        check(str(e)=="snapshot-integrity-failure","tamper reason"); total+=1
    else: raise AssertionError("snapshot tamper accepted")
    group=root/"group-race"; group.mkdir(); p.write_bytes(b"source-one"); q.write_bytes(b"source-two")
    def group_race(i,source,record):
        if i==1:
            tmp=src/"a.swap"; tmp.write_bytes(b"replaced-after-capture"); os.replace(tmp,p)
    try: capture_group([p,q],group,after_each=group_race)
    except CaptureError as e:
        check(str(e)=="group-source-drift","group drift reason"); total+=1
    else: raise AssertionError("group drift accepted")
    check(not (group/"manifest.json").exists(),"failed group published manifest"); total+=1
    print(json.dumps({"assertions":total,"stable_snapshot":"PASS","same_inode_mutation":"REJECTED","path_replacement":"REJECTED","symlink":"PASS" if symlink_supported else "UNSUPPORTED_ON_SMB","snapshot_tamper":"REJECTED","size_limit":"REJECTED","group_manifest":"PASS","group_source_drift":"REJECTED","atomic_snapshot":False,"promotion":"HOLD"},indent=2))
if __name__=="__main__":run()
