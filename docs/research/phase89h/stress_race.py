import os,pathlib,tempfile,threading,json
from capture import capture_one,read_snapshot,CaptureError
def run():
    root=pathlib.Path(tempfile.mkdtemp(prefix="phase89g-stress-",dir="/nas/backups/machine-sdk-handoff-20261221"))
    src=root/"source.bin"; store=root/"objects"; store.mkdir()
    a=b"A"*65536; b=b"B"*65536; src.write_bytes(a)
    accepted=0; rejected=0; bad=0; rounds=20
    for i in range(rounds):
        def writer():
            for j in range(40):
                tmp=root/("next-"+str(j))
                tmp.write_bytes(a if j%2 else b)
                os.replace(tmp,src)
        t=threading.Thread(target=writer); t.start()
        try:
            rec=capture_one(src,store,limit=65536)
            payload=read_snapshot(root,rec)
            if payload not in (a,b): bad+=1
            else: accepted+=1
        except CaptureError:
            rejected+=1
        t.join()
    assert bad==0
    assert accepted+rejected==rounds
    print(json.dumps({"rounds":rounds,"writer_replacements":rounds*40,"accepted_complete_versions":accepted,"rejected_races":rejected,"torn_or_mixed_snapshots":bad,"decision":"PASS" if bad==0 else "FAIL"},indent=2))
if __name__=="__main__": run()
