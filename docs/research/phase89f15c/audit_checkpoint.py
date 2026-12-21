"""Read-only full archive replay; independent oracle and legacy metadata reconstruction."""
import json,pathlib,sqlite3,sys
import checkpoint as p
import protected_live as old
import qualify as q
from live import proof

def audit(b,root):
    r=json.loads((b/'results.json').read_text());cfg=r['config'];assert root==cfg['root']
    with sqlite3.connect((b/'final-witness.db').resolve().as_uri()+'?mode=ro',uri=True) as d,sqlite3.connect((b/'final-receiver.db').resolve().as_uri()+'?mode=ro',uri=True) as l:
        assert d.execute('pragma integrity_check').fetchone()==l.execute('pragma integrity_check').fetchone()==('ok',)
        v=p.read(d,'head');assert v==p.read(l,'mirror')==r['final'] and d.execute('select previous from head').fetchone()==(None,)
        blobs=dict(d.execute('select hash,output from blobs'));acks=dict(d.execute('select revision,digest from acks'));rows=d.execute('select id,revision,command,checkpoint from operations order by revision').fetchall()
        current=p.genesis(cfg);legacy=old.genesis(cfg);entries={};quarantine={};seen=set();cross=None;peak=0
        for oid,rev,raw,snapshot in rows:
            cmd=json.loads(raw);assert raw.encode()==q.canon(cmd) and oid==p.digest(cmd) and rev==current['revision']+1
            previous=old.digest(legacy)
            if cmd[0]=='put':
                _,req,rec,ip,h=cmd;assert ip in cfg['issuers'] and ip not in quarantine;a=q.check(root,b'request',req);assert a['n'] in cfg['sizes'];g=q.graph(a['n']);out=blobs[h];assert q.sha(out)==h and q.reuse(req,g,root,ip,cfg['runtime'],rec,out)==q.oracle(g,a['source']) and proof(g,a['source'],out)
                eid=p.digest([req,ip]);assert eid not in entries;entries[eid]=(oid,ip,h,len(out));seen.add(h);legacy['entries'][eid]=dict(request=req,receipt=rec,issuer=ip,hash=h,bytes=len(out))
            else:
                assert cmd[0]=='quarantine';c=cmd[1];a=q.check(root,b'live-quarantine',c);ip=a['issuer'];assert ip in cfg['issuers'] and ip not in quarantine and a==dict(issuer=ip,sequence=len(quarantine)+1,scope=cfg['scope']);quarantine[ip]=oid;legacy['quarantine'][ip]=c
            size=sum(len(blobs[h]) for h in seen);assert len(entries)<=cfg['max_entries'] and size<=cfg['max_bytes']
            # Reconstruct checkpoint without calling witness transition or advance.
            current=dict(scope=current['scope'],revision=rev,tail=p.digest(['live-checkpoint-step-v1',p.digest(current),oid,rev]),entries=len(entries),bytes=size,quarantined=len(quarantine))
            assert snapshot.encode()==q.canon(current) and acks[rev]==p.digest(current);peak=max(peak,len(q.canon(current)))
            legacy['revision']=rev;legacy['journal'].append(dict(id=oid,revision=rev,previous=previous))
            if cross is None and len(q.canon(legacy))>old.META:cross=rev
        assert current==v and set(blobs)==seen and set(acks)==set(range(1,v['revision']+1));assert entries=={eid:(oid,ip,h,size) for eid,oid,ip,h,size in d.execute('select id,operation,issuer,hash,bytes from entries')};assert quarantine==dict(d.execute('select issuer,operation from quarantine'));assert len(rows)==v['revision'] and cross is not None
    return dict(operations=len(rows),entry_bindings=len(entries),signatures=2*len(entries)+len(quarantine),blob_hashes=len(blobs),historical_quota_states=len(rows),old_metadata_bytes=len(q.canon(legacy)),first_legacy_cap_exceeded_revision=cross,peak_checkpoint_bytes=peak,final_checkpoint_bytes=len(q.canon(v)))
if __name__=='__main__':print(json.dumps(audit(pathlib.Path(sys.argv[1]),sys.argv[2]),indent=2))
