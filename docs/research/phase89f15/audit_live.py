"""Read-only reconstruction of the final signed live witness state."""
import json,pathlib,sqlite3,sys
import protected_live as p
import qualify as q
from live import proof
P=pathlib.Path(sys.argv[1]);r=json.loads((P/'results.json').read_text());cfg=r['config'];root=sys.argv[2];assert root==cfg['root']
with sqlite3.connect((P/'final-witness.db').resolve().as_uri()+'?mode=ro',uri=True) as d,sqlite3.connect((P/'final-receiver.db').resolve().as_uri()+'?mode=ro',uri=True) as l:
    v=p.read(d,'head');assert p.read(l,'mirror')==v and d.execute('select previous from head').fetchone()==(None,)
    assert d.execute('pragma integrity_check').fetchone()==l.execute('pragma integrity_check').fetchone()==('ok',)
    blobs=dict(d.execute('select hash,output from blobs'));acks=dict(d.execute('select revision,digest from acks'));assert len(blobs)==2 and len(acks)==4
    assert sum(map(len,blobs.values()))==r['blob_bytes']==cfg['max_bytes'];assert set(blobs)=={e['hash'] for e in v['entries'].values()}
    cmds={}
    for eid,e in v['entries'].items():
        req,rec,ip,h=e['request'],e['receipt'],e['issuer'],e['hash'];out=blobs[h];a=q.check(root,b'request',req);g=q.graph(a['n']);assert ip in cfg['issuers'] and eid==p.digest([req,ip]) and q.sha(out)==h and len(out)==e['bytes']
        assert q.reuse(req,g,root,ip,cfg['runtime'],rec,out)==q.oracle(g,a['source']);assert proof(g,a['source'],out)
        cmds[p.digest(['put',req,rec,ip,h])]=('put',eid,e)
    for ip,c in v['quarantine'].items():
        assert q.check(root,b'live-quarantine',c)==dict(issuer=ip,sequence=1,scope=cfg['scope']);cmds[p.digest(['quarantine',c])]=('quarantine',ip,c)
    current=p.genesis(cfg)
    for j in v['journal']:
        assert j['revision']==current['revision']+1 and j['previous']==p.digest(current)
        op,key,data=cmds.pop(j['id']);current['entries' if op=='put' else 'quarantine'][key]=data;current['revision']+=1;current['journal'].append(j)
        assert acks[current['revision']]==p.digest(current) and len(q.canon(current))<=p.META
        assert len(current['entries'])<=cfg['max_entries'] and sum(len(blobs[h]) for h in {e['hash'] for e in current['entries'].values()})<=cfg['max_bytes']
    assert not cmds and current==v and len(q.canon(v))==r['metadata_bytes'] and len(v['entries'])==3
    assert sum(e['issuer'] not in v['quarantine'] for e in v['entries'].values())==1
print('PASS: 3 signed requests and receipts, 1 signed quarantine, 3 oracle outputs, 2 blob commitments, 4 operation IDs and acknowledgement digests, 4 historical quota states, mirror parity')
