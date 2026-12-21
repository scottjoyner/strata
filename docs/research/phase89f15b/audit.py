"""Read-only audit of each retained batch's final state."""
import json,pathlib,sqlite3,sys
import protected_live as p
import qualify as q
from live import proof
b=pathlib.Path(sys.argv[1]);r=json.loads((b/'results.json').read_text());cfg=r['config'];root=sys.argv[2];assert root==cfg['root']
with sqlite3.connect((b/'final-witness.db').resolve().as_uri()+'?mode=ro',uri=True) as d,sqlite3.connect((b/'final-receiver.db').resolve().as_uri()+'?mode=ro',uri=True) as l:
    v=p.read(d,'head');assert p.read(l,'mirror')==v and d.execute('select previous from head').fetchone()==(None,)
    assert d.execute('pragma integrity_check').fetchone()==l.execute('pragma integrity_check').fetchone()==('ok',)
    blobs=dict(d.execute('select hash,output from blobs'));acks=dict(d.execute('select revision,digest from acks'));assert set(blobs)=={e['hash'] for e in v['entries'].values()}
    cmds={}
    for eid,e in v['entries'].items():
        req,rec,ip,h=e['request'],e['receipt'],e['issuer'],e['hash'];out=blobs[h];a=q.check(root,b'request',req);g=q.graph(a['n']);assert ip in cfg['issuers'] and eid==p.digest([req,ip]) and q.sha(out)==h and len(out)==e['bytes']
        assert q.reuse(req,g,root,ip,cfg['runtime'],rec,out)==q.oracle(g,a['source']) and proof(g,a['source'],out)
        cmds[p.digest(['put',req,rec,ip,h])]=('entries',eid,e)
    for ip,c in v['quarantine'].items():
        assert q.check(root,b'live-quarantine',c)==dict(issuer=ip,sequence=1,scope=cfg['scope']);cmds[p.digest(['quarantine',c])]=('quarantine',ip,c)
    current=p.genesis(cfg)
    for j in v['journal']:
        assert j['revision']==current['revision']+1 and j['previous']==p.digest(current)
        table,key,data=cmds.pop(j['id']);current[table][key]=data;current['revision']+=1;current['journal'].append(j)
        assert acks[current['revision']]==p.digest(current) and len(q.canon(current))<=p.META
        assert len(current['entries'])<=cfg['max_entries'] and sum(len(blobs[h]) for h in {e['hash'] for e in current['entries'].values()})<=cfg['max_bytes']
    assert not cmds and current==v and len(acks)==v['revision'];assert v['revision']==r['cases'][-1]['revision'] and len(v['entries'])==r['cases'][-1]['entries'] and sum(map(len,blobs.values()))==r['cases'][-1]['blob_bytes']
print(json.dumps(dict(oracle_bindings=len(v['entries']),signatures=2*len(v['entries'])+len(v['quarantine']),journal_mutations=v['revision'],blob_hashes=len(blobs),historical_quota_states=v['revision'],mirror_parity=True)))
