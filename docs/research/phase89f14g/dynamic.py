"""Bounded active allocation, immutable evidence archive; trusted local research service."""
import base64,json,pathlib,sqlite3,sys,time,subprocess
import qualify as q
import online as o
import ranked as r
from live import proof,MAX
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
P=pathlib.Path(__file__).resolve().parent
PIN='8cb02436f774a0378bca2a64dd7bc161e2a6ca9c17de4fc9142128285cf3a1cf'
ARMS=('fresh','static','dynamic'); GAP=12; MAX_REPLACE=4

def serve(path,cfg):
    d=sqlite3.connect(path);d.execute('PRAGMA synchronous=FULL');d.execute('PRAGMA foreign_keys=ON')
    with d:
        d.executescript('CREATE TABLE IF NOT EXISTS config(value TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS blobs(hash TEXT PRIMARY KEY,output BLOB NOT NULL); CREATE TABLE IF NOT EXISTS history(seq INTEGER PRIMARY KEY, command TEXT NOT NULL, request TEXT NOT NULL, receipt TEXT NOT NULL, hash TEXT NOT NULL REFERENCES blobs(hash)); CREATE TABLE IF NOT EXISTS active(id TEXT PRIMARY KEY, seq INTEGER UNIQUE REFERENCES history(seq));')
        d.execute('INSERT OR IGNORE INTO config VALUES(?)',(q.canon(cfg).decode(),));q.need(d.execute('SELECT value FROM config').fetchall()==[(q.canon(cfg).decode(),)])
    def status():
        active=d.execute('SELECT a.id,length(b.output) FROM active a JOIN history h USING(seq) JOIN blobs b ON b.hash=h.hash ORDER BY a.id').fetchall()
        return dict(active=dict(active),bytes=sum(x[1] for x in active),history=d.execute('SELECT count(*) FROM history').fetchone()[0],archive_bytes=d.execute('SELECT coalesce(sum(length(output)),0) FROM blobs').fetchone()[0])
    def dispatch(x):
        if x['op']=='status':return status()
        if x['op']=='get':
            row=d.execute('SELECT h.receipt,b.output,h.hash FROM active a JOIN history h USING(seq) JOIN blobs b ON b.hash=h.hash WHERE a.id=?',(x['id'],)).fetchone();q.need(row is not None and q.sha(row[1])==row[2]);return dict(receipt=json.loads(row[0]),output=base64.b64encode(row[1]).decode())
        q.need(x['op']=='activate');cmd=x['command'];c=q.check(cfg['root'],b'activate-v1',cmd);req=x['request'];rec=x['receipt'];out=base64.b64decode(x['output'],validate=True);h=q.sha(out);eid=q.sha(q.canon(req));st=status()
        q.need(set(c)=={'scope','seq','id','receipt','output','victims'} and c['scope']==cfg['scope'] and type(c['seq']) is int and c['seq']==st['history']+1 and c['id']==eid and c['receipt']==q.sha(q.canon(rec)) and c['output']==h)
        v=c['victims'];q.need(type(v) is list and len(v)<=2 and all(type(z) is str and z in st['active'] for z in v) and len(set(v))==len(v) and eid not in st['active'])
        a=q.check(cfg['root'],b'request',req);q.need(a['n'] in cfg['sizes']);g=q.graph(a['n']);q.reuse(req,g,cfg['root'],cfg['issuer'],cfg['runtime'],rec,out);proof(g,a['source'],out)
        q.need(len(st['active'])-len(v)+1<=cfg['max_entries'] and st['bytes']-sum(st['active'][z] for z in v)+len(out)<=cfg['max_bytes'])
        old=d.execute('SELECT output FROM blobs WHERE hash=?',(h,)).fetchone();q.need(st['history']<cfg['max_history'] and st['archive_bytes']+(0 if old else len(out))<=cfg['max_archive_bytes'])
        if old:q.need(old[0]==out)
        else:d.execute('INSERT INTO blobs VALUES(?,?)',(h,out))
        d.execute('INSERT INTO history VALUES(?,?,?,?,?)',(c['seq'],q.canon(cmd).decode(),q.canon(req).decode(),q.canon(rec).decode(),h))
        for z in v:d.execute('DELETE FROM active WHERE id=?',(z,))
        d.execute('INSERT INTO active VALUES(?,?)',(eid,c['seq']));return status()
    for raw in iter(lambda:sys.stdin.buffer.readline(MAX+1),b''):
        if len(raw)>MAX or not raw.endswith(b'\n'):break
        try:
            d.execute('BEGIN IMMEDIATE');v=dispatch(json.loads(raw));d.commit();ans=dict(ok=True,result=v)
        except (ValueError,InvalidSignature,sqlite3.IntegrityError,KeyError,TypeError):d.rollback();ans=dict(ok=False)
        print(json.dumps(ans,separators=(',',':')),flush=True)
    d.close()

class Client:
    def __init__(self,db,cfg):self.p=subprocess.Popen([sys.executable,__file__,'serve',str(db),q.canon(cfg).decode()],stdin=subprocess.PIPE,stdout=subprocess.PIPE);self.call({'op':'status'})
    def raw(self,x):
        data=q.canon(x)+b'\n';q.need(len(data)<=MAX);self.p.stdin.write(data);self.p.stdin.flush();return json.loads(self.p.stdout.readline(MAX+1))
    def call(self,x):
        a=self.raw(x);q.need(a['ok']);return a['result']
    def close(self):self.p.stdin.close();self.p.stdout.close();q.need(self.p.wait(timeout=10)==0)

class Policy:
    def __init__(self,dynamic):self.dynamic=dynamic;self.last={};self.count={};self.active=set();self.replacements=0;self.t=o.thresholds();self.k=0
    def step(self,i):
        self.k+=1
        if self.dynamic and self.k-self.last.get(i,-10000)>GAP:self.count[i]=0
        self.count[i]=self.count.get(i,0)+1;self.last[i]=self.k
        if i in self.active:return 'get',[]
        if self.t[i] is None or self.count[i]<self.t[i]:return 'fresh',[]
        victims=[]
        def fits():return len(self.active)-len(victims)<2 and 8*(sum(r.N[j] for j in self.active-set(victims))+r.N[i])<=524288
        if not fits() and self.dynamic:
            for j in sorted(self.active,key=lambda j:(self.last[j],j)):
                if self.k-self.last[j]>GAP and self.replacements+len(victims)<MAX_REPLACE:victims.append(j)
                if fits():break
        if not fits():return 'fresh',[]
        self.active.difference_update(victims);self.active.add(i);self.replacements+=len(victims);return 'activate',victims

def trace(scenario):
    # no future input to policy; shift A -> B -> A, or stationary A.
    pairs=[(5,6),(3,4),(5,6)] if scenario=='shift' else [(5,6)]*3
    return [i for pair in pairs for _ in range(36) for i in pair]

def run(dest,scenario):
    q.need(q.filehash(P/'previous.zip')==PIN);dest.mkdir();root,key=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate();rp,ip=q.public(root),q.public(key);rt=q.sha(q.canon([q.runtime(),q.filehash(__file__)]));cfg=dict(root=rp,issuer=ip,runtime=rt,scope=q.sha(q.canon([rp,ip,rt])),sizes=list(r.N),max_entries=2,max_bytes=524288,max_history=8,max_archive_bytes=2097152)
    ids=sorted(set(trace(scenario)));gs={i:q.graph(r.N[i]) for i in ids};expected={i:q.oracle(gs[i],r.S[i]) for i in ids};reqs={i:q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(gs[i]),n=r.N[i],source=r.S[i],runtime=rt)) for i in ids};eid={i:q.sha(q.canon(reqs[i])) for i in ids}
    cs={a:Client(dest/(a+'.db'),cfg) for a in ARMS[1:]};pol={a:Policy(a=='dynamic') for a in ARMS[1:]};seq={a:0 for a in cs};events=[];controls=0;last={}
    try:
        for k,i in enumerate(trace(scenario)):
            actions={'fresh':('fresh',[]),**{a:p.step(i) for a,p in pol.items()}};times={}
            for a in ARMS[k%3:]+ARMS[:k%3]:
                action,v=actions[a];req=reqs[i];t=time.perf_counter_ns()
                if action=='get':
                    x=cs[a].call(dict(op='get',id=eid[i]));out=q.reuse(req,gs[i],rp,ip,rt,x['receipt'],base64.b64decode(x['output'],validate=True))
                else:
                    out,ns=q.timed(lambda:q.fresh(req,gs[i],rp,rt))
                    if action=='activate':
                        rec=q.sign(key,b'output',dict(request=eid[i],output=q.sha(out),bytes=len(out),fresh_ns=ns,runtime=rt));seq[a]+=1;cmd=q.sign(root,b'activate-v1',dict(scope=cfg['scope'],seq=seq[a],id=eid[i],receipt=q.sha(q.canon(rec)),output=q.sha(out),victims=[eid[j] for j in v]));payload=dict(op='activate',command=cmd,request=req,receipt=rec,output=base64.b64encode(out).decode());st=cs[a].call(payload);last[a]=payload;q.need(st['bytes']<=524288 and st['history']==seq[a])
                q.need(out==expected[i]);times[a]=time.perf_counter_ns()-t
                if action=='activate':
                    before=cs[a].call({'op':'status'});q.need(cs[a].raw(payload)=={'ok':False} and cs[a].call({'op':'status'})==before);controls+=1
                    for j in v:q.need(cs[a].raw(dict(op='get',id=eid[j]))=={'ok':False});controls+=1
            events.append(dict(index=i,actions=actions,elapsed_ns=times))
        states={a:c.call({'op':'status'}) for a,c in cs.items()}
    finally:
        for c in cs.values():c.close()
    for a in cs:
        c=Client(dest/(a+'.db'),cfg)
        try:
            q.need(c.call({'op':'status'})==states[a]);controls+=1
            for i in ids:
                x=c.raw(dict(op='get',id=eid[i]));q.need(x['ok']==(i in pol[a].active));controls+=1
        finally:c.close()
    e=dict(scenario=scenario,config=cfg,requests=reqs,events=events,states=states,controls=controls,checks=len(events)*3,totals_ns={a:sum(v['elapsed_ns'][a] for v in events) for a in ARMS});(dest/'evidence.json').write_text(json.dumps(q.sign(root,b'dynamic-benchmark',e),indent=2)+'\n');(dest/'root.txt').write_text(rp+'\n');print(json.dumps(summary(e),indent=2))

def summary(e):
    t=e['totals_ns'];return dict(scenario=e['scenario'],checks=e['checks'],controls=e['controls'],ms={a:v/1e6 for a,v in t.items()},savings={a:100*(1-v/t['fresh']) for a,v in t.items()},admissions={a:[[k+1,r.N[v['index']],[r.N[j] for j in v['actions'][a][1]]] for k,v in enumerate(e['events']) if v['actions'][a][0]=='activate'] for a in ARMS[1:]},states=e['states'])
if __name__=='__main__':
    if sys.argv[1]=='serve':serve(sys.argv[2],json.loads(sys.argv[3]))
    else:run(pathlib.Path(sys.argv[2]),sys.argv[3])
