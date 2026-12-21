"""Durable live-result witness prototype. Trusted local processes, no production migration."""
import base64,json,pathlib,sqlite3,subprocess,sys,time,statistics
import numpy as np
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

SIZES=(128,4096,16384,65536); H=32; MAX=1048576

def proof(g,s,out):
    # Positive integer weights: Bellman inequalities + tight incoming edges
    # prove exact distances; following tight edges strictly decreases distance.
    q.need(type(out) is bytes and len(out)==8*g.shape[0])
    d=np.frombuffer(out,dtype='<i8'); n=len(d)
    q.need(d[s]==0 and np.all(d>=0) and np.all(d<2**53))
    u=np.repeat(np.arange(n),np.diff(g.indptr)); v=g.indices
    w=g.data.astype(np.int64);q.need(np.all(w>0) and np.all(w==g.data))
    candidate=d[u]+w;q.need(np.all(d[v]<=candidate))
    tight=np.zeros(n,dtype=bool);tight[v[d[v]==candidate]]=True;tight[s]=True
    q.need(tight.all());return True

def serve(db,cfg):
    d=sqlite3.connect(db);d.execute('PRAGMA synchronous=FULL')
    with d:
        d.execute('CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY, value TEXT NOT NULL)')
        d.execute('INSERT OR IGNORE INTO config VALUES(1,?)',(q.canon(cfg).decode(),))
        q.need(d.execute('SELECT value FROM config').fetchone()==(q.canon(cfg).decode(),))
        d.execute('CREATE TABLE IF NOT EXISTS results(id TEXT PRIMARY KEY, issuer TEXT NOT NULL, request TEXT NOT NULL, receipt TEXT NOT NULL, output BLOB NOT NULL)')
        d.execute('CREATE TABLE IF NOT EXISTS quarantine(issuer TEXT PRIMARY KEY, sequence INTEGER UNIQUE, command TEXT NOT NULL)')
    def status():
        return dict(count=d.execute('SELECT count(*) FROM results').fetchone()[0],bytes=d.execute('SELECT coalesce(sum(length(output)),0) FROM results').fetchone()[0],quarantined=d.execute('SELECT count(*) FROM quarantine').fetchone()[0])
    def dispatch(x):
        op=x['op']
        if op=='status':return status()
        if op=='quarantine':
            a=q.check(cfg['root'],b'live-quarantine',x['command']);q.need(set(a)=={'issuer','sequence','scope'} and a['scope']==cfg['scope'] and a['issuer'] in cfg['issuers'] and type(a['sequence']) is int and a['sequence']==status()['quarantined']+1)
            d.execute('INSERT INTO quarantine VALUES(?,?,?)',(a['issuer'],a['sequence'],q.canon(x['command']).decode()));return 'accepted'
        if op=='put':
            req=x['request'];a=q.check(cfg['root'],b'request',req);issuer=x['issuer'];q.need(issuer in cfg['issuers'] and a['n'] in SIZES and d.execute('SELECT 1 FROM quarantine WHERE issuer=?',(issuer,)).fetchone() is None)
            out=base64.b64decode(x['output'],validate=True);st=status();q.need(st['count']<cfg['max_entries'] and st['bytes']+len(out)<=cfg['max_bytes'])
            g=q.graph(a['n']);q.reuse(req,g,cfg['root'],issuer,cfg['runtime'],x['receipt'],out);proof(g,a['source'],out)
            d.execute('INSERT INTO results VALUES(?,?,?,?,?)',(q.sha(q.canon(req)),issuer,q.canon(req).decode(),q.canon(x['receipt']).decode(),out));return 'accepted'
        if op=='get':
            row=d.execute('SELECT issuer,receipt,output FROM results WHERE id=? AND issuer NOT IN (SELECT issuer FROM quarantine)',(x['id'],)).fetchone();q.need(row is not None)
            return dict(issuer=row[0],receipt=json.loads(row[1]),output=base64.b64encode(row[2]).decode())
        raise ValueError('operation')
    for raw in iter(lambda:sys.stdin.buffer.readline(MAX+1),b''):
        if len(raw)>MAX or not raw.endswith(b'\n'):break
        try:
            d.execute('BEGIN IMMEDIATE');v=dispatch(json.loads(raw));d.commit();reply=dict(ok=True,result=v)
        except (ValueError,InvalidSignature,sqlite3.IntegrityError,KeyError,TypeError):d.rollback();reply=dict(ok=False)
        print(json.dumps(reply,separators=(',',':')),flush=True)
    d.close()

class Client:
    def __init__(self,db,cfg):
        self.p=subprocess.Popen([sys.executable,__file__,'serve',str(db),q.canon(cfg).decode()],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        self.call(dict(op='status')) # Exclude process startup from timing.
    def raw(self,x):
        data=q.canon(x)+b'\n';q.need(len(data)<=MAX);self.p.stdin.write(data);self.p.stdin.flush();r=self.p.stdout.readline(MAX+1);q.need(0<len(r)<=MAX);return json.loads(r)
    def call(self,x):
        r=self.raw(x);q.need(r['ok']);return r['result']
    def close(self):self.p.stdin.close();self.p.stdout.close();q.need(self.p.wait(timeout=10)==0)

def run(dest):
    dest.mkdir();root=Ed25519PrivateKey.generate();keys=[Ed25519PrivateKey.generate() for _ in range(2)];rp=q.public(root);ips=[q.public(k) for k in keys]
    rt=dict(parent=q.runtime(),adapter=q.filehash(__file__));rid=q.sha(q.canon(rt));cfg=dict(root=rp,issuers=ips,runtime=rid,scope=q.sha(q.canon([rp,ips,rid])),max_entries=12,max_bytes=2097152)
    c=Client(dest/'witness.db',cfg);rows=[];requests=[];controls=0
    def reject(c,x):
        nonlocal controls
        q.need(c.raw(x)=={'ok':False});controls+=1
    def request(n,g,s):return q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(g),n=n,source=s,runtime=rid))
    def receipt(req,out,ns,k):return q.sign(k,b'output',dict(request=q.sha(q.canon(req)),output=q.sha(out),bytes=len(out),fresh_ns=ns,runtime=rid))
    def payload(req,r,out,i):return dict(op='put',request=req,receipt=r,output=base64.b64encode(out).decode(),issuer=ips[i])
    try:
        for n in SIZES:
            g=q.graph(n)
            for s in range(3):
                i=s%2;req=request(n,g,s);oid=q.sha(q.canon(req));out,seed=q.timed(lambda:q.fresh(req,g,rp,rid));q.need(out==q.oracle(g,s))
                r,sign=q.timed(lambda:receipt(req,out,seed,keys[i]));_,put=q.timed(lambda:c.call(payload(req,r,out,i)))
                def get():
                    v=c.call(dict(op='get',id=oid));q.need(v['issuer']==ips[i]);return q.reuse(req,g,rp,ips[i],rid,v['receipt'],base64.b64decode(v['output'],validate=True))
                pairs=[]
                for j in range(H):
                    f=lambda:q.fresh(req,g,rp,rid)
                    if j%2==0:a,fn=q.timed(f);b,rn=q.timed(get)
                    else:b,rn=q.timed(get);a,fn=q.timed(f)
                    q.need(a==b==out);pairs.append([fn,rn])
                rows.append(dict(n=n,source=s,id=oid,seed_ns=seed,sign_ns=sign,put_ns=put,pairs=pairs));requests.append((req,r,out,i))
        before=c.call(dict(op='status'));q.need(before==dict(count=12,bytes=sum(len(x[2]) for x in requests),quarantined=0))
        # Separate count and byte quota controls use authentic new computations.
        g=q.graph(128);req=request(128,g,3);out,ns=q.timed(lambda:q.fresh(req,g,rp,rid));r=receipt(req,out,ns,keys[0]);reject(c,payload(req,r,out,0));q.need(c.call(dict(op='status'))==before)
        small=Client(dest/'byte-test.db',{**cfg,'max_bytes':1023})
        try:reject(small,payload(req,r,out,0));q.need(small.call(dict(op='status'))['count']==0)
        finally:small.close()
        # Correctly signed but mathematically false result and invalid signature.
        bad=Client(dest/'proof-test.db',cfg)
        try:
            wrong=bytearray(out);wrong[8:16]=(0).to_bytes(8,'little');wrong=bytes(wrong)
            reject(bad,payload(req,receipt(req,wrong,ns,keys[0]),wrong,0));reject(bad,payload(req,r,out,1));q.need(bad.call(dict(op='status'))['count']==0)
        finally:bad.close()
        cmd=q.sign(root,b'live-quarantine',dict(issuer=ips[1],sequence=1,scope=cfg['scope']));c.call(dict(op='quarantine',command=cmd));reject(c,dict(op='quarantine',command=cmd));after=c.call(dict(op='status'));q.need(after=={**before,'quarantined':1})
    finally:c.close()
    c=Client(dest/'witness.db',cfg)
    try:
        q.need(c.call(dict(op='status'))==after)
        for req,r,out,i in requests:
            x=dict(op='get',id=q.sha(q.canon(req)))
            if i==1:reject(c,x)
            else:q.need(base64.b64decode(c.call(x)['output'])==out)
    finally:c.close()
    with sqlite3.connect(dest/'witness.db') as d:q.need(d.execute('PRAGMA integrity_check').fetchone()==('ok',));q.need(d.execute('SELECT count(*) FROM results').fetchone()==(12,))
    evidence=dict(config=cfg,runtime=rt,rows=rows,controls=controls,before=before,after=after,retained_after_restart=12,eligible_after_restart=8)
    (dest/'evidence.json').write_text(json.dumps(q.sign(root,b'live-benchmark',evidence),indent=2)+'\n')
    print(json.dumps(summary(evidence),indent=2))

def summary(e):
    ans=[]
    for n in SIZES:
        rs=[r for r in e['rows'] if r['n']==n];row=dict(n=n,put_median_ms=statistics.median(r['put_ns'] for r in rs)/1e6,fresh_median_ms=statistics.median(p[0] for r in rs for p in r['pairs'])/1e6,reuse_median_ms=statistics.median(p[1] for r in rs for p in r['pairs'])/1e6)
        for h in (8,32):
            f=sum(r['seed_ns']+sum(p[0] for p in r['pairs'][:h]) for r in rs);v=sum(r['seed_ns']+r['sign_ns']+r['put_ns']+sum(p[1] for p in r['pairs'][:h]) for r in rs);row[f'savings_{h}_pct']=100*(f-v)/f
        ans.append(row)
    return dict(rows=ans,paired=sum(len(r['pairs']) for r in e['rows']),controls=e['controls'],before=e['before'],after=e['after'],eligible_after_restart=e['eligible_after_restart'])

if __name__=='__main__':
    if sys.argv[1]=='serve':serve(sys.argv[2],json.loads(sys.argv[3]))
    else:run(pathlib.Path(sys.argv[2]))
