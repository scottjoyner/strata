"""Live native sparse shortest paths; research signatures, not hardware attestation."""
import hashlib, heapq, json, pathlib, platform, statistics, sys, time
import numpy as np
import scipy
from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import dijkstra
import scipy.sparse.csgraph._shortest_path as native
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature

D=b'strata/89f14/'
SIZES=(128,4096,65536)
SOURCES=(0,1,2)
PAIRS=8

def need(v):
    if not v: raise ValueError('invalid evidence')
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def filehash(p):return sha(pathlib.Path(p).read_bytes())
def public(k):return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
def sign(k,kind,x):
    raw=canon(x);return dict(payload=raw.decode(),signature=k.sign(D+kind+b'\0'+raw).hex())
def check(k,kind,obj):
    need(type(obj) is dict and set(obj)=={'payload','signature'})
    raw=obj['payload'].encode();sig=bytes.fromhex(obj['signature']);need(0<len(raw)<=4096 and len(sig)==64)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)).verify(sig,D+kind+b'\0'+raw)
    x=json.loads(raw);need(canon(x)==raw);return x

def graph(n):
    rng=np.random.default_rng(8914+n);i=np.arange(n,dtype=np.int32)
    rows=np.repeat(i,8);cols=rng.integers(0,n,size=n*8,dtype=np.int32);cols[::8]=(i+1)%n
    weights=rng.integers(1,101,size=n*8,dtype=np.int32).astype(np.float64)
    g=csr_matrix((weights,(rows,cols)),shape=(n,n));g.sort_indices();return g

def graph_id(g):
    h=hashlib.sha256(canon(['csr-v1',list(g.shape),g.nnz]))
    for a,dtype in ((g.indptr,'<i4'),(g.indices,'<i4'),(g.data,'<f8')):h.update(np.asarray(a,dtype=dtype).tobytes())
    return h.hexdigest()

def oracle(g,s):
    n=g.shape[0];dist=[10**18]*n;dist[s]=0;q=[(0,s)]
    ptr=g.indptr.tolist();idx=g.indices.tolist();w=[int(x) for x in g.data]
    while q:
        du,u=heapq.heappop(q)
        if du!=dist[u]:continue
        for j in range(ptr[u],ptr[u+1]):
            v=idx[j];dv=du+w[j]
            if dv<dist[v]:dist[v]=dv;heapq.heappush(q,(dv,v))
    return np.asarray(dist,dtype='<i8').tobytes()

def runtime():
    return dict(python=sys.version.split()[0],numpy=np.__version__,scipy=scipy.__version__,python_sha=filehash(sys.executable),native_sha=filehash(native.__file__),script_sha=filehash(__file__),machine=platform.machine())

def validate(req,g,root,run):
    x=check(root,b'request',req);need(set(x)=={'version','algorithm','graph','n','source','runtime'})
    need(type(x['version']) is int and x['version']==1 and x['algorithm']=='directed-dijkstra-int-v1')
    need(x['graph']==graph_id(g) and x['n']==g.shape[0] and x['runtime']==run)
    need(type(x['source']) is int and 0<=x['source']<g.shape[0]);return x

def fresh(req,g,root,run):
    x=validate(req,g,root,run);a=dijkstra(g,directed=True,indices=x['source'])
    need(np.isfinite(a).all() and (a==np.floor(a)).all() and (a>=0).all() and (a<2**53).all())
    return a.astype('<i8').tobytes()

def reuse(req,g,root,issuer,run,receipt,out):
    x=validate(req,g,root,run);r=check(issuer,b'output',receipt)
    need(set(r)=={'request','output','bytes','fresh_ns','runtime'})
    need(r['request']==sha(canon(req)) and r['runtime']==run and type(r['fresh_ns']) is int and r['fresh_ns']>0)
    need(type(out) is bytes and len(out)==r['bytes']==8*x['n'] and sha(out)==r['output']);return out

def timed(fn):
    t=time.perf_counter_ns();v=fn();return v,time.perf_counter_ns()-t

def run(dest):
    dest.mkdir(parents=True,exist_ok=True);root=Ed25519PrivateKey.generate();issuer=Ed25519PrivateKey.generate();rp,ip=public(root),public(issuer);rt=runtime();rid=sha(canon(rt));records=[];controls=0
    wrong=Ed25519PrivateKey.generate()
    def reject(fn):
        nonlocal controls
        try:fn()
        except (ValueError,InvalidSignature):controls+=1
        else:raise AssertionError('expected rejection')
    for n in SIZES:
        g=graph(n)
        for s in SOURCES:
            req=sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=graph_id(g),n=n,source=s,runtime=rid))
            expected,oracle_ns=timed(lambda:oracle(g,s))
            out,seed_ns=timed(lambda:fresh(req,g,rp,rid));need(out==expected)
            receipt,sign_ns=timed(lambda:sign(issuer,b'output',dict(request=sha(canon(req)),output=sha(out),bytes=len(out),fresh_ns=seed_ns,runtime=rid)))
            pairs=[]
            for i in range(PAIRS):
                a=lambda:fresh(req,g,rp,rid);b=lambda:reuse(req,g,rp,ip,rid,receipt,out)
                if i%2==0: f,fn=timed(a);r,rn=timed(b)
                else:r,rn=timed(b);f,fn=timed(a)
                need(f==r==expected)
                pairs.append(sign(issuer,b'measurement',dict(request=sha(canon(req)),receipt=sha(canon(receipt)),index=i,order='fresh-first' if i%2==0 else 'reuse-first',fresh_ns=fn,reuse_ns=rn,output=sha(f),runtime=rid)))
            if s==0:
                reject(lambda:reuse(req,g,rp,public(wrong),rid,receipt,out))
                reject(lambda:reuse(req,g,rp,ip,rid,receipt,bytes([out[0]^1])+out[1:]))
                reject(lambda:reuse(req,g,rp,ip,rid,receipt,out[:-8]))
                reject(lambda:reuse(req,g,rp,ip,'0'*64,receipt,out))
                other=sign(root,b'request',{**check(rp,b'request',req),'source':1})
                reject(lambda:reuse(other,g,rp,ip,rid,receipt,out))
                bad=sign(wrong,b'request',check(rp,b'request',req))
                reject(lambda:fresh(bad,g,rp,rid))
                original=g.data[0];g.data[0]+=1
                try:reject(lambda:reuse(req,g,rp,ip,rid,receipt,out))
                finally:g.data[0]=original
                reject(lambda:check(ip,b'measurement',{**pairs[0],'payload':pairs[0]['payload']+' '}))
            name=f'output-{n}-{s}.bin';(dest/name).write_bytes(out)
            records.append(dict(n=n,nnz=g.nnz,source=s,request=req,receipt=receipt,output_file=name,seed_ns=seed_ns,sign_ns=sign_ns,oracle_ns=oracle_ns,pairs=pairs))
    evidence=dict(runtime=rt,runtime_id=rid,request_key=rp,issuer_key=ip,records=records,negative_controls=controls)
    (dest/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print(json.dumps(summarize(evidence),indent=2))

def summarize(e):
    result=[]
    for n in SIZES:
        rr=[r for r in e['records'] if r['n']==n];f=[];v=[];seed=signcost=0
        for r in rr:
            seed+=r['seed_ns'];signcost+=r['sign_ns']
            for c in r['pairs']:
                x=json.loads(c['payload']);f.append(x['fresh_ns']);v.append(x['reuse_ns'])
        baseline=seed+sum(f);cached=seed+signcost+sum(v)
        result.append(dict(n=n,edges=rr[0]['nnz'],pairs=len(f),fresh_median_ms=statistics.median(f)/1e6,reuse_median_ms=statistics.median(v)/1e6,fresh_total_ms=sum(f)/1e6,reuse_total_ms=sum(v)/1e6,seed_ms=seed/1e6,sign_ms=signcost/1e6,inclusive_savings_pct=100*(baseline-cached)/baseline,positive_pairs=sum(a>b for a,b in zip(f,v))))
    return dict(rows=result,negative_controls=e['negative_controls'],pairs=sum(x['pairs'] for x in result),operation_families=1,distinct_requests=len(e['records']))

def audit(dest,root,issuer):
    e=json.loads((dest/'evidence.json').read_text());need((root,issuer)==(e['request_key'],e['issuer_key']));need(sha(canon(e['runtime']))==e['runtime_id']);rid=e['runtime_id'];seen=set();count=0
    for r in e['records']:
        n,s=r['n'],r['source'];need(n in SIZES and s in SOURCES and (n,s) not in seen);seen.add((n,s));g=graph(n);need(g.nnz==r['nnz']);req=r['request'];receipt=r['receipt'];x=validate(req,g,root,rid);need(x['source']==s)
        out=(dest/f'output-{n}-{s}.bin').read_bytes();need(reuse(req,g,root,issuer,rid,receipt,out)==oracle(g,s));need(check(issuer,b'output',receipt)['fresh_ns']==r['seed_ns']);need(len(r['pairs'])==PAIRS)
        for i,c in enumerate(r['pairs']):
            a=check(issuer,b'measurement',c);need(set(a)=={'request','receipt','index','order','fresh_ns','reuse_ns','output','runtime'});need(a['request']==sha(canon(req)) and a['receipt']==sha(canon(receipt)) and a['output']==sha(out) and a['runtime']==rid and a['index']==i and a['order']==('fresh-first' if i%2==0 else 'reuse-first'));need(type(a['fresh_ns']) is int and a['fresh_ns']>0 and type(a['reuse_ns']) is int and a['reuse_ns']>0);count+=1
    need(seen=={(n,s) for n in SIZES for s in SOURCES});print(f'Audit PASS: {len(seen)} independently recomputed outputs, {count} signed paired measurements, {2*len(seen)+count} total signatures')

if __name__=='__main__':
    if sys.argv[1]=='run':run(pathlib.Path(sys.argv[2]))
    elif sys.argv[1]=='audit':audit(pathlib.Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    else:raise ValueError('mode')
