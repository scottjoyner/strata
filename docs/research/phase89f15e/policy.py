"""Frozen cost calibration and causal recurrence admission."""
import json,math,pathlib,statistics,zipfile
import qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
P=pathlib.Path(__file__).resolve().parent
PIN='736998f17f75aac3996bef3330f912db410bb373dcacc23fab4286ce0c9b302f'
KEYS=((4096,23),(16384,29),(65536,31),(65536,37),(65536,41))
ARMS=('fresh','firstfit','immediate','online');LIMIT=(2,1048576)
def calibration():
    assert q.filehash(P/'parent.zip')==PIN;rows=[]
    with zipfile.ZipFile(P/'parent.zip') as z:
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);assert q.sha(z.read(n))==h
        for i in (1,2):
            obj=json.loads(z.read(f'run{i}/evidence.json'));raw=obj['payload'].encode();pin=z.read(f'run{i}/root.txt').decode().strip();Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(obj['signature']),q.D+b'protected-economics\0'+raw);e=json.loads(raw);assert q.canon(e)==raw and e['config']['root']==pin;rows+=e['rows']
    out={}
    for n in (4096,16384,65536):
        rr=[r['arms'] for r in rows if r['n']==n];assert len(rr)==4
        lo=.9*min(statistics.median(r['fresh']['repeat_ns']) for r in rr);hi=1.1*max(statistics.median(r['compact']['repeat_ns']) for r in rr);setup=1.1*max(0,max(r['compact']['initial_ns']-r['fresh']['initial_ns'] for r in rr));margin=.9*lo-hi
        out[str(n)]=dict(lo=lo,hi=hi,setup=setup,threshold=max(3,math.ceil(setup/margin)) if margin>0 else None)
    return out
class Policy:
    def __init__(self,mode,table,limit=LIMIT):self.mode=mode;self.table=table;self.limit=limit;self.count={};self.active=set();self.used=0
    def step(self,i):
        self.count[i]=self.count.get(i,0)+1
        if self.mode=='fresh':return 'fresh'
        if i in self.active:return 'get'
        n=KEYS[i][0];threshold=self.table[str(n)]['threshold']
        if self.mode=='firstfit' or (threshold is not None and (self.mode=='immediate' or self.count[i]>=threshold)):
            if len(self.active)<self.limit[0] and self.used+8*n<=self.limit[1]:self.active.add(i);self.used+=8*n;return 'put'
        return 'fresh'
def trace(s):
    h={'short':(8,16,3,24,28),'trap':(8,16,9,24,28)}[s]
    return [i for j in range(max(h)) for i,n in enumerate(h) if j<n]
def controls(t):
    a,b=Policy('online',t),Policy('online',t);x,y=trace('short'),trace('trap');k=next(i for i,(u,v) in enumerate(zip(x,y)) if u!=v);assert [a.step(i) for i in x[:k]]==[b.step(i) for i in y[:k]]
    assert Policy('firstfit',t,(2,1)).step(0)=='fresh'
    a=Policy('firstfit',t,(1,1048576));assert [a.step(i) for i in (0,1,0)]==['put','fresh','get']
