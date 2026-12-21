"""Research-only receiver: root-authorized issuer lifecycle and atomic admission."""
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from certificates import DOMAIN, FIELDS
from ingest import PIN, LIB, request_id, require, canon, sha
from ledger import Ledger, cost, identity

ADMIN=b'strata/phase89f10/issuer-control/v1\0'
CONTROL={'version','scope','config','sequence','previous','action','new'}

def pub(x):
    require(type(x) is str and len(x)==64,'public key')
    raw=bytes.fromhex(x);require(raw.hex()==x,'public key encoding')
    return raw

def parse(raw,sig,limit,fields):
    require(type(raw) is bytes and 0<len(raw)<=limit,'payload size')
    require(type(sig) is bytes and len(sig)==64,'signature size')
    x=json.loads(raw)
    require(type(x) is dict and set(x)==fields and canon(x)==raw,'canonical schema')
    require(type(x['version']) is int and x['version']==1,'version')
    return x

class Lifecycle:
    def __init__(self,path,scope,table,root,initial):
        self.root=pub(root); self.initial=pub(initial)
        require(self.root!=self.initial,'separate authority')
        self.ledger=Ledger(path,scope,table,8)
        self.bootstrap=sha(canon([scope,self.ledger.config,root,initial]))
        with self.ledger.tx() as d:
            d.execute('CREATE TABLE IF NOT EXISTS lifecycle(id INTEGER PRIMARY KEY CHECK(id=1), bootstrap TEXT NOT NULL, seq INTEGER NOT NULL, active TEXT)')
            d.execute('CREATE TABLE IF NOT EXISTS issuers(key TEXT PRIMARY KEY)')
            d.execute('CREATE TABLE IF NOT EXISTS lifecycle_audit(n INTEGER PRIMARY KEY, seq INTEGER NOT NULL, action TEXT NOT NULL, issuer TEXT, evidence TEXT NOT NULL)')
            if d.execute('SELECT count(*) FROM lifecycle').fetchone()==(0,):
                require(d.execute('SELECT count(*) FROM probes').fetchone()==(0,),'nonempty legacy ledger')
                require(d.execute('SELECT count(*) FROM issuers').fetchone()==(0,) and d.execute('SELECT count(*) FROM lifecycle_audit').fetchone()==(0,),'partial lifecycle')
                d.execute('INSERT INTO lifecycle VALUES(1,?,0,?)',(self.bootstrap,initial))
                d.execute('INSERT INTO issuers VALUES(?)',(initial,))
            self.state(d)

    def state(self,d):
        self.ledger.check_config(d)
        row=d.execute('SELECT bootstrap,seq,active FROM lifecycle WHERE id=1').fetchone()
        require(row is not None and row[0]==self.bootstrap,'bootstrap pin')
        return row[1],row[2]

    def control(self,raw,sig):
        x=parse(raw,sig,1024,CONTROL)
        Ed25519PublicKey.from_public_bytes(self.root).verify(sig,ADMIN+raw)
        require(x['scope']==self.ledger.scope and x['config']==self.ledger.config,'control scope')
        require(type(x['sequence']) is int and 1<=x['sequence']<=2**63-1,'sequence')
        action=x['action']; new=x['new']
        require(action in ('rotate','revoke'),'action')
        if action=='rotate': require(pub(new)!=self.root,'separate authority')
        else: require(new is None,'revoke key')
        with self.ledger.tx() as d:
            seq,active=self.state(d)
            require(x['sequence']==seq+1 and x['previous']==active,'stale control')
            if action=='rotate':
                require(d.execute('SELECT 1 FROM issuers WHERE key=?',(new,)).fetchone() is None,'retired key')
                d.execute('INSERT INTO issuers VALUES(?)',(new,))
            else: require(active is not None,'already revoked')
            d.execute('UPDATE lifecycle SET seq=?,active=? WHERE id=1',(seq+1,new))
            d.execute('INSERT INTO lifecycle_audit(seq,action,issuer,evidence) VALUES(?,?,?,?)',(seq+1,action,new,sha(raw+sig)))

    def accept(self,raw,sig):
        x=parse(raw,sig,2048,FIELDS)
        require(x['kind']=='archive-only' and x['archive']==PIN and x['library']==LIB,'archive binding')
        require(x['scope']==self.ledger.scope and x['config']==self.ledger.config,'scope')
        i,s,h=x['index'],x['scale'],x['hits']
        require(type(i) is int and 0<=i<40 and x['request']==request_id(i),'request binding')
        require(type(s) is int and 64<=s<=10**9 and type(h) is int and 24<=h<=48,'cell')
        f,r=cost(x['fresh_ms']),cost(x['reuse_ms']);e=identity(x['evidence'])
        with self.ledger.tx() as d:
            seq,active=self.state(d);require(active is not None,'no active issuer')
            Ed25519PublicKey.from_public_bytes(pub(active)).verify(sig,DOMAIN+raw)
            require(d.execute('SELECT scale,hits,state FROM probes WHERE id=?',(x['request'],)).fetchone()==(s,h,'pending'),'reservation')
            cur=d.execute("UPDATE probes SET state='observed',fresh=?,reuse=?,evidence=? WHERE id=? AND state='pending'",(f,r,e,x['request']))
            require(cur.rowcount==1,'observation')
            d.execute('INSERT INTO lifecycle_audit(seq,action,issuer,evidence) VALUES(?,?,?,?)',(seq,'accept',active,sha(raw+sig)))

    def decide(self,request,scale,hits):
        # Decisions remain advisory, and previously accepted observations are retained.
        return self.ledger.decide(request,scale,hits)

    def status(self):
        with self.ledger.tx() as d:
            seq,active=self.state(d)
            return dict(sequence=seq,active=active,budget=dict(d.execute('SELECT state,count(*) FROM probes GROUP BY state')),audit=[list(r) for r in d.execute('SELECT seq,action,issuer,evidence FROM lifecycle_audit ORDER BY n')])
