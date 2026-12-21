"""Research-only retrospective quarantine; not native execution authority."""
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from lifecycle import Lifecycle, parse, pub
from certificates import DOMAIN, FIELDS
from ingest import PIN, LIB, request_id, require, canon, sha
from ledger import identity, cost
from envelope import certificate

QUARANTINE=b'strata/phase89f13/quarantine/v1\0'
QFIELDS={'version','scope','config','sequence','issuer'}

class Quarantine(Lifecycle):
    def __init__(self,*a):
        super().__init__(*a)
        with self.ledger.tx() as d:
            d.execute('CREATE TABLE IF NOT EXISTS provenance(request TEXT PRIMARY KEY, issuer TEXT NOT NULL, payload BLOB NOT NULL, signature BLOB NOT NULL)')
            d.execute('CREATE TABLE IF NOT EXISTS quarantined(issuer TEXT PRIMARY KEY, sequence INTEGER NOT NULL, payload BLOB NOT NULL, signature BLOB NOT NULL)')
            self.state(d)
            self.custody(d)

    def custody(self,d):
        require(d.execute("SELECT id FROM probes WHERE state='observed' EXCEPT SELECT request FROM provenance").fetchone() is None,'missing provenance; migration required')
        require(d.execute("SELECT request FROM provenance EXCEPT SELECT id FROM probes WHERE state='observed'").fetchone() is None,'orphan provenance')

    def accept(self,raw,sig):
        x=parse(raw,sig,2048,FIELDS)
        require(x['kind']=='archive-only' and x['archive']==PIN and x['library']==LIB,'archive binding')
        require(x['scope']==self.ledger.scope and x['config']==self.ledger.config,'scope')
        i,s,h=x['index'],x['scale'],x['hits']
        require(type(i) is int and 0<=i<40 and x['request']==request_id(i),'request binding')
        require(type(s) is int and 64<=s<=10**9 and type(h) is int and 24<=h<=48,'cell')
        f,r=cost(x['fresh_ms']),cost(x['reuse_ms']);e=identity(x['evidence'])
        with self.ledger.tx() as d:
            seq,active=self.state(d);self.custody(d)
            require(active is not None,'no active issuer')
            require(d.execute('SELECT 1 FROM quarantined WHERE issuer=?',(active,)).fetchone() is None,'quarantined issuer')
            Ed25519PublicKey.from_public_bytes(pub(active)).verify(sig,DOMAIN+raw)
            require(d.execute('SELECT scale,hits,state FROM probes WHERE id=?',(x['request'],)).fetchone()==(s,h,'pending'),'reservation')
            cur=d.execute("UPDATE probes SET state='observed',fresh=?,reuse=?,evidence=? WHERE id=? AND state='pending'",(f,r,e,x['request']))
            require(cur.rowcount==1,'observation')
            d.execute('INSERT INTO provenance VALUES(?,?,?,?)',(x['request'],active,raw,sig))
            d.execute('INSERT INTO lifecycle_audit(seq,action,issuer,evidence) VALUES(?,?,?,?)',(seq,'accept',active,sha(raw+sig)))

    def quarantine(self,raw,sig):
        x=parse(raw,sig,1024,QFIELDS)
        Ed25519PublicKey.from_public_bytes(self.root).verify(sig,QUARANTINE+raw)
        require(x['scope']==self.ledger.scope and x['config']==self.ledger.config,'scope')
        issuer=x['issuer'];pub(issuer)
        require(type(x['sequence']) is int and 1<=x['sequence']<=2**63-1,'sequence')
        with self.ledger.tx() as d:
            seq,active=self.state(d);self.custody(d)
            require(x['sequence']==seq+1,'stale quarantine')
            require(d.execute('SELECT 1 FROM issuers WHERE key=?',(issuer,)).fetchone() is not None,'unknown issuer')
            require(d.execute('SELECT 1 FROM quarantined WHERE issuer=?',(issuer,)).fetchone() is None,'already quarantined')
            d.execute('INSERT INTO quarantined VALUES(?,?,?,?)',(issuer,seq+1,raw,sig))
            d.execute('UPDATE lifecycle SET seq=?,active=? WHERE id=1',(seq+1,None if active==issuer else active))
            d.execute('INSERT INTO lifecycle_audit(seq,action,issuer,evidence) VALUES(?,?,?,?)',(seq+1,'quarantine',issuer,sha(raw+sig)))

    def table(self,d):
        self.custody(d)
        table=dict(self.ledger.table)
        rows=d.execute("SELECT p.scale,p.hits,p.fresh,p.reuse FROM probes p JOIN provenance v ON p.id=v.request LEFT JOIN quarantined q ON v.issuer=q.issuer WHERE p.state='observed' AND q.issuer IS NULL ORDER BY p.id").fetchall()
        cells={}
        for s,h,f,r in rows:cells.setdefault((s,h),[]).append((cost(f),cost(r)))
        for k,v in cells.items():
            if len(v)==2 and k not in table:table[k]=(min(f for f,r in v),max(r for f,r in v))
        return table

    def decide(self,request,scale,hits):
        identity(request)
        if type(scale) is not int or not 0<scale<=10**9 or type(hits) is not int or not 0<=hits<=48:return 'fresh'
        with self.ledger.tx() as d:
            self.state(d)
            require(d.execute('SELECT 1 FROM probes WHERE id=?',(request,)).fetchone() is None,'duplicate reservation')
            table=self.table(d);c=certificate(scale,hits,table)
            if c['choice']=='stream_lazy':return 'reuse'
            n=d.execute('SELECT count(*) FROM probes WHERE scale=? AND hits=?',(scale,hits)).fetchone()[0]
            # Quarantined and failed rows still consume global and per-cell budgets.
            if c['reason']=='unknown-cell' and scale>=64 and hits>=24 and n<2 and d.execute('SELECT count(*) FROM probes').fetchone()[0]<self.ledger.budget:
                d.execute("INSERT INTO probes(id,scale,hits,state) VALUES(?,?,?,'pending')",(request,scale,hits));return 'probe'
            return 'fresh'

    def eligibility(self):
        with self.ledger.tx() as d:
            self.state(d);table=self.table(d)
            rows=d.execute('SELECT issuer FROM quarantined ORDER BY issuer').fetchall()
            n=d.execute('SELECT count(*) FROM provenance JOIN quarantined USING(issuer)').fetchone()[0]
            return dict(quarantined=[x[0] for x in rows],excluded=n,learned=sorted([list(k) for k in table if k not in self.ledger.table and certificate(*k,table)['choice']=='stream_lazy']))
