"""Archive-only verifier certificates. Signing keys are never serialized here."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from ingest import PIN, LIB, verified, request_id, require, canon, sha
from ledger import Ledger, cost, identity
import json

DOMAIN=b'strata/phase89f9/archive-observation/v1\0'
FIELDS={'version','kind','archive','library','scope','config','index','request','scale','hits','fresh_ms','reuse_ms','evidence'}

def public_bytes(key):
    return key.public_bytes(Encoding.Raw,PublicFormat.Raw)

def issue(archive,key):
    scope,table,trials,observations,journals,summary=verified(archive)
    # Derive the configuration pin exactly as the inherited ledger does.
    rows=[(s,h,cost(f),cost(r)) for (s,h),(f,r) in sorted(table.items())]
    config=sha(json.dumps([scope,8,rows,'envelope-v1'],separators=(',',':')).encode())
    certs={}
    for i,(s,h,f,r,e) in observations.items():
        payload=canon(dict(version=1,kind='archive-only',archive=PIN,library=LIB,scope=scope,config=config,index=i,request=request_id(i),scale=s,hits=h,fresh_ms=f,reuse_ms=r,evidence=e))
        certs[i]=(payload,key.sign(DOMAIN+payload))
    return scope,table,trials,certs,summary

class Receiver:
    def __init__(self,path,scope,table,public):
        require(type(public) is bytes and len(public)==32,'public key')
        self._key=Ed25519PublicKey.from_public_bytes(public)
        self._pin=sha(public)
        self._ledger=Ledger(path,scope,table,8)
        with self._ledger.tx() as d:
            self._ledger.check_config(d)
            d.execute('CREATE TABLE IF NOT EXISTS issuer(id INTEGER PRIMARY KEY CHECK(id=1), pin TEXT NOT NULL)')
            row=d.execute('SELECT pin FROM issuer WHERE id=1').fetchone()
            if row is None:
                require(d.execute('SELECT count(*) FROM probes').fetchone()==(0,),'nonempty unbound ledger')
                d.execute('INSERT INTO issuer VALUES(1,?)',(self._pin,))
            self._check(d)

    def _check(self,d):
        self._ledger.check_config(d)
        require(d.execute('SELECT pin FROM issuer WHERE id=1').fetchone()==(self._pin,),'issuer pin')

    def decide(self,request,scale,hits):
        return self._ledger.decide(request,scale,hits)

    def status(self):
        return self._ledger.status()

    def accept(self,payload,signature):
        require(type(payload) is bytes and 0<len(payload)<=2048,'payload size')
        require(type(signature) is bytes and len(signature)==64,'signature size')
        self._key.verify(signature,DOMAIN+payload)
        x=json.loads(payload)
        require(type(x) is dict and set(x)==FIELDS and canon(x)==payload,'canonical schema')
        require(type(x['version']) is int and x['version']==1 and x['kind']=='archive-only','certificate version')
        require(x['archive']==PIN and x['library']==LIB,'archive/library binding')
        require(x['scope']==self._ledger.scope and x['config']==self._ledger.config,'configuration binding')
        i=x['index'];s=x['scale'];h=x['hits']
        require(type(i) is int and 0<=i<40 and x['request']==request_id(i),'request binding')
        require(type(s) is int and 64<=s<=10**9 and type(h) is int and 24<=h<=48,'cell')
        f,r=cost(x['fresh_ms']),cost(x['reuse_ms']);e=identity(x['evidence'])
        with self._ledger.tx() as d:
            self._check(d)
            require(d.execute('SELECT scale,hits,state FROM probes WHERE id=?',(x['request'],)).fetchone()==(s,h,'pending'),'reservation binding')
            cur=d.execute("UPDATE probes SET state='observed',fresh=?,reuse=?,evidence=? WHERE id=? AND state='pending'",(f,r,e,x['request']))
            require(cur.rowcount==1,'observation update')
