"""Pinned historical research evidence ingestion; not live authorization or timing attestation."""
import hashlib, io, json, pathlib, sqlite3, subprocess, sys, tempfile, zipfile
from ledger import Ledger, cost, identity

PIN='9d8507dc2ba6155164743ba76f17ff99bedfef0df1127cd6703c0540b7cb63df'
LIB='bd5563d82095f47f84c7e6370999ed10e136d4bd2df521d8c9a519514f8c30e2'
OLD={'d39dd14f17199bad074e1729481e6537a5f80b8612421d3fe810704a46ac8688','8af0875dfca9100dcfe73d26fbc73ebee037d2b28a8caad3950096199409ce69','6c21c9022190437851af7687bcf3ab26816f75255a01e83fcb2ee8808ca3e930'}
sha=lambda b:hashlib.sha256(b).hexdigest()
canon=lambda o:json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()

def require(ok,why):
    if not ok: raise ValueError(why)

def verified(path):
    with open(path,'rb') as f: raw=f.read(2**20+1)
    require(len(raw)<=2**20 and sha(raw)==PIN,'archive pin')
    with zipfile.ZipFile(io.BytesIO(raw)) as z, tempfile.TemporaryDirectory() as tmp:
        p=pathlib.Path(tmp); z.extractall(p) # Only exact, pre-pinned research archive.
        manifest=z.read('SHA256SUMS').decode().splitlines()
        for line in manifest:
            h,name=line.split('  ',1); require(sha(z.read(name))==h,'manifest')
        def nested(parent,name): return zipfile.ZipFile(io.BytesIO(parent.read(name)))
        with nested(z,'parent89e4.zip') as e4, nested(e4,'parent89e2.zip') as e2, nested(e2,'parent89d.zip') as d, nested(d,'parent89b.zip') as b:
            w=p/'base'/'work'; f=w/'phase80'/'parent'/'v4'; f.mkdir(parents=True)
            for name in d.namelist():
                if name.startswith('fixture/v4/') and not name.endswith('/'):
                    dest=f/name.removeprefix('fixture/v4/');dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(d.read(name))
            (w/'exchange.py').write_bytes(b.read('delivery/exchange.py'))
            (w/'enrollment.json').write_bytes(d.read('enrollment.json'))
            require(json.loads((w/'enrollment.json').read_bytes())['library_pin']==LIB,'library pin')
            ctx=json.loads((f/'context.json').read_bytes())
            require(sha(pathlib.Path(sys.executable).resolve().read_bytes())==ctx['executable_sha256'],'runtime pin')
            for name in ('engine','worker','verifier'):
                require(sha((f/(name+'.py')).read_bytes())==ctx[name+'_sha256'],'implementation pin')
            for mask in (0,1,7,15):
                inputs=w/'phase80'/f'case{mask}'/'inputs';inputs.mkdir(parents=True)
                for i,name in enumerate(('graph.py','run.py','test_graph.py','trace_adapter.py')):
                    (inputs/name).write_bytes((f/'inputs'/name).read_bytes()+(b'\ndef new_sha256():\n    return 1\n' if mask&(1<<i) else b''))
            scope=sha(canon(['phase89f7-archive-only',PIN,LIB,ctx]))
        # The exact pinned historical verifier independently validates both proof modes,
        # output recomputation, receipt digests, costs' accounting and sequential decisions.
        result=subprocess.run([sys.executable,'-E','-s',str(p/'verify.py'),str(p/'base')],capture_output=True,text=True,timeout=20,check=True)
        require(result.stdout.startswith('PASS 7968 independent hashes, 150 receipts, 45 durable revocations'),'verification summary')
        trials=json.loads(z.read('trials.json')); samples={}; observations={}; journals=0
        for t in json.loads(z.read('calibration_trials.json')):
            if t['stage']=='cal':
                h=sum(r['reused'] for r in t['arms']['stream_lazy']['rows']);samples.setdefault((t['scale'],h),[]).append((t['arms']['fresh']['charged_ms'],t['arms']['stream_lazy']['charged_ms']))
        table={k:(min(x[0] for x in v),max(x[1] for x in v)) for k,v in samples.items()}
        for i,t in enumerate(trials):
            a=t['arms']['explore']; shadow=a['shadow']
            if shadow is None: continue
            db=p/'scratch'/f"{t['scale']}-{t['family']}-{t['rep']}"/'shadow.sqlite'
            with sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True) as conn:
                require(conn.execute('select epoch,revision from policy').fetchone()==(1,4),'policy state')
                require({r[0] for r in conn.execute('select pin from denied')}==OLD|{LIB},'denial set')
                n=sum(r['query'] for r in shadow['rows']);require(set(conn.execute('select epoch,id from requests'))=={(1,f'request-{j}') for j in range(n)},'journal identity')
                require(conn.execute('pragma integrity_check').fetchone()==('ok',),'integrity');journals+=n
            observations[i]=(t['scale'],a['hits'],cost(a['primary_ms']),cost(shadow['charged_ms']),sha(canon(['phase89f7-observation',PIN,i,a])))
        return scope,table,trials,observations,journals,result.stdout.strip()


def request_id(i): return sha(canon(['phase89f7-reservation',PIN,i]))


def ingest(ledger,archive,index):
    # No caller-supplied timing or fingerprint. Re-verify the pinned archive per ingestion.
    scope,table,_,observations,_,_=verified(archive)
    require(ledger.scope==scope and ledger.table==table and ledger.budget==8,'ledger scope')
    require(type(index) is int and index in observations,'not verified probe')
    s,h,f,r,e=observations[index];request=request_id(index)
    with ledger.tx() as d:
        ledger.check_config(d)
        require(d.execute('select scale,hits,state from probes where id=?',(request,)).fetchone()==(s,h,'pending'),'reservation binding')
        cur=d.execute("update probes set state='observed',fresh=?,reuse=?,evidence=? where id=? and state='pending'",(f,r,e,request))
        require(cur.rowcount==1,'observation update')
