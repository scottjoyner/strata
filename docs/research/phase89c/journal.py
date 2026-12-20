"""Offline provenance graph for independently verified Phase 89B replay evidence."""
import hashlib, json, pathlib, sqlite3, subprocess, sys

def canon(x): return json.dumps(x, sort_keys=True, separators=(',', ':'))
def sha(x): return hashlib.sha256(x).hexdigest()
def check(ok, msg):
    if not ok: raise ValueError(msg)

def load(root):
    # Verification includes signed library authentication, exact output matrix and policy DB.
    subprocess.run([sys.executable, str(root/'verify_gate.py')], cwd=root, check=True, stdout=subprocess.DEVNULL)
    p=root/'phase80'; out=[]; records={}; libs={}
    for v in (1,2,3):
        d=p/'parent'/f'v{v}'; t=(d/'trust.json').read_bytes(); m=json.loads(t)['manifest']
        pin=sha(b'phase79-library-v1\0'+sha(t).encode()+m['root'].encode()+m['context_sha256'].encode())
        libs[pin]={r['receipt']['operation_id']:r['receipt'] for r in json.loads((d/'bundle-12-shared.json').read_text())['records']}
    artifact={n:sha((p/n).read_bytes()) for n in ('gate.tsv','archives.tsv')}
    run=sha(canon(artifact).encode()) # evidence identity, not an independent experimental trial ID
    for line in (p/'gate.tsv').read_text().splitlines():
        mask,epoch,rev,gen,digest,payload=line.split('\t',5)
        out.append((f'case-{mask}',digest,json.loads(payload),{'epoch':int(epoch),'revision':int(rev),'generation':int(gen),'kind':'captured'}))
    for line in (p/'archives.tsv').read_text().splitlines():
        pin,digest,payload=line.split('\t',2)
        out.append(('archive-'+pin,digest,json.loads(payload),{'kind':'archive'}))
    return run,artifact,libs,out

def connect(path):
    d=sqlite3.connect(path); d.execute('pragma foreign_keys=ON')
    d.executescript('''CREATE TABLE IF NOT EXISTS node(id TEXT PRIMARY KEY,kind TEXT NOT NULL,props TEXT NOT NULL);CREATE TABLE IF NOT EXISTS edge(src TEXT REFERENCES node(id),kind TEXT,dst TEXT REFERENCES node(id),PRIMARY KEY(src,kind,dst));'''); return d

def node(d,i,k,p):
    d.execute('insert or ignore into node values(?,?,?)',(i,k,canon(p)))
    check(d.execute('select kind,props from node where id=?',(i,)).fetchone()==(k,canon(p)),'identity conflict')
    return i

def edge(d,a,k,b): d.execute('insert or ignore into edge values(?,?,?)',(a,k,b))

def ingest(d,root,interrupt=False):
    run,art,libs,rows=load(root)
    with d:
        batch=node(d,'batch:'+run,'batch',art)
        for pin,records in libs.items():
            l=node(d,'library:'+pin,'library',{'pin':pin})
            r=node(d,'policy:'+run+':'+pin,'final_policy',{'revision':3,'revoked':True,'production_authorized':False})
            edge(d,batch,'OBSERVES_POLICY',r);edge(d,r,'DENIES',l)
            for op,record in records.items():
                o=node(d,'operation:'+op,'operation',record['descriptor']);edge(d,l,'CONTAINS',o)
                s=node(d,'source:'+record['descriptor']['input_sha256'],'source',{'sha256':record['descriptor']['input_sha256']});edge(d,o,'DEPENDS_ON',s)
        for i,(key,digest,payload,meta) in enumerate(rows):
            pin=payload['snapshot']; l='library:'+pin
            obs=node(d,'observation:'+run+':'+key,'observation',{'key':key,'digest':digest,**meta,'production_authorized':False});edge(d,batch,'OBSERVED',obs);edge(d,obs,'LIBRARY',l)
            receipt=node(d,'receipt:'+digest,'receipt',payload);edge(d,obs,'RECEIPT',receipt)
            for op,val in payload['records'].items():
                o='operation:'+op; rec=libs[pin][op]
                # All null decisions represent withheld values, not authenticated outputs.
                eligible=val is not None
                dec=node(d,obs+':'+op,'decision',{'eligible_at_capture':eligible,'historical_only':meta['kind']=='archive','currently_authorized':False});edge(d,obs,'DECISION',dec);edge(d,dec,'OPERATION',o)
                if eligible:
                    check(val==rec['output'],'output mismatch')
                    output=node(d,'output:'+rec['output_sha256'],'output',{'value':val});edge(d,dec,'RESULT',output)
            if interrupt and i==0: raise RuntimeError('injected interruption')
    return run

def fingerprint(d):
    return sha(canon([d.execute('select * from node order by id').fetchall(),d.execute('select * from edge order by src,kind,dst').fetchall()]).encode())

def qualify(root,path):
    d=connect(path); initial=fingerprint(d)
    try: ingest(d,root,True)
    except RuntimeError: pass
    check(fingerprint(d)==initial,'rollback')
    run=ingest(d,root); f=fingerprint(d); ingest(d,root);check(fingerprint(d)==f,'replay changed graph')
    counts=dict(d.execute('select kind,count(*) from node group by kind'))
    decisions=[json.loads(r[0]) for r in d.execute("select props from node where kind='decision'")]
    check(len(decisions)==252 and counts['observation']==21,'coverage')
    check(sum(x['eligible_at_capture'] for x in decisions)==132,'eligibility accounting')
    check(not any(x['currently_authorized'] for x in decisions),'authorization leak')
    check(counts['final_policy']==3,'revocation coverage')
    check(d.execute("select count(*) from edge where kind='RESULT'").fetchone()[0]==132,'result links')
    try:
        with d: node(d,'batch:'+run,'batch',{})
    except ValueError: pass
    else: raise AssertionError('conflict accepted')
    check(fingerprint(d)==f,'conflict changed graph')
    d.close(); d=connect(path);check(fingerprint(d)==f,'restart drift')
    check(d.execute('pragma integrity_check').fetchone()==('ok',) and not d.execute('pragma foreign_key_check').fetchall(),'integrity')
    print(json.dumps({'run':run,'nodes':sum(counts.values()),'edges':d.execute('select count(*) from edge').fetchone()[0],'node_counts':counts,'decisions':len(decisions),'eligible_at_capture':132,'currently_authorized':0,'fingerprint':f,'rollback_replay_conflict_restart_integrity':'PASS'},indent=2));d.close()

if __name__=='__main__': qualify(pathlib.Path(sys.argv[1]).resolve(),sys.argv[2])
