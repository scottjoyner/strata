"""Matched protected full-mirror and compact-checkpoint economics, local research."""
import base64,json,os,pathlib,shutil,socket,subprocess,sys,tempfile,time,statistics,sqlite3
import checkpoint as c,protected_live as p,qualify as q
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
P=pathlib.Path(__file__).resolve().parent
SIZES=(4096,16384,65536); ARMS=('fresh','legacy','compact'); PREFILL=16; REPEATS=8

def drop(uid,*args):return ['setpriv',f'--reuid={uid}',f'--regid={uid}','--clear-groups','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,'-I','-B',*map(str,args)]
def ids(uid):
    assert os.getuid()==os.geteuid()==os.getgid()==os.getegid()==uid and not os.getgroups()
    s=dict(l.split(':',1) for l in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in l);assert s['NoNewPrivs'].strip()=='1' and all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb','CapInh'))
def worker(b):
    ids(p.R);b=pathlib.Path(b);x=json.load(sys.stdin);cfg=x['config'];key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(x['issuer_key']));rt=cfg['runtime'];root=cfg['root'];ip=cfg['issuers'][0];mods={'legacy':p,'compact':c};rows=[];checks=0
    def gate(arm,cmd):return mods[arm].gate(b/'receiver'/f'{arm}.db',b/f'{arm}.sock',cmd)
    gs={n:q.graph(n) for n in (128,*SIZES)}
    for i,req in enumerate(x['requests']):
        a=q.check(root,b'request',req);n,s=a['n'],a['source'];g=gs[n];expected=q.oracle(g,s);oid=p.digest([req,ip]);arms={};h=0 if i<PREFILL else REPEATS
        for arm in (ARMS[i%3:]+ARMS[:i%3] if h else ARMS[1:]):
            t=time.perf_counter_ns();out,ns=q.timed(lambda:q.fresh(req,g,root,rt));assert out==expected;checks+=1
            if arm!='fresh':
                rec=q.sign(key,b'output',dict(request=p.digest(req),output=q.sha(out),bytes=len(out),fresh_ns=ns,runtime=rt));gate(arm,dict(op='put',request=req,receipt=rec,issuer=ip,output=base64.b64encode(out).decode()))
            arms[arm]=dict(initial_ns=time.perf_counter_ns()-t,repeat_ns=[])
        for j in range(h):
            for arm in ARMS[(i+j)%3:]+ARMS[:(i+j)%3]:
                t=time.perf_counter_ns()
                if arm=='fresh':out=q.fresh(req,g,root,rt)
                else:
                    v=gate(arm,dict(op='get',id=oid));assert v['issuer']==ip;out=q.reuse(req,g,root,ip,rt,v['receipt'],base64.b64decode(v['output'],validate=True))
                assert out==expected;checks+=1;arms[arm]['repeat_ns'].append(time.perf_counter_ns()-t)
        rows.append(dict(n=n,source=s,output_sha=q.sha(expected),arms=arms))
    print(json.dumps(dict(rows=rows,checks=checks,states={a:gate(a,dict(op='head')) for a in ARMS[1:]})),flush=True)
def run(dest):
    assert os.geteuid()==0;dest.mkdir();root,key=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate();rp,ip=q.public(root),q.public(key);rt=p.digest([q.runtime(),q.filehash(__file__),q.filehash(c.__file__),q.filehash(p.__file__)]);cfg=dict(root=rp,issuers=[ip],runtime=rt,scope=p.digest([rp,ip,rt]),sizes=[128,*SIZES],max_entries=22,max_bytes=2097152)
    reqs=[q.sign(root,b'request',dict(version=1,algorithm='directed-dijkstra-int-v1',graph=q.graph_id(q.graph(n)),n=n,source=s,runtime=rt)) for n,s in [(128,i) for i in range(PREFILL)]+[(n,s) for n in SIZES for s in (11,19)]]
    with tempfile.TemporaryDirectory(prefix='89f15d-') as td:
        b=pathlib.Path(td);b.chmod(0o755);code=b/'code';code.mkdir()
        for n in ('bench.py','checkpoint.py','protected_live.py','qualify.py','live.py'):shutil.copyfile(P/n,code/n);(code/n).chmod(0o444)
        for role,uid in [('receiver',p.R),('witness',p.W)]:d=b/role;d.mkdir(mode=0o700);os.chown(d,uid,uid)
        (b/'config.json').write_bytes(q.canon(cfg));servers=[]
        try:
            for arm,mod in [('legacy',p),('compact',c)]:
                l=b/'receiver'/f'{arm}.db';w=b/'witness'/f'{arm}.db';mod.provision(l,w,cfg)
                for f,uid in [(l,p.R),(w,p.W)]:os.chown(f,uid,uid);f.chmod(0o600)
                sock=b/f'{arm}.sock';s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.bind(str(sock));os.chown(sock,0,p.R);sock.chmod(0o660);s.listen(8)
                wrap="import sys,json,pathlib;sys.path.insert(0,sys.argv[1]);from bench import ids;ids(int(sys.argv[2]));import importlib;m=importlib.import_module(sys.argv[3]);m.serve(sys.argv[4],int(sys.argv[5]),json.loads(pathlib.Path(sys.argv[6]).read_text()))"
                proc=subprocess.Popen(drop(p.W,'-c',wrap,code,p.W,mod.__name__,w,s.fileno(),b/'config.json'),pass_fds=(s.fileno(),));s.close();servers.append(proc)
            wrap="import sys;sys.path.insert(0,sys.argv[1]);from bench import worker;worker(sys.argv[2])";data=dict(config=cfg,requests=reqs,issuer_key=key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex());out=subprocess.run(drop(p.R,'-c',wrap,code,b),input=q.canon(data),capture_output=True,timeout=90);assert out.returncode==0,out.stderr.decode();e=json.loads(out.stdout)
        finally:
            for proc in servers:proc.terminate();proc.wait(timeout=5)
        for arm in ARMS[1:]:
            for role in ('receiver','witness'):shutil.copyfile(b/role/f'{arm}.db',dest/f'{arm}-{role}.db')
    e.update(config=cfg,prefill=PREFILL,repeats=REPEATS);(dest/'evidence.json').write_text(json.dumps(q.sign(root,b'protected-economics',e),indent=2)+'\n');(dest/'root.txt').write_text(rp+'\n');print(json.dumps(summary(e),indent=2))
def summary(e):
    result=[]
    for n in SIZES:
        rows=[r for r in e['rows'] if r['n']==n];tot={a:sum(r['arms'][a]['initial_ns']+sum(r['arms'][a]['repeat_ns']) for r in rows)/1e6 for a in ARMS};med={a:statistics.median(t for r in rows for t in r['arms'][a]['repeat_ns'])/1e6 for a in ARMS};result.append(dict(n=n,total_ms=tot,median_repeat_ms=med,savings_pct={a:100*(1-tot[a]/tot['fresh']) for a in ARMS[1:]}))
    return dict(rows=result,checks=e['checks'],checkpoint_bytes={a:len(q.canon(v)) for a,v in e['states'].items()})
if __name__=='__main__':run(pathlib.Path(sys.argv[1]))
