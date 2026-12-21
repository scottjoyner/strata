"""Witness-owned live CAS, recoverable metadata mirror; research only."""
import base64,copy,json,os,pathlib,socket,sqlite3,struct,sys
from contextlib import closing
import qualify as q
from live import proof
from cryptography.exceptions import InvalidSignature
R,W=65532,65530
META=32768; FRAME=1048576

def need(x):q.need(x)
def digest(x):return q.sha(q.canon(x))
def connect(p):
    d=sqlite3.connect(pathlib.Path(p).resolve().as_uri()+'?mode=rw',uri=True,timeout=5)
    d.execute('PRAGMA synchronous=FULL');return d

def genesis(cfg):return dict(scope=digest(cfg),revision=0,entries={},quarantine={},journal=[])
def provision(local,witness,cfg):
    need(not pathlib.Path(local).exists() and not pathlib.Path(witness).exists())
    v=genesis(cfg)
    with sqlite3.connect(local) as d:
        d.execute('CREATE TABLE mirror(value TEXT NOT NULL)');d.execute('INSERT INTO mirror VALUES(?)',(q.canon(v).decode(),))
    with sqlite3.connect(witness) as d:
        d.executescript('CREATE TABLE head(value TEXT NOT NULL, previous TEXT); CREATE TABLE blobs(hash TEXT PRIMARY KEY,output BLOB NOT NULL); CREATE TABLE acks(revision INTEGER PRIMARY KEY,digest TEXT NOT NULL);')
        d.execute('INSERT INTO head VALUES(?,NULL)',(q.canon(v).decode(),))

def read(d,table):
    rows=d.execute('SELECT value FROM '+table).fetchall();need(len(rows)==1);return json.loads(rows[0][0])
def intent(x):
    if x['op']=='put':
        need(set(x)=={'op','request','receipt','issuer','output'});out=base64.b64decode(x['output'],validate=True)
        return ['put',x['request'],x['receipt'],x['issuer'],q.sha(out)],out
    need(x['op']=='quarantine' and set(x)=={'op','command'});return ['quarantine',x['command']],None

def lookup(d,v,oid):
    for row in v['journal']:
        if row['id']==oid:
            ack=d.execute('SELECT digest FROM acks WHERE revision=?',(row['revision'],)).fetchone()
            return dict(id=oid,revision=row['revision'],status='acknowledged' if ack else 'prepared')
    return dict(id=oid,status='unknown')

def transition(d,cfg,v,cmd,out):
    """Trusted witness independently validates command and constructs successor."""
    new=copy.deepcopy(v)
    if cmd[0]=='put':
        _,req,rec,ip,h=cmd;need(ip in cfg['issuers'] and ip not in v['quarantine'])
        a=q.check(cfg['root'],b'request',req);need(a['n'] in cfg['sizes']);g=q.graph(a['n'])
        q.reuse(req,g,cfg['root'],ip,cfg['runtime'],rec,out);proof(g,a['source'],out)
        eid=digest([req,ip]);need(eid not in v['entries'] and len(v['entries'])<cfg['max_entries'])
        old=d.execute('SELECT output FROM blobs WHERE hash=?',(h,)).fetchone();size=d.execute('SELECT coalesce(sum(length(output)),0) FROM blobs').fetchone()[0]
        need(size+(0 if old else len(out))<=cfg['max_bytes'])
        if old:need(old[0]==out)
        else:d.execute('INSERT INTO blobs VALUES(?,?)',(h,out))
        new['entries'][eid]=dict(request=req,receipt=rec,issuer=ip,hash=h,bytes=len(out))
    else:
        _,c=cmd;a=q.check(cfg['root'],b'live-quarantine',c);ip=a['issuer']
        need(set(a)=={'issuer','sequence','scope'} and a['scope']==cfg['scope'] and ip in cfg['issuers'] and ip not in v['quarantine'] and type(a['sequence']) is int and a['sequence']==len(v['quarantine'])+1)
        new['quarantine'][ip]=c
    new['revision']+=1;new['journal'].append(dict(id=digest(cmd),revision=new['revision'],previous=digest(v)))
    need(len(q.canon(new))<=META);return new

def dispatch(d,cfg,x):
    v=read(d,'head');need(v['scope']==digest(cfg) and len(q.canon(v))<=META)
    prev=d.execute('SELECT previous FROM head').fetchone()[0];op=x['op'];h=digest(v)
    if x=={'op':'head'}:return dict(value=v,previous=prev)
    if op=='lookup' and set(x)=={'op','id'}:return lookup(d,v,x['id'])
    if op=='ack' and set(x)=={'op','revision','digest'}:
        rev=x['revision'];need(type(rev) is int and 1<=rev<=v['revision'])
        if rev==v['revision']:
            need(x['digest']==h);d.execute('INSERT OR IGNORE INTO acks VALUES(?,?)',(rev,h));d.execute('UPDATE head SET previous=NULL')
        need(d.execute('SELECT digest FROM acks WHERE revision=?',(rev,)).fetchone()==(x['digest'],));return 'acknowledged'
    if op=='prepare' and set(x)=={'op','previous','command'}:
        cmd,out=intent(x['command']);oid=digest(cmd);prior=lookup(d,v,oid)
        need(prev is None and x['previous']==h and prior['status']=='unknown')
        new=transition(d,cfg,v,cmd,out);d.execute('UPDATE head SET value=?,previous=?',(q.canon(new).decode(),h));return dict(value=new,previous=h)
    if op=='get' and set(x)=={'op','id','head'}:
        need(prev is None and x['head']==h);e=v['entries'][x['id']];need(e['issuer'] not in v['quarantine']);out=d.execute('SELECT output FROM blobs WHERE hash=?',(e['hash'],)).fetchone()[0];need(len(out)==e['bytes'] and q.sha(out)==e['hash']);return dict(receipt=e['receipt'],issuer=e['issuer'],output=base64.b64encode(out).decode())
    raise ValueError('operation')

def serve(path,fd,cfg):
    need(os.getuid()==os.geteuid()==W)
    with socket.socket(fileno=fd) as listener:
        while True:
            s,_=listener.accept()
            with s:
                s.settimeout(5)
                try:
                    _,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));need(uid==R)
                    with s.makefile('rb') as f:raw=f.readline(FRAME+1)
                    need(0<len(raw)<=FRAME and raw.endswith(b'\n'))
                    with closing(connect(path)) as d:
                        d.execute('BEGIN IMMEDIATE');result=dispatch(d,cfg,json.loads(raw));d.commit()
                    reply=dict(ok=True,result=result)
                except (ValueError,TypeError,KeyError,IndexError,OSError,sqlite3.Error,InvalidSignature):reply=dict(ok=False)
                try:s.sendall(q.canon(reply)+b'\n')
                except OSError:pass

def rpc(path,x):
    raw=q.canon(x)+b'\n';need(len(raw)<=FRAME)
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5);s.connect(str(path));s.sendall(raw)
        with s.makefile('rb') as f:r=f.readline(FRAME+1)
    need(0<len(r)<=FRAME);v=json.loads(r);need(v['ok']);return v['result']

def gate(local,sock,cmd,hook=lambda _:None):
    with closing(connect(local)) as d:
        d.execute('BEGIN IMMEDIATE');v=read(d,'mirror');head=rpc(sock,{'op':'head'});current=head['value'];h=digest(current)
        if head['previous'] is not None:
            need(digest(v) in (h,head['previous']));d.execute('UPDATE mirror SET value=?',(q.canon(current).decode(),));d.commit();rpc(sock,dict(op='ack',revision=current['revision'],digest=h));d.execute('BEGIN IMMEDIATE');v=read(d,'mirror');head=rpc(sock,{'op':'head'});current=head['value'];h=digest(current);need(head['previous'] is None)
        need(digest(v)==h)
        if cmd['op']=='head':d.commit();return current
        if cmd['op']=='get':result=rpc(sock,{**cmd,'head':h});d.commit();return result
        oid=digest(intent(cmd)[0]);prior=rpc(sock,dict(op='lookup',id=oid))
        if prior['status']=='acknowledged':d.commit();return prior
        hook('before-prepare');prepared=rpc(sock,dict(op='prepare',previous=h,command=cmd));hook('after-prepare')
        new=prepared['value'];need(prepared['previous']==h and new['revision']==v['revision']+1 and new['journal'][-1]['id']==oid)
        d.execute('UPDATE mirror SET value=?',(q.canon(new).decode(),));d.commit();hook('after-local');rpc(sock,dict(op='ack',revision=new['revision'],digest=digest(new)));hook('after-ack')
        return rpc(sock,dict(op='lookup',id=oid))
