"""Compact checkpoint witness; normalized append-only signed archive. Research only."""
import base64,json,pathlib,sqlite3
from contextlib import closing
import protected_live as p
import qualify as q
from live import proof
R,W=p.R,p.W
need,digest,connect,read,rpc,intent=p.need,p.digest,p.connect,p.read,p.rpc,p.intent
CAP=512

def genesis(cfg):
    return dict(scope=digest(cfg),revision=0,tail=digest(['live-checkpoint-v1',cfg]),entries=0,bytes=0,quarantined=0)

def provision(local,witness,cfg):
    need(not pathlib.Path(local).exists() and not pathlib.Path(witness).exists())
    need(0<cfg['max_entries']<=1024 and 0<cfg['max_bytes']<=64*1024*1024 and 0<len(cfg['issuers'])<=64)
    v=genesis(cfg);need(len(q.canon(v))<=CAP)
    with sqlite3.connect(local) as d:
        d.execute('CREATE TABLE mirror(value TEXT NOT NULL)');d.execute('INSERT INTO mirror VALUES(?)',(q.canon(v).decode(),))
    with sqlite3.connect(witness) as d:
        d.executescript('CREATE TABLE head(value TEXT NOT NULL, previous TEXT); CREATE TABLE blobs(hash TEXT PRIMARY KEY,output BLOB NOT NULL); CREATE TABLE acks(revision INTEGER PRIMARY KEY,digest TEXT NOT NULL); CREATE TABLE operations(id TEXT PRIMARY KEY, revision INTEGER UNIQUE NOT NULL, command TEXT NOT NULL, checkpoint TEXT NOT NULL); CREATE TABLE entries(id TEXT PRIMARY KEY, operation TEXT UNIQUE NOT NULL, issuer TEXT NOT NULL, hash TEXT NOT NULL, bytes INTEGER NOT NULL); CREATE TABLE quarantine(issuer TEXT PRIMARY KEY, operation TEXT UNIQUE NOT NULL);')
        d.execute('INSERT INTO head VALUES(?,NULL)',(q.canon(v).decode(),))

def advance(v,oid,entries,bytes_,quarantined):
    new=dict(v,revision=v['revision']+1,entries=entries,bytes=bytes_,quarantined=quarantined)
    new['tail']=digest(['live-checkpoint-step-v1',digest(v),oid,new['revision']]);need(len(q.canon(new))<=CAP);return new

def lookup(d,v,oid):
    row=d.execute('SELECT revision,checkpoint FROM operations WHERE id=?',(oid,)).fetchone()
    if row is None:return dict(id=oid,status='unknown')
    rev,raw=row;h=digest(json.loads(raw));ack=d.execute('SELECT digest FROM acks WHERE revision=?',(rev,)).fetchone()
    need(ack==(h,) or (ack is None and rev==v['revision'] and h==digest(v) and d.execute('SELECT previous FROM head').fetchone()[0] is not None))
    return dict(id=oid,revision=rev,status='acknowledged' if ack else 'prepared')

def transition(d,cfg,v,cmd,out):
    oid=digest(cmd);entries,bytes_,quarantined=v['entries'],v['bytes'],v['quarantined']
    if cmd[0]=='put':
        _,req,rec,ip,h=cmd;need(ip in cfg['issuers'] and d.execute('SELECT 1 FROM quarantine WHERE issuer=?',(ip,)).fetchone() is None)
        a=q.check(cfg['root'],b'request',req);need(a['n'] in cfg['sizes']);g=q.graph(a['n']);q.reuse(req,g,cfg['root'],ip,cfg['runtime'],rec,out);proof(g,a['source'],out)
        eid=digest([req,ip]);need(entries<cfg['max_entries'] and d.execute('SELECT 1 FROM entries WHERE id=?',(eid,)).fetchone() is None)
        old=d.execute('SELECT output FROM blobs WHERE hash=?',(h,)).fetchone();bytes_+=0 if old else len(out);need(bytes_<=cfg['max_bytes'])
        if old:need(old[0]==out)
        else:d.execute('INSERT INTO blobs VALUES(?,?)',(h,out))
        d.execute('INSERT INTO entries VALUES(?,?,?,?,?)',(eid,oid,ip,h,len(out)));entries+=1
    else:
        _,c=cmd;a=q.check(cfg['root'],b'live-quarantine',c);ip=a['issuer']
        need(set(a)=={'issuer','sequence','scope'} and a['scope']==cfg['scope'] and ip in cfg['issuers'] and type(a['sequence']) is int and a['sequence']==quarantined+1)
        need(d.execute('SELECT 1 FROM quarantine WHERE issuer=?',(ip,)).fetchone() is None);d.execute('INSERT INTO quarantine VALUES(?,?)',(ip,oid));quarantined+=1
    new=advance(v,oid,entries,bytes_,quarantined)
    need(new['revision']==entries+quarantined<=cfg['max_entries']+len(cfg['issuers']))
    d.execute('INSERT INTO operations VALUES(?,?,?,?)',(oid,new['revision'],q.canon(cmd).decode(),q.canon(new).decode()));return new

def dispatch(d,cfg,x):
    v=read(d,'head');need(v['scope']==digest(cfg) and len(q.canon(v))<=CAP);prev=d.execute('SELECT previous FROM head').fetchone()[0];h=digest(v);op=x['op']
    if x=={'op':'head'}:return dict(value=v,previous=prev)
    if op=='lookup' and set(x)=={'op','id'}:return lookup(d,v,x['id'])
    if op=='ack' and set(x)=={'op','revision','digest'}:
        rev=x['revision'];need(type(rev) is int and 1<=rev<=v['revision'])
        if rev==v['revision']:
            need(x['digest']==h);d.execute('INSERT OR IGNORE INTO acks VALUES(?,?)',(rev,h));d.execute('UPDATE head SET previous=NULL')
        need(d.execute('SELECT digest FROM acks WHERE revision=?',(rev,)).fetchone()==(x['digest'],));return 'acknowledged'
    if op=='prepare' and set(x)=={'op','previous','command'}:
        cmd,out=intent(x['command']);oid=digest(cmd);need(prev is None and x['previous']==h and lookup(d,v,oid)['status']=='unknown')
        new=transition(d,cfg,v,cmd,out);d.execute('UPDATE head SET value=?,previous=?',(q.canon(new).decode(),h));return dict(value=new,previous=h)
    if op=='get' and set(x)=={'op','id','head'}:
        need(prev is None and x['head']==h);row=d.execute('SELECT e.issuer,e.hash,e.bytes,o.command,b.output FROM entries e JOIN operations o ON e.operation=o.id JOIN blobs b ON e.hash=b.hash WHERE e.id=? AND e.issuer NOT IN (SELECT issuer FROM quarantine)',(x['id'],)).fetchone();need(row is not None)
        ip,h,size,raw,out=row;cmd=json.loads(raw);need(digest(cmd)==d.execute('SELECT operation FROM entries WHERE id=?',(x['id'],)).fetchone()[0] and cmd[0]=='put' and cmd[3:]==[ip,h] and digest([cmd[1],ip])==x['id'] and len(out)==size and q.sha(out)==h)
        return dict(receipt=cmd[2],issuer=ip,output=base64.b64encode(out).decode())
    raise ValueError('operation')

def serve(path,fd,cfg):
    p.dispatch=dispatch;p.serve(path,fd,cfg)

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
        new=prepared['value'];need(prepared['previous']==h and new['revision']==v['revision']+1 and new['scope']==v['scope'] and new['tail']==digest(['live-checkpoint-step-v1',h,oid,new['revision']]) and len(q.canon(new))<=CAP)
        d.execute('UPDATE mirror SET value=?',(q.canon(new).decode(),));d.commit();hook('after-local');rpc(sock,dict(op='ack',revision=new['revision'],digest=digest(new)));hook('after-ack');return rpc(sock,dict(op='lookup',id=oid))
