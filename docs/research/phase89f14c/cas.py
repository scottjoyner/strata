"""Authoritative content-addressed witness, bounded metadata and atomic SQLite custody."""
import base64,json,sqlite3,sys
import qualify as q
from live import proof,MAX
from cryptography.exceptions import InvalidSignature

def serve(path,cfg):
    d=sqlite3.connect(path);d.execute('PRAGMA synchronous=FULL');d.execute('PRAGMA foreign_keys=ON')
    with d:
        d.executescript('CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY,value TEXT); CREATE TABLE IF NOT EXISTS blobs(hash TEXT PRIMARY KEY,output BLOB NOT NULL); CREATE TABLE IF NOT EXISTS entries(id TEXT PRIMARY KEY,request TEXT NOT NULL,issuer TEXT NOT NULL,receipt TEXT NOT NULL,hash TEXT NOT NULL REFERENCES blobs(hash)); CREATE TABLE IF NOT EXISTS quarantine(issuer TEXT PRIMARY KEY,command TEXT NOT NULL); CREATE TABLE IF NOT EXISTS journal(revision INTEGER PRIMARY KEY,previous TEXT NOT NULL,operation TEXT UNIQUE NOT NULL,head TEXT NOT NULL);')
        d.execute('INSERT OR IGNORE INTO config VALUES(1,?)',(q.canon(cfg).decode(),));q.need(d.execute('SELECT value FROM config').fetchone()==(q.canon(cfg).decode(),))
    def head():
        r=d.execute('SELECT revision,head FROM journal ORDER BY revision DESC LIMIT 1').fetchone();return r or (0,q.sha(q.canon(cfg)))
    def status():
        rev,h=head();return dict(revision=rev,head=h,entries=d.execute('SELECT count(*) FROM entries').fetchone()[0],blobs=d.execute('SELECT count(*) FROM blobs').fetchone()[0],bytes=d.execute('SELECT coalesce(sum(length(output)),0) FROM blobs').fetchone()[0],quarantined=d.execute('SELECT count(*) FROM quarantine').fetchone()[0])
    def append(oid):
        rev,h=head();new=q.sha(q.canon(['cas-witness-v1',rev+1,h,oid]));d.execute('INSERT INTO journal VALUES(?,?,?,?)',(rev+1,h,oid,new));return dict(operation=oid,revision=rev+1,head=new)
    def lookup(oid):
        r=d.execute('SELECT revision,head FROM journal WHERE operation=?',(oid,)).fetchone();return dict(status='committed',operation=oid,revision=r[0],head=r[1]) if r else dict(status='unknown',operation=oid)
    def dispatch(x):
        op=x['op']
        if op=='status':return status()
        if op=='lookup':return lookup(x['id'])
        if op=='put':
            req=x['request'];r=x['receipt'];ip=x['issuer'];q.need(ip in cfg['issuers']);a=q.check(cfg['root'],b'request',req);q.need(a['n'] in cfg['sizes'])
            out=base64.b64decode(x['output'],validate=True);h=q.sha(out);oid=q.sha(q.canon(['put',req,r,ip,h]));prior=lookup(oid)
            if prior['status']=='committed':return prior # history only, not authorization
            q.need(d.execute('SELECT 1 FROM quarantine WHERE issuer=?',(ip,)).fetchone() is None)
            g=q.graph(a['n']);q.reuse(req,g,cfg['root'],ip,cfg['runtime'],r,out);proof(g,a['source'],out)
            st=status();old=d.execute('SELECT output FROM blobs WHERE hash=?',(h,)).fetchone();q.need(st['entries']<cfg['max_entries'] and st['bytes']+(0 if old else len(out))<=cfg['max_bytes'])
            if old:q.need(old[0]==out)
            else:d.execute('INSERT INTO blobs VALUES(?,?)',(h,out))
            d.execute('INSERT INTO entries VALUES(?,?,?,?,?)',(q.sha(q.canon([req,ip])),q.canon(req).decode(),ip,q.canon(r).decode(),h));return append(oid)
        if op=='quarantine':
            c=x['command'];a=q.check(cfg['root'],b'live-quarantine',c);q.need(a['scope']==cfg['scope'] and a['issuer'] in cfg['issuers'] and type(a['sequence']) is int and a['sequence']==status()['quarantined']+1)
            d.execute('INSERT INTO quarantine VALUES(?,?)',(a['issuer'],q.canon(c).decode()));return append(q.sha(q.canon(['quarantine',c])))
        if op=='get':
            r=d.execute('SELECT e.issuer,e.receipt,b.output,e.hash FROM entries e JOIN blobs b ON e.hash=b.hash WHERE e.id=? AND e.issuer NOT IN (SELECT issuer FROM quarantine)',(x['id'],)).fetchone();q.need(r is not None and q.sha(r[2])==r[3]);return dict(issuer=r[0],receipt=json.loads(r[1]),output=base64.b64encode(r[2]).decode())
        raise ValueError('operation')
    for raw in iter(lambda:sys.stdin.buffer.readline(MAX+1),b''):
        if len(raw)>MAX or not raw.endswith(b'\n'):break
        try:
            d.execute('BEGIN IMMEDIATE');v=dispatch(json.loads(raw));d.commit();reply=dict(ok=True,result=v)
        except (ValueError,InvalidSignature,sqlite3.IntegrityError,KeyError,TypeError):d.rollback();reply=dict(ok=False)
        print(json.dumps(reply,separators=(',',':')),flush=True)
    d.close()
if __name__=='__main__':serve(sys.argv[1],json.loads(sys.argv[2]))
