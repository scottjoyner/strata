"""Recoverable prepared transitions under separate Linux witness custody."""
import json, os, socket, sqlite3, struct, sys
from contextlib import closing, contextmanager
from anchor import connect, digest, args, TABLES
from lifecycle import Lifecycle
from ledger import identity
from ingest import require, canon, sha

RECEIVER=65532
WITNESS=65530
MAX=65536


def image(d):
    schema=d.execute('SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name').fetchall()
    rows=[(t,d.execute('SELECT * FROM '+t+' ORDER BY 1').fetchall()) for t in TABLES]
    return json.loads(canon(['strata-anchor-v1',schema,rows]))


def validate_image(value,expected):
    raw=canon(value)
    require(len(raw)<=MAX//2 and sha(raw)==expected,'image bound or digest')
    require(type(value) is list and len(value)==3 and value[0]=='strata-anchor-v1','image format')
    require([r[0] for r in value[2]]==list(TABLES),'image tables')
    return raw


def install(d,value,expected):
    validate_image(value,expected)
    require(image(d)[1]==value[1],'schema mismatch')
    for table,rows in value[2]:
        d.execute('DELETE FROM '+table)
        width=len(d.execute('PRAGMA table_info('+table+')').fetchall())
        for row in rows:
            require(type(row) is list and len(row)==width,'row width')
            d.execute('INSERT INTO '+table+' VALUES('+','.join('?' for _ in row)+')',row)
    require(digest(d)==expected,'recovered digest')


def provision_pending(path):
    with sqlite3.connect(path) as d:
        d.execute('CREATE TABLE pending(id INTEGER PRIMARY KEY CHECK(id=1), previous TEXT NOT NULL, image TEXT NOT NULL)')


def rpc(path,x):
    raw=canon(x)+b'\n';require(len(raw)<=MAX,'request bound')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(3);s.connect(str(path));s.sendall(raw)
        with s.makefile('rb') as f: raw=f.readline(MAX+1)
    require(0<len(raw)<=MAX and raw.endswith(b'\n'),'response frame')
    reply=json.loads(raw);require(reply['ok'],'witness rejected');return reply['state']


def serve(path,fd):
    require(os.getuid()==os.geteuid()==WITNESS,'witness uid')
    with socket.socket(fileno=fd) as listener:
        while True:
            s,_=listener.accept()
            with s:
                s.settimeout(3)
                try:
                    _,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    with s.makefile('rb') as f:raw=f.readline(MAX+1)
                    require(uid==RECEIVER and 0<len(raw)<=MAX and raw.endswith(b'\n'),'peer/frame')
                    x=json.loads(raw);require(type(x) is dict,'schema')
                    with closing(connect(path)) as d:
                        d.execute('BEGIN IMMEDIATE')
                        rev,old=d.execute('SELECT revision,digest FROM head WHERE id=1').fetchone()
                        pending=d.execute('SELECT previous,image FROM pending WHERE id=1').fetchone()
                        if x=={'op':'head'}:pass
                        elif set(x)=={'op','revision','old','new','image'} and x['op']=='prepare':
                            require(pending is None and type(x['revision']) is int and x['revision']==rev and identity(x['old'])==old,'stale/pending')
                            new=identity(x['new']);require(new!=old and rev<2**63-1,'no change/overflow')
                            data=validate_image(x['image'],new).decode()
                            d.execute('INSERT INTO pending VALUES(1,?,?)',(old,data))
                            d.execute('UPDATE head SET revision=?,digest=? WHERE id=1',(rev+1,new));rev,old=rev+1,new;pending=(x['old'],data)
                        elif set(x)=={'op','revision','digest'} and x['op']=='ack':
                            require(type(x['revision']) is int and x['revision']==rev and identity(x['digest'])==old,'stale ack')
                            d.execute('DELETE FROM pending WHERE id=1');pending=None
                        else:raise ValueError('operation')
                        d.commit()
                    state=dict(revision=rev,digest=old,pending=None if pending is None else [pending[0],json.loads(pending[1])])
                    reply=dict(ok=True,state=state)
                except (ValueError,TypeError,KeyError,IndexError,RecursionError,sqlite3.Error,OSError):reply={'ok':False}
                try:s.sendall(canon(reply)+b'\n')
                except OSError:pass


class Gate:
    def __init__(self,local,sock,cfg,hook=None):
        self.local,self.sock,self.hook=local,sock,hook
        with self.tx():pass
        self.service=Lifecycle(local,*args(cfg));self.service.ledger.tx=self.tx
        with self.tx():pass

    def point(self,name):
        if self.hook:self.hook(name)

    def ack(self,head):
        result=rpc(self.sock,dict(op='ack',revision=head['revision'],digest=head['digest']))
        require(result==dict(revision=head['revision'],digest=head['digest'],pending=None),'ack response')

    @contextmanager
    def tx(self):
        with closing(connect(self.local)) as d:
            d.execute('BEGIN IMMEDIATE')
            try:
                head=rpc(self.sock,{'op':'head'});local=digest(d)
                pending=head['pending']
                if pending is not None:
                    validate_image(pending[1],head['digest'])
                    if local!=head['digest']:
                        require(local==pending[0],'not pending predecessor')
                        install(d,pending[1],head['digest'])
                    # Commit recovered state before ACK. Re-read head after
                    # reacquiring the local write lock; intervening work may cause retry.
                    d.commit();self.ack(head);d.execute('BEGIN IMMEDIATE')
                    head=rpc(self.sock,{'op':'head'})
                    require(head['pending'] is None,'concurrent prepare; retry')
                require(digest(d)==head['digest'],'anchor mismatch')
                yield d
                new=digest(d)
                if new!=head['digest']:
                    self.point('before-prepare')
                    value=image(d);validate_image(value,new)
                    prepared=rpc(self.sock,dict(op='prepare',revision=head['revision'],old=head['digest'],new=new,image=value))
                    require(prepared==dict(revision=head['revision']+1,digest=new,pending=[head['digest'],value]),'prepare response')
                    self.point('after-prepare')
                    d.commit();self.point('after-local')
                    self.ack(prepared);self.point('after-ack')
                else:d.commit()
            except BaseException:d.rollback();raise

    def call(self,op,*a):
        require(op in ('decide','accept','control','status'),'operation')
        with self.tx():pass
        return getattr(self.service,op)(*a)

if __name__=='__main__':serve(sys.argv[1],int(sys.argv[2]))
