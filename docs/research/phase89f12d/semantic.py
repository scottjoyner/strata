"""Witness-owned semantic replay of proposed transitions (research prototype)."""
import json, os, socket, sqlite3, struct, tempfile, pathlib
from contextlib import closing, contextmanager
from anchor import connect, digest, args, TABLES
from lifecycle import Lifecycle
from ledger import identity
from ingest import require, canon, sha
from recovery import Gate as ParentGate, image, install, validate_image, rpc, RECEIVER, WITNESS, MAX, provision_pending
from cryptography.exceptions import InvalidSignature


def provision_semantic(local, witness):
    provision_pending(witness)
    with closing(connect(local)) as d: value=image(d)
    with sqlite3.connect(witness) as d:
        d.execute('CREATE TABLE mirror(id INTEGER PRIMARY KEY CHECK(id=1), image TEXT NOT NULL)')
        d.execute('INSERT INTO mirror VALUES(1,?)',(canon(value).decode(),))


def command(op, a):
    if op=='decide': return [op,*a]
    if op in ('accept','control'): return [op,a[0].decode(),a[1].hex()]
    return None


def replay(cfg, value, old, intent):
    """Re-execute with trusted lifecycle code, in witness-owned temporary storage."""
    validate_image(value,old)
    require(type(intent) is list and len(intent)>0,'intent')
    op=intent[0]
    with tempfile.TemporaryDirectory(prefix='semantic-') as tmp:
        path=pathlib.Path(tmp)/'state.db'; service=Lifecycle(path,*args(cfg))
        with service.ledger.tx() as d: install(d,value,old)
        if op=='decide':
            require(len(intent)==4,'decision intent')
            require(service.decide(*intent[1:])=='probe','not a reservation')
        elif op in ('accept','control'):
            require(len(intent)==3 and type(intent[1]) is str and type(intent[2]) is str,'signed intent')
            require(len(intent[1].encode())<=2048 and len(intent[2])==128,'signed intent bounds')
            getattr(service,op)(intent[1].encode(),bytes.fromhex(intent[2]))
        else:raise ValueError('operation')
        with service.ledger.tx() as d:return image(d)


def serve(path,fd,cfg):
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
                        mirror=json.loads(d.execute('SELECT image FROM mirror WHERE id=1').fetchone()[0]);validate_image(mirror,old)
                        if x=={'op':'head'}:pass
                        elif set(x)=={'op','revision','old','new','image','intent'} and x['op']=='prepare':
                            require(pending is None and type(x['revision']) is int and x['revision']==rev and identity(x['old'])==old,'stale/pending')
                            new=identity(x['new']);require(new!=old and rev<2**63-1,'no change/overflow')
                            data=validate_image(x['image'],new).decode()
                            computed=replay(cfg,mirror,old,x['intent'])
                            require(canon(computed)==canon(x['image']),'semantic mismatch')
                            d.execute('INSERT INTO pending VALUES(1,?,?)',(old,data))
                            d.execute('UPDATE mirror SET image=? WHERE id=1',(data,))
                            d.execute('UPDATE head SET revision=?,digest=? WHERE id=1',(rev+1,new));rev,old=rev+1,new;pending=(x['old'],data)
                        elif set(x)=={'op','revision','digest'} and x['op']=='ack':
                            require(type(x['revision']) is int and x['revision']==rev and identity(x['digest'])==old,'stale ack')
                            d.execute('DELETE FROM pending WHERE id=1');pending=None
                        else:raise ValueError('operation')
                        d.commit()
                    state=dict(revision=rev,digest=old,pending=None if pending is None else [pending[0],json.loads(pending[1])])
                    reply=dict(ok=True,state=state)
                except (ValueError,TypeError,KeyError,IndexError,RecursionError,sqlite3.Error,OSError,InvalidSignature,OverflowError):reply={'ok':False}
                try:s.sendall(canon(reply)+b'\n')
                except OSError:pass


class Gate(ParentGate):
    def __init__(self,local,sock,cfg,hook=None):
        self.intent=None
        super().__init__(local,sock,cfg,hook)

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
                    d.commit();self.ack(head);d.execute('BEGIN IMMEDIATE')
                    head=rpc(self.sock,{'op':'head'});require(head['pending'] is None,'concurrent prepare; retry')
                require(digest(d)==head['digest'],'anchor mismatch')
                yield d
                new=digest(d)
                if new!=head['digest']:
                    require(self.intent is not None,'missing intent')
                    self.point('before-prepare')
                    value=image(d);validate_image(value,new)
                    prepared=rpc(self.sock,dict(op='prepare',revision=head['revision'],old=head['digest'],new=new,image=value,intent=self.intent))
                    require(prepared==dict(revision=head['revision']+1,digest=new,pending=[head['digest'],value]),'prepare response')
                    self.point('after-prepare');d.commit();self.point('after-local');self.ack(prepared);self.point('after-ack')
                else:d.commit()
            except BaseException:d.rollback();raise

    def call(self,op,*a):
        require(self.intent is None,'serial gate only')
        self.intent=command(op,a)
        try:return super().call(op,*a)
        finally:self.intent=None
