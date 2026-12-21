"""Separate-UID witness, trusted receiver, single receiver store. Linux only."""
import json, os, socket, sqlite3, struct, sys
from contextlib import closing, contextmanager
from anchor import connect, digest, args
from lifecycle import Lifecycle
from ledger import identity
from ingest import require

RECEIVER=65532
WITNESS=65530
MAX=1024

def rpc(path,x):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(3);s.connect(str(path))
        s.sendall(json.dumps(x,separators=(',',':')).encode()+b'\n')
        with s.makefile('rb') as f: raw=f.readline(MAX+1)
    require(0<len(raw)<=MAX and raw.endswith(b'\n'),'response frame')
    reply=json.loads(raw);require(reply['ok'],'witness rejected');return tuple(reply['head'])

def serve(path,fd):
    require(os.getuid()==os.geteuid()==WITNESS,'witness uid')
    with socket.socket(fileno=fd) as listener:
        while True:
            s,_=listener.accept()
            with s:
                s.settimeout(3)
                try:
                    _,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    with s.makefile('rb') as f: raw=f.readline(MAX+1)
                    require(uid==RECEIVER,'peer uid')
                    require(0<len(raw)<=MAX and raw.endswith(b'\n'),'frame')
                    x=json.loads(raw);require(type(x) is dict,'schema')
                    with closing(connect(path)) as d:
                        d.execute('BEGIN IMMEDIATE')
                        rev,old=d.execute('SELECT revision,digest FROM head WHERE id=1').fetchone()
                        if x=={'op':'head'}: pass
                        else:
                            require(set(x)=={'op','revision','old','new'} and x['op']=='cas','schema')
                            require(type(x['revision']) is int and x['revision']==rev and identity(x['old'])==old,'stale')
                            new=identity(x['new']);require(new!=old and rev<2**63-1,'no change or overflow')
                            require(d.execute('UPDATE head SET revision=?,digest=? WHERE id=1 AND revision=? AND digest=?',(rev+1,new,rev,old)).rowcount==1,'CAS')
                            rev,old=rev+1,new
                        d.commit()
                    reply={'ok':True,'head':[rev,old]}
                except (ValueError,TypeError,KeyError,RecursionError,sqlite3.Error,OSError):reply={'ok':False}
                try:s.sendall(json.dumps(reply).encode()+b'\n')
                except OSError:pass

class Gate:
    def __init__(self,local,sock,cfg,hook=None):
        self.local,self.sock,self.hook=local,sock,hook
        with closing(connect(local)) as d:
            d.execute('BEGIN IMMEDIATE');require(digest(d)==rpc(sock,{'op':'head'})[1],'anchor mismatch');d.rollback()
        self.service=Lifecycle(local,*args(cfg));self.service.ledger.tx=self.tx
        with self.tx():pass

    @contextmanager
    def tx(self):
        with closing(connect(self.local)) as d:
            d.execute('BEGIN IMMEDIATE')
            try:
                rev,old=rpc(self.sock,{'op':'head'});require(digest(d)==old,'anchor mismatch')
                yield d
                new=digest(d)
                if new!=old:
                    require(rpc(self.sock,dict(op='cas',revision=rev,old=old,new=new))==(rev+1,new),'CAS response')
                    if self.hook:self.hook()
                d.commit()
            except BaseException:d.rollback();raise

    def call(self,op,*a):
        require(op in ('decide','accept','control','status'),'operation')
        # Always check the witness, even for malformed economic decisions that
        # the inherited policy would short-circuit before opening a transaction.
        with self.tx():pass
        return getattr(self.service,op)(*a)

if __name__=='__main__':serve(sys.argv[1],int(sys.argv[2]))
