"""Bounded stdio protocol, no raw observe/SQL command. Same OS user, not a sandbox."""
import json,sys,sqlite3
from cryptography.exceptions import InvalidSignature
from lifecycle import Lifecycle
from ingest import require

MAX=8192

def dispatch(service,x):
    require(type(x) is dict and type(x.get('op')) is str,'request')
    op=x['op']
    if op=='status':
        require(set(x)=={'op'},'schema');return service.status()
    if op=='decide':
        require(set(x)=={'op','request','scale','hits'},'schema');return service.decide(x['request'],x['scale'],x['hits'])
    if op in ('accept','control'):
        require(set(x)=={'op','payload','signature'} and type(x['payload']) is str and type(x['signature']) is str,'schema')
        getattr(service,op)(x['payload'].encode(),bytes.fromhex(x['signature']));return 'accepted'
    raise ValueError('unknown operation')

def main():
    with open(sys.argv[2]) as f: config=json.load(f)
    s=Lifecycle(sys.argv[1],config['scope'],{tuple(row[:2]):tuple(row[2:]) for row in config['table']},config['root'],config['initial'])
    for raw in iter(lambda:sys.stdin.buffer.readline(MAX+1),b''):
        if len(raw)>MAX or not raw.endswith(b'\n'):
            print(json.dumps({'ok':False,'error':'frame'}),flush=True);return
        try: result=dispatch(s,json.loads(raw));reply={'ok':True,'result':result}
        except (ValueError,TypeError,OverflowError,RecursionError,InvalidSignature,sqlite3.IntegrityError):reply={'ok':False,'error':'rejected'}
        print(json.dumps(reply,separators=(',',':')),flush=True)
if __name__=='__main__':main()
