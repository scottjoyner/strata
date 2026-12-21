"""Separate ephemeral archive issuer. Only public outputs leave this process."""
import json,sys
from certificates import issue,public_bytes,Ed25519PrivateKey
if __name__=='__main__':
    key=Ed25519PrivateKey.generate()
    scope,table,trials,certs,summary=issue(sys.argv[1],key)
    print(json.dumps(dict(public=public_bytes(key.public_key()).hex(),scope=scope,table=[[*k,*v] for k,v in sorted(table.items())],certificates={i:dict(payload=p.decode(),signature=s.hex()) for i,(p,s) in certs.items()},summary=summary)))
