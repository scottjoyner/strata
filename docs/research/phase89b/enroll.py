"""Create a separate research fixture; ephemeral signing key never serialized."""
import hashlib,json,pathlib,shutil,sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import exchange as x
P=pathlib.Path(__file__).resolve().parent
root=P/'phase80'/'parent'/'v3'
root.mkdir(); (root/'inputs').mkdir()
for name in ('engine.py','worker.py','verifier.py'):
    shutil.copyfile(root.parent/'v1'/name,root/name)
fixtures={'graph.py':'import hashlib\nclass Graph:\n    def digest(self, raw):\n        return hashlib.sha256(raw).hexdigest()\n', 'run.py':'from graph import Graph\ndef run(raw):\n    return Graph().digest(raw)\n','test_graph.py':'from run import run\ndef test_digest():\n    assert len(run(b"fixture")) == 64\n','trace_adapter.py':'import json\nasync def decode(raw):\n    return json.loads(raw)\n'}
for name,raw in fixtures.items(): (root/'inputs'/name).write_text(raw)
sys.path.insert(0,str(root)); import engine as e
ctx=e.context(); graph=x.sha(x.canonical({'fixture':'phase89b-synthetic-v3','sources':{k:x.sha(v.encode()) for k,v in fixtures.items()}}))
rs=e.qualify_batch([e.descriptor(f,o,ctx,graph) for f in e.FILES for o in e.OPS],ctx,graph)
assert e.verify_batch(rs,ctx,graph)
k=Ed25519PrivateKey.generate(); pub=k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
m={'schema':'phase70-signed-instructions-v1','count':12,'width':16,'root':x.tree(rs)[1],'source_receipts_sha256':x.sha(x.canonical(rs)),'context_sha256':x.sha(x.canonical(ctx)),'public_key':pub.hex(),'production_authorized':False}
sig=k.sign(b'phase70-manifest-v1\0'+x.canonical(m)).hex(); del k
request={i:r['operation_id'] for i,r in enumerate(rs)}
t={'key_pin':x.sha(pub),'manifest':m,'request':{str(i):op for i,op in request.items()}}
for mode in ('shared','individual'):
    raw=x.canonical(x.envelope(rs,m,sig,list(request),mode)); assert len(x.verify(raw,t['key_pin'],m,request))==12
    (root/f'bundle-12-{mode}.json').write_bytes(raw)
(root/'trust.json').write_bytes(x.canonical(t)); (root/'context.json').write_bytes(x.canonical(ctx))
trust=x.sha(x.canonical(t)); pin=x.sha(b'phase79-library-v1\0'+trust.encode()+m['root'].encode()+m['context_sha256'].encode())
# Explicit separate research build, preserve prior pins and trust files.
p=root.parent/'pins.hpp'; p.write_text(p.read_text()+f'\nconst S TRUST3="{trust}";\n')
p=root.parent/'admission.cpp'; s=p.read_text(); old='sha(trust)==TRUST||sha(trust)==TRUST2'; assert s.count(old)==1;p.write_text(s.replace(old,old+'||sha(trust)==TRUST3'))
(P/'enrollment.json').write_text(json.dumps({'library_pin':pin,'trust_sha256':trust,'qualified_operations':len(rs),'replayed_operations':len(rs),'proof_modes':2,'production_authorized':False},indent=2)+'\n')
print('PASS separate signed research enrollment',pin)
