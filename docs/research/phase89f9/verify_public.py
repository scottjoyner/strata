"""Separate OpenSSL CLI verification; trust the expected pin out of band."""
import hashlib,json,pathlib,subprocess,sys,tempfile
j=json.load(open(sys.argv[1])); pub=bytes.fromhex(j['public_key'])
if hashlib.sha256(pub).hexdigest()!=sys.argv[2]: raise ValueError('public key pin')
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d); (p/'public.der').write_bytes(bytes.fromhex('302a300506032b6570032100')+pub)
    for c in j['certificates']:
        (p/'message').write_bytes(b'strata/phase89f9/archive-observation/v1\0'+c['payload'].encode());(p/'signature').write_bytes(bytes.fromhex(c['signature']))
        subprocess.run(['openssl','pkeyutl','-verify','-pubin','-keyform','DER','-inkey',str(p/'public.der'),'-rawin','-in',str(p/'message'),'-sigfile',str(p/'signature')],check=True,capture_output=True)
print(f"OpenSSL CLI: {len(j['certificates'])} signatures verified under expected pin")
