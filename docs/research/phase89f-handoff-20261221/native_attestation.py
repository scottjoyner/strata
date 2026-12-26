"""Signed native reference evidence; not a Magnitude receipt or activation grant.

Caller pins issuer, binary and source revision; verifier reruns native execution.
The graph receipt digest binds an externally verified graph envelope; this module
alone does not verify that envelope, consume a challenge, or authorize activation.
"""
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
import subprocess
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from native_reference_adapter import C_SOURCE, execute, canonical, sha

DOMAIN = b'strata-native-reference-attestation-v1\0'
HEX = re.compile(r'[0-9a-f]{64}')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pairs(items):
    out = {}
    for k, v in items:
        require(k not in out, 'duplicate key')
        out[k] = v
    return out


def issuer(pin):
    require(isinstance(pin, Ed25519PublicKey), 'invalid issuer pin')
    return sha(pin.public_bytes(Encoding.Raw, PublicFormat.Raw))


def context(source, revision, challenge, graph_receipt_sha256):
    require(type(source) is str and ID.fullmatch(source), 'source identity')
    for value in (revision, challenge, graph_receipt_sha256):
        require(type(value) is str and HEX.fullmatch(value), 'context digest')
    return dict(source=source, revision=revision, challenge=challenge,
                graph_receipt_sha256=graph_receipt_sha256)


def expected_body(binary, binary_pin, request, ctx, pin):
    require(type(ctx) is dict and set(ctx) == {'source','revision','challenge','graph_receipt_sha256'}, 'context schema')
    ctx = context(**ctx)
    require(type(binary_pin) is str and HEX.fullmatch(binary_pin), 'binary pin')
    native = execute(binary, binary_pin, request)
    return dict(schema='strata-native-reference-attestation-v1', issuer=issuer(pin),
                context=ctx, native=native)


def issue(binary, binary_pin, request, ctx, key):
    require(isinstance(key, Ed25519PrivateKey), 'invalid signing key')
    body = expected_body(binary, binary_pin, request, ctx, key.public_key())
    return canonical(dict(body=body, signature=key.sign(DOMAIN+canonical(body).encode('ascii')).hex()))


def verify_attestation(envelope, binary, binary_pin, request, ctx, pin):
    require(type(envelope) is str and len(envelope) <= 16384, 'envelope budget')
    obj = json.loads(envelope, object_pairs_hook=pairs)
    require(type(obj) is dict and set(obj) == {'body','signature'}, 'envelope schema')
    require(canonical(obj) == envelope, 'noncanonical envelope')
    body, sig = obj['body'], obj['signature']
    require(type(body) is dict and set(body) == {'schema','issuer','context','native'}, 'body schema')
    require(body['schema'] == 'strata-native-reference-attestation-v1', 'schema version')
    require(body['issuer'] == issuer(pin), 'issuer mismatch')
    require(type(sig) is str and re.fullmatch(r'[0-9a-f]{128}',sig), 'signature encoding')
    try:
        pin.verify(bytes.fromhex(sig), DOMAIN+canonical(body).encode('ascii'))
    except InvalidSignature as exc:
        raise ValueError('invalid signature') from exc
    # Compare canonical bytes, not Python equality (True == 1).
    # Check context before launching any local executable.
    require(canonical(body['context']) == canonical(ctx), 'context mismatch')
    expected = expected_body(binary,binary_pin,request,ctx,pin)
    require(canonical(body)==canonical(expected), 'native evidence mismatch')
    return dict(attestation_sha256=sha(envelope.encode('ascii')),
                graph_receipt_sha256=ctx['graph_receipt_sha256'],
                answer=expected['native']['answer'], native_reexecuted=True,
                graph_receipt_verified=False, activation_authorized=False)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(tmp.cleanup)
        root=Path(tmp.name); src=root/'ref.c'; src.write_text(C_SOURCE)
        cls.bin=root/'ref'; subprocess.run(['/usr/bin/gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',str(src),'-o',str(cls.bin)],check=True,timeout=20)
        cls.bp=sha(cls.bin.read_bytes())

    def setUp(self):
        self.key=Ed25519PrivateKey.generate(); self.pin=self.key.public_key()
        self.req=dict(nodes=['a','b','c','d'],edges=[['a','b',1],['a','c',1],['b','d',2],['c','d',2]],source='a',target='d',query='shortest_path_count')
        self.ctx=context('fixture','a'*64,'b'*64,sha(b'graph-envelope-fixture'))
        self.env=issue(self.bin,self.bp,self.req,self.ctx,self.key)

    def verify(self, env=None, req=None, ctx=None, pin=None, bp=None):
        return verify_attestation(self.env if env is None else env,self.bin,self.bp if bp is None else bp,self.req if req is None else req,self.ctx if ctx is None else ctx,self.pin if pin is None else pin)

    def resign(self, body):
        return canonical(dict(body=body,signature=self.key.sign(DOMAIN+canonical(body).encode('ascii')).hex()))

    def test_valid_native_reexecution(self):
        out=self.verify(); self.assertEqual(out['answer'],{'status':'ESTABLISHED','value':2})
        self.assertTrue(out['native_reexecuted']); self.assertFalse(out['graph_receipt_verified']); self.assertFalse(out['activation_authorized'])
        self.assertEqual(out,self.verify())

    def test_unreachable(self):
        r=dict(self.req,edges=[])
        self.assertEqual(self.verify(issue(self.bin,self.bp,r,self.ctx,self.key),req=r)['answer'],{'status':'NOT_ESTABLISHED'})

    def test_wrong_issuer(self):
        with self.assertRaisesRegex(ValueError,'issuer mismatch'): self.verify(pin=Ed25519PrivateKey.generate().public_key())

    def test_context_substitution(self):
        for k in self.ctx:
            c=dict(self.ctx); c[k]='other' if k=='source' else 'e'*64
            with self.subTest(field=k), self.assertRaisesRegex(ValueError,'context mismatch'): self.verify(ctx=c)

    def test_wrong_binary_pin(self):
        with self.assertRaisesRegex(ValueError,'binary identity mismatch'): self.verify(bp='0'*64)

    def test_wrong_request(self):
        with self.assertRaisesRegex(ValueError,'native evidence mismatch'): self.verify(req=dict(self.req,target='b'))

    def test_valid_signature_wrong_output(self):
        b=json.loads(self.env)['body']; b['native']['answer']['value']=17
        with self.assertRaisesRegex(ValueError,'native evidence mismatch'): self.verify(self.resign(b))

    def test_valid_signature_wrong_backend_or_authorization(self):
        for k,v in [('backend','magnitude'),('magnitude_qualified',True),('production_authorized',0),('device_uuid','00000000-c700-0000-0000-000000000000')]:
            b=json.loads(self.env)['body']; b['native'][k]=v
            with self.subTest(field=k), self.assertRaisesRegex(ValueError,'native evidence mismatch'): self.verify(self.resign(b))

    def test_signature_tamper(self):
        x=json.loads(self.env); x['signature']=('1' if x['signature'][0]=='0' else '0')+x['signature'][1:]
        with self.assertRaisesRegex(ValueError,'invalid signature'): self.verify(canonical(x))

    def test_invalid_envelope(self):
        for x in (' '+self.env,'{}',self.env.replace('"body":','"body":{},"body":',1),'x'*16385):
            with self.assertRaises(ValueError): self.verify(x)

    def test_canonical_reorder(self):
        r=dict(self.req,nodes=self.req['nodes'][::-1],edges=self.req['edges'][::-1]); self.assertEqual(self.verify(req=r),self.verify())


if __name__=='__main__': unittest.main(verbosity=2)
