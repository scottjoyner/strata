#!/usr/bin/env python3
"""Research graph receipts with Ed25519, pinned context and recomputation.

Requires cryptography. Keys are supplied by caller; no enrollment, production
trust, freshness service, graph completeness or model execution is implied.
A successful verify authenticates the signed assertion under the caller's pin.
"""
import copy
import hashlib
import json
import re
import unittest
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from graph_policy import canonical, solve
from paired_eval import unique_object

DOMAIN = b'strata-graph-receipt-v1\x00'
SCHEMA = 'strata-graph-receipt-v1'
MAX_ENVELOPE = 16384
HEX64 = re.compile(r'[0-9a-f]{64}')
HEX128 = re.compile(r'[0-9a-f]{128}')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}')


class Reject(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Reject(reason)


def key_id(key):
    return hashlib.sha256(key.public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()


@dataclass(frozen=True)
class Context:
    source: str
    revision: str
    challenge: str

    def fields(self):
        require(type(self.source) is str and ID.fullmatch(self.source), 'invalid source')
        require(type(self.revision) is str and HEX64.fullmatch(self.revision), 'invalid revision')
        require(type(self.challenge) is str and HEX64.fullmatch(self.challenge), 'invalid challenge')
        return {'source': self.source, 'revision': self.revision, 'challenge': self.challenge}


def body_for(request, context, issuer):
    require(type(context) is Context, 'invalid context')
    require(type(issuer) is str and HEX64.fullmatch(issuer), 'invalid issuer')
    return {'schema': SCHEMA, 'issuer': issuer, 'context': context.fields(),
            'policy': solve(request)}


def sign(request, context, private_key):
    require(isinstance(private_key, Ed25519PrivateKey), 'invalid signing key')
    body = body_for(request, context, key_id(private_key.public_key()))
    signature = private_key.sign(DOMAIN + canonical(body).encode('ascii')).hex()
    return canonical({'body': body, 'signature': signature})


def verify(envelope, request, expected_context, pinned_key):
    """Verify against external key, request and exact source revision/challenge.

    Caller owns challenge issuance/consumption and independently authenticates
    source revision. Repeated verification of the same receipt is idempotent.
    This function does not consume challenges or grant execution authority.
    """
    require(isinstance(pinned_key, Ed25519PublicKey), 'invalid pinned key')
    require(type(envelope) is str and len(envelope) <= MAX_ENVELOPE, 'envelope budget')
    try:
        obj = json.loads(envelope, object_pairs_hook=unique_object)
        require(type(obj) is dict and set(obj) == {'body', 'signature'}, 'envelope schema')
        require(canonical(obj) == envelope, 'noncanonical envelope')
        body, sig = obj['body'], obj['signature']
        require(type(body) is dict and set(body) == {'schema', 'issuer', 'context', 'policy'}, 'body schema')
        require(body['schema'] == SCHEMA, 'schema version')
        require(body['issuer'] == key_id(pinned_key), 'issuer not pinned')
        require(type(sig) is str and HEX128.fullmatch(sig), 'signature encoding')
        try:
            pinned_key.verify(bytes.fromhex(sig), DOMAIN + canonical(body).encode('ascii'))
        except InvalidSignature as exc:
            raise Reject('signature invalid') from exc
        expected = body_for(request, expected_context, key_id(pinned_key))
        # Byte equality prevents Python bool/int equality from admitting type changes.
        require(canonical(expected) == canonical(body), 'request, context or result mismatch')
    except (TypeError, ValueError, RecursionError) as exc:
        if isinstance(exc, Reject):
            raise
        raise Reject('invalid envelope or request') from exc
    return {'signature_verified': True, 'policy_recomputed': True,
            'scope': 'caller_pinned_assertion_only', 'issuer': body['issuer'],
            'receipt_sha256': hashlib.sha256(envelope.encode('ascii')).hexdigest(),
            'policy': body['policy']}


class Tests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.pin = self.key.public_key()
        self.context = Context('fixture/graph', 'a'*64, 'b'*64)
        self.req = {'nodes': ['a','b','c','d'], 'edges': [['a','b',1],['a','c',1],['b','d',1],['c','d',1]],
                    'source': 'a', 'target': 'd', 'query': 'shortest_path_count'}
        self.env = sign(self.req, self.context, self.key)

    def verify(self, env=None, req=None, ctx=None, pin=None):
        return verify(self.env if env is None else env, self.req if req is None else req,
                      self.context if ctx is None else ctx, self.pin if pin is None else pin)

    def resign(self, body):
        return canonical({'body': body, 'signature': self.key.sign(DOMAIN + canonical(body).encode('ascii')).hex()})

    def test_valid(self):
        r = self.verify()
        self.assertTrue(r['signature_verified'] and r['policy_recomputed'])
        self.assertEqual(json.loads(r['policy']['answer']), {'status':'ESTABLISHED','value':2})
        self.assertFalse(r['policy']['authenticated'])
        self.assertEqual(r, self.verify())

    def test_abstain(self):
        req = dict(self.req, target='missing')
        r = self.verify(sign(req,self.context,self.key), req)
        self.assertEqual(json.loads(r['policy']['answer']), {'status':'NOT_ESTABLISHED'})

    def test_tampered_signature(self):
        obj = json.loads(self.env)
        sig = obj['signature']; obj['signature'] = ('0' if sig[0] != '0' else '1') + sig[1:]
        with self.assertRaisesRegex(Reject,'signature invalid'): self.verify(canonical(obj))

    def test_tampered_body(self):
        obj = json.loads(self.env); obj['body']['policy']['reason'] = 'bogus'
        with self.assertRaisesRegex(Reject,'signature invalid'): self.verify(canonical(obj))

    def test_wrong_pinned_key(self):
        with self.assertRaisesRegex(Reject,'issuer not pinned'): self.verify(pin=Ed25519PrivateKey.generate().public_key())

    def test_context_binding(self):
        for ctx in (Context('other','a'*64,'b'*64), Context('fixture/graph','c'*64,'b'*64),
                    Context('fixture/graph','a'*64,'c'*64)):
            with self.subTest(ctx=ctx), self.assertRaisesRegex(Reject,'mismatch'): self.verify(ctx=ctx)

    def test_request_binding(self):
        req = copy.deepcopy(self.req); req['edges'][0][2] = 9
        with self.assertRaisesRegex(Reject,'mismatch'): self.verify(req=req)

    def test_canonical_graph_reordering(self):
        req = dict(self.req, nodes=self.req['nodes'][::-1], edges=self.req['edges'][::-1])
        self.assertEqual(self.env,sign(req,self.context,self.key)); self.verify(req=req)

    def test_valid_signature_wrong_result(self):
        body = json.loads(self.env)['body']; body['policy']['answer'] = '{"status":"ESTABLISHED","value":99}'
        with self.assertRaisesRegex(Reject,'mismatch'): self.verify(self.resign(body))

    def test_valid_signature_type_confusion(self):
        body = json.loads(self.env)['body']; body['policy']['authenticated'] = 0
        with self.assertRaisesRegex(Reject,'mismatch'): self.verify(self.resign(body))

    def test_bad_envelopes(self):
        for e in ('{}','[]',' '+self.env, self.env.replace('"body":','"body":{},"body":',1),
                  'x'*(MAX_ENVELOPE+1), None):
            with self.subTest(e=str(e)[:60]), self.assertRaises(Reject): self.verify(env=e) if e is not None else verify(e,self.req,self.context,self.pin)

    def test_domain_separation(self):
        obj = json.loads(self.env)
        obj['signature'] = self.key.sign(canonical(obj['body']).encode('ascii')).hex()
        with self.assertRaisesRegex(Reject,'signature invalid'): self.verify(canonical(obj))

    def test_bad_context(self):
        for ctx in (Context('', 'a'*64,'b'*64),Context('ok','short','b'*64),Context('ok','a'*64,'B'*64)):
            with self.assertRaises(Reject): sign(self.req,ctx,self.key)


if __name__ == '__main__':
    unittest.main(verbosity=2)
