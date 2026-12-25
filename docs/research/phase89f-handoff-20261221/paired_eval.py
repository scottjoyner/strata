#!/usr/bin/env python3
"""Offline paired reasoning evaluator. No model calls or deployment authority.

Run python3 paired_eval.py --self-test. Input records are observations, not
proof of authenticated inference. Preserve the original response separately.
"""
import hashlib
import json
import unittest
import sys


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate key')
        result[key] = value
    return result


def parse_answer(raw):
    """Strict typed answer; never convert a model's 'No' into an abstention."""
    try:
        obj = json.loads(raw, object_pairs_hook=unique_object)
        require(type(obj) is dict, 'object required')
        if obj.get('status') == 'NOT_ESTABLISHED':
            require(set(obj) == {'status'}, 'unexpected abstention fields')
            return ('NOT_ESTABLISHED', None)
        require(set(obj) == {'status', 'value'}, 'unexpected answer fields')
        require(obj['status'] == 'ESTABLISHED', 'unknown status')
        require(type(obj['value']) is int, 'integer required')
        return ('ESTABLISHED', obj['value'])
    except (ValueError, TypeError, RecursionError):
        return None


def score_arm(arm, expected):
    require(type(arm) is dict, 'arm object required')
    status = arm.get('status')
    require(status in ('completed', 'context_limit', 'transport_failure', 'not_run'), 'unknown execution status')
    if status != 'completed':
        require(arm.get('response') is None and arm.get('total_tokens') is None, 'noncompletion has completion data')
        return {'status': status, 'correct': None, 'tokens': None, 'response_sha256': None}
    raw = arm.get('response')
    tokens = arm.get('total_tokens')
    require(type(raw) is str, 'raw response required')
    require(type(tokens) is int and tokens > 0, 'positive token count required')
    parsed = parse_answer(raw)
    return {'status': 'completed', 'correct': parsed == expected,
            'format_valid': parsed is not None, 'tokens': tokens,
            'response_sha256': digest(raw)}


def evaluate(cases):
    """Case IDs unique; compare accuracy and cost only on matched completions."""
    seen = set()
    rows = []
    for case in cases:
        cid = case['id']
        require(type(cid) is str and bool(cid) and cid not in seen, 'invalid or duplicate case ID')
        seen.add(cid)
        expected = parse_answer(case['expected'])
        require(expected is not None, 'invalid reference answer')
        raw = score_arm(case['baseline'], expected)
        integrated = score_arm(case['integrated'], expected)
        rows.append({'id': cid, 'baseline': raw, 'integrated': integrated})
    matched = [r for r in rows if all(r[a]['status'] == 'completed' for a in ('baseline', 'integrated'))]
    summary = {'cases': len(rows), 'matched': len(matched), 'arms': {}}
    for arm in ('baseline', 'integrated'):
        completed = [r[arm] for r in rows if r[arm]['status'] == 'completed']
        summary['arms'][arm] = {
            'completed': len(completed), 'correct': sum(r['correct'] for r in completed),
            'format_errors': sum(not r['format_valid'] for r in completed),
            'context_limit': sum(r[arm]['status'] == 'context_limit' for r in rows),
            'transport_failure': sum(r[arm]['status'] == 'transport_failure' for r in rows),
            'not_run': sum(r[arm]['status'] == 'not_run' for r in rows),
            'matched_correct': sum(r[arm]['correct'] for r in matched),
            'matched_tokens': sum(r[arm]['tokens'] for r in matched),
        }
    return {'scope': 'offline scoring; authentication not established', 'summary': summary, 'rows': rows}


class Tests(unittest.TestCase):
    yes = '{"status":"ESTABLISHED","value":17}'
    no = '{"status":"NOT_ESTABLISHED"}'

    def arm(self, raw=None, status='completed', tokens=10):
        return {'status': status, 'response': raw, 'total_tokens': tokens if status == 'completed' else None}

    def case(self, baseline, integrated, expected=None, cid='a'):
        return {'id': cid, 'expected': expected or self.yes, 'baseline': baseline, 'integrated': integrated}

    def test_numeric_exact(self):
        self.assertEqual(parse_answer(self.yes), ('ESTABLISHED', 17))
        self.assertIsNone(parse_answer('{"status":"ESTABLISHED","value":true}'))
        self.assertIsNone(parse_answer('{"status":"ESTABLISHED","value":17.0}'))

    def test_abstention(self):
        self.assertEqual(parse_answer(self.no), ('NOT_ESTABLISHED', None))
        for bad in ('No', 'NOT_ESTABLISHED', '{"status":"NOT_ESTABLISHED","value":null}'):
            self.assertIsNone(parse_answer(bad))

    def test_duplicate_key(self):
        self.assertIsNone(parse_answer('{"status":"NOT_ESTABLISHED","status":"NOT_ESTABLISHED"}'))

    def test_paired_exclusion(self):
        a = self.arm(self.yes)
        b = self.arm(status='context_limit')
        c = self.arm(self.no)
        out = evaluate([self.case(a,a), self.case(b,a,cid='b'), self.case(a,c,cid='c')])
        s = out['summary']; self.assertEqual(s['matched'],2)
        self.assertEqual(s['arms']['baseline']['context_limit'],1)
        self.assertEqual(s['arms']['integrated']['correct'],2)
        self.assertEqual(s['arms']['integrated']['matched_correct'],1)
        self.assertEqual(s['arms']['integrated']['matched_tokens'],20)

    def test_format_failure_retained(self):
        out = evaluate([self.case(self.arm('No'), self.arm(self.no), self.no)])
        r = out['rows'][0]['baseline']; self.assertFalse(r['correct']); self.assertFalse(r['format_valid'])
        self.assertEqual(r['response_sha256'],digest('No'))

    def test_transport_not_wrong(self):
        out = evaluate([self.case(self.arm(status='transport_failure'), self.arm(self.yes))])
        self.assertIsNone(out['rows'][0]['baseline']['correct']); self.assertEqual(out['summary']['matched'],0)

    def test_noncompletion_data_rejected(self):
        with self.assertRaises(ValueError): score_arm(self.arm(self.yes,'context_limit'), parse_answer(self.yes))

    def test_tokens_rejected(self):
        for v in (0,-1,True,None):
            with self.assertRaises(ValueError): score_arm(self.arm(self.yes,tokens=v), parse_answer(self.yes))

    def test_duplicate_cases(self):
        c = self.case(self.arm(self.yes),self.arm(self.yes))
        with self.assertRaises(ValueError): evaluate([c,c])

    def test_bad_reference(self):
        with self.assertRaises(ValueError): evaluate([self.case(self.arm(self.yes),self.arm(self.yes),'No')])

    def test_empty(self):
        self.assertEqual(evaluate([])['summary']['matched'],0)


if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        unittest.main(argv=[sys.argv[0]], verbosity=2)
    elif len(sys.argv) == 2:
        with open(sys.argv[1], encoding='utf-8') as f:
            print(json.dumps(evaluate(json.load(f, object_pairs_hook=unique_object)), indent=2))
    else:
        sys.exit('usage: paired_eval.py --self-test | cases.json')
