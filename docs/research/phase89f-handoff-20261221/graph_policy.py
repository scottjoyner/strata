#!/usr/bin/env python3
"""Offline exact graph policy for a caller-supplied finite directed graph.

No authentication, live inference or claim of global graph completeness.
Positive integer costs only; an edge list is a simple directed graph.
The result is policy output, never a repaired or scored model completion.
Run python3 graph_policy.py --self-test, or pass a JSON request on stdin.
"""
import hashlib
import heapq
import json
import random
import sys
import unittest

from paired_eval import parse_answer, unique_object

MAX_NODES = 128
MAX_EDGES = 4096
MAX_WEIGHT = 2**31 - 1


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def solve(request):
    """Reject malformed input; abstain for absent endpoints or no path in scope."""
    require(type(request) is dict and set(request) ==
            {'nodes', 'edges', 'source', 'target', 'query'}, 'request schema')
    nodes, edges = request['nodes'], request['edges']
    source, target, query = request['source'], request['target'], request['query']
    require(type(nodes) is list and len(nodes) <= MAX_NODES, 'node budget')
    require(all(type(n) is str and 0 < len(n) <= 128 for n in nodes), 'node ID')
    require(len(set(nodes)) == len(nodes), 'duplicate node')
    require(type(edges) is list and len(edges) <= MAX_EDGES, 'edge budget')
    require(all(type(n) is str and 0 < len(n) <= 128 for n in (source, target)), 'endpoint ID')
    require(query in ('shortest_distance', 'shortest_path_count'), 'query type')
    adj = {n: [] for n in nodes}
    seen = set()
    for edge in edges:
        require(type(edge) is list and len(edge) == 3, 'edge schema')
        u, v, w = edge
        require(type(u) is str and type(v) is str and u in adj and v in adj, 'edge endpoint')
        require(type(w) is int and 0 < w <= MAX_WEIGHT, 'positive integer weight')
        require((u, v) not in seen, 'duplicate directed edge')
        seen.add((u, v))
        adj[u].append((v, w))
    normalized = dict(request, nodes=sorted(nodes), edges=sorted(edges))
    receipt = {'schema': 'strata-offline-graph-policy-v1',
               'origin': 'deterministic_policy', 'authenticated': False,
               'scope': 'supplied_graph_only',
               'request_sha256': hashlib.sha256(canonical(normalized).encode()).hexdigest()}
    dist, count = {}, {}
    if source not in adj or target not in adj:
        reason = 'endpoint_absent'
    else:
        dist, count, queue = {source: 0}, {source: 1}, [(0, source)]
        while queue:
            d, u = heapq.heappop(queue)
            if d != dist[u]:
                continue
            if u == target:
                break
            for v, w in adj[u]:
                nd = d + w
                if v not in dist or nd < dist[v]:
                    dist[v], count[v] = nd, count[u]
                    heapq.heappush(queue, (nd, v))
                elif nd == dist[v]:
                    # Positive weights ensure every equal-cost predecessor
                    # is processed before v, even when the heap tie order varies.
                    count[v] += count[u]
        reason = 'established' if target in dist else 'no_path_in_supplied_graph'
    if reason == 'established':
        value = dist[target] if query == 'shortest_distance' else count[target]
        answer = {'status': 'ESTABLISHED', 'value': value}
    else:
        answer = {'status': 'NOT_ESTABLISHED'}
    return dict(receipt, reason=reason, answer=canonical(answer))


def oracle(req):
    """Independent exhaustive simple-path enumeration; small graphs only."""
    paths = []
    def walk(u, visited, cost):
        if u == req['target']:
            paths.append(cost)
            return
        for a, b, w in req['edges']:
            if a == u and b not in visited:
                walk(b, visited | {b}, cost + w)
    if req['source'] in req['nodes'] and req['target'] in req['nodes']:
        walk(req['source'], {req['source']}, 0)
    if not paths:
        return ('NOT_ESTABLISHED', None)
    m = min(paths)
    return ('ESTABLISHED', m if req['query'] == 'shortest_distance' else paths.count(m))


class Tests(unittest.TestCase):
    def req(self, edges, query='shortest_path_count', **kw):
        return dict({'nodes': ['a','b','c','d'], 'edges': edges,
                     'source': 'a', 'target': 'd', 'query': query}, **kw)

    def check(self, req, expected):
        self.assertEqual(parse_answer(solve(req)['answer']), expected)

    def test_equal_cost(self):
        edges = [['a','b',1],['a','c',1],['b','d',2],['c','d',2],['a','d',3]]
        self.check(self.req(edges), ('ESTABLISHED',3))
        self.check(self.req(edges, 'shortest_distance'), ('ESTABLISHED',3))

    def test_shorter_replaces_count(self):
        self.check(self.req([['a','d',9],['a','b',1],['b','d',1],['a','c',1],['c','d',1]]), ('ESTABLISHED',2))

    def test_no_path_and_absent(self):
        for req in (self.req([['d','a',1]]), self.req([], target='unknown')):
            self.check(req, ('NOT_ESTABLISHED',None))
            self.assertFalse(solve(req)['authenticated'])

    def test_identity(self):
        self.check(self.req([], source='d'), ('ESTABLISHED',1))
        self.check(self.req([], 'shortest_distance', source='d'), ('ESTABLISHED',0))

    def test_invalid_inputs(self):
        for edges in ([['a','d',0]], [['a','d',-1]], [['a','d',True]], [['a','d',1.5]],
                      [['a','z',1]], [['a','d',1],['a','d',1]], [['a','d',MAX_WEIGHT+1]]):
            with self.assertRaises(ValueError): solve(self.req(edges))
        with self.assertRaises(ValueError): solve(self.req([], nodes=['a']*2))
        with self.assertRaises(ValueError): solve(self.req([], nodes=[str(i) for i in range(129)]))
        with self.assertRaises(ValueError): solve(self.req([], 'unknown'))

    def test_canonical_receipt(self):
        r = self.req([['a','b',1],['b','d',2]])
        s = dict(r, nodes=list(reversed(r['nodes'])), edges=list(reversed(r['edges'])))
        self.assertEqual(solve(r), solve(s))
        self.assertNotEqual(solve(r)['request_sha256'], solve(dict(r,target='b'))['request_sha256'])
        self.assertEqual(solve(r)['origin'],'deterministic_policy')

    def test_oracle_frozen_seeds(self):
        cases = 0
        for seed in (15701,15702,15703):
            rng = random.Random(seed)
            for _ in range(100):
                nodes = [str(i) for i in range(rng.randint(2,7))]
                edges = [[u,v,rng.randint(1,5)] for u in nodes for v in nodes if u != v and rng.random()<0.35]
                for query in ('shortest_distance','shortest_path_count'):
                    r = dict(nodes=nodes,edges=edges,source=nodes[0],target=nodes[-1],query=query)
                    self.check(r,oracle(r)); cases += 1
        self.assertEqual(cases,600)


if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        unittest.main(argv=[sys.argv[0]],verbosity=2)
    else:
        try:
            print(canonical(solve(json.load(sys.stdin,object_pairs_hook=unique_object))))
        except (ValueError, TypeError, RecursionError) as exc:
            sys.exit('invalid request: '+str(exc))
