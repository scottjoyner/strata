#!/usr/bin/env python3
"""Local native reference for the Strata graph execution boundary.
Not Magnitude wire-format compatibility, GPU execution, or production authority.
Requires a C11 compiler for self-test. No network or persistent trust enrollment.
"""
import hashlib
import itertools
import json
import pathlib
import random
import re
import subprocess
import tempfile
import unittest

MAX_N = 16
MAX_W = 2**31 - 1
C_SOURCE = r'''
#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
#define N 16
int main(void) {
    int n,m,s,t,u,v; uint64_t w, a[N][N]={0}, d[N], count[N]={0};
    int used[N]={0};
    if(scanf("%d%d%d%d",&n,&m,&s,&t)!=4 || n<1 || n>N || m<0 || m>n*n || s<0 || s>=n || t<0 || t>=n) return 2;
    for(int i=0;i<m;i++) {
        if(scanf("%d%d%" SCNu64,&u,&v,&w)!=3 || u<0 || u>=n || v<0 || v>=n || w<1 || w>2147483647 || a[u][v]) return 2;
        a[u][v]=w;
    }
    char extra; if(scanf(" %c",&extra)!=EOF) return 2;
    for(int i=0;i<n;i++) d[i]=UINT64_MAX;
    d[s]=0; count[s]=1;
    for(int i=0;i<n;i++) {
        u=-1;
        for(int j=0;j<n;j++) if(!used[j] && d[j]!=UINT64_MAX && (u<0 || d[j]<d[u])) u=j;
        if(u<0) break;
        used[u]=1;
        for(v=0;v<n;v++) if(a[u][v]) {
            uint64_t x=d[u]+a[u][v];
            if(x<d[v]) {d[v]=x; count[v]=count[u];}
            else if(x==d[v]) count[v]+=count[u];
        }
    }
    if(d[t]==UINT64_MAX) puts("UNREACHABLE");
    else printf("OK %" PRIu64 " %" PRIu64 "\n",d[t],count[t]);
    return 0;
}
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def encode(req):
    require(type(req) is dict and set(req) == {'nodes','edges','source','target','query'}, 'request schema')
    nodes, edges = req['nodes'], req['edges']
    require(type(nodes) is list and 1 <= len(nodes) <= MAX_N, 'node budget')
    require(all(type(n) is str and 0 < len(n) <= 128 for n in nodes), 'node identity')
    require(len(set(nodes)) == len(nodes), 'duplicate node')
    require(type(edges) is list and len(edges) <= len(nodes)**2, 'edge budget')
    require(req['query'] in ('shortest_distance','shortest_path_count'), 'query')
    require(all(type(req[k]) is str and req[k] in nodes for k in ('source','target')), 'endpoint absent (outside adapter scope)')
    idx = {n:i for i,n in enumerate(sorted(nodes))}
    encoded = []
    seen = set()
    for edge in edges:
        require(type(edge) is list and len(edge)==3, 'edge schema')
        u,v,w = edge
        require(type(u) is str and type(v) is str and u in idx and v in idx, 'edge endpoint')
        require(type(w) is int and 1 <= w <= MAX_W, 'weight')
        require((u,v) not in seen, 'duplicate edge')
        seen.add((u,v)); encoded.append((idx[u],idx[v],w))
    ordered = sorted(encoded)
    text = f'{len(nodes)} {len(edges)} {idx[req["source"]]} {idx[req["target"]]}\n'
    text += ''.join(f'{u} {v} {w}\n' for u,v,w in ordered)
    norm = dict(req,nodes=sorted(nodes),edges=sorted(edges))
    return text.encode('ascii'), sha(canonical(norm).encode('ascii'))


def reference(req):
    """Bellman-Ford distances + distance-ordered tight-edge path counts."""
    dist={req['source']:0}
    for _ in range(len(req['nodes'])-1):
        new=dict(dist)
        for u,v,w in req['edges']:
            if u in dist and (v not in new or dist[u]+w<new[v]): new[v]=dist[u]+w
        dist=new
    t=req['target']
    if t not in dist: return None
    count={req['source']:1}
    for u in sorted(dist,key=dist.get):
        for a,v,w in req['edges']:
            if a==u and v in dist and dist[u]+w==dist[v]: count[v]=count.get(v,0)+count.get(u,0)
    return dist[t],count[t]


def parse_output(raw):
    if raw==b'UNREACHABLE\n': return None
    m=re.fullmatch(rb'OK (0|[1-9][0-9]{0,11}) ([1-9][0-9]{0,5})\n',raw)
    require(m is not None,'native output format')
    return tuple(map(int,m.groups()))


def execute(binary, expected_binary_sha256, req):
    """Caller pins trusted executable; use only in a private local workspace.
    Hash checks are not protection against privileged concurrent substitution.
    """
    binary=pathlib.Path(binary)
    require(binary.is_absolute() and binary.is_file() and not binary.is_symlink(),'absolute regular executable required')
    require(sha(binary.read_bytes())==expected_binary_sha256,'binary identity mismatch')
    payload,req_hash=encode(req)
    proc=subprocess.run([str(binary)],input=payload,capture_output=True,timeout=2,check=False)
    require(sha(binary.read_bytes())==expected_binary_sha256,'binary changed')
    require(proc.returncode==0 and not proc.stderr,'native execution failed')
    observed=parse_output(proc.stdout)
    require(observed==reference(req),'numerical mismatch')
    answer={'status':'NOT_ESTABLISHED'} if observed is None else {'status':'ESTABLISHED','value':observed[0 if req['query']=='shortest_distance' else 1]}
    return {'schema':'strata-native-reference-v1','backend':'local_c11_cpu_reference',
            'binary_sha256':expected_binary_sha256,'request_sha256':req_hash,
            'input_sha256':sha(payload),'output_sha256':sha(proc.stdout),
            'answer':answer,'numerical_verification':'bellman_ford_tight_edges',
            'production_authorized':False,'magnitude_qualified':False,'device_uuid':None}


def exhaustive(req):
    paths=[]
    def visit(u,seen,cost):
        if u==req['target']: paths.append(cost); return
        for a,v,w in req['edges']:
            if a==u and v not in seen: visit(v,seen|{v},cost+w)
    visit(req['source'],{req['source']},0)
    return None if not paths else (min(paths),paths.count(min(paths)))


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.tmp.cleanup)
        root=pathlib.Path(cls.tmp.name); src=root/'reference.c'; src.write_text(C_SOURCE)
        cls.binary=root/'reference'
        subprocess.run(['/usr/bin/gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',str(src),'-o',str(cls.binary)],check=True,timeout=20)
        cls.pin=sha(cls.binary.read_bytes())

    def req(self,edges,**kw):
        return dict(dict(nodes=['a','b','c','d'],edges=edges,source='a',target='d',query='shortest_path_count'),**kw)

    def run_native(self,r): return execute(self.binary,self.pin,r)

    def test_equal_cost(self):
        r=self.req([['a','b',1],['a','c',1],['b','d',2],['c','d',2],['a','d',3]])
        self.assertEqual(self.run_native(r)['answer']['value'],3)
        self.assertEqual(self.run_native(dict(r,query='shortest_distance'))['answer']['value'],3)

    def test_unreachable_identity(self):
        self.assertEqual(self.run_native(self.req([]))['answer'],{'status':'NOT_ESTABLISHED'})
        self.assertEqual(self.run_native(self.req([],target='a'))['answer']['value'],1)

    def test_max_weight(self):
        r=self.req([['a','b',MAX_W],['b','c',MAX_W],['c','d',MAX_W]],query='shortest_distance')
        self.assertEqual(self.run_native(r)['answer']['value'],3*MAX_W)

    def test_max_paths(self):
        nodes=list(map(str,range(MAX_N))); edges=[[str(i),str(j),j-i] for i,j in itertools.combinations(range(MAX_N),2)]
        r=self.req(edges,nodes=nodes,source='0',target='15')
        self.assertEqual(self.run_native(r)['answer']['value'],2**14)

    def test_receipt_hashes(self):
        r=self.req([['a','d',7]]); a=self.run_native(r)
        self.assertEqual(a,self.run_native(dict(r,nodes=r['nodes'][::-1])))
        self.assertEqual(a['input_sha256'],sha(encode(r)[0])); self.assertEqual(a['output_sha256'],sha(b'OK 7 1\n'))
        self.assertFalse(a['magnitude_qualified']); self.assertIsNone(a['device_uuid'])
        self.assertNotEqual(a['request_sha256'],self.run_native(dict(r,query='shortest_distance'))['request_sha256'])

    def test_wrong_pin(self):
        with self.assertRaisesRegex(ValueError,'identity mismatch'): execute(self.binary,'0'*64,self.req([]))

    def test_bad_inputs(self):
        for e in ([['a','d',True]],[['a','d',0]],[['a','z',1]],[['a','d',1],['a','d',2]]):
            with self.assertRaises(ValueError): self.run_native(self.req(e))
        with self.assertRaises(ValueError): self.run_native(self.req([],target='z'))

    def test_bad_output(self):
        for b in (b'OK 1 0\n',b'OK 01 1\n',b'OK 1 1\nextra',b'UNREACHABLE',b'OK -1 1\n'):
            with self.assertRaises(ValueError): parse_output(b)

    def test_wrong_native_result(self):
        # A real compiled incorrect executable, not a mocked subprocess.
        root=pathlib.Path(self.tmp.name); src=root/'bad.c'; exe=root/'bad'
        src.write_text('#include <stdio.h>\nint main(void){puts("OK 99 1");return 0;}\n')
        subprocess.run(['/usr/bin/gcc',str(src),'-o',str(exe)],check=True,timeout=20)
        with self.assertRaisesRegex(ValueError,'numerical mismatch'): execute(exe,sha(exe.read_bytes()),self.req([['a','d',7]]))

    def test_generated_oracle(self):
        rng=random.Random(15720261225); ncases=0
        for _ in range(200):
            nodes=list(map(str,range(rng.randint(2,7))))
            edges=[[u,v,rng.randint(1,5)] for u in nodes for v in nodes if u!=v and rng.random()<.4]
            for q in ('shortest_distance','shortest_path_count'):
                r=self.req(edges,nodes=nodes,source=nodes[0],target=nodes[-1],query=q)
                expected=exhaustive(r); self.assertEqual(reference(r),expected)
                ans=self.run_native(r)['answer']
                self.assertEqual(ans,{'status':'NOT_ESTABLISHED'} if expected is None else {'status':'ESTABLISHED','value':expected[q=='shortest_path_count']})
                ncases+=1
        self.assertEqual(ncases,400)


if __name__=='__main__': unittest.main(verbosity=2)
