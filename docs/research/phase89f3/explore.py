"""Bounded shadow exploration, independent of execution authorization."""
from envelope import certificate
class Explorer:
    def __init__(self, table, budget=8, per_cell=2):
        if type(budget) is not int or budget<0 or per_cell!=2: raise ValueError('budget')
        self.table=dict(table); self.budget=budget; self.samples={}; self.spent=0
    def plan(self,scale,hits):
        c=certificate(scale,hits,self.table)
        if c['choice']=='stream_lazy': return 'reuse'
        k=(scale,hits)
        if (c['reason']=='unknown-cell' and type(scale) is int and scale>=64 and hits>=24
            and self.spent<self.budget and len(self.samples.get(k,()))<2):
            return 'probe'
        return 'fresh'
    def reserve(self,scale,hits):
        if self.plan(scale,hits)!='probe': raise ValueError('not admitted')
        self.spent+=1
        # Reserve before execution; failures consume budget, not knowledge.
        self.samples.setdefault((scale,hits),[]).append(None)
    def observe(self,scale,hits,fresh_ms,reuse_ms):
        import math
        k=(scale,hits); rows=self.samples.get(k,[])
        if not rows or rows[-1] is not None: raise ValueError('not reserved')
        if not all(math.isfinite(v) and v>0 for v in (fresh_ms,reuse_ms)): raise ValueError('invalid cost')
        rows[-1]=(fresh_ms,reuse_ms)
        if len(rows)==2 and all(v is not None for v in rows):
            self.table[k]=(min(v[0] for v in rows),max(v[1] for v in rows))
