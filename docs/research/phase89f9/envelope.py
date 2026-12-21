"""Empirical envelope, not a statistical confidence interval."""
import math

def certificate(scale, hits, table):
    if type(scale) is not int or scale <= 0 or type(hits) is not int or not 0 <= hits <= 48:
        return dict(choice='fresh', reason='invalid-input')
    if not hits:
        return dict(choice='fresh', reason='zero-hit')
    cell=table.get((scale,hits))
    if cell is None:
        return dict(choice='fresh', reason='unknown-cell')
    f,r=cell
    if not all(math.isfinite(v) and v>0 for v in (f,r)):
        return dict(choice='fresh', reason='invalid-cost')
    lower=.90*f; upper=1.10*r+.25
    margin=lower-upper
    return dict(choice='stream_lazy' if margin>=.05*lower else 'fresh', reason='qualified-margin' if margin>=.05*lower else 'insufficient-margin', lower_ms=lower, upper_ms=upper, margin_ms=margin)

def possible(scale,table):
    return any(s==scale and certificate(s,h,table)['choice']=='stream_lazy' for s,h in table)
