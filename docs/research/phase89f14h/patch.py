"""Build exact switching-cost prototype from pinned predecessor."""
import hashlib,pathlib,zipfile
P=pathlib.Path(__file__).resolve().parent
PIN='0be7a2368a5fad5bbd59d5e40021dfdf226bd843f20575e317ad034ef4bf678f'
def change(s,a,b):
    assert s.count(a)==1,a
    return s.replace(a,b)
def build():
    assert hashlib.sha256((P/'base.zip').read_bytes()).hexdigest()==PIN
    with zipfile.ZipFile(P/'base.zip') as z:
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);assert hashlib.sha256(z.read(n.removeprefix('./'))).hexdigest()==h
        s=z.read('dynamic.py').decode();a=z.read('audit.py').decode()
    s=change(s,'import base64,json,pathlib,sqlite3,sys,time,subprocess','import base64,json,pathlib,sqlite3,sys,time,subprocess,math\nimport adaptive as a')
    s=change(s,"ARMS=('fresh','static','dynamic');", "ARMS=('fresh','static','dynamic','guarded');")
    s=change(s,'def __init__(self,dynamic):self.dynamic=dynamic;', 'def __init__(self,mode):self.dynamic=mode!=\'static\';self.guarded=mode==\'guarded\';self.costs=costs();')
    s=change(s,"        if not fits():return 'fresh',[]\n        self.active.difference_update", "        if not fits():return 'fresh',[]\n        if self.guarded and victims:\n            margin,setup=self.costs[i]\n            # Charge the estimated setup cost of every displaced result once.\n            required=math.ceil((setup+sum(self.costs[j][1] for j in victims))/margin)\n            if self.count[i]<required:return 'fresh',[]\n        self.active.difference_update")
    s=change(s,'def trace(scenario):', '''def costs():
    t=a.calibration();out=[]
    for n in r.N:
        f=(n-8192)/24576;lo,hi,setup=[x+(y-x)*f for x,y in zip(t[8192],t[32768])]
        out.append((n*(.9*lo-hi),n*setup))
    return out

def trace(scenario):''')
    s=change(s,"    pairs=[(5,6),(3,4),(5,6)] if scenario=='shift' else [(5,6)]*3\n    return [i for pair in pairs for _ in range(36) for i in pair]", "    assert scenario in ('shift','sustained')\n    return [i for pair,h in zip(((5,6),(3,4),(5,6)),(36,36 if scenario=='shift' else 100,36)) for _ in range(h) for i in pair]")
    s=change(s,"Policy(a=='dynamic')",'Policy(a)')
    s=change(s,'ARMS[k%3:]+ARMS[:k%3]','ARMS[k%len(ARMS):]+ARMS[:k%len(ARMS)]')
    s=change(s,'checks=len(events)*3','checks=len(events)*len(ARMS)')
    s=change(s,"b'dynamic-benchmark'","b'guarded-benchmark'")
    a=change(a,'import dynamic as m','import guarded as m')
    a=change(a,"dynamic-benchmark","guarded-benchmark")
    a=change(a,"('shift','stationary')","('shift','sustained')")
    a=change(a,'3*len(trace)','len(m.ARMS)*len(trace)')
    a=change(a,"m.Policy(a=='dynamic')",'m.Policy(a)')
    a=change(a,'len(trace)*3','len(trace)*len(m.ARMS)')
    (P/'guarded.py').write_text(s);(P/'audit.py').write_text(a)
if __name__=='__main__':build()
