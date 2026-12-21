"""Reconstruct the pinned dependencies and execute in a fresh scratch directory."""
import hashlib,io,json,os,pathlib,shutil,subprocess,sys,tempfile,zipfile
P=pathlib.Path(__file__).resolve().parent
PIN='f24438b4233b0296eb7bc43eff722e5054ac708dc8f6c681e337c54a0994e0d5'
def verify(z):
    for line in z.read('SHA256SUMS').decode().splitlines():
        h,n=line.split('  ',1);assert hashlib.sha256(z.read(n)).hexdigest()==h,n
raw=(P/'parent89f13.zip').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
with tempfile.TemporaryDirectory(prefix='89f13b-reproduce-') as td:
    p=pathlib.Path(td);deps=p/'deps';deps.mkdir()
    for n in ('protected.py','qualify.py','parent89f13.zip'):shutil.copyfile(P/n,p/n)
    for name in ('parent89f12d.zip','parent89f12c.zip','parent89f12b.zip','parent89f12.zip','parent89f10.zip'):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            verify(z)
            for n in ('quarantine.py','recovery.py','anchor.py'):
                if n in z.namelist():(deps/n).write_bytes(z.read(n))
            raw=z.read(name)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:verify(z);z.extractall(deps)
    subprocess.run([sys.executable,str(deps/'verify_public.py'),str(deps/'parent89f3.zip')],cwd=deps,check=True)
    subprocess.run([sys.executable,str(p/'qualify.py'),str(p/'parent89f13.zip')],cwd=p,env={**os.environ,'PYTHONPATH':str(deps)},check=True,timeout=60)
    a=json.loads((P/'results.json').read_text());b=json.loads((p/'results.json').read_text())
    a.pop('elapsed_seconds');b.pop('elapsed_seconds');assert a==b,'non-timing replication mismatch'
    print('Clean replication: all non-timing result fields identical')
