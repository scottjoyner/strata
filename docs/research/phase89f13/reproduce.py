"""Verify frozen parent chain, reconstruct dependencies, run in disposable scratch."""
import hashlib,io,pathlib,subprocess,sys,tempfile,zipfile,os,shutil
P=pathlib.Path(__file__).resolve().parent
PIN='822a16ea5ae29d65e7d4078bfc006452f16d35e61d0e77888150bddcfa735d7e'
def verify(z):
 for line in z.read('SHA256SUMS').decode().splitlines():
  h,n=line.split('  ',1)
  if hashlib.sha256(z.read(n)).hexdigest()!=h:raise ValueError(n)
raw=(P/'parent89f12d.zip').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
with tempfile.TemporaryDirectory() as td:
 p=pathlib.Path(td);deps=p/'deps';deps.mkdir()
 for n in ('qualify.py','quarantine.py'):shutil.copyfile(P/n,p/n)
 for name in ('parent89f12c.zip','parent89f12b.zip','parent89f12.zip','parent89f10.zip'):
  with zipfile.ZipFile(io.BytesIO(raw)) as z:verify(z);raw=z.read(name)
 with zipfile.ZipFile(io.BytesIO(raw)) as z:verify(z);z.extractall(deps)
 subprocess.run([sys.executable,str(deps/'verify_public.py'),str(deps/'parent89f3.zip')],cwd=deps,check=True)
 subprocess.run([sys.executable,str(p/'qualify.py'),str(deps)],cwd=p,env={**os.environ,'PYTHONPATH':str(deps)},check=True,timeout=30)
