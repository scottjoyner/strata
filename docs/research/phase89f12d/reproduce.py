"""Reconstruct and run the semantic witness experiment in fresh scratch."""
import hashlib, io, os, pathlib, shutil, subprocess, sys, tempfile, zipfile
P=pathlib.Path(__file__).resolve().parent

def verify(z):
    for line in z.read('SHA256SUMS').decode().splitlines():
        h,n=line.split('  ',1)
        if hashlib.sha256(z.read(n)).hexdigest()!=h:raise ValueError(n)

with tempfile.TemporaryDirectory(prefix='89f12d-reproduce-') as tmp:
    p=pathlib.Path(tmp); deps=p/'deps';deps.mkdir()
    for n in ('semantic.py','qualify.py','parent89f12c.zip'):shutil.copyfile(P/n,p/n)
    if hashlib.sha256((p/'parent89f12c.zip').read_bytes()).hexdigest()!='a81ad9cd153dc5ffe66c50a85a629fbf22efa5d937bc891c8922a93744cb0a40':raise ValueError('parent pin')
    with zipfile.ZipFile(p/'parent89f12c.zip') as c:
        verify(c);(deps/'recovery.py').write_bytes(c.read('recovery.py'))
        with zipfile.ZipFile(io.BytesIO(c.read('parent89f12b.zip'))) as b:
            verify(b)
            with zipfile.ZipFile(io.BytesIO(b.read('parent89f12.zip'))) as a:
                verify(a);(deps/'anchor.py').write_bytes(a.read('anchor.py'))
                with zipfile.ZipFile(io.BytesIO(a.read('parent89f10.zip'))) as t:
                    verify(t);t.extractall(deps)
    subprocess.run([sys.executable,str(p/'qualify.py'),str(p/'parent89f12c.zip')],cwd=p,env={**os.environ,'PYTHONPATH':str(deps)},check=True,timeout=60)
