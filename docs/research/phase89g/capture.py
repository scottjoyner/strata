#!/usr/bin/env python3
"""Fail-closed content-addressed source capture for non-snapshot filesystems.
This detects common concurrent changes. It is not an atomic filesystem snapshot.
"""
import os, stat, hashlib, tempfile, json, pathlib
class CaptureError(Exception): pass
def token(s):
    # SMB mtime/ctime values on this mount were observed to change between
    # reads without content changes. Bind stable identity and verify bytes.
    return (s.st_dev,s.st_ino,s.st_size)
def hash_fd(fd, limit):
    h=hashlib.sha256(); total=0
    while True:
        b=os.read(fd,65536)
        if not b: break
        total+=len(b)
        if total>limit: raise CaptureError("size-limit-during-revalidation")
        h.update(b)
    return h.hexdigest(),total
def digest(b): return hashlib.sha256(b).hexdigest()
def capture_one(path, store, limit=1<<20, hook=None):
    path=pathlib.Path(path); store=pathlib.Path(store)
    if path.is_symlink(): raise CaptureError("symlink")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW); tmp=None
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode): raise CaptureError("not-regular")
        if before.st_size>limit: raise CaptureError("size-limit")
        h=hashlib.sha256(); total=0
        tfd,tmp=tempfile.mkstemp(prefix=".capture-",dir=store)
        with os.fdopen(tfd,"wb",closefd=True) as out:
            while True:
                b=os.read(fd,65536)
                if not b: break
                total+=len(b)
                if total>limit: raise CaptureError("size-limit-during-read")
                h.update(b); out.write(b)
                if hook: hook(path,fd,total)
            out.flush(); os.fsync(out.fileno())
        after=os.fstat(fd)
        try: current=os.stat(path,follow_symlinks=False)
        except FileNotFoundError: raise CaptureError("path-disappeared")
        final=os.fstat(fd); sha=h.hexdigest()
        if token(before)!=token(after) or token(after)!=token(final) or token(final)!=token(current):
            raise CaptureError("source-changed-during-capture")
        # SMB timestamps are unreliable here; re-open and hash every current byte.
        checkfd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            cstat=os.fstat(checkfd); check_sha,check_size=hash_fd(checkfd,limit)
            cfinal=os.fstat(checkfd); pathstat=os.stat(path,follow_symlinks=False)
        finally: os.close(checkfd)
        if token(cstat)!=token(cfinal) or token(cfinal)!=token(pathstat) or check_sha!=sha or check_size!=total:
            raise CaptureError("source-content-or-identity-drift")
        dest=store/sha
        os.chmod(tmp,0o400)
        try: os.link(tmp,dest)
        except FileExistsError:
            if digest(dest.read_bytes())!=sha: raise CaptureError("content-address-collision")
        os.unlink(tmp); tmp=None
        if digest(dest.read_bytes())!=sha: raise CaptureError("snapshot-readback-mismatch")
        return {"path":str(path),"sha256":sha,"bytes":total,"source_token":token(final),"snapshot":str(dest)}
    finally:
        os.close(fd)
        if tmp and os.path.exists(tmp): os.unlink(tmp)
def capture_group(paths, root, after_each=None):
    root=pathlib.Path(root); store=root/"objects"; store.mkdir(parents=True,exist_ok=True)
    records=[]
    for i,source in enumerate(paths):
        records.append(capture_one(source,store))
        if after_each: after_each(i,source,records[-1])
    # This is a consistency fence, not a multi-file atomic snapshot.
    for r in records:
        fd=os.open(r["path"],os.O_RDONLY|os.O_NOFOLLOW)
        try:
            s=os.fstat(fd); actual,n=hash_fd(fd,limit=1<<20); e=os.fstat(fd)
            pathstat=os.stat(r["path"],follow_symlinks=False)
        finally: os.close(fd)
        if token(s)!=tuple(r["source_token"]) or token(s)!=token(e) or token(e)!=token(pathstat) or actual!=r["sha256"] or n!=r["bytes"]:
            raise CaptureError("group-source-drift")
    manifest={"schema":"phase89g-capture-v1","records":records,"atomic_snapshot":False}
    raw=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()
    fd,tmp=tempfile.mkstemp(prefix=".manifest-",dir=root)
    try:
        with os.fdopen(fd,"wb",closefd=True) as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,root/"manifest.json")
        dfd=os.open(root,os.O_RDONLY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return manifest
def read_snapshot(root,record):
    # Never trust the filename alone: verify exact bytes on every consumption.
    path=pathlib.Path(root)/"objects"/record["sha256"]; b=path.read_bytes()
    if len(b)!=record["bytes"] or digest(b)!=record["sha256"]:
        raise CaptureError("snapshot-integrity-failure")
    return b
def verify_manifest(root):
    root=pathlib.Path(root); m=json.loads((root/"manifest.json").read_text())
    assert m["atomic_snapshot"] is False
    for r in m["records"]: read_snapshot(root,r)
    return m
if __name__=="__main__":
    import argparse
    a=argparse.ArgumentParser(); a.add_argument("root"); a.add_argument("sources",nargs="+")
    z=a.parse_args(); print(json.dumps(capture_group(z.sources,z.root),indent=2))
