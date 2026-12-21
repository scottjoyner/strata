"""Generate the tested operation-result witness and qualification harness."""
import hashlib,pathlib,zipfile,sys
P=pathlib.Path(__file__).resolve().parent
PIN='70e3828b4a5ef7d2a017661eb228e5025fa6da7c527a6b95464bc24cbf1b2788'
def patch(s,a,b):
    assert s.count(a)==1,a
    return s.replace(a,b)
def build():
    raw=(P/'parent89f13d.zip').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
    with zipfile.ZipFile(P/'parent89f13d.zip') as z:
        for line in z.read('SHA256SUMS').decode().splitlines():
            h,n=line.split('  ',1);assert hashlib.sha256(z.read(n)).hexdigest()==h,n
        s=z.read('protected.py').decode();r=z.read('race.py').decode();(P/'parent89f13b.zip').write_bytes(z.read('parent89f13b.zip'))
    s=patch(s,"        d.execute('CREATE TABLE acknowledged(revision INTEGER PRIMARY KEY, digest TEXT NOT NULL)')","        d.execute('CREATE TABLE acknowledged(revision INTEGER PRIMARY KEY, digest TEXT NOT NULL)')\n        d.execute('CREATE TABLE operations(id TEXT PRIMARY KEY, revision INTEGER UNIQUE NOT NULL, digest TEXT NOT NULL, result TEXT NOT NULL)')")
    s=patch(s,'def replay(cfg, value, old, intent):', '''def operation_id(intent):
    # Local witness namespace. Exact command identity, not a caller-chosen token.
    return sha(canon(['strata-operation-v1',intent]))


def replay(cfg, value, old, intent):''')
    s=patch(s,"                        if x=={'op':'head'}:pass",'''                        if x=={'op':'head'}:pass
                        elif set(x)=={'op','id'} and x['op']=='lookup':
                            oid=identity(x['id'])
                            row=d.execute('SELECT revision,digest,result FROM operations WHERE id=?',(oid,)).fetchone()
                            if row is None:ack_state=dict(id=oid,status='unknown')
                            else:
                                rr,dd,result=row
                                require(1<=rr<=rev,'operation revision')
                                receipt=d.execute('SELECT digest FROM acknowledged WHERE revision=?',(rr,)).fetchone()
                                require(receipt==(dd,) or (receipt is None and rr==rev and pending is not None and dd==old),'operation receipt invariant')
                                ack_state=dict(id=oid,status='acknowledged' if receipt else 'prepared',revision=rr,digest=dd,result=result)''')
    s=patch(s,"                            d.execute('INSERT INTO pending VALUES(1,?,?)',(old,data))",'''                            oid=operation_id(x['intent'])
                            result='probe' if x['intent'][0]=='decide' else 'accepted'
                            d.execute('INSERT INTO operations VALUES(?,?,?,?)',(oid,rev+1,new,result))
                            d.execute('INSERT INTO pending VALUES(1,?,?)',(old,data))''')
    r=patch(r,"    if mode=='ack-test':",'''    if mode=='lookup':
        intent=m.command(op,((cert if op=='accept' else c[1])['payload'].encode(),bytes.fromhex((cert if op=='accept' else c[1])['signature'])))
        oid=m.operation_id(intent);before=head()
        result=m.rpc(sock,dict(op='lookup',id=oid))
        assert head()==before
        print(json.dumps(result));return
    if mode=='lose-prepare':
        original=m.rpc
        def lost(path,x):
            result=original(path,x)
            if x['op']=='prepare':os._exit(24)
            return result
        m.rpc=lost
    if mode=='ack-test':''')
    r=patch(r,"        out=dict(ack_controls=ack_controls",'''        # Lost prepare response: the client exits before consuming the successful RPC result.
        loss_results=[]
        for first in ('accept','quarantine'):
            second='quarantine' if first=='accept' else 'accept'
            shutil.copyfile(oldl,l);shutil.copyfile(oldw,w)
            server=start_server()
            try:
                unknown=finish(launch('lookup',first));assert unknown['status']=='unknown'
                assert finish(launch('lose-prepare',first),24)=={'exit':24}
                pending=finish(launch('lookup',first));assert pending['status']=='prepared' and pending['revision']==13 and pending['id']==unknown['id']
                with sqlite3.connect(w) as db:
                    assert db.execute('select count(*) from pending').fetchone()==(1,)
                with sqlite3.connect(l) as db:assert digest(db)!=pending['digest']
            finally:stop(server)
            server=start_server()
            try:
                assert finish(launch('lookup',first))==pending
                reply=finish(launch('second',second))
                done=finish(launch('lookup',first));assert done=={**pending,'status':'acknowledged'}
                other=finish(launch('lookup',second))
                assert other['status']==('acknowledged' if first=='accept' else 'unknown')
                assert reply['ok']==(first=='accept')
                rev,h=state();assert h==refs[first]['digest']
                # Retrying the original command may reject; lookup remains authoritative for its history.
                retry=finish(launch('retry',first));assert not retry['ok']
                assert finish(launch('lookup',first))==done and state()==(rev,h)
                with sqlite3.connect(w) as db:
                    assert db.execute('select count(*) from operations').fetchone()==(rev,)
                    assert db.execute('select count(*) from acknowledged').fetchone()==(rev,)
                loss_results.append(dict(first=first,statuses=[unknown['status'],pending['status'],done['status']],second_status=other['status'],revision=rev,exact_sequential_state=True,retry_rejected=True))
            finally:stop(server)
        out=dict(loss_results=loss_results,ack_controls=ack_controls''')
    (P/'protected.py').write_text(s);(P/'race.py').write_text(r)
if __name__=='__main__':build()
