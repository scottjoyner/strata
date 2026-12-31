"""Reproduce a bounded native Strata shadow review from externally pinned Magnitude output."""
import hashlib,json,pathlib,subprocess,sys
def sha(b): return hashlib.sha256(b).hexdigest()
src=pathlib.Path(sys.argv[1]); expected=sys.argv[2]; exe=pathlib.Path(sys.argv[3]).resolve(); out=pathlib.Path(sys.argv[4]);out.mkdir()
raw=src.read_bytes();assert len(raw)<=262144 and sha(raw)==expected
r=json.loads(raw);assert r['status']=='PASS' and r['admission']=='HOLD' and r['production_execution_authorized'] is False and len(r['profiles'])==6
results=[];refusals=0
for p in r['profiles']:
    assert len(p['cases'])==64
    ctx=[expected,p['profile'],p['catalog'],p['source'],p['host'],p['scene'],p['storage']]
    head=['turing-spatial-advice-v1',*ctx,p['triangles'],p['asset_bytes'],*p['median_us'],*p['observed_range_us']]
    lines=[' '.join(map(str,head))]
    counts=[0,0,0]
    for i,c in enumerate(p['cases'],1):
        assert c['requests']==i
        m,z=c['median_saving_us'],c['observed_range_saving_us']
        assert c['median_prefers_reuse']==(m>0) and c['range_prefers_reuse']==(z>0)
        counts[0 if m<=0 else 1 if z<=0 else 2]+=1
        lines.append(' '.join(map(str,[i,m,z,c['median_provenance'],c['range_provenance']])))
    packet=('\n'.join(lines)+'\n').encode();name=p['scene']+'-'+p['storage'];path=out/(name+'.txt');path.write_bytes(packet)
    pin=sha(packet);(out/(name+'.sha256')).write_text(pin+'\n')
    def run(data_path,check_pin,context):
        return subprocess.run([str(exe),str(data_path),check_pin,*context],capture_output=True,text=True,timeout=5)
    a=run(path,pin,ctx);assert a.returncode==0,a.stderr
    result=json.loads(a.stdout);assert [result[k] for k in ['regenerate','uncertain','reuse_review']]==counts and result['execution_authorized'] is False
    results.append(dict(scene=p['scene'],storage=p['storage'],**result))
    # Wrong external pin; independently re-pinned but mismatched context; re-pinned corrupted arithmetic.
    bad=out/(name+'.bad');bad.write_bytes(packet.replace(lines[1].encode(), ('1 0 0 '+p['cases'][0]['median_provenance']+' '+p['cases'][0]['range_provenance']).encode(),1))
    for label,pp,h,cc in [('wrong-pin',path,'f'*64,ctx),('wrong-context',path,pin,[*ctx[:4],'wrong-host',*ctx[5:]]),('arithmetic',bad,sha(bad.read_bytes()),ctx)]:
        b=run(pp,h,cc);assert b.returncode!=0,label
        (out/(name+'.'+label+'.err')).write_text(b.stderr);refusals+=1
summary=dict(status='PASS',source_sha256=expected,rows=sum(x['rows'] for x in results),mode_checks=sum(x['mode_checks'] for x in results),negative_controls=sum(x['negative_controls'] for x in results)+refusals,process_refusals=refusals,profiles=results,production_execution_authorized=False,admission='HOLD')
(out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary))
