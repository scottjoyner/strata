"""Instrument archived Phase 89D gate without changing request authorization semantics."""
import pathlib,sys
p=pathlib.Path(sys.argv[1]);s=p.read_text()
def replace(a,b):
 global s
 if s.count(a)!=1:raise ValueError('unexpected inherited source: '+a)
 s=s.replace(a,b)
replace('#include "core.hpp"','#include "core.hpp"\n#include "profile.hpp"')
replace('DB d; S fresh; long long epoch;','DB d; S fresh; long long epoch; SnapshotCache cache; Profile profile;')
replace('const S&newpin):d(path.c_str()),fresh(newpin){','const S&newpin,bool cached=false):d(path.c_str()),fresh(newpin){cache.enabled=cached;')
replace('recover(d,p);Handle h','if(cache.enabled){Profile cold;cache.acquire(d,p,cold);}else recover(d,p);Handle h')
replace('runtime){try{Tx t(d);current_epoch();','runtime){try{profile={};auto start=Clock::now();Tx t(d);current_epoch();')
replace('auto s=recover(d,p);auto payload=results(s,root,runtime,true);','profile.ns[0]=Profile::elapsed(start);auto s=cache.acquire(d,p,profile);auto payload=profiled_results(*s,root,runtime,profile,cache.streaming);auto finish=Clock::now();')
replace('t.commit();return {"CAPTURED_RESEARCH"','t.commit();profile.ns[6]=Profile::elapsed(finish);return {"CAPTURED_RESEARCH"')
p.with_name('profiled_gate.cpp').write_text(s)
