#include "profiled_gate.cpp"
#include <random>
#include <array>
int main(int argc,char**argv){try{
 req(argc==3,"usage: qualify PIN PYTHON");S pin=argv[1],py=argv[2];std::mt19937 rng(8905);unsigned checks=0;auto check=[&](bool ok,const char*why){req(ok,why);++checks;};
 auto hold=[&](Answer a){check(a.status=="HOLD"&&a.payload.empty()&&a.digest.empty(),"expected hold");};
 std::ofstream out("profiles.tsv");out<<"round\tarm\tindex\tmask\ttotal_ns\tpolicy_ns\trow_ns\tauth_ns\tcontext_ns\tsource_ns\toutput_ns\tcommit_ns\tdigest\tpayload\n";
 std::ofstream totals("cohorts.tsv");totals<<"round\tarm\tstartup_ns\tquery_ns\tteardown_ns\n";
 for(int round=0;round<12;round++){
  std::array<int,3> order{0,1,2};std::shuffle(order.begin(),order.end(),rng);
  std::array<int,16> masks{0,1,7,15,0,1,7,15,0,1,7,15,0,1,7,15};std::shuffle(masks.begin(),masks.end(),rng);
  std::array<std::vector<std::pair<S,S>>,3> values;
  for(int arm:order){auto start=Clock::now();Gate g("cohort-"+std::to_string(round)+"-"+std::to_string(arm)+".sqlite",pin,arm!=0);g.cache.streaming=arm==2;g.enroll("parent/v4",pin);auto h=g.open();auto startup=Profile::elapsed(start);long long sum=0;
   check(h.revision==3&&g.revoked(OLD1)&&g.revoked(OLD2)&&g.revoked(OLD3),"old trust");
   for(unsigned i=0;i<masks.size();++i){auto t=Clock::now();auto a=g.query(h,"request-"+std::to_string(i),"case"+std::to_string(masks[i]),py);auto elapsed=Profile::elapsed(t);sum+=elapsed;check(a.status=="CAPTURED_RESEARCH","query");values[arm].emplace_back(a.payload,a.digest);out<<round<<'\t'<<arm<<'\t'<<i<<'\t'<<masks[i]<<'\t'<<elapsed;for(auto n:g.profile.ns)out<<'\t'<<n;out<<'\t'<<a.digest<<'\t'<<a.payload<<'\n';}
   auto t=Clock::now();g.revoke(h.revision);hold(g.query(h,"after-revoke","case0",py));auto teardown=Profile::elapsed(t);totals<<round<<'\t'<<arm<<'\t'<<startup<<'\t'<<sum<<'\t'<<teardown<<'\n';
  }
  check(values[0]==values[1]&&values[0]==values[2],"paired receipt parity");
 }
 // Each test uses a disposable local ledger, never an existing production trust database.
 Gate g("controls.sqlite",pin,true);g.cache.streaming=true;g.enroll("parent/v4",pin);auto h=g.open();auto a=g.query(h,"normal","case0",py);check(a.status=="CAPTURED_RESEARCH","normal");auto eligible=[](const Answer&a){Doc j(json_tokener_parse(a.payload.c_str()),json_object_put);return num(get(j.get(),"eligible"));};check(eligible(a)==12,"full hit");hold(g.query(h,"normal","case0",py));
 check(eligible(g.query(h,"source-drift","case1",py))==9,"source drift");check(eligible(g.query(h,"runtime-drift","case0","/bin/false"))==0,"runtime drift");check(eligible(g.query(h,"context-drift","context-drift-case",py))==0,"context drift");
 auto wrong=h;wrong.revision++;hold(g.query(wrong,"wrong-revision","case0",py));wrong=h;wrong.generation++;hold(g.query(wrong,"wrong-generation","case0",py));wrong=h;wrong.epoch++;hold(g.query(wrong,"wrong-epoch","case0",py));
 {Tx t(g.d);g.d.exec("UPDATE libraries SET bundle='corrupt'");t.commit();}hold(g.query(h,"db-drift","case0",py));
 {Tx t(g.d);St s(g.d,"UPDATE libraries SET bundle=? WHERE pin=?");s.bind(1,read("parent/v4/bundle-12-shared.json"));s.bind(2,pin);check(!s.row(),"restore synthetic fixture");t.commit();}
 check(g.query(h,"db-drift","case0",py).status=="CAPTURED_RESEARCH","failed request rolled back");
 try{g.revoke(h.revision,true);throw std::logic_error("interruption not triggered");}catch(const std::runtime_error&){}check(g.query(h,"rollback","case0",py).status=="CAPTURED_RESEARCH","revocation rollback");
 Gate restart("controls.sqlite",pin,true);hold(g.query(h,"stale-controller","case0",py));hold(restart.query(h,"old-handle","case0",py));restart.cache.streaming=true;auto nh=restart.open();check(restart.query(nh,"new-handle","case0",py).status=="CAPTURED_RESEARCH","restart");restart.revoke(nh.revision);hold(restart.query(nh,"revoked","case0",py));Gate final("controls.sqlite",pin,true);check(final.revoked(pin),"durable revocation");check(final.archive(pin).status=="ARCHIVE_ONLY","archive retained");
 for(size_t size:{size_t(0),size_t(1),size_t(65535),size_t(65536),size_t(65537)}){std::ofstream f("hash-fixture",std::ios::binary);f<<S(size,'x');f.close();check(stream_sha("hash-fixture",size)==sha(read("hash-fixture",size)),"stream hash parity");if(size){bool rejected=false;try{stream_sha("hash-fixture",size-1);}catch(const std::runtime_error&){rejected=true;}check(rejected,"stream cap");}}check(stream_sha(py,64*1024*1024)==sha(read(py,64*1024*1024)),"runtime hash parity");
 std::cout<<"PASS native assertions "<<checks<<"\n";return 0;
}catch(const std::exception&e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
