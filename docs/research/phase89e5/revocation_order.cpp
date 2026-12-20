#include "gate.cpp"
#include <atomic>
#include <thread>
#include <chrono>
int main(int argc,char**argv){try{
 req(argc==4,"SCRATCH PIN PY");fs::path root=argv[1];req(fs::create_directory(root),"fresh scratch");S pin=argv[2],py=argv[3];unsigned n=0;
 for(int i=0;i<12;++i){
  bool commit=i%2==0;auto path=(root/("order-"+std::to_string(i)+".sqlite")).string();
  Gate gate(path,pin,true);gate.enroll("parent/v4",pin);auto h=gate.open();DB writer(path.c_str());
  writer.exec("BEGIN IMMEDIATE");{St s(writer,"INSERT INTO denied VALUES(?)");s.bind(1,pin);req(!s.row(),"deny");}writer.exec("UPDATE policy SET revision=revision+1 WHERE id=1");
  std::atomic<bool> entered=false,finished=false;Answer answer;
  std::thread q([&]{entered.store(true);answer=gate.query(h,"contended","case0",py);finished.store(true);});
  while(!entered.load())std::this_thread::yield();std::this_thread::sleep_for(std::chrono::milliseconds(30));bool pending=!finished.load();
  try{writer.exec(commit?"COMMIT":"ROLLBACK");}catch(...){q.join();throw;}q.join();
  req(pending,"query completed during writer lock");
  req(answer.status==(commit?"HOLD":"CAPTURED_RESEARCH"),"ordered outcome");
  req(scalar(writer,"SELECT count(*) FROM requests")== (commit?0:1),"journal count");
  if(!commit)gate.revoke(h.revision);
  req(gate.revoked(pin),"durable deny");req(scalar(writer,"SELECT revision FROM policy")==4,"revision");
  req(gate.query(h,"after","case0",py).status=="HOLD","post-revoke hold");
  req(scalar(writer,"SELECT count(*) FROM requests")== (commit?0:1),"post-revoke journal count");
  {St s(writer,"PRAGMA integrity_check");req(s.row()&&s.text(0)=="ok","integrity");}
  ++n;std::cout<<"PASS "<<i<<" "<<(commit?"commit-before-query":"rollback-before-query")<<" "<<answer.status<<" journal="<<(commit?0:1)<<" final_revision=4\n";
 }
 std::cout<<n<<"/12 contended transaction controls PASS\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
