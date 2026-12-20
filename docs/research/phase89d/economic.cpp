#include "gate.cpp"
int main(int argc,char**argv){try{
 req(argc==4,"usage: economic DB PIN PY");Gate g(argv[1],argv[2]);g.enroll("parent/v4",argv[2]);auto h=g.open();req(h.revision==3&&g.revoked(OLD1)&&g.revoked(OLD2)&&g.revoked(OLD3),"prior revocations");std::cout<<"READY"<<std::endl;
 S cmd;int n=0;while(std::cin>>cmd){if(cmd=="STOP"){g.revoke(h.revision);req(g.query(h,"after-revoke","case0",argv[3]).status=="HOLD","revocation");std::cout<<"REVOKED"<<std::endl;return 0;}req(cmd=="0"||cmd=="1"||cmd=="7"||cmd=="15","mask");auto id="request-"+std::to_string(n++);auto a=g.query(h,id,"case"+cmd,argv[3]);req(a.status=="CAPTURED_RESEARCH","gate hold");std::cout<<id<<'\t'<<h.epoch<<'\t'<<h.revision<<'\t'<<h.generation<<'\t'<<a.digest<<'\t'<<a.payload<<std::endl;}throw std::runtime_error("missing stop");
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
