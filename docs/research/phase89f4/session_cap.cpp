#include "gate.cpp"
int main(int argc,char**argv){try{
 req(argc==4,"DB PIN PY");Gate g(argv[1],argv[2],true);g.enroll("parent/v4",argv[2]);auto h=g.open();
 for(int i=0;i<128;++i){auto a=g.query(h,"cap-"+std::to_string(i),"case0",argv[3]);req(a.status=="CAPTURED_RESEARCH","within cap");}
 auto rejected=g.query(h,"overflow","case0",argv[3]);req(rejected.status=="HOLD"&&rejected.reason=="request cap","cap denial");
 g.revoke(h.revision);req(g.query(h,"after-revoke","case0",argv[3]).status=="HOLD","post revoke");
 DB d(argv[1]);req(scalar(d,"SELECT count(*) FROM requests")==128,"journal cap");req(scalar(d,"SELECT revision FROM policy")==4,"revision");req(scalar(d,"SELECT count(*) FROM denied")==4,"denials");St s(d,"PRAGMA integrity_check");req(s.row()&&s.text(0)=="ok","integrity");
 std::cout<<"128/128 valid requests; 129th denied; post-revoke denied; 128 journal rows; durable revocation and integrity PASS\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
