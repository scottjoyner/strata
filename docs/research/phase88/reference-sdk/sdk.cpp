#include "sdk.hpp"
#include "core.hpp"
#include <mutex>
namespace mn {
struct Session::Impl { std::shared_ptr<const Snap> snapshot; std::int64_t generation; };
struct SDK::Impl { DB db; std::mutex lock; std::map<S,std::weak_ptr<const Snap>> cache; explicit Impl(const S&path):db(path.c_str()){} };
SDK::SDK(const S&path):p(std::make_unique<Impl>(path)){} SDK::~SDK()=default;
S SDK::import_library(const S&bundle,const S&trust){auto b=read(bundle),t=read(trust);auto x=authenticate(b,t);std::lock_guard g(p->lock);p->db.exec("BEGIN IMMEDIATE");try{store(p->db,b,t,x.pin);St s(p->db,"INSERT OR IGNORE INTO active VALUES(1,0,?)");s.bind(1,x.pin);req(!s.row(),"initialize");p->db.exec("COMMIT");}catch(...){p->db.exec("ROLLBACK");throw;}return x.pin;}
Session SDK::open_active(){std::lock_guard g(p->lock);auto [generation,pin]=active(p->db);req(generation>=0,"generation");auto ptr=p->cache[pin].lock();if(!ptr){ptr=std::make_shared<const Snap>(recover(p->db,pin));p->cache[pin]=ptr;}return Session(std::make_shared<const Session::Impl>(Session::Impl{ptr,generation}));}
void SDK::activate(const S&pin,std::int64_t generation){std::lock_guard g(p->lock);::activate(p->db,pin,generation);}
Session::Session(std::shared_ptr<const Impl> x):p(std::move(x)){}
S Session::snapshot()const{return p->snapshot->pin;}std::int64_t Session::generation()const{return p->generation;}
static S digest_receipt(const Receipt&r){return sha(domain("phase80-sdk-receipt-v1")+quote(r.snapshot)+":"+std::to_string(r.generation)+":"+quote(r.mode)+":"+sha(r.payload));}
Receipt Session::query(Mode m,const S&root,const S&runtime)const{req(m==Mode::Historical||m==Mode::CapturedCurrent,"mode");bool current=m==Mode::CapturedCurrent;req(!current||(!root.empty()&&!runtime.empty()),"current context required");req(current||(root.empty()&&runtime.empty()),"historical does not accept current context");Receipt r{snapshot(),current?"captured-current":"historical",results(*p->snapshot,root,runtime,current),"",generation()};r.digest=digest_receipt(r);return r;}
bool Session::verify(const Receipt&r,Mode m,const S&root,const S&runtime)const{try{auto x=query(m,root,runtime);return r.snapshot==x.snapshot&&r.generation==x.generation&&r.mode==x.mode&&r.payload==x.payload&&r.digest==x.digest;}catch(...){return false;}}
}
