// Native isolated research gate, using the Phase 80 persistence/admission core.
#include "core.hpp"
#include <optional>
const S OLD1="d39dd14f17199bad074e1729481e6537a5f80b8612421d3fe810704a46ac8688";
const S OLD2="8af0875dfca9100dcfe73d26fbc73ebee037d2b28a8caad3950096199409ce69";
const S OLD3="6c21c9022190437851af7687bcf3ab26816f75255a01e83fcb2ee8808ca3e930";
struct Tx {DB& d; bool committed=false; explicit Tx(DB& x):d(x){d.exec("BEGIN IMMEDIATE");}void commit(){d.exec("COMMIT");committed=true;}~Tx(){if(!committed)sqlite3_exec(d.p,"ROLLBACK",nullptr,nullptr,nullptr);}};
struct Handle{S pin;long long epoch,revision,generation;};
struct Answer{S status,reason,payload,digest;};
long long scalar(DB&d,const char*q){St s(d,q);req(s.row(),"missing scalar");return sqlite3_column_int64(s.p,0);}
struct Gate {
private:
 DB d; S fresh; long long epoch;
 std::optional<Snap> snapshot; std::optional<Handle> binding; long long version=-1;
 bool cache_enabled;
 long long data_version(){return scalar(d,"PRAGMA data_version");}
 void invalidate(){snapshot.reset();binding.reset();version=-1;}
public:
 long long recover_ns=0, results_ns=0, recover_count=0;
 Gate(const Gate&)=delete; Gate& operator=(const Gate&)=delete;
 Gate(const S&path,const S&newpin,bool cached=false):d(path.c_str()),fresh(newpin),cache_enabled(cached){
  req(fresh!=OLD1&&fresh!=OLD2&&fresh!=OLD3,"distinct enrollment");unhex(fresh);
  d.exec("CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY CHECK(id=1),epoch INTEGER NOT NULL,revision INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS denied(pin TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS requests(epoch INTEGER NOT NULL,id TEXT NOT NULL,PRIMARY KEY(epoch,id));");
  Tx t(d);d.exec("INSERT OR IGNORE INTO policy VALUES(1,0,3); UPDATE policy SET epoch=epoch+1 WHERE id=1 AND epoch<9223372036854775807");req(sqlite3_changes(d.p)==1,"epoch overflow");epoch=scalar(d,"SELECT epoch FROM policy");for(auto& p:{OLD1,OLD2,OLD3}){St s(d,"INSERT OR IGNORE INTO denied VALUES(?)");s.bind(1,p);req(!s.row(),"deny archived");}t.commit();
 }
 void current_epoch(){req(epoch==scalar(d,"SELECT epoch FROM policy"),"stale controller");}
 bool revoked(const S&p){St s(d,"SELECT pin FROM denied WHERE pin=?");s.bind(1,p);return s.row();}
 void enroll(const S&root,const S&expected){invalidate();Tx t(d);current_epoch();auto b=read(root+"/bundle-12-shared.json"),u=read(root+"/trust.json");auto s=authenticate(b,u);req(s.pin==expected&&(expected==OLD1||expected==OLD2||expected==fresh),"enrollment mismatch");store(d,b,u,s.pin);if(expected==fresh&&!revoked(fresh)){St q(d,"INSERT OR IGNORE INTO active VALUES(1,0,?)");q.bind(1,fresh);req(!q.row(),"active init");}t.commit();}
 Handle open(){Tx t(d);current_epoch();auto [g,p]=active(d);req(p==fresh&&!revoked(p),"execution denied");invalidate();auto begin=Clock::now();auto s=recover(d,p);recover_ns+=std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-begin).count();++recover_count;Handle h{p,epoch,scalar(d,"SELECT revision FROM policy"),g};auto v=data_version();t.commit();if(cache_enabled){snapshot.emplace(std::move(s));binding=h;version=v;}return h;}
 void revoke(long long revision,bool interrupt=false){invalidate();Tx t(d);current_epoch();req(revision==scalar(d,"SELECT revision FROM policy")&&!revoked(fresh),"stale revocation");St s(d,"INSERT INTO denied VALUES(?)");s.bind(1,fresh);req(!s.row(),"revocation");d.exec("UPDATE policy SET revision=revision+1 WHERE id=1");if(interrupt)throw std::runtime_error("injected interruption");t.commit();}
 Answer query(const Handle&h,const S&id,const S&root,const S&runtime){try{Tx t(d);current_epoch();req(!id.empty()&&id.size()<=64&&id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")==S::npos,"request id");auto [g,p]=active(d);req(h.epoch==epoch&&h.revision==scalar(d,"SELECT revision FROM policy")&&h.pin==fresh&&h.pin==p&&h.generation==g&&!revoked(p),"stale or revoked handle");St count(d,"SELECT count(*) FROM requests WHERE epoch=?");count.integer(1,epoch);req(count.row()&&sqlite3_column_int64(count.p,0)<128,"request cap");St q(d,"INSERT INTO requests VALUES(?,?)");q.integer(1,epoch);q.bind(2,id);req(!q.row(),"duplicate request");std::optional<Snap> eager;
 const Snap* selected=nullptr;
 if(cache_enabled){req(snapshot&&binding&&binding->pin==h.pin&&binding->epoch==h.epoch&&binding->revision==h.revision&&binding->generation==h.generation&&version==data_version(),"snapshot invalidated");selected=&*snapshot;}
 else{auto begin=Clock::now();eager.emplace(recover(d,p));recover_ns+=std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-begin).count();++recover_count;selected=&*eager;}
 auto begin=Clock::now();auto payload=results(*selected,root,runtime,true);results_ns+=std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-begin).count();auto digest=sha(domain("phase89b-gate-v1")+quote(id)+":"+std::to_string(h.epoch)+":"+std::to_string(h.revision)+":"+std::to_string(h.generation)+":"+sha(payload));t.commit();return {"CAPTURED_RESEARCH","non-production",payload,digest};}catch(const std::exception&e){return {"HOLD",e.what(),"",""};}}
 Answer archive(const S&p){try{Tx t(d);current_epoch();req(revoked(p),"not archive-only");auto s=recover(d,p);auto payload=results(s,"","",false);t.commit();return {"ARCHIVE_ONLY","revoked",payload,sha(payload)};}catch(const std::exception&e){return {"HOLD",e.what(),"",""};}}
};
