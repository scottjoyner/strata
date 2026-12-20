#define main inherited_main
#include "parent/admission.cpp"
#undef main
#ifdef STREAM_VERIFY
#include "streaming.hpp"
#endif
#include <sqlite3.h>
#include <unistd.h>
using Clock=std::chrono::steady_clock;
struct DB{sqlite3* p=nullptr;DB(const char* path){req(sqlite3_open_v2(path,&p,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,nullptr)==SQLITE_OK,"database open");sqlite3_busy_timeout(p,2000);exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS libraries(pin TEXT PRIMARY KEY, bundle BLOB NOT NULL, trust BLOB NOT NULL); CREATE TABLE IF NOT EXISTS active(singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER NOT NULL CHECK(generation>=0), pin TEXT NOT NULL REFERENCES libraries(pin));");}~DB(){sqlite3_close(p);}void exec(const char*s){req(sqlite3_exec(p,s,nullptr,nullptr,nullptr)==SQLITE_OK,"sqlite exec");}};
struct St{sqlite3_stmt*p=nullptr;St(DB&d,const char*s){req(sqlite3_prepare_v2(d.p,s,-1,&p,nullptr)==SQLITE_OK,"prepare");}~St(){sqlite3_finalize(p);}void bind(int i,const S&s){req(sqlite3_bind_text(p,i,s.data(),s.size(),SQLITE_TRANSIENT)==SQLITE_OK,"bind");}void integer(int i,long long n){req(sqlite3_bind_int64(p,i,n)==SQLITE_OK,"bind int");}S text(int i){auto n=sqlite3_column_bytes(p,i);req(n>=0&&n<=131072,"db field cap");auto b=sqlite3_column_text(p,i);req(b,"db null");return S((const char*)b,n);}bool row(){int rc=sqlite3_step(p);req(rc==SQLITE_ROW||rc==SQLITE_DONE,"sqlite step");return rc==SQLITE_ROW;}};
struct Snap{S pin;Library lib;};
Snap authenticate(const S&b,const S&t){auto l=admit(b,t);auto e=decode(b);S pin=sha(domain("phase79-library-v1")+sha(t)+field(get(e.get(),"manifest"),"root")+sha(l.context));return {pin,std::move(l)};}
Snap recover(DB&d,const S&pin){unhex(pin);St s(d,"SELECT bundle,trust FROM libraries WHERE pin=?");s.bind(1,pin);req(s.row(),"missing library");auto b=s.text(0),t=s.text(1);auto x=authenticate(b,t);req(x.pin==pin,"library identity");return x;}
std::pair<long long,S> active(DB&d){St s(d,"SELECT generation,pin FROM active WHERE singleton=1");req(s.row(),"no active library");return {sqlite3_column_int64(s.p,0),s.text(1)};}
void store(DB&d,const S&b,const S&t,const S&pin){St s(d,"INSERT OR IGNORE INTO libraries VALUES(?,?,?)");s.bind(1,pin);s.bind(2,b);s.bind(3,t);req(!s.row(),"insert");recover(d,pin);}
void activate(DB&d,const S&pin,long long expected,bool crash=false){d.exec("BEGIN IMMEDIATE");try{recover(d,pin);St s(d,"UPDATE active SET pin=?,generation=generation+1 WHERE singleton=1 AND generation=? AND pin<>? AND generation<9223372036854775807");s.bind(1,pin);s.integer(2,expected);s.bind(3,pin);req(!s.row()&&sqlite3_changes(d.p)==1,"stale or unchanged activation");if(crash)_exit(91);d.exec("COMMIT");}catch(...){d.exec("ROLLBACK");throw;}}
S results(const Snap&s,const fs::path&root,const fs::path&py,bool current){std::map<S,S> observed;bool ctx=true;if(current){try{
#ifdef STREAM_VERIFY
streaming_live_context(root,py,s.lib.context);
#else
live_context(root,py,s.lib.context);
#endif
}catch(...){ctx=false;}for(auto&f:files){try{
#ifdef STREAM_VERIFY
observed[f]=bounded_sha256(root/"inputs"/f,65536);
#else
observed[f]=sha(read(root/"inputs"/f,65536));
#endif
}catch(...){}}}S out="{";unsigned count=0;for(auto&[id,r]:s.lib.rows){req(sha(r.output)==r.output_pin,"output drift");bool ok=!current||(ctx&&observed.count(r.file)&&observed.at(r.file)==r.source);if(out.size()>1)out+=',';out+=quote(id)+":"+(ok?r.output:S("null"));count+=ok;}return "{\"eligible\":"+std::to_string(count)+",\"records\":"+out+"},\"snapshot\":"+quote(s.pin)+",\"mode\":"+quote(current?"captured-current":"historical")+",\"production_authorized\":false}";}
