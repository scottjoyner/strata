#pragma once
#include <array>
struct Profile {
 std::array<long long,7> ns{};
 static long long elapsed(Clock::time_point start){return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-start).count();}
};
// Exact stored bytes are checked on every request, not file metadata or a mutable pin alone.
struct SnapshotCache {
 bool enabled=false,streaming=false;
 S bundle,trust;
 std::shared_ptr<const Snap> snapshot;
 std::pair<S,S> read_row(DB&d,const S&pin){St s(d,"SELECT bundle,trust FROM libraries WHERE pin=?");s.bind(1,pin);req(s.row(),"missing library");return {s.text(0),s.text(1)};}
 std::shared_ptr<const Snap> acquire(DB&d,const S&pin,Profile&prof){
  auto t=Clock::now();auto [b,u]=read_row(d,pin);prof.ns[1]=Profile::elapsed(t);t=Clock::now();
  if(enabled&&snapshot){req(snapshot->pin==pin&&b==bundle&&u==trust,"stored snapshot drift");prof.ns[2]=Profile::elapsed(t);return snapshot;}
  auto x=std::make_shared<const Snap>(authenticate(b,u));req(x->pin==pin,"library identity");
  if(enabled){bundle=std::move(b);trust=std::move(u);snapshot=x;}prof.ns[2]=Profile::elapsed(t);return x;
 }
};
// Stream the exact same capped bytes, avoiding the inherited 64 MiB allocation.
S stream_sha(const fs::path&path,size_t cap){
 std::ifstream f(path,std::ios::binary);req(bool(f),"stream open");
 std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);req(ctx&&EVP_DigestInit_ex(ctx.get(),EVP_sha256(),nullptr)==1,"hash init");
 std::array<char,65536> buffer;size_t total=0;while(f){f.read(buffer.data(),buffer.size());auto n=f.gcount();req(n>=0&&size_t(n)<=cap-total,"stream cap");total+=size_t(n);req(EVP_DigestUpdate(ctx.get(),buffer.data(),size_t(n))==1,"hash update");}
 req(f.eof()&&!f.bad(),"stream read");unsigned char digest[EVP_MAX_MD_SIZE];unsigned len=0;req(EVP_DigestFinal_ex(ctx.get(),digest,&len)==1&&len==32,"hash final");return hex(digest,len);
}
void streaming_context(const fs::path&root,const fs::path&py,const S&expected){auto c=decode(expected);for(auto pair:{std::pair{"engine.py","engine_sha256"},std::pair{"worker.py","worker_sha256"},std::pair{"verifier.py","verifier_sha256"}})req(sha(read(root/pair.first))==field(c.get(),pair.second),"implementation drift");req(stream_sha(py,64*1024*1024)==field(c.get(),"executable_sha256"),"runtime binary drift");}
S profiled_results(const Snap&s,const fs::path&root,const fs::path&py,Profile&prof,bool streaming){
 auto t=Clock::now();bool ctx=true;try{if(streaming)streaming_context(root,py,s.lib.context);else live_context(root,py,s.lib.context);}catch(...){ctx=false;}prof.ns[3]=Profile::elapsed(t);
 t=Clock::now();std::map<S,S> observed;for(auto&f:files){try{observed[f]=sha(read(root/"inputs"/f,65536));}catch(...){}}prof.ns[4]=Profile::elapsed(t);
 t=Clock::now();S out="{";unsigned count=0;for(auto&[id,r]:s.lib.rows){req(sha(r.output)==r.output_pin,"output drift");bool ok=ctx&&observed.count(r.file)&&observed.at(r.file)==r.source;if(out.size()>1)out+=',';out+=quote(id)+":"+(ok?r.output:S("null"));count+=ok;}
 auto payload="{\"eligible\":"+std::to_string(count)+",\"records\":"+out+"},\"snapshot\":"+quote(s.pin)+",\"mode\":\"captured-current\",\"production_authorized\":false}";prof.ns[5]=Profile::elapsed(t);return payload;
}
