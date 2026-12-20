// Phase 89A: archive-only typed adapter. No execution authority or live trust enrollment.
#include "sdk.hpp"
#include <json-c/json.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
namespace fs=std::filesystem;
using J=std::unique_ptr<json_object,decltype(&json_object_put)>;
const std::string V1="d39dd14f17199bad074e1729481e6537a5f80b8612421d3fe810704a46ac8688";
const std::string V2="8af0875dfca9100dcfe73d26fbc73ebee037d2b28a8caad3950096199409ce69";
static bool hex64(const std::string& s){return s.size()==64&&s.find_first_not_of("0123456789abcdef")==std::string::npos;}
static J parse(const std::string& s){J j(json_tokener_parse(s.c_str()),json_object_put);if(!j||!json_object_is_type(j.get(),json_type_object))throw std::runtime_error("bad object");return j;}
static json_object* get(json_object* j,const char* k){json_object* v=nullptr;if(!json_object_object_get_ex(j,k,&v))throw std::runtime_error("missing field");return v;}
enum class Intent { ArchiveRead, ExecuteCurrent };
struct Request {std::string id,operation,pin;std::int64_t generation,policy_revision;Intent intent;};
struct Answer {std::string status,reason,value,receipt_digest;};
class ArchiveAdapter {
  mn::Session session;
public:
  explicit ArchiveAdapter(mn::Session s):session(std::move(s)){}
  Answer query(const Request& r) const {
    auto hold=[](const char* why){return Answer{"HOLD",why,"",""};};
    if(r.id.empty()||r.id.size()>64||r.id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_ ")!=std::string::npos||!hex64(r.operation)||!hex64(r.pin)||r.generation<0)return hold("invalid-request");
    if(r.policy_revision!=2)return hold("unknown-archive-policy");
    if(r.pin!=session.snapshot()||r.generation!=session.generation())return hold("session-mismatch");
    if(r.pin!=V1&&r.pin!=V2)return hold("unknown-archive-pin");
    if(r.intent==Intent::ExecuteCurrent)return hold("revoked-archive-only");
    if(r.intent!=Intent::ArchiveRead)return hold("invalid-intent");
    try {
      auto receipt=session.query(mn::Mode::Historical);
      if(!session.verify(receipt,mn::Mode::Historical))return hold("receipt-failed");
      auto j=parse(receipt.payload); auto records=get(j.get(),"records");
      json_object* result=nullptr;
      if(!json_object_object_get_ex(records,r.operation.c_str(),&result)||!result)return hold("unknown-operation");
      return {"ARCHIVE_ONLY","revoked-historical-evidence",json_object_to_json_string_ext(result,JSON_C_TO_STRING_PLAIN),receipt.digest};
    } catch(const std::exception&) {return hold("verification-failed");}
  }
};
int main(int argc,char**argv){try{
  if(argc!=2)throw std::runtime_error("runtime path required");
  mn::SDK sdk("adapter.sqlite");
  auto a=sdk.import_library("parent/v1/bundle-12-shared.json","parent/v1/trust.json");
  auto b=sdk.import_library("parent/v2/bundle-12-shared.json","parent/v2/trust.json");
  if(a!=V1||b!=V2)throw std::runtime_error("unexpected fixture pins");
  unsigned n=0;auto check=[&](bool ok,const char* why){if(!ok)throw std::runtime_error(why);++n;};
  std::ofstream rows("adapter.tsv"),masks("masks.tsv");
  std::vector<std::string> files={"graph.py","run.py","test_graph.py","trace_adapter.py"};
  for(int v=1;v<=2;++v){
    if(v==2)sdk.activate(b,0);
    auto session=sdk.open_active();ArchiveAdapter adapter(session);
    auto envelope=parse(session.query(mn::Mode::Historical).payload);
    auto records=get(envelope.get(),"records");
    std::string first;
    json_object_object_foreach(records,id,value){
      if(first.empty())first=id;
      Request r{"case",id,session.snapshot(),session.generation(),2,Intent::ArchiveRead};
      auto x=adapter.query(r);check(x.status=="ARCHIVE_ONLY"&&hex64(x.receipt_digest),"archive read");
      rows<<v<<'\t'<<id<<'\t'<<x.status<<'\t'<<x.receipt_digest<<'\t'<<x.value<<'\n';
      r.intent=Intent::ExecuteCurrent;x=adapter.query(r);check(x.status=="HOLD"&&x.reason=="revoked-archive-only"&&x.value.empty()&&x.receipt_digest.empty(),"revoked execution denied");
    }
    Request valid{"case",first,session.snapshot(),session.generation(),2,Intent::ArchiveRead};
    auto deny=[&](Request r){auto x=adapter.query(r);check(x.status=="HOLD"&&x.value.empty()&&x.receipt_digest.empty(),"negative request");};
    auto r=valid;r.id="";deny(r);r=valid;r.id=std::string(65,'a');deny(r);r=valid;r.operation="bad";deny(r);r=valid;r.operation=std::string(64,'0');deny(r);r=valid;r.pin=(v==1?V2:V1);deny(r);r=valid;r.generation++;deny(r);r=valid;r.policy_revision=1;deny(r);r=valid;r.intent=static_cast<Intent>(99);deny(r);
    // Direct SDK diagnostic only: no adapter execution permission or live policy reset.
    auto root="parent/v"+std::to_string(v);
    for(unsigned mask=0;mask<18;++mask){
      auto dir="diagnostic-v"+std::to_string(v)+"-"+std::to_string(mask);
      fs::copy(root,dir,fs::copy_options::recursive);
      for(unsigned i=0;i<files.size();++i)if(mask<16&&(mask&(1u<<i))){std::ofstream f(fs::path(dir)/"inputs"/files[i],std::ios::app);f<<"\n# phase89 isolated change\n";}
      if(mask==16){std::ofstream f(fs::path(dir)/"worker.py",std::ios::app);f<<"\n# phase89 isolated context change\n";}
      auto x=session.query(mn::Mode::CapturedCurrent,dir,mask==17?"/bin/false":argv[1]);
      auto j=parse(x.payload);check(!json_object_get_boolean(get(j.get(),"production_authorized")),"diagnostic production flag");
      masks<<v<<'\t'<<mask<<'\t'<<x.payload<<'\n';
    }
  }
  std::cout<<"PASS native checks "<<n<<"\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
