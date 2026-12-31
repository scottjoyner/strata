// Bounded test-only wire consumer. libcrypto is used here, not by the engine header.
// No assets, live serving worker, reservation, or execution is started.
#include "strata/core/spatial_retention_review.hpp"
#include <openssl/sha.h>
#include <fstream>
#include <sstream>
#include <string>
#include <array>
#include <cstdio>
#include <stdexcept>
#include <chrono>
using namespace strata::core::retention;
void need(bool ok, const char* why) { if (!ok) throw std::runtime_error(why); }
std::string hexsha(const std::string& raw) {
    std::array<unsigned char,32> h{};
    SHA256(reinterpret_cast<const unsigned char*>(raw.data()),raw.size(),h.data());
    std::string s; for (auto b:h) { char x[3]; std::snprintf(x,sizeof x,"%02x",unsigned(b)); s+=x; } return s;
}
bool digest(const std::string& s) {return s.size()==64 && s.find_first_not_of("0123456789abcdef")==std::string::npos && s!=std::string(64,'0');}
int main(int argc,char** argv) try {
    need(argc==10 || (argc==11 && std::string_view(argv[10])=="observe-host"),"usage packet sha report_sha profile catalog source host scene storage [observe-host]");
    const bool live=argc==11;
    std::ifstream f(argv[1],std::ios::binary); need(bool(f),"open");
    std::array<char,65537> buf{};f.read(buf.data(),buf.size()); auto n=f.gcount();
    need(n>0 && n<static_cast<long>(buf.size()) && f.eof(),"packet bound");
    std::string raw(buf.data(),n);need(digest(argv[2])&&hexsha(raw)==argv[2],"packet pin");
    std::istringstream in(raw);std::string schema,report,profile,catalog,source,host,scene,storage;
    std::uint64_t triangles=0,bytes=0;std::int64_t mr=0,mu=0,ms=0,rr=0,ru=0,rs=0;
    need(bool(in>>schema>>report>>profile>>catalog>>source>>host>>scene>>storage>>triangles>>bytes>>mr>>mu>>ms>>rr>>ru>>rs),"header");
    need(schema=="turing-spatial-advice-v1"&&digest(report)&&digest(profile)&&digest(catalog)&&digest(source),"identity syntax");
    need(report==argv[3]&&profile==argv[4]&&catalog==argv[5]&&source==argv[6]&&host==argv[7]&&scene==argv[8]&&storage==argv[9],"caller context mismatch");
    need((scene=="small"||scene=="large")&&(storage=="localWarm"||storage=="nasWarm"||storage=="localEvictionAdvised")&&triangles>0&&triangles<=65536&&bytes>0&&bytes<=1500000,"profile bounds");
    auto bounded=[](std::int64_t x){return x>0&&x<=100000000;};
    need(bounded(mr)&&bounded(mu)&&bounded(ms)&&bounded(rr)&&bounded(ru)&&bounded(rs)&&rr<=mr&&ru>=mu&&rs==ms,"cost bounds");
    unsigned regen=0,uncertain=0,reuse=0,negative=0,mode_checks=0,resource_holds=0;
    std::uint64_t observed=0,available=0,swap=0;
    auto now=[](){return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());};
    if(live){
        std::ifstream hostname("/proc/sys/kernel/hostname");std::string observed_host;
        need(bool(hostname>>observed_host)&&observed_host==host,"observed host mismatch");
        std::ifstream mem("/proc/meminfo");std::string line;bool ram_seen=false,swap_seen=false;
        while(std::getline(mem,line)){std::istringstream r(line);std::string key,unit;std::uint64_t value=0;
            if(!(r>>key>>value>>unit)||unit!="kB")continue;
            if(key=="MemAvailable:"){available=value;ram_seen=true;}
            if(key=="SwapFree:"){swap=value;swap_seen=true;}
        }
        need(ram_seen&&swap_seen,"resource observation unavailable");observed=now();
    }
    for(unsigned i=1;i<=64;++i){
        unsigned req=0;std::int64_t median=0,range=0;std::string mp,rp;
        need(bool(in>>req>>median>>range>>mp>>rp)&&req==i&&digest(mp)&&digest(rp),"row");
        need(median==std::int64_t(i)*(mr-mu)-ms && range==std::int64_t(i)*(rr-ru)-rs,"independent economics");
        SpatialAdvice a{profile,catalog,source,host,scene,storage,triangles,bytes,req,median,range};
        // Synthetic context only: pinned historical native planner verified its assets;
        // this flag is NOT a current production custody check.
        SpatialContext c{profile,catalog,source,host,scene,storage,triangles,bytes,req,100,110,2097152,2048,true};
        if(live){
            c.observed_unix=observed;c.now_unix=now();c.available_ram_kib=available;c.swap_free_kib=swap;
            const auto d=review_spatial(Mode::observe,a,c);
            need(!d.execution_authorized&&!d.capacity_reserved&&!d.kv_restore_authorized,"live shadow authority");
            switch(d.state){case SpatialReview::regenerate_preferred:++regen;break;case SpatialReview::uncertain_economics:++uncertain;break;case SpatialReview::reuse_review:++reuse;break;case SpatialReview::resource_hold:++resource_holds;break;default:need(false,"live observation stale or mismatched");}
            ++mode_checks;continue;
        }
        auto expected=median<=0?SpatialReview::regenerate_preferred:range<=0?SpatialReview::uncertain_economics:SpatialReview::reuse_review;
        for(auto mode:{Mode::observe,Mode::probation}){
            const auto d=review_spatial(mode,a,c);
            need(d.state==expected&&!d.execution_authorized&&!d.capacity_reserved&&!d.kv_restore_authorized,"review parity/no authority");++mode_checks;
        }
        need(review_spatial(Mode::off,a,c).state==SpatialReview::off,"off");++mode_checks;
        switch(expected){case SpatialReview::regenerate_preferred:++regen;break;case SpatialReview::uncertain_economics:++uncertain;break;case SpatialReview::reuse_review:++reuse;break;default:need(false,"unreachable");}
        auto bad=c;bad.profile="wrong";need(review_spatial(Mode::probation,a,bad).state==SpatialReview::context_mismatch,"profile");++negative;
        bad=c;bad.asset_context_verified=false;need(review_spatial(Mode::probation,a,bad).state==SpatialReview::context_mismatch,"asset");++negative;
        bad=c;bad.host="wrong";need(review_spatial(Mode::observe,a,bad).state==SpatialReview::context_mismatch,"host");++negative;
        bad=c;bad.now_unix=161;need(review_spatial(Mode::probation,a,bad).state==SpatialReview::stale_observation,"stale");++negative;
        bad=c;bad.now_unix=99;need(review_spatial(Mode::observe,a,bad).state==SpatialReview::stale_observation,"future");++negative;
        bad=c;bad.available_ram_kib=1048575;bad.swap_free_kib=1023;need(review_spatial(Mode::probation,a,bad).state==SpatialReview::resource_hold,"guard");++negative;
    }
    std::string extra;need(!(in>>extra),"trailing data");
    if(live){
        std::printf("{\"status\":\"PASS\",\"scope\":\"observed-host-shadow-only\",\"rows\":64,\"observed_unix\":%llu,\"available_ram_kib\":%llu,\"swap_free_kib\":%llu,\"regenerate\":%u,\"uncertain\":%u,\"reuse_review\":%u,\"resource_hold\":%u,\"execution_authorized\":false,\"capacity_reserved\":false,\"admission\":\"HOLD\"}\n",(unsigned long long)observed,(unsigned long long)available,(unsigned long long)swap,regen,uncertain,reuse,resource_holds);
        return 0;
    }
    std::printf("{\"status\":\"PASS\",\"rows\":64,\"mode_checks\":%u,\"negative_controls\":%u,\"regenerate\":%u,\"uncertain\":%u,\"reuse_review\":%u,\"execution_authorized\":false,\"capacity_reserved\":false,\"admission\":\"HOLD\"}\n",mode_checks,negative,regen,uncertain,reuse);
    return 0;
} catch(const std::exception& e) {std::fprintf(stderr,"%s\n",e.what());return 1;}
