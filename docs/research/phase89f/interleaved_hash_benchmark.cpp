#include <openssl/evp.h>
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iostream>
#include <memory>
#include <numeric>
#include <random>
#include <string>
#include <vector>
using C=std::chrono::steady_clock;
std::string hex(const unsigned char*p,unsigned n){static const char*h="0123456789abcdef";std::string s;for(unsigned i=0;i<n;i++){s+=h[p[i]>>4];s+=h[p[i]&15];}return s;}
std::string run(const std::string&p,size_t chunk){std::ifstream f(p,std::ios::binary);std::vector<char>b(chunk);std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> c(EVP_MD_CTX_new(),EVP_MD_CTX_free);EVP_DigestInit_ex(c.get(),EVP_sha256(),nullptr);while(f){f.read(b.data(),b.size());auto n=f.gcount();if(n>0)EVP_DigestUpdate(c.get(),b.data(),n);}unsigned char d[32];unsigned n=0;EVP_DigestFinal_ex(c.get(),d,&n);return hex(d,n);}
int main(int argc,char**argv){if(argc!=2)return 2;std::string p=argv[1];auto h=run(p,65536);std::vector<std::pair<std::string,size_t>> m={{"64KiB",65536},{"256KiB",262144},{"1MiB",1048576}};std::vector<std::vector<double>> vals(m.size());std::mt19937 rng(89027);for(int i=0;i<301;i++){std::vector<int> order={0,1,2};std::shuffle(order.begin(),order.end(),rng);for(int j:order){auto a=C::now();auto x=run(p,m[j].second);auto b=C::now();if(x!=h)return 3;vals[j].push_back(std::chrono::duration<double,std::micro>(b-a).count());}}for(int j=0;j<3;j++){auto v=vals[j];std::sort(v.begin(),v.end());double mean=std::accumulate(v.begin()+30,v.end()-30,0.0)/(v.size()-60);std::cout<<m[j].first<<" n="<<v.size()<<" median_us="<<v[v.size()/2]<<" p95_us="<<v[285]<<" trimmed_mean_us="<<mean<<" min_us="<<v.front()<<" max_us="<<v.back()<<"\n";}}
