#pragma once
#include <array>
// Full byte authentication; never use metadata as a substitute for hashing.
S bounded_sha256(const fs::path& path, size_t cap) {
    std::ifstream f(path, std::ios::binary);
    req(bool(f), "open");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    req(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr)==1, "digest init");
    std::array<char, 65536> buf;
    size_t remaining=cap;
    for (;;) {
        // Read at most one byte beyond the cap, without cap+1 overflow.
        const size_t want=remaining<buf.size()?remaining+1:buf.size();
        f.read(buf.data(), static_cast<std::streamsize>(want));
        const auto got=f.gcount();
        req(got>=0 && static_cast<size_t>(got)<=remaining, "size");
        req(!f.bad(), "read error");
        req(EVP_DigestUpdate(ctx.get(),buf.data(),static_cast<size_t>(got))==1,"digest update");
        remaining-=static_cast<size_t>(got);
        if (f.eof()) break;
        req(bool(f) && static_cast<size_t>(got)==want,"read error");
    }
    unsigned char digest[32]; unsigned int n=0;
    req(EVP_DigestFinal_ex(ctx.get(),digest,&n)==1 && n==32,"digest final");
    return hex(digest,n);
}
S streaming_live_context(const fs::path& root,const fs::path& python,const S& expected) {
    auto c=decode(expected);
    for (auto pair: {std::pair{"engine.py","engine_sha256"},std::pair{"worker.py","worker_sha256"},std::pair{"verifier.py","verifier_sha256"}})
        req(bounded_sha256(root/pair.first,131072)==field(c.get(),pair.second),"implementation drift");
    req(bounded_sha256(python,64*1024*1024)==field(c.get(),"executable_sha256"),"runtime binary drift");
    return expected;
}
