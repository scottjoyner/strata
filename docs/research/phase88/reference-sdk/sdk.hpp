#pragma once
#include <cstdint>
#include <memory>
#include <string>
namespace mn {
enum class Mode { Historical, CapturedCurrent };
struct Receipt { std::string snapshot, mode, payload, digest; std::int64_t generation; };
class Session {
 struct Impl; std::shared_ptr<const Impl> p; explicit Session(std::shared_ptr<const Impl>); friend class SDK;
 public: Session()=delete; std::string snapshot() const; std::int64_t generation() const; Receipt query(Mode mode,const std::string& root="",const std::string& runtime="") const; bool verify(const Receipt&,Mode,const std::string& root="",const std::string& runtime="") const;
};
class SDK {
 struct Impl; std::unique_ptr<Impl> p;
 public: explicit SDK(const std::string& database); ~SDK(); SDK(const SDK&)=delete; SDK& operator=(const SDK&)=delete;
 std::string import_library(const std::string& bundle,const std::string& trust); Session open_active(); void activate(const std::string& pin,std::int64_t expected_generation);
};
}
