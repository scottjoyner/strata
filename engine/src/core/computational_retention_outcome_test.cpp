#include "strata/core/computational_retention_outcome.hpp"
#include <array>
#include <cstdlib>
#include <string>

using namespace strata::core::retention;
static unsigned checks = 0;
static void check(bool v) {
    ++checks;
    if (!v) std::exit(1);
}
static std::string read_all(std::FILE* f) {
    std::fflush(f); std::rewind(f);
    std::string s; char buf[512];
    while (const auto n = std::fread(buf, 1, sizeof buf, f)) s.append(buf, n);
    return s;
}
static bool has(const std::string& s, const char* x) { return s.find(x) != std::string::npos; }
int main() {
    auto f = std::tmpfile(); check(f != nullptr);
    { ParkOutcome o(f); o.begin({}); o.finish(ParkResult::stored_ram); }
    check(read_all(f).empty());
    std::fclose(f);
    const std::array<std::int32_t,3> ids{1,2,3};
    Advisor a(Mode::observe);
    f = std::tmpfile(); check(f != nullptr);
    auto d = a.observe(ids, true, false, true);
    { ParkOutcome o(f); o.begin(d); o.estimate(64); o.snapshot(48, 16); o.finish(ParkResult::stored_ram); }
    auto s = read_all(f);
    check(has(s, "\"decision_sequence\":1")); check(has(s, "\"tokens\":3"));
    check(has(s, "\"result\":\"stored_ram\"")); check(has(s, "\"estimate_measured\":true"));
    check(has(s, "\"estimate_bytes\":64")); check(has(s, "\"snapshot_measured\":true"));
    check(has(s, "\"snapshot_bytes\":48")); check(has(s, "\"reused_kv_bytes\":16"));
    check(has(s, "\"execution_authorized\":false"));
    check(has(s, "\"post_decision_elapsed_ns\":")); check(s.find('\n') == s.size()-1);
    std::fputs(s.c_str(), stdout); std::fclose(f);
    f = std::tmpfile(); check(f != nullptr);
    { ParkOutcome o(f); o.begin(a.observe(ids, true, false, true)); o.finish(ParkResult::budget_refused); }
    s = read_all(f); check(has(s, "\"decision_sequence\":2"));
    check(has(s, "\"result\":\"budget_refused\"")); check(has(s, "\"snapshot_measured\":false"));
    check(has(s, "\"estimate_measured\":false")); std::fputs(s.c_str(),stdout); std::fclose(f);
    f = std::tmpfile(); check(f != nullptr);
    { ParkOutcome o(f); o.begin(a.observe(ids, true, false, true)); }
    s=read_all(f); check(has(s, "\"result\":\"unclassified\"")); std::fclose(f);
    std::printf("PASS %u checks\n", checks);
}
