#include "strata/core/computational_retention_outcome.hpp"
#include <array>
#include <cstdlib>
#include <string>

using namespace strata::core::retention;
static unsigned checks = 0;
static void check(bool v) {
    ++checks;
    if (!v) { std::fprintf(stderr, "FAIL check %u\n", checks); std::exit(1); }
}
// Create exclusive disposable files in the test working directory rather
// than assuming the system temporary filesystem has write quota.
static std::string fixture_path;
static unsigned serial = 0;
static std::FILE* fixture_open() {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    fixture_path = "retention-outcome-test-" + std::to_string(stamp) + "-" + std::to_string(++serial) + ".tmp";
    auto f = std::fopen(fixture_path.c_str(), "w+bx");
    if (!f) std::perror("fixture_open");
    return f;
}
static void fixture_close(std::FILE* f) {
    check(std::fclose(f) == 0);
    check(std::remove(fixture_path.c_str()) == 0);
}
static std::string read_all(std::FILE* f) {
    check(std::fflush(f) == 0);
    check(std::fseek(f, 0, SEEK_SET) == 0);
    std::string s; char buf[512];
    while (const auto n = std::fread(buf, 1, sizeof buf, f)) s.append(buf, n);
    check(!std::ferror(f));
    return s;
}
static bool has(const std::string& s, const char* x) { return s.find(x) != std::string::npos; }
int main() {
    auto f = fixture_open(); check(f != nullptr);
    { ParkOutcome o(f); o.begin({}); o.finish(ParkResult::stored_ram); }
    check(read_all(f).empty());
    fixture_close(f);
    const std::array<std::int32_t,3> ids{1,2,3};
    Advisor a(Mode::observe);
    f = fixture_open(); check(f != nullptr);
    auto d = a.observe(ids, true, false, true);
    write_receipt(stdout, d);
    { ParkOutcome o(f); o.begin(d); o.estimate(64); o.snapshot(48, 16); o.finish(ParkResult::stored_ram); }
    auto s = read_all(f);
    check(has(s, "\"decision_sequence\":1")); check(has(s, "\"tokens\":3"));
    check(has(s, "\"result\":\"stored_ram\"")); check(has(s, "\"estimate_measured\":true"));
    check(has(s, "\"estimate_bytes\":64")); check(has(s, "\"snapshot_measured\":true"));
    check(has(s, "\"snapshot_bytes\":48")); check(has(s, "\"reused_kv_bytes\":16"));
    check(has(s, "\"execution_authorized\":false"));
    check(has(s, "\"post_decision_elapsed_ns\":")); check(s.find('\n') == s.size()-1);
    std::fputs(s.c_str(), stdout); fixture_close(f);
    f = fixture_open(); check(f != nullptr);
    { auto next = a.observe(ids, true, false, true); write_receipt(stdout, next); ParkOutcome o(f); o.begin(next); o.estimate(64); o.finish(ParkResult::budget_refused); }
    s = read_all(f); check(has(s, "\"decision_sequence\":2"));
    check(has(s, "\"result\":\"budget_refused\"")); check(has(s, "\"snapshot_measured\":false"));
    check(has(s, "\"estimate_measured\":true")); std::fputs(s.c_str(),stdout); fixture_close(f);
    f = fixture_open(); check(f != nullptr);
    { ParkOutcome o(f); o.begin(a.observe(ids, true, false, true)); }
    s=read_all(f); check(has(s, "\"result\":\"unclassified\"")); fixture_close(f);
    std::printf("PASS %u checks\n", checks);
}
