#include "strata/core/computational_retention.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <vector>

using namespace strata::core::retention;

namespace {
int checks = 0;
void check(bool ok, const char* message) {
    ++checks;
    if (!ok) { std::fprintf(stderr, "FAIL: %s\n", message); std::exit(1); }
}
}

int main() {
    check(mode_from_env(nullptr) == Mode::off, "unset is off");
    check(mode_from_env("1") == Mode::off, "unknown is off");
    check(mode_from_env("observe") == Mode::observe, "observe mode");
    check(mode_from_env("probation") == Mode::probation, "explicit probation");
    const std::array<std::int32_t, 3> a{10, 20, 30}, b{10, 20, 31}, c{10, 20, 32};
    Advisor disabled(Mode::off);
    check(disabled.observe(a, true, false, true).sequence == 0, "off does not observe");
    Advisor shadow(Mode::observe);
    auto d = shadow.observe(a, true, false, true);
    check(d.sequence == 1 && d.would_defer && !d.deferred, "shadow never defers");
    write_receipt(stdout, d);
    Advisor policy(Mode::probation);
    d = policy.observe(a, false, false, true);
    check(d.sequence == 1 && !d.deferred && !d.would_defer, "free slot admits cold context");
    d = policy.observe(a, true, false, true);
    check(d.sequence == 2 && d.prior_observations == 1 && !d.deferred, "repeat admits under pressure");
    d = policy.observe(b, true, false, true);
    check(d.sequence == 3 && d.prior_observations == 0 && d.deferred, "one-off under pressure defers");
    write_receipt(stdout, d);
    d = policy.observe(c, true, true, true);
    check(!d.would_defer && !d.deferred, "known replacement remains eligible");
    const std::array<std::int32_t, 2> short_ids{10, 20};
    d = policy.observe(short_ids, true, false, false);
    check(d.prior_observations == 0 && d.would_defer && !d.deferred, "ineligible path remains shadow only");
    write_receipt(stdout, d);
    check(policy.observe({}, true, false, true).sequence == 0, "empty not observed");
    const std::vector<std::int32_t> large(token_limit + 1, 1);
    check(policy.observe(large, true, false, true).sequence == 0, "over cap not observed");
    for (int i = 0; i < 12; ++i) {
        const std::array<std::int32_t, 1> unique{100 + i};
        d = policy.observe(unique, true, false, true);
        check(d.prior_observations == 0 && d.deferred, "sequential scan does not displace");
    }
    d = policy.observe(a, true, false, true);
    check(d.prior_observations == 0 && d.deferred, "expired observations leave bounded window");
    for (int i = 0; i < 24; ++i) d = policy.observe(a, true, false, true);
    check(d.prior_observations == history_limit && !d.deferred, "bounded repeated observations");
    Advisor other(Mode::probation);
    check(other.observe(a, true, false, true).deferred, "independent advisor does not share history");
    std::printf("PASS %d checks\n", checks);
}
