#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>

namespace strata::core::retention {

// Economics only: never an identity or a permission to restore numerical state.
// The engine's existing exact token/image/model checks and RAM admission own those decisions.
enum class Mode { off, observe, probation };
inline Mode mode_from_env(const char* value) {
    if (!value) return Mode::off;
    const std::string_view s(value);
    if (s == "observe") return Mode::observe;
    if (s == "probation") return Mode::probation;
    return Mode::off;
}

inline constexpr std::size_t history_limit = 12;
inline constexpr std::size_t token_limit = 1048576;

struct Decision {
    Mode mode = Mode::off;
    std::uint64_t sequence = 0; // zero means no observation
    std::size_t tokens = 0, prior_observations = 0;
    bool slot_pressure = false, replacement = false, enforcement_eligible = false;
    bool would_defer = false, deferred = false;
};

class Advisor {
public:
    explicit Advisor(Mode mode) : mode_(mode) {}
    Mode mode() const { return mode_; }
    // A bounded history of outgoing park opportunities, NOT proof of future demand.
    // A repeated exact-token fingerprint is only an admission hint. Collisions can
    // affect economics, never cache matching; fingerprints are not exported.
    Decision observe(std::span<const std::int32_t> ids, bool slot_pressure,
                     bool replacement, bool enforcement_eligible) {
        if (mode_ == Mode::off || ids.empty() || ids.size() > token_limit || sequence_ == UINT64_MAX) return {};
        std::uint64_t hash = 14695981039346656037ull;
        for (auto id : ids) {
            hash ^= static_cast<std::uint32_t>(id);
            hash *= 1099511628211ull;
        }
        const Key key{hash, ids.size()};
        std::size_t prior = 0;
        for (std::size_t i = 0; i < used_; ++i) prior += (history_[i] == key);
        history_[next_] = key;
        next_ = (next_ + 1) % history_limit;
        if (used_ < history_limit) ++used_;
        const bool would_defer = slot_pressure && !replacement && prior == 0;
        return {mode_, ++sequence_, ids.size(), prior, slot_pressure, replacement, enforcement_eligible,
                would_defer, mode_ == Mode::probation && enforcement_eligible && would_defer};
    }

private:
    struct Key {
        std::uint64_t hash = 0;
        std::size_t tokens = 0;
        bool operator==(const Key&) const = default;
    };
    Mode mode_;
    std::array<Key, history_limit> history_{};
    std::size_t next_ = 0, used_ = 0;
    std::uint64_t sequence_ = 0;
};

// Only typed economic metadata leaves the advisor. No prompt, fingerprint, tensor,
// model credential or assertion of execution authorization is emitted.
inline void write_receipt(std::FILE* out, const Decision& d) {
    if (!out || d.sequence == 0) return;
    const auto b = [](bool value) { return value ? "true" : "false"; };
    std::fprintf(out, "STRATA_RETENTION_V1 {\"schema\":\"computational-retention.v1\","
        "\"policy\":\"pressure-probation.v1\",\"mode\":\"%s\",\"sequence\":%llu,"
        "\"tokens\":%zu,\"prior_observations\":%zu,\"slot_pressure\":%s,\"replacement\":%s,"
        "\"enforcement_eligible\":%s,\"would_defer\":%s,\"deferred\":%s}\n",
        d.mode == Mode::probation ? "probation" : "observe", static_cast<unsigned long long>(d.sequence),
        d.tokens, d.prior_observations, b(d.slot_pressure), b(d.replacement), b(d.enforcement_eligible),
        b(d.would_defer), b(d.deferred));
}

} // namespace strata::core::retention
