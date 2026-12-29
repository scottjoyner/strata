#pragma once

#include "strata/core/computational_retention.hpp"
#include <chrono>

namespace strata::core::retention {

// Outcome telemetry only. Never an execution/admission decision, a cache
// identity, or proof of independently verified computational savings.
enum class ParkResult {
    unclassified, deferred, estimate_unavailable, budget_refused,
    ram_refused_before_capture, capture_failed, spill_accepted,
    ram_refused_after_capture, stored_ram, cache_rejected, allocation_failed
};

inline const char* park_result_name(ParkResult r) noexcept {
    switch (r) {
    case ParkResult::deferred: return "deferred";
    case ParkResult::estimate_unavailable: return "estimate_unavailable";
    case ParkResult::budget_refused: return "budget_refused";
    case ParkResult::ram_refused_before_capture: return "ram_refused_before_capture";
    case ParkResult::capture_failed: return "capture_failed";
    case ParkResult::spill_accepted: return "spill_accepted";
    case ParkResult::ram_refused_after_capture: return "ram_refused_after_capture";
    case ParkResult::stored_ram: return "stored_ram";
    case ParkResult::cache_rejected: return "cache_rejected";
    case ParkResult::allocation_failed: return "allocation_failed";
    default: return "unclassified";
    }
}

// Activated only for a decision with a nonzero sequence. Scope ends even on
// recoverable early returns. A process kill may leave no outcome; consumers
// must never interpret missing outcomes as success.
class ParkOutcome {
    using Clock = std::chrono::steady_clock;
public:
    explicit ParkOutcome(std::FILE* out) noexcept : out_(out) {}
    ParkOutcome(const ParkOutcome&) = delete;
    ParkOutcome& operator=(const ParkOutcome&) = delete;
    void begin(const Decision& d) noexcept {
        if (!out_ || d.sequence == 0 || sequence_ != 0) return;
        sequence_ = d.sequence;
        tokens_ = d.tokens;
        start_ = Clock::now();
    }
    void estimate(std::size_t bytes) noexcept {
        if (!sequence_) return;
        estimate_measured_ = true; estimate_bytes_ = bytes;
    }
    void snapshot(std::size_t bytes, std::size_t reused) noexcept {
        if (!sequence_) return;
        snapshot_measured_ = true; snapshot_bytes_ = bytes; reused_kv_bytes_ = reused;
    }
    void finish(ParkResult r) noexcept {
        if (sequence_) result_ = r;
    }
    ~ParkOutcome() noexcept {
        if (!sequence_) return;
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start_).count();
        const auto b = [](bool v) { return v ? "true" : "false"; };
        std::fprintf(out_, "STRATA_RETENTION_OUTCOME_V1 {\"schema\":\"computational-retention-outcome.v1\","
            "\"decision_sequence\":%llu,\"tokens\":%zu,\"operation\":\"park\","
            "\"result\":\"%s\",\"post_decision_elapsed_ns\":%llu,"
            "\"estimate_measured\":%s,\"estimate_bytes\":%zu,\"snapshot_measured\":%s,"
            "\"snapshot_bytes\":%zu,\"reused_kv_bytes\":%zu,\"execution_authorized\":false}\n",
            static_cast<unsigned long long>(sequence_), tokens_, park_result_name(result_),
            static_cast<unsigned long long>(ns < 0 ? 0 : ns),
            b(estimate_measured_), estimate_bytes_, b(snapshot_measured_), snapshot_bytes_, reused_kv_bytes_);
    }
private:
    std::FILE* out_;
    std::uint64_t sequence_ = 0;
    std::size_t tokens_ = 0, estimate_bytes_ = 0, snapshot_bytes_ = 0, reused_kv_bytes_ = 0;
    bool estimate_measured_ = false, snapshot_measured_ = false;
    ParkResult result_ = ParkResult::unclassified;
    Clock::time_point start_{};
};

} // namespace strata::core::retention
