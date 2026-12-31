#pragma once
#include "strata/core/computational_retention.hpp"
#include <cstdint>
#include <string_view>

namespace strata::core::retention {
// Spatial economics is deliberately not a token/KV identity or an admission grant.
// The caller must verify the pinned input packet and asset/graph context separately.
struct SpatialAdvice {
    std::string_view profile, catalog, source, host, scene, storage;
    std::uint64_t triangles, bytes;
    std::uint32_t requests;
    std::int64_t median_saving_us, range_saving_us;
};
struct SpatialContext {
    std::string_view profile, catalog, source, host, scene, storage;
    std::uint64_t triangles, bytes;
    std::uint32_t requests;
    std::uint64_t observed_unix, now_unix, available_ram_kib, swap_free_kib;
    bool asset_context_verified;
};
enum class SpatialReview { off, context_mismatch, stale_observation, resource_hold,
                           regenerate_preferred, uncertain_economics, reuse_review };
struct SpatialReviewReceipt {
    SpatialReview state;
    // No mode, including probation, can turn historical spatial advice into permission.
    static constexpr bool execution_authorized = false;
    static constexpr bool capacity_reserved = false;
    static constexpr bool kv_restore_authorized = false;
};
inline SpatialReviewReceipt review_spatial(Mode mode, const SpatialAdvice& a,
                                           const SpatialContext& c) noexcept {
    if (mode == Mode::off) return {SpatialReview::off};
    if (!c.asset_context_verified || a.profile != c.profile || a.catalog != c.catalog ||
        a.source != c.source || a.host != c.host || a.scene != c.scene ||
        a.storage != c.storage || a.triangles != c.triangles || a.bytes != c.bytes ||
        a.requests != c.requests || !a.requests || a.requests > 64 ||
        a.range_saving_us > a.median_saving_us)
        return {SpatialReview::context_mismatch};
    if (c.observed_unix > c.now_unix || c.now_unix - c.observed_unix > 60)
        return {SpatialReview::stale_observation};
    // Bounded research preflight only; not Strata's serving RAM reservation.
    if (c.available_ram_kib < 1048576 && c.swap_free_kib < 1024)
        return {SpatialReview::resource_hold};
    if (a.median_saving_us <= 0) return {SpatialReview::regenerate_preferred};
    if (a.range_saving_us <= 0) return {SpatialReview::uncertain_economics};
    return {SpatialReview::reuse_review};
}
} // namespace strata::core::retention
