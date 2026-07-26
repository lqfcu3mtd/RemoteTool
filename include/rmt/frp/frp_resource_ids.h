#pragma once

// Keep these as preprocessor integers so the same source of truth can be
// included by both C++ translation units and Windows resource scripts.
#define RMT_FRP_MANIFEST_RESOURCE_ID 50100
#define RMT_FRP_DEFAULTS_RESOURCE_ID 50101
#define RMT_FRP_THIRD_PARTY_NOTICES_RESOURCE_ID 50102
#define RMT_FRPC_RESOURCE_ID 50110
#define RMT_FRPS_RESOURCE_ID 50111

#if defined(__cplusplus) && !defined(RC_INVOKED)

#include <cstdint>

namespace rmt::frp {

inline constexpr std::uint32_t kFrpManifestResourceId =
    RMT_FRP_MANIFEST_RESOURCE_ID;
inline constexpr std::uint32_t kFrpDefaultsResourceId =
    RMT_FRP_DEFAULTS_RESOURCE_ID;
inline constexpr std::uint32_t kFrpThirdPartyNoticesResourceId =
    RMT_FRP_THIRD_PARTY_NOTICES_RESOURCE_ID;
inline constexpr std::uint32_t kFrpcResourceId = RMT_FRPC_RESOURCE_ID;
inline constexpr std::uint32_t kFrpsResourceId = RMT_FRPS_RESOURCE_ID;

}  // namespace rmt::frp

#endif
