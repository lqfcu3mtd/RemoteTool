#pragma once

#include <cstdint>

#include "rmt/frp/embedded_resource_source.h"

namespace rmt::platform {

// Reads immutable RCDATA from the current executable. This implementation has
// no file-system fallback: a missing or invalid resource is always an error.
class Win32ResourceSource final : public rmt::frp::IEmbeddedResourceSource {
public:
    [[nodiscard]] rmt::frp::FrpResult<rmt::frp::EmbeddedResourceView> load(
        std::uint32_t resource_id) override;
};

}  // namespace rmt::platform
