#pragma once

#include <cstddef>
#include <cstdint>

#include "rmt/frp/frp_result.h"

namespace rmt::frp {

// Non-owning view into immutable bytes whose lifetime is controlled by the
// source. Production RCDATA views remain valid for the process lifetime; fake
// sources used by tests must keep their backing storage stable while a view is
// consumed.
struct EmbeddedResourceView {
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;
};

class IEmbeddedResourceSource {
public:
    virtual ~IEmbeddedResourceSource() = default;

    [[nodiscard]] virtual FrpResult<EmbeddedResourceView> load(
        std::uint32_t resource_id) = 0;
};

}  // namespace rmt::frp
