#pragma once

#include <cstddef>
#include <cstdint>

#include "rmt/frp/frp_result.h"

namespace rmt::platform {

class SecureRandom {
public:
    virtual ~SecureRandom() = default;

    [[nodiscard]] virtual frp::FrpResult<frp::FrpSuccess> fill(
        std::uint8_t* data, std::size_t length) = 0;
};

class WindowsSecureRandom final : public SecureRandom {
public:
    [[nodiscard]] frp::FrpResult<frp::FrpSuccess> fill(
        std::uint8_t* data, std::size_t length) override;
};

}  // namespace rmt::platform
