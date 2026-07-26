#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

#include "rmt/frp/frp_result.h"

namespace rmt::frp {

enum class ProductKind : std::uint8_t {
    RemoteM = 1,
    RemoteS = 2,
    RemoteE = 3,
};

enum class FrpBinaryKind : std::uint8_t {
    Frpc = 1,
    Frps = 2,
};

// The initial runtime deliberately exposes no placeholder transport values.
enum class MappingTransport : std::uint8_t {
    Tcp = 1,
};

struct FrpCapabilities {
    bool tcp = false;
    bool udp = false;
    bool http_vhost = false;
    bool https_vhost = false;
    bool ssh_gateway = false;
};

[[nodiscard]] std::string_view product_name(ProductKind product) noexcept;
[[nodiscard]] std::string_view binary_file_name(FrpBinaryKind binary) noexcept;
[[nodiscard]] std::string_view mapping_transport_name(MappingTransport transport) noexcept;

[[nodiscard]] FrpCapabilities current_frp_capabilities() noexcept;

// A missing transport migrates legacy configuration to TCP. An explicit value
// must be exactly "tcp"; every other spelling or transport is rejected without
// falling back to TCP.
[[nodiscard]] FrpResult<MappingTransport> parse_mapping_transport(
    std::optional<std::string_view> transport);

}  // namespace rmt::frp
