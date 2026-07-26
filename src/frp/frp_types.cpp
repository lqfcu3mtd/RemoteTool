#include "rmt/frp/frp_types.h"

#include <string>

namespace rmt::frp {

std::string_view product_name(ProductKind product) noexcept {
    switch (product) {
        case ProductKind::RemoteM:
            return "RemoteM";
        case ProductKind::RemoteS:
            return "RemoteS";
        case ProductKind::RemoteE:
            return "RemoteE";
    }
    return {};
}

std::string_view binary_file_name(FrpBinaryKind binary) noexcept {
    switch (binary) {
        case FrpBinaryKind::Frpc:
            return "frpc.exe";
        case FrpBinaryKind::Frps:
            return "frps.exe";
    }
    return {};
}

std::string_view mapping_transport_name(MappingTransport transport) noexcept {
    switch (transport) {
        case MappingTransport::Tcp:
            return "tcp";
    }
    return {};
}

FrpCapabilities current_frp_capabilities() noexcept {
    FrpCapabilities capabilities;
    capabilities.tcp = true;
    return capabilities;
}

FrpResult<MappingTransport> parse_mapping_transport(
    std::optional<std::string_view> transport) {
    if (!transport.has_value() || *transport == "tcp") {
        return MappingTransport::Tcp;
    }

    const std::string requested =
        transport->empty() ? "<empty>" : std::string(*transport);
    return FrpRuntimeError{
        FrpRuntimeErrorCode::UnsupportedCapability,
        "unsupported mapping transport capability: '" + requested + "'",
        0,
        0,
    };
}

}  // namespace rmt::frp
