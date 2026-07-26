#pragma once

#include <cstdint>
#include <filesystem>

#include "rmt/frp/frp_result.h"

namespace rmt::platform {

struct PeImageInfo {
    std::uint16_t machine = 0;
    std::uint32_t pe_header_offset = 0;
};

class PeImageInspector {
public:
    // Inspect the fixed DOS/PE/COFF fields needed by the runtime architecture
    // gate. Only IMAGE_FILE_MACHINE_AMD64 (0x8664) is accepted.
    [[nodiscard]] static rmt::frp::FrpResult<PeImageInfo> inspect(
        const std::filesystem::path& path);
};

}  // namespace rmt::platform
