#pragma once

#include <cstddef>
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

    // Inspect an immutable in-memory image before any runtime directory is
    // created. A null pointer is accepted only for an empty view, which is
    // then rejected as a truncated image.
    [[nodiscard]] static rmt::frp::FrpResult<PeImageInfo> inspect(
        const std::uint8_t* data, std::size_t size);
};

}  // namespace rmt::platform
