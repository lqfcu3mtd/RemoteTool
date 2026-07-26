#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include "rmt/frp/frp_result.h"

namespace rmt::platform {

using Sha256Digest = std::array<std::uint8_t, 32>;

// Hash an in-memory byte sequence with Windows CNG (BCrypt). A null pointer is
// accepted only for an empty sequence.
[[nodiscard]] rmt::frp::FrpResult<Sha256Digest> sha256_bytes(
    const std::uint8_t* data, std::size_t length);

[[nodiscard]] rmt::frp::FrpResult<Sha256Digest> sha256_bytes(
    std::string_view data);

// Hash a file incrementally. The implementation never reads more than 1 MiB
// in one operation and keeps the file open read-only for the entire hash.
[[nodiscard]] rmt::frp::FrpResult<Sha256Digest> sha256_file(
    const std::filesystem::path& path);

// Return the canonical 64-character lowercase hexadecimal representation.
[[nodiscard]] std::string sha256_hex(const Sha256Digest& digest);

}  // namespace rmt::platform
