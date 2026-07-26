#include "rmt/platform/secure_random.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <limits>
#include <string>

#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif

namespace rmt::platform {

frp::FrpResult<frp::FrpSuccess> WindowsSecureRandom::fill(
    std::uint8_t* data, std::size_t length) {
    if (data == nullptr && length != 0) {
        return frp::FrpRuntimeError{
            frp::FrpRuntimeErrorCode::InvalidArgument,
            "secure random output is null for a non-empty request", 0, 0};
    }
    if (length == 0) {
        return frp::FrpSuccess{};
    }

    constexpr std::size_t kMaximumChunk =
        static_cast<std::size_t>(std::numeric_limits<ULONG>::max());
    std::size_t offset = 0;
    while (offset < length) {
        const std::size_t chunk = std::min(length - offset, kMaximumChunk);
        const NTSTATUS status = ::BCryptGenRandom(
            nullptr, data + offset, static_cast<ULONG>(chunk),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0) {
            return frp::FrpRuntimeError{
                frp::FrpRuntimeErrorCode::IoError,
                "BCryptGenRandom failed with NTSTATUS " +
                    std::to_string(static_cast<long>(status)),
                static_cast<int>(status), 0};
        }
        offset += chunk;
    }
    return frp::FrpSuccess{};
}

}  // namespace rmt::platform
