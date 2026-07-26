#include "rmt/frp/runtime_secret_material.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "rmt/common/scope_guard.h"

namespace rmt::frp {
namespace {

constexpr std::size_t kAdminUserRandomBytes = 16;
constexpr std::size_t kAdminPasswordRandomBytes = 32;

void erase_bytes(std::uint8_t* data, std::size_t length) noexcept {
    volatile std::uint8_t* output = data;
    while (length != 0) {
        *output++ = 0;
        --length;
    }
}

void erase_string(std::string& value) noexcept {
    if (!value.empty()) {
        erase_bytes(reinterpret_cast<std::uint8_t*>(value.data()),
                    value.size());
        value.clear();
    }
}

template <typename Byte, std::size_t Size>
void erase_array(std::array<Byte, Size>& value) noexcept {
    erase_bytes(reinterpret_cast<std::uint8_t*>(value.data()),
                value.size() * sizeof(Byte));
}

template <std::size_t Size>
void hex_encode(const std::array<std::uint8_t, Size>& bytes,
                std::array<char, Size * 2U>& result) noexcept {
    static constexpr char kHex[] = "0123456789abcdef";
    for (std::size_t index = 0; index < Size; ++index) {
        result[index * 2U] = kHex[bytes[index] >> 4U];
        result[index * 2U + 1U] = kHex[bytes[index] & 0x0fU];
    }
}

FrpRuntimeError sanitized_random_error(const FrpRuntimeError& error) {
    return {error.code, "credential random failure", error.native_code,
            error.http_status};
}

FrpRuntimeError sanitized_exception_error() {
    return {FrpRuntimeErrorCode::InternalError, "credential failure", 0, 0};
}

}  // namespace

FrpResult<FrpLocalAdminCredentials> generate_local_admin_credentials(
    platform::SecureRandom& random) {
    std::array<std::uint8_t, kAdminUserRandomBytes> user_bytes{};
    std::array<std::uint8_t, kAdminPasswordRandomBytes> password_bytes{};
    std::array<char, kAdminUserRandomBytes * 2U> user_hex{};
    std::array<char, kAdminPasswordRandomBytes * 2U> password_hex{};
    FrpLocalAdminCredentials credentials;

    auto wipe = common::make_scope_guard([&]() noexcept {
        erase_array(user_bytes);
        erase_array(password_bytes);
        erase_array(user_hex);
        erase_array(password_hex);
        erase_string(credentials.user);
        erase_string(credentials.password);
    });

    try {
        auto user_result = random.fill(user_bytes.data(), user_bytes.size());
        if (const FrpRuntimeError* error = frp_error(user_result)) {
            return sanitized_random_error(*error);
        }

        auto password_result =
            random.fill(password_bytes.data(), password_bytes.size());
        if (const FrpRuntimeError* error = frp_error(password_result)) {
            return sanitized_random_error(*error);
        }

        hex_encode(user_bytes, user_hex);
        hex_encode(password_bytes, password_hex);
        credentials.user.assign(user_hex.data(), user_hex.size());
        credentials.password.assign(password_hex.data(), password_hex.size());
        return credentials;
    } catch (...) {
        return sanitized_exception_error();
    }
}

}  // namespace rmt::frp
