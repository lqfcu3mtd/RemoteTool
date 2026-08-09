#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <variant>

#include <windows.h>
#include <wincrypt.h>

#include "rmt/security/pairing_transcript.h"

namespace rmt::security {

using TlsSpkiPin = PairingSpkiPin;

// Stable, secret-free failure categories for creating an in-process TLS
// identity. Native status values are diagnostic only and are never used to
// select a weaker fallback.
enum class WindowsTlsIdentityErrorCode : int {
    ProviderOpenFailed = 1,
    RandomGenerationFailed = 2,
    KeyCreationFailed = 3,
    KeyPolicyFailed = 4,
    KeyFinalizeFailed = 5,
    KeyOpenFailed = 6,
    SubjectEncodingFailed = 7,
    CertificateCreationFailed = 8,
    CertificateAssociationFailed = 9,
    PublicKeyEncodingFailed = 10,
    HashFailed = 11,
    InternalError = 12,
};

struct WindowsTlsIdentityError {
    WindowsTlsIdentityErrorCode code =
        WindowsTlsIdentityErrorCode::InternalError;
    std::string_view message;
    std::uint32_t native_code = 0;
};

class WindowsTlsIdentity {
public:
    using CreateResult =
        std::variant<WindowsTlsIdentity, WindowsTlsIdentityError>;

    [[nodiscard]] static CreateResult create() noexcept;

    WindowsTlsIdentity(const WindowsTlsIdentity&) = delete;
    WindowsTlsIdentity& operator=(const WindowsTlsIdentity&) = delete;
    WindowsTlsIdentity(WindowsTlsIdentity&& other) noexcept;
    WindowsTlsIdentity& operator=(WindowsTlsIdentity&& other) noexcept;
    ~WindowsTlsIdentity();

    // Borrowed certificate context for Schannel. The caller must not free it;
    // it remains valid until this identity is moved from or destroyed.
    [[nodiscard]] PCCERT_CONTEXT certificate() const noexcept;
    [[nodiscard]] const TlsSpkiPin& spki_pin() const noexcept;

private:
    struct Impl;

    WindowsTlsIdentity(std::unique_ptr<Impl> impl, TlsSpkiPin pin) noexcept;

    std::unique_ptr<Impl> impl_;
    TlsSpkiPin pin_{};
};

[[nodiscard]] WindowsTlsIdentity* windows_tls_identity_value(
    WindowsTlsIdentity::CreateResult& result) noexcept;
[[nodiscard]] const WindowsTlsIdentity* windows_tls_identity_value(
    const WindowsTlsIdentity::CreateResult& result) noexcept;
[[nodiscard]] WindowsTlsIdentityError* windows_tls_identity_error(
    WindowsTlsIdentity::CreateResult& result) noexcept;
[[nodiscard]] const WindowsTlsIdentityError* windows_tls_identity_error(
    const WindowsTlsIdentity::CreateResult& result) noexcept;

// Pin comparison always examines all 32 bytes for valid inputs. Any other
// length, or a null pointer paired with a non-zero length, is rejected.
[[nodiscard]] bool constant_time_equal_spki_pin(
    const std::uint8_t* lhs, std::size_t lhs_size,
    const std::uint8_t* rhs, std::size_t rhs_size) noexcept;
[[nodiscard]] bool constant_time_equal_spki_pin(
    const TlsSpkiPin& lhs, const TlsSpkiPin& rhs) noexcept;

}  // namespace rmt::security
