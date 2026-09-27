#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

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
    InvalidLocator = 13,
    KeyAlreadyExists = 14,
    KeyNotFound = 15,
    KeyDeleteFailed = 16,
    SignatureFailed = 17,
};

struct WindowsTlsIdentityError {
    WindowsTlsIdentityErrorCode code =
        WindowsTlsIdentityErrorCode::InternalError;
    std::string_view message;
    std::uint32_t native_code = 0;
};

enum class PersistentIdentityRole {
    RemoteE,
    RemoteM,
    RemoteS,
};

struct PersistentIdentityOptions {
    PersistentIdentityRole role = PersistentIdentityRole::RemoteE;

    // RemoteE keys are never exportable. RemoteM/RemoteS may opt in to
    // encrypted export for an explicit backup policy; plaintext export is
    // never enabled. The secure default for every role is non-exportable.
    bool allow_encrypted_export = false;
};

class WindowsTlsIdentity {
public:
    using CreateResult =
        std::variant<WindowsTlsIdentity, WindowsTlsIdentityError>;

    [[nodiscard]] static CreateResult create() noexcept;

    // locator is an internal identifier, not a device/display name. It must
    // have the exact form rmt-id-v1-<e|m|s>- followed by 32 lower-case hex
    // characters. The role marker must match options.role.
    [[nodiscard]] static CreateResult create_persistent(
        std::string_view locator,
        PersistentIdentityOptions options = {}) noexcept;
    [[nodiscard]] static CreateResult open_persistent(
        std::string_view locator,
        PersistentIdentityOptions options = {}) noexcept;
    [[nodiscard]] static std::optional<WindowsTlsIdentityError>
    delete_persistent(std::string_view locator) noexcept;

    WindowsTlsIdentity(const WindowsTlsIdentity&) = delete;
    WindowsTlsIdentity& operator=(const WindowsTlsIdentity&) = delete;
    WindowsTlsIdentity(WindowsTlsIdentity&& other) noexcept;
    WindowsTlsIdentity& operator=(WindowsTlsIdentity&& other) noexcept;
    ~WindowsTlsIdentity();

    // Borrowed certificate context for Schannel. The caller must not free it;
    // it remains valid until this identity is moved from or destroyed.
    [[nodiscard]] PCCERT_CONTEXT certificate() const noexcept;
    [[nodiscard]] const TlsSpkiPin& spki_pin() const noexcept;
    [[nodiscard]] const std::vector<std::uint8_t>& spki_der() const noexcept;
    [[nodiscard]] const std::string& persistent_locator() const noexcept;

    using SignResult =
        std::variant<std::vector<std::uint8_t>, WindowsTlsIdentityError>;

    // Hashes message with SHA-256 and signs the digest with ECDSA P-256 via
    // NCryptSignHash. The returned signature is the fixed-width CNG r||s
    // representation (64 bytes), not an ASN.1 DER signature.
    [[nodiscard]] SignResult sign_message_sha256(
        const std::uint8_t* message, std::size_t message_size) const noexcept;

    // Verifies a fixed-width CNG ECDSA P-256 signature against SPKI DER using
    // Windows CNG. Malformed public keys/signatures are rejected, with no
    // algorithm fallback.
    [[nodiscard]] static bool verify_message_sha256(
        const std::vector<std::uint8_t>& spki_der,
        const std::uint8_t* message, std::size_t message_size,
        const std::uint8_t* signature,
        std::size_t signature_size) noexcept;

private:
    struct Impl;

    WindowsTlsIdentity(std::unique_ptr<Impl> impl, TlsSpkiPin pin,
                       std::vector<std::uint8_t> spki_der,
                       std::string persistent_locator = {}) noexcept;

    std::unique_ptr<Impl> impl_;
    TlsSpkiPin pin_{};
    std::vector<std::uint8_t> spki_der_;
    std::string persistent_locator_;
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
