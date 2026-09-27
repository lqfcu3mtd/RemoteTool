#include "rmt/identity/windows_long_term_identity_provider.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <utility>

#include <bcrypt.h>
#include <wincrypt.h>

namespace rmt::identity {
namespace {

PairingError crypto_error(std::string message) {
    return {PairingErrorCode::CryptoFailure, std::move(message)};
}

char role_marker(IdentityRole role) noexcept {
    return role == IdentityRole::RemoteM
               ? 'm'
               : (role == IdentityRole::RemoteE ? 'e' : 's');
}

security::PersistentIdentityRole persistent_role(IdentityRole role) noexcept {
    return role == IdentityRole::RemoteM
               ? security::PersistentIdentityRole::RemoteM
               : (role == IdentityRole::RemoteE
                      ? security::PersistentIdentityRole::RemoteE
                      : security::PersistentIdentityRole::RemoteS);
}

bool role_matches_kind(IdentityRole role, PairingKind kind) noexcept {
    return role == IdentityRole::RemoteM ||
           (role == IdentityRole::RemoteE &&
            kind == PairingKind::RemoteMRemoteE) ||
           (role == IdentityRole::RemoteS &&
            kind == PairingKind::RemoteMRemoteS);
}

char hex_digit(std::uint8_t value) noexcept {
    return value < 10U ? static_cast<char>('0' + value)
                       : static_cast<char>('a' + value - 10U);
}

std::string make_locator(IdentityRole role,
                         const std::array<std::uint8_t, 16>& random) {
    std::string result = std::string("rmt-id-v1-") + role_marker(role) + "-";
    result.reserve(result.size() + random.size() * 2U);
    for (const std::uint8_t value : random) {
        result.push_back(hex_digit(value >> 4U));
        result.push_back(hex_digit(value & 0x0FU));
    }
    return result;
}

template <typename Container>
bool all_zero(const Container& bytes) noexcept {
    std::uint8_t combined = 0;
    for (const std::uint8_t value : bytes) {
        combined = static_cast<std::uint8_t>(combined | value);
    }
    return combined == 0;
}

bool valid_commit_transcript(const std::uint8_t* message,
                             std::size_t size) noexcept {
    static constexpr char kLabel[] = "RMT-PAIR-COMMIT-V1";
    constexpr std::size_t kFieldsSize =
        1U + security::kPairingSessionIdSize + 16U + 1U + 16U + 32U + 32U;
    if (message == nullptr || size != sizeof(kLabel) - 1U + kFieldsSize ||
        std::memcmp(message, kLabel, sizeof(kLabel) - 1U) != 0) {
        return false;
    }
    const std::size_t kind_offset = sizeof(kLabel) - 1U;
    const std::uint8_t kind = message[kind_offset];
    const std::size_t session_offset = kind_offset + 1U;
    const std::size_t binding_offset =
        session_offset + security::kPairingSessionIdSize;
    const std::size_t namespace_flag_offset = binding_offset + 16U;
    const std::size_t namespace_offset = namespace_flag_offset + 1U;
    const std::size_t remote_m_offset = namespace_offset + 16U;
    const std::size_t peer_offset = remote_m_offset + 32U;
    auto zero_range = [message](std::size_t offset,
                                std::size_t length) noexcept {
        std::uint8_t combined = 0;
        for (std::size_t index = 0; index < length; ++index) {
            combined = static_cast<std::uint8_t>(
                combined | message[offset + index]);
        }
        return combined == 0;
    };
    if ((kind != 1U && kind != 2U) ||
        zero_range(session_offset, security::kPairingSessionIdSize) ||
        zero_range(binding_offset, 16U) || zero_range(remote_m_offset, 32U) ||
        zero_range(peer_offset, 32U) ||
        std::equal(message + remote_m_offset, message + peer_offset,
                   message + peer_offset)) {
        return false;
    }
    const std::uint8_t namespace_present = message[namespace_flag_offset];
    return kind == 1U
               ? namespace_present == 0U && zero_range(namespace_offset, 16U)
               : namespace_present == 1U &&
                     !zero_range(namespace_offset, 16U);
}

}  // namespace

WindowsLongTermIdentityProvider::WindowsLongTermIdentityProvider(
    IdentityRole role, const BoundIdentityLookup* bound_lookup) noexcept
    : role_(role), bound_lookup_(bound_lookup) {}

std::optional<PairingError> WindowsLongTermIdentityProvider::open_existing(
    const LocalIdentityRecord& record) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (record.role != role_ || record.allow_encrypted_export ||
        !validate_public_identity(record.public_identity)) {
        return crypto_error("persisted local identity role or policy is invalid");
    }
    security::PersistentIdentityOptions options;
    options.role = persistent_role(role_);
    options.allow_encrypted_export = false;
    auto opened = security::WindowsTlsIdentity::open_persistent(
        record.key_locator, options);
    security::WindowsTlsIdentity* value =
        security::windows_tls_identity_value(opened);
    if (value == nullptr ||
        !security::constant_time_equal_spki_pin(
            value->spki_pin(), record.public_identity.spki_sha256)) {
        return crypto_error(
            "persisted local identity is unavailable or its SPKI mismatches");
    }
    identity_ = std::move(*value);
    created_candidate_ = false;
    return std::nullopt;
}

GenerateIdentityResult
WindowsLongTermIdentityProvider::generate_local_ecdsa_p256(
    PairingKind kind, IdentityRole local_role) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (local_role != role_ || !role_matches_kind(role_, kind)) {
        return crypto_error("requested identity role does not match endpoint");
    }
    if (!identity_.has_value()) {
        security::PersistentIdentityOptions options;
        options.role = persistent_role(role_);
        options.allow_encrypted_export = false;
        for (int attempt = 0; attempt < 4; ++attempt) {
            std::array<std::uint8_t, 16> random{};
            const NTSTATUS status = ::BCryptGenRandom(
                nullptr, random.data(), static_cast<ULONG>(random.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if (status < 0 || all_zero(random)) {
                return crypto_error("secure persistent key locator generation failed");
            }
            auto created = security::WindowsTlsIdentity::create_persistent(
                make_locator(role_, random), options);
            security::WindowsTlsIdentity* value =
                security::windows_tls_identity_value(created);
            if (value != nullptr) {
                identity_ = std::move(*value);
                created_candidate_ = true;
                break;
            }
            const security::WindowsTlsIdentityError* error =
                security::windows_tls_identity_error(created);
            if (error == nullptr ||
                error->code !=
                    security::WindowsTlsIdentityErrorCode::KeyAlreadyExists) {
                return crypto_error("persistent CNG identity creation failed");
            }
        }
        if (!identity_.has_value()) {
            return crypto_error("persistent key locator collisions exhausted");
        }
    }
    PendingLongTermIdentity pending;
    pending.key_reference = identity_->persistent_locator();
    pending.public_identity.algorithm = IdentityAlgorithm::EcdsaP256;
    pending.public_identity.spki_sha256 = identity_->spki_pin();
    pending.public_identity.canonical_spki_der = identity_->spki_der();
    return pending;
}

std::variant<std::vector<std::uint8_t>, PairingError>
WindowsLongTermIdentityProvider::current_canonical_spki_der() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!identity_.has_value() || identity_->spki_der().empty()) {
        return crypto_error("local persistent identity is not available");
    }
    return identity_->spki_der();
}

std::variant<std::vector<std::uint8_t>, PairingError>
WindowsLongTermIdentityProvider::sign_ecdsa_p256(
    std::string_view key_reference, const std::uint8_t* message,
    std::size_t message_size) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!identity_.has_value() ||
        identity_->persistent_locator() != key_reference ||
        !valid_commit_transcript(message, message_size)) {
        return crypto_error(
            "signing requires the endpoint key and canonical pairing transcript");
    }
    auto signature = identity_->sign_message_sha256(message, message_size);
    std::vector<std::uint8_t>* bytes =
        std::get_if<std::vector<std::uint8_t>>(&signature);
    if (bytes == nullptr || bytes->size() != 64U) {
        return crypto_error("persistent CNG pairing signature failed");
    }
    return std::move(*bytes);
}

void WindowsLongTermIdentityProvider::discard_unbound(
    std::string_view key_reference) noexcept {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!identity_.has_value() || !created_candidate_ ||
            identity_->persistent_locator() != key_reference) {
            return;
        }
        if (bound_lookup_ != nullptr &&
            bound_lookup_->is_key_bound(key_reference)) {
            created_candidate_ = false;
            return;
        }
        const std::string locator = identity_->persistent_locator();
        identity_.reset();
        if (!security::WindowsTlsIdentity::delete_persistent(locator)
                 .has_value()) {
            created_candidate_ = false;
        }
    } catch (...) {
        // noexcept cleanup is fail-closed: the adapter forgets the candidate;
        // a provider deletion failure remains an orphaned non-exportable key,
        // never a usable or silently downgraded identity.
        identity_.reset();
        created_candidate_ = false;
    }
}

bool WindowsPairingCommitVerifier::verify_ecdsa_p256(
    const PublicIdentity& claimed_identity, const std::uint8_t* message,
    std::size_t message_size, const std::uint8_t* signature,
    std::size_t signature_size) noexcept {
    try {
        if (!validate_public_identity(claimed_identity) ||
            !valid_commit_transcript(message, message_size) ||
            signature == nullptr || signature_size != 64U) {
            return false;
        }
        return security::WindowsTlsIdentity::verify_message_sha256(
            claimed_identity.canonical_spki_der, message, message_size, signature,
            signature_size);
    } catch (...) {
        return false;
    }
}

}  // namespace rmt::identity
