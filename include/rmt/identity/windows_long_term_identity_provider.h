#pragma once

#include <mutex>
#include <optional>
#include <string_view>

#include "rmt/identity/identity_repository.h"
#include "rmt/security/windows_tls_identity.h"

namespace rmt::identity {

// CNG-backed production adapter. It creates only persistent, non-exportable
// endpoint keys and never falls back to WindowsTlsIdentity::create() or a
// development key file. A provider instance owns one endpoint identity.
class WindowsLongTermIdentityProvider final : public LongTermIdentityProvider {
public:
    explicit WindowsLongTermIdentityProvider(
        IdentityRole role, const BoundIdentityLookup* bound_lookup = nullptr)
        noexcept;

    [[nodiscard]] std::optional<PairingError> open_existing(
        const LocalIdentityRecord& record) noexcept;
    [[nodiscard]] GenerateIdentityResult generate_local_ecdsa_p256(
        PairingKind kind, IdentityRole local_role) override;
    [[nodiscard]] std::variant<std::vector<std::uint8_t>, PairingError>
    current_canonical_spki_der();
    [[nodiscard]] std::variant<std::vector<std::uint8_t>, PairingError>
    sign_ecdsa_p256(std::string_view key_reference,
                   const std::uint8_t* message,
                   std::size_t message_size) override;
    void discard_unbound(std::string_view key_reference) noexcept override;

private:
    IdentityRole role_;
    const BoundIdentityLookup* bound_lookup_;
    std::mutex mutex_;
    std::optional<security::WindowsTlsIdentity> identity_;
    bool created_candidate_ = false;
};

// Production verifier consumes the canonical SPKI DER persisted directly in
// PublicIdentity. It has no online-peer or ephemeral registration dependency.
class WindowsPairingCommitVerifier final : public PairingCommitVerifier {
public:
    bool verify_ecdsa_p256(
        const PublicIdentity& claimed_identity, const std::uint8_t* message,
        std::size_t message_size, const std::uint8_t* signature,
        std::size_t signature_size) noexcept override;
};

}  // namespace rmt::identity
