#pragma once

#include <optional>

#include "rmt/authorization/frp_auth_plugin.h"
#include "rmt/identity/identity_binding.h"
#include "rmt/identity/identity_repository.h"
#include "rmt/security/windows_tls_identity.h"

namespace rmt::authorization {

class RelayActiveIdentityResolver {
public:
    enum class Status { Active, NotFound, Unavailable };
    struct Result {
        Status status = Status::Unavailable;
        std::optional<identity::PublicIdentity> identity;
    };
    virtual ~RelayActiveIdentityResolver() = default;
    virtual Result resolve_active(const PublicKeyId& pin) const = 0;
};

// Adapter over the repository's verified Active-only view. Pending/revoked
// bindings are never returned, and persistence/validation failure maps to
// Unavailable rather than an empty-but-authoritative result.
class RepositoryRelayAuthorizationResolver final
    : public FrpBindingResolver,
      public RelayActiveIdentityResolver {
public:
    explicit RepositoryRelayAuthorizationResolver(
        identity::ProductIdentityRepository& repository);

    RelayActiveIdentityResolver::Result resolve_active(
        const PublicKeyId& pin) const override;
    FrpBindingResolver::Result resolve_remote_m(
        const PublicKeyId& remote_m,
        std::string_view tenant_namespace) const override;

private:
    identity::ProductIdentityRepository& repository_;
};

class WindowsRelayMessageSigner final : public MessageSigner {
public:
    explicit WindowsRelayMessageSigner(
        const security::WindowsTlsIdentity& identity) noexcept;
    bool sign(const std::vector<std::uint8_t>& message,
              std::vector<std::uint8_t>& signature) override;

private:
    const security::WindowsTlsIdentity& identity_;
};

class WindowsRelayMessageVerifier final : public MessageVerifier {
public:
    explicit WindowsRelayMessageVerifier(
        const RelayActiveIdentityResolver& active_identities) noexcept;

    // Used for M signatures: DER must resolve from a persistent Active binding.
    bool verify(const PublicKeyId& key,
                const std::vector<std::uint8_t>& message,
                const std::vector<std::uint8_t>& signature) override;

    // Used for E possession: DER is carried in and signed by the verified M
    // relay grant, then independently checked for canonical form and pin.
    bool verify_spki(const PublicKeyId& key,
                     const std::vector<std::uint8_t>& canonical_spki_der,
                     const std::vector<std::uint8_t>& message,
                     const std::vector<std::uint8_t>& signature) override;

private:
    const RelayActiveIdentityResolver& active_identities_;
};

}  // namespace rmt::authorization
