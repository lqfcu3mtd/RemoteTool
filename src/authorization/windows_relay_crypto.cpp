#include "rmt/authorization/windows_relay_crypto.h"

#include <algorithm>

namespace rmt::authorization {
namespace {

std::string namespace_text(const identity::NamespaceId& value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string output;
    output.reserve(value.size() * 2U);
    for (const auto byte : value) {
        output.push_back(kHex[byte >> 4U]);
        output.push_back(kHex[byte & 0x0fU]);
    }
    return output;
}

bool pin_equal(const PublicKeyId& lhs,
               const security::PairingSpkiPin& rhs) noexcept {
    return security::constant_time_equal_spki_pin(lhs, rhs);
}

}  // namespace

RepositoryRelayAuthorizationResolver::RepositoryRelayAuthorizationResolver(
    identity::ProductIdentityRepository& repository)
    : repository_(repository) {}

RelayActiveIdentityResolver::Result
RepositoryRelayAuthorizationResolver::resolve_active(
    const PublicKeyId& pin) const {
    auto loaded = repository_.load_verified();
    const auto* state = std::get_if<identity::IdentityRepositoryState>(&loaded);
    if (state == nullptr)
        return {RelayActiveIdentityResolver::Status::Unavailable, std::nullopt};

    std::optional<identity::PublicIdentity> match;
    auto consider = [&](const identity::PublicIdentity& candidate) {
        if (!pin_equal(pin, candidate.spki_sha256) ||
            !identity::validate_public_identity(candidate)) return true;
        if (match.has_value() &&
            match->canonical_spki_der != candidate.canonical_spki_der)
            return false;
        match = candidate;
        return true;
    };
    // A prepared local key is not an authenticated product identity by itself.
    // The local identity is returned only when an Active binding references it
    // below; Pending-only pairing state must stay invisible to authorization.
    for (const auto& binding : state->bindings) {
        if (binding.revoked || validate_identity_binding(binding).has_value() ||
            !consider(binding.remote_m_identity) ||
            !consider(binding.peer_identity))
            return {RelayActiveIdentityResolver::Status::Unavailable, std::nullopt};
    }
    if (!match.has_value())
        return {RelayActiveIdentityResolver::Status::NotFound, std::nullopt};
    return {RelayActiveIdentityResolver::Status::Active, std::move(match)};
}

FrpBindingResolver::Result
RepositoryRelayAuthorizationResolver::resolve_remote_m(
    const PublicKeyId& remote_m,
    std::string_view tenant_namespace) const {
    auto loaded = repository_.load_verified();
    const auto* state = std::get_if<identity::IdentityRepositoryState>(&loaded);
    if (state == nullptr || !state->local_identity.has_value() ||
        state->local_identity->role != identity::IdentityRole::RemoteS ||
        !identity::validate_public_identity(
            state->local_identity->public_identity))
        return {FrpBindingResolver::Status::Unavailable, std::nullopt};

    std::optional<RemoteMBinding> match;
    for (const auto& binding : state->bindings) {
        if (binding.revoked || binding.kind != identity::PairingKind::RemoteMRemoteS ||
            binding.local_role != identity::IdentityRole::RemoteS ||
            !binding.remote_m_namespace.has_value() ||
            validate_identity_binding(binding).has_value() ||
            !pin_equal(remote_m, binding.remote_m_identity.spki_sha256) ||
            namespace_text(*binding.remote_m_namespace) != tenant_namespace)
            continue;
        RemoteMBinding candidate{remote_m,
            state->local_identity->public_identity.spki_sha256,
            std::string(tenant_namespace), binding.generation};
        if (match.has_value() &&
            (match->remote_s != candidate.remote_s ||
             match->generation != candidate.generation))
            return {FrpBindingResolver::Status::Unavailable, std::nullopt};
        match = std::move(candidate);
    }
    if (!match.has_value())
        return {FrpBindingResolver::Status::NotBound, std::nullopt};
    return {FrpBindingResolver::Status::Bound, std::move(match)};
}

WindowsRelayMessageSigner::WindowsRelayMessageSigner(
    const security::WindowsTlsIdentity& identity) noexcept
    : identity_(identity) {}

bool WindowsRelayMessageSigner::sign(
    const std::vector<std::uint8_t>& message,
    std::vector<std::uint8_t>& signature) {
    signature.clear();
    const auto result = identity_.sign_message_sha256(
        message.empty() ? nullptr : message.data(), message.size());
    const auto* value = std::get_if<std::vector<std::uint8_t>>(&result);
    if (value == nullptr || value->size() != 64U) return false;
    signature = *value;
    return true;
}

WindowsRelayMessageVerifier::WindowsRelayMessageVerifier(
    const RelayActiveIdentityResolver& active_identities) noexcept
    : active_identities_(active_identities) {}

bool WindowsRelayMessageVerifier::verify(
    const PublicKeyId& key, const std::vector<std::uint8_t>& message,
    const std::vector<std::uint8_t>& signature) {
    const auto resolved = active_identities_.resolve_active(key);
    if (resolved.status != RelayActiveIdentityResolver::Status::Active ||
        !resolved.identity.has_value()) return false;
    return verify_spki(key, resolved.identity->canonical_spki_der,
                       message, signature);
}

bool WindowsRelayMessageVerifier::verify_spki(
    const PublicKeyId& key,
    const std::vector<std::uint8_t>& canonical_spki_der,
    const std::vector<std::uint8_t>& message,
    const std::vector<std::uint8_t>& signature) {
    identity::PublicIdentity identity;
    identity.spki_sha256 = key;
    identity.canonical_spki_der = canonical_spki_der;
    if (!identity::validate_public_identity(identity) || signature.size() != 64U)
        return false;
    return security::WindowsTlsIdentity::verify_message_sha256(
        canonical_spki_der, message.empty() ? nullptr : message.data(),
        message.size(), signature.data(), signature.size());
}

}  // namespace rmt::authorization
