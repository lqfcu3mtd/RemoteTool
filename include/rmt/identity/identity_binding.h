#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "rmt/security/pairing_transcript.h"

namespace rmt::identity {

inline constexpr std::size_t kBindingIdSize = 16;
inline constexpr std::size_t kNamespaceIdSize = 16;

using BindingId = std::array<std::uint8_t, kBindingIdSize>;
using NamespaceId = std::array<std::uint8_t, kNamespaceIdSize>;

enum class PairingKind { RemoteMRemoteE, RemoteMRemoteS };
enum class IdentityRole { RemoteM, RemoteE, RemoteS };
enum class IdentityAlgorithm { EcdsaP256 };

struct PublicIdentity {
    IdentityAlgorithm algorithm = IdentityAlgorithm::EcdsaP256;
    security::PairingSpkiPin spki_sha256{};
    // Canonical X.509 SubjectPublicKeyInfo DER. This is public material and is
    // persisted so possession/grant signatures remain verifiable offline.
    std::vector<std::uint8_t> canonical_spki_der;
};

struct IdentityBinding {
    BindingId binding_id{};
    PairingKind kind = PairingKind::RemoteMRemoteE;
    IdentityRole local_role = IdentityRole::RemoteM;
    // Opaque platform key name, never private key bytes.
    std::string local_key_reference;
    PublicIdentity remote_m_identity;
    PublicIdentity peer_identity;
    // Human-readable metadata only. It is deliberately absent from every
    // identity comparison and authorization key.
    std::string peer_display_name;
    std::optional<NamespaceId> remote_m_namespace;
    std::int64_t created_unix_ms = 0;
    std::uint64_t generation = 1;
    bool revoked = false;
};

enum class IdentityBindingErrorCode {
    InvalidJson,
    InvalidSchema,
    InvalidBindingId,
    InvalidKind,
    InvalidIdentity,
    InvalidDisplayName,
    InvalidNamespace,
    InvalidTimestamp,
    InvalidGeneration,
};

struct IdentityBindingError {
    IdentityBindingErrorCode code = IdentityBindingErrorCode::InvalidJson;
    std::string message;
};

using IdentityBindingResult =
    std::variant<IdentityBinding, IdentityBindingError>;

[[nodiscard]] std::optional<IdentityBindingError> validate_identity_binding(
    const IdentityBinding& binding);
[[nodiscard]] bool validate_public_identity(
    const PublicIdentity& identity) noexcept;
[[nodiscard]] std::variant<std::string, IdentityBindingError>
encode_identity_binding(const IdentityBinding& binding);
[[nodiscard]] IdentityBindingResult decode_identity_binding(
    std::string_view json);

}  // namespace rmt::identity
