#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

namespace rmt::authorization {

using PublicKeyId = std::array<std::uint8_t, 32>;
using GrantId = std::array<std::uint8_t, 16>;
using Nonce = std::array<std::uint8_t, 32>;

enum class RelayScope : std::uint32_t {
    StcpRelay = 1U,
};

struct RelayGrant {
    std::uint8_t version = 1;
    GrantId grant_id{};
    PublicKeyId issuer_remote_m{};
    PublicKeyId subject_remote_e{};
    // Canonical 91-byte id-ecPublicKey/prime256v1 SubjectPublicKeyInfo DER.
    // It is signed as part of the grant and must hash to subject_remote_e.
    std::vector<std::uint8_t> subject_spki_der;
    PublicKeyId audience_remote_s{};
    std::string tenant_namespace;
    RelayScope scope = RelayScope::StcpRelay;
    std::uint64_t generation = 0;
    std::int64_t not_before_unix = 0;
    std::int64_t expires_unix = 0;
    std::vector<std::uint8_t> signature;
};

enum class RelayGrantError {
    InvalidField,
    SigningFailed,
    SignatureInvalid,
    WrongIssuer,
    WrongSubject,
    WrongAudience,
    WrongNamespace,
    WrongScope,
    WrongGeneration,
    NotYetValid,
    Expired,
    Revoked,
    RandomFailed,
    UnknownChallenge,
    ChallengeExpired,
    ChallengeMismatch,
    PossessionInvalid,
    CapacityExceeded,
};

struct RelayGrantFailure {
    RelayGrantError code = RelayGrantError::InvalidField;
    std::string context;
};

constexpr std::size_t kMaxRelayGrantWireSize = 4096;

std::variant<std::string, RelayGrantFailure> encode_relay_grant_wire(
    const RelayGrant& grant);
std::variant<RelayGrant, RelayGrantFailure> decode_relay_grant_wire(
    std::string_view wire);

class MessageSigner {
public:
    virtual ~MessageSigner() = default;
    virtual bool sign(const std::vector<std::uint8_t>& message,
                      std::vector<std::uint8_t>& signature) = 0;
};

class MessageVerifier {
public:
    virtual ~MessageVerifier() = default;
    virtual bool verify(const PublicKeyId& key,
                        const std::vector<std::uint8_t>& message,
                        const std::vector<std::uint8_t>& signature) = 0;
    virtual bool verify_spki(const PublicKeyId& key,
                             const std::vector<std::uint8_t>& canonical_spki_der,
                             const std::vector<std::uint8_t>& message,
                             const std::vector<std::uint8_t>& signature) = 0;
};

class GrantRevocationSource {
public:
    enum class Status { NotRevoked, Revoked, Unavailable };
    virtual ~GrantRevocationSource() = default;
    virtual Status status(const GrantId& grant_id,
                          const PublicKeyId& issuer,
                          const PublicKeyId& subject,
                          std::uint64_t generation) const = 0;
};

class NonceSource {
public:
    virtual ~NonceSource() = default;
    virtual bool fill(Nonce& nonce) = 0;
};

std::variant<RelayGrant, RelayGrantFailure> sign_relay_grant(
    RelayGrant unsigned_grant, MessageSigner& signer);

// Stable, domain-separated signed bytes; signature itself is excluded.
std::variant<std::vector<std::uint8_t>, RelayGrantFailure>
canonical_relay_grant(const RelayGrant& grant);

struct RelayGrantExpectation {
    PublicKeyId issuer_remote_m{};
    PublicKeyId subject_remote_e{};
    PublicKeyId audience_remote_s{};
    std::string tenant_namespace;
    RelayScope required_scope = RelayScope::StcpRelay;
    std::uint64_t generation = 0;
    std::int64_t now_unix = 0;
};

std::variant<std::monostate, RelayGrantFailure> verify_relay_grant(
    const RelayGrant& grant,
    const RelayGrantExpectation& expected,
    MessageVerifier& issuer_verifier,
    const GrantRevocationSource& revocations);

struct PossessionChallenge {
    GrantId grant_id{};
    PublicKeyId subject_remote_e{};
    Nonce nonce{};
    std::int64_t expires_unix = 0;
};

std::variant<std::vector<std::uint8_t>, RelayGrantFailure>
canonical_possession_message(const RelayGrant& grant,
                             const PossessionChallenge& challenge);
std::variant<std::vector<std::uint8_t>, RelayGrantFailure>
sign_possession_proof(const RelayGrant& grant,
                      const PossessionChallenge& challenge,
                      MessageSigner& subject_signer);

class PossessionChallengeLedger {
public:
    explicit PossessionChallengeLedger(NonceSource& nonce_source,
                                       std::size_t capacity = 1024,
                                       std::int64_t lifetime_seconds = 60);

    std::variant<PossessionChallenge, RelayGrantFailure> issue(
        const GrantId& grant_id, const PublicKeyId& subject_remote_e,
        std::int64_t now_unix);

    // Single-use even when proof verification fails: an attacker cannot retry a
    // guessed proof against the same server challenge.
    std::variant<std::monostate, RelayGrantFailure> verify_and_consume(
        const RelayGrant& grant, const PossessionChallenge& challenge,
        std::int64_t now_unix, const std::vector<std::uint8_t>& proof,
        MessageVerifier& subject_verifier);

private:
    struct Pending {
        GrantId grant_id{};
        PublicKeyId subject{};
        std::int64_t expires_unix = 0;
    };
    NonceSource& nonce_source_;
    std::size_t capacity_;
    std::int64_t lifetime_seconds_;
    std::mutex mutex_;
    std::unordered_map<std::string, Pending> pending_;
};

}  // namespace rmt::authorization
