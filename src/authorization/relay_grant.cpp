#include "rmt/authorization/relay_grant.h"

#include <algorithm>
#include <limits>
#include <optional>
#include <unordered_set>

#include "rmt/config/strict_json.h"
#include "rmt/platform/sha256.h"

namespace rmt::authorization {
namespace {

constexpr std::int64_t kMaxGrantLifetimeSeconds = 24 * 60 * 60;
constexpr std::size_t kMaxSignatureSize = 512;

RelayGrantFailure fail(RelayGrantError code, std::string context) {
    return RelayGrantFailure{code, std::move(context)};
}

template <std::size_t N>
bool all_zero(const std::array<std::uint8_t, N>& bytes) noexcept {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t value) { return value == 0; });
}

bool valid_namespace(std::string_view value) noexcept {
    if (value.empty() || value.size() > 64U) return false;
    return std::all_of(value.begin(), value.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '-' || c == '_';
    });
}

bool valid_subject_spki(const RelayGrant& grant) noexcept {
    static constexpr std::uint8_t kPrefix[] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE,
        0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
    if (grant.subject_spki_der.size() != 91U ||
        !std::equal(std::begin(kPrefix), std::end(kPrefix),
                    grant.subject_spki_der.begin())) return false;
    const auto digest_result = platform::sha256_bytes(
        grant.subject_spki_der.data(), grant.subject_spki_der.size());
    const auto* digest = frp::frp_value(digest_result);
    return digest != nullptr &&
           std::equal(digest->begin(), digest->end(),
                      grant.subject_remote_e.begin());
}

void put_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 24U));
    out.push_back(static_cast<std::uint8_t>(value >> 16U));
    out.push_back(static_cast<std::uint8_t>(value >> 8U));
    out.push_back(static_cast<std::uint8_t>(value));
}
void put_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>(value >> static_cast<unsigned>(shift)));
}
template <std::size_t N>
void append(std::vector<std::uint8_t>& out, const std::array<std::uint8_t, N>& value) {
    out.insert(out.end(), value.begin(), value.end());
}

std::variant<std::monostate, RelayGrantFailure> validate_fields(const RelayGrant& grant) {
    if (grant.version != 1) return fail(RelayGrantError::InvalidField, "unsupported grant version");
    if (all_zero(grant.grant_id) || all_zero(grant.issuer_remote_m) ||
        all_zero(grant.subject_remote_e) || all_zero(grant.audience_remote_s))
        return fail(RelayGrantError::InvalidField, "grant identities and ID must be non-zero");
    if (!valid_subject_spki(grant))
        return fail(RelayGrantError::InvalidField,
                    "subject SPKI DER is not canonical or does not match its pin");
    if (!valid_namespace(grant.tenant_namespace))
        return fail(RelayGrantError::InvalidField, "invalid tenant namespace");
    if (grant.scope != RelayScope::StcpRelay)
        return fail(RelayGrantError::WrongScope, "only the STCP relay scope is supported");
    if (grant.generation == 0 ||
        grant.generation > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
        return fail(RelayGrantError::InvalidField, "generation must be a positive signed 64-bit value");
    if (grant.not_before_unix < 0 || grant.expires_unix <= grant.not_before_unix ||
        grant.expires_unix - grant.not_before_unix > kMaxGrantLifetimeSeconds)
        return fail(RelayGrantError::InvalidField, "grant validity interval is invalid or exceeds 24 hours");
    return std::monostate{};
}

std::string nonce_key(const Nonce& nonce) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string result;
    result.reserve(nonce.size() * 2U);
    for (const auto byte : nonce) {
        result.push_back(kHex[byte >> 4U]);
        result.push_back(kHex[byte & 0x0fU]);
    }
    return result;
}

template <std::size_t N>
std::string hex_encode(const std::array<std::uint8_t, N>& value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(N * 2U);
    for (const auto byte : value) {
        out.push_back(kHex[byte >> 4U]);
        out.push_back(kHex[byte & 0x0fU]);
    }
    return out;
}

std::string hex_encode(const std::vector<std::uint8_t>& value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(value.size() * 2U);
    for (const auto byte : value) {
        out.push_back(kHex[byte >> 4U]);
        out.push_back(kHex[byte & 0x0fU]);
    }
    return out;
}

int hex_digit(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;  // Uppercase is rejected so the wire has one canonical form.
}

template <std::size_t N>
bool hex_decode_exact(std::string_view value, std::array<std::uint8_t, N>& out) {
    if (value.size() != N * 2U) return false;
    for (std::size_t i = 0; i < N; ++i) {
        const int high = hex_digit(value[i * 2U]);
        const int low = hex_digit(value[i * 2U + 1U]);
        if (high < 0 || low < 0) return false;
        out[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return true;
}

bool hex_decode_signature(std::string_view value, std::vector<std::uint8_t>& out) {
    if (value.empty() || value.size() > kMaxSignatureSize * 2U || (value.size() & 1U) != 0) return false;
    out.resize(value.size() / 2U);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int high = hex_digit(value[i * 2U]);
        const int low = hex_digit(value[i * 2U + 1U]);
        if (high < 0 || low < 0) return false;
        out[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return true;
}

const std::string* required_string(const rmt::config::JsonValue& root,
                                   std::string_view name) {
    const auto* value = root.find(name);
    return value == nullptr ? nullptr : value->try_as_string();
}

std::optional<std::uint64_t> required_u64(const rmt::config::JsonValue& root,
                                          std::string_view name) {
    const auto* value = root.find(name);
    const auto integer = value == nullptr ? std::optional<long long>{} : value->as_int();
    if (!integer.has_value() || *integer < 0) return std::nullopt;
    return static_cast<std::uint64_t>(*integer);
}

std::optional<std::int64_t> required_i64(const rmt::config::JsonValue& root,
                                         std::string_view name) {
    const auto* value = root.find(name);
    const auto integer = value == nullptr ? std::optional<long long>{} : value->as_int();
    if (!integer.has_value()) return std::nullopt;
    return static_cast<std::int64_t>(*integer);
}

std::variant<std::vector<std::uint8_t>, RelayGrantFailure> make_possession_message(
    const RelayGrant& grant, const PossessionChallenge& challenge) {
    const auto canonical = canonical_relay_grant(grant);
    const auto* canonical_bytes = std::get_if<std::vector<std::uint8_t>>(&canonical);
    if (canonical_bytes == nullptr) return std::get<RelayGrantFailure>(canonical);
    if (challenge.grant_id != grant.grant_id ||
        challenge.subject_remote_e != grant.subject_remote_e ||
        all_zero(challenge.nonce) || challenge.expires_unix < 0)
        return fail(RelayGrantError::ChallengeMismatch, "possession challenge does not bind this grant");
    static constexpr char kDomain[] = "RemoteTool/relay-possession/v1";
    std::vector<std::uint8_t> result(kDomain, kDomain + sizeof(kDomain) - 1U);
    append(result, challenge.grant_id);
    append(result, challenge.subject_remote_e);
    append(result, challenge.nonce);
    put_u64(result, static_cast<std::uint64_t>(challenge.expires_unix));
    put_u32(result, static_cast<std::uint32_t>(canonical_bytes->size()));
    result.insert(result.end(), canonical_bytes->begin(), canonical_bytes->end());
    return result;
}

}  // namespace

std::variant<std::vector<std::uint8_t>, RelayGrantFailure>
canonical_relay_grant(const RelayGrant& grant) {
    const auto checked = validate_fields(grant);
    if (const auto* error = std::get_if<RelayGrantFailure>(&checked)) return *error;
    static constexpr char kDomain[] = "RemoteTool/relay-grant/v1";
    std::vector<std::uint8_t> out(kDomain, kDomain + sizeof(kDomain) - 1U);
    out.push_back(grant.version);
    append(out, grant.grant_id);
    append(out, grant.issuer_remote_m);
    append(out, grant.subject_remote_e);
    put_u32(out, static_cast<std::uint32_t>(grant.subject_spki_der.size()));
    out.insert(out.end(), grant.subject_spki_der.begin(),
               grant.subject_spki_der.end());
    append(out, grant.audience_remote_s);
    put_u32(out, static_cast<std::uint32_t>(grant.tenant_namespace.size()));
    out.insert(out.end(), grant.tenant_namespace.begin(), grant.tenant_namespace.end());
    put_u32(out, static_cast<std::uint32_t>(grant.scope));
    put_u64(out, grant.generation);
    put_u64(out, static_cast<std::uint64_t>(grant.not_before_unix));
    put_u64(out, static_cast<std::uint64_t>(grant.expires_unix));
    return out;
}

std::variant<std::string, RelayGrantFailure> encode_relay_grant_wire(
    const RelayGrant& grant) {
    const auto checked = validate_fields(grant);
    if (const auto* error = std::get_if<RelayGrantFailure>(&checked)) return *error;
    if (grant.signature.empty() || grant.signature.size() > kMaxSignatureSize)
        return fail(RelayGrantError::InvalidField, "wire grant signature size is invalid");
    std::string out = "{\"version\":1,\"grant_id\":\"" + hex_encode(grant.grant_id) +
        "\",\"issuer_remote_m\":\"" + hex_encode(grant.issuer_remote_m) +
        "\",\"subject_remote_e\":\"" + hex_encode(grant.subject_remote_e) +
        "\",\"subject_spki_der\":\"" + hex_encode(grant.subject_spki_der) +
        "\",\"audience_remote_s\":\"" + hex_encode(grant.audience_remote_s) +
        "\",\"tenant_namespace\":\"" + grant.tenant_namespace +
        "\",\"scope\":\"stcp-relay\",\"generation\":" + std::to_string(grant.generation) +
        ",\"not_before_unix\":" + std::to_string(grant.not_before_unix) +
        ",\"expires_unix\":" + std::to_string(grant.expires_unix) +
        ",\"signature\":\"" + hex_encode(grant.signature) + "\"}";
    if (out.size() > kMaxRelayGrantWireSize)
        return fail(RelayGrantError::InvalidField, "wire grant exceeds 4096 bytes");
    return out;
}

std::variant<RelayGrant, RelayGrantFailure> decode_relay_grant_wire(
    std::string_view wire) {
    if (wire.empty() || wire.size() > kMaxRelayGrantWireSize)
        return fail(RelayGrantError::InvalidField, "wire grant size is invalid");
    auto parsed = rmt::config::parse_json(wire, {4, 32});
    const auto* root = rmt::config::try_get_json_value(parsed);
    if (root == nullptr || root->try_as_object() == nullptr)
        return fail(RelayGrantError::InvalidField, "wire grant must be strict JSON object");
    static const std::unordered_set<std::string> kFields{
        "version", "grant_id", "issuer_remote_m", "subject_remote_e", "subject_spki_der", "audience_remote_s",
        "tenant_namespace", "scope", "generation", "not_before_unix", "expires_unix", "signature"};
    if (root->try_as_object()->size() != kFields.size())
        return fail(RelayGrantError::InvalidField, "wire grant has missing or extra fields");
    for (const auto& field : *root->try_as_object())
        if (kFields.count(field.first) == 0)
            return fail(RelayGrantError::InvalidField, "unknown wire grant field: " + field.first);
    const auto version = required_u64(*root, "version");
    const auto generation = required_u64(*root, "generation");
    const auto not_before = required_i64(*root, "not_before_unix");
    const auto expires = required_i64(*root, "expires_unix");
    const auto* grant_id = required_string(*root, "grant_id");
    const auto* issuer = required_string(*root, "issuer_remote_m");
    const auto* subject = required_string(*root, "subject_remote_e");
    const auto* subject_spki = required_string(*root, "subject_spki_der");
    const auto* audience = required_string(*root, "audience_remote_s");
    const auto* tenant = required_string(*root, "tenant_namespace");
    const auto* scope = required_string(*root, "scope");
    const auto* signature = required_string(*root, "signature");
    if (!version.has_value() || *version != 1 || !generation.has_value() ||
        !not_before.has_value() || !expires.has_value() || grant_id == nullptr || issuer == nullptr ||
        subject == nullptr || subject_spki == nullptr || audience == nullptr || tenant == nullptr || scope == nullptr ||
        signature == nullptr || *scope != "stcp-relay")
        return fail(RelayGrantError::InvalidField, "wire grant field type or value is invalid");
    RelayGrant grant;
    grant.version = 1;
    grant.tenant_namespace = *tenant;
    grant.scope = RelayScope::StcpRelay;
    grant.generation = *generation;
    grant.not_before_unix = *not_before;
    grant.expires_unix = *expires;
    if (!hex_decode_exact(*grant_id, grant.grant_id) ||
        !hex_decode_exact(*issuer, grant.issuer_remote_m) ||
        !hex_decode_exact(*subject, grant.subject_remote_e) ||
        !hex_decode_signature(*subject_spki, grant.subject_spki_der) ||
        !hex_decode_exact(*audience, grant.audience_remote_s) ||
        !hex_decode_signature(*signature, grant.signature))
        return fail(RelayGrantError::InvalidField, "wire grant hex is non-canonical or has wrong length");
    if (grant.subject_spki_der.size() != 91U)
        return fail(RelayGrantError::InvalidField,
                    "wire grant subject SPKI DER has wrong length");
    const auto checked = validate_fields(grant);
    if (const auto* error = std::get_if<RelayGrantFailure>(&checked)) return *error;
    return grant;
}

std::variant<RelayGrant, RelayGrantFailure> sign_relay_grant(
    RelayGrant unsigned_grant, MessageSigner& signer) {
    if (!unsigned_grant.signature.empty())
        return fail(RelayGrantError::InvalidField, "grant must be unsigned before signing");
    const auto canonical = canonical_relay_grant(unsigned_grant);
    const auto* bytes = std::get_if<std::vector<std::uint8_t>>(&canonical);
    if (bytes == nullptr) return std::get<RelayGrantFailure>(canonical);
    if (!signer.sign(*bytes, unsigned_grant.signature) || unsigned_grant.signature.empty() ||
        unsigned_grant.signature.size() > kMaxSignatureSize) {
        unsigned_grant.signature.clear();
        return fail(RelayGrantError::SigningFailed, "mature signing provider failed");
    }
    return unsigned_grant;
}

std::variant<std::monostate, RelayGrantFailure> verify_relay_grant(
    const RelayGrant& grant, const RelayGrantExpectation& expected,
    MessageVerifier& issuer_verifier, const GrantRevocationSource& revocations) {
    const auto canonical = canonical_relay_grant(grant);
    const auto* bytes = std::get_if<std::vector<std::uint8_t>>(&canonical);
    if (bytes == nullptr) return std::get<RelayGrantFailure>(canonical);
    if (grant.signature.empty() || grant.signature.size() > kMaxSignatureSize ||
        !issuer_verifier.verify(grant.issuer_remote_m, *bytes, grant.signature))
        return fail(RelayGrantError::SignatureInvalid, "issuer signature was rejected");
    if (grant.issuer_remote_m != expected.issuer_remote_m)
        return fail(RelayGrantError::WrongIssuer, "grant issuer is not bound RemoteM");
    if (grant.subject_remote_e != expected.subject_remote_e)
        return fail(RelayGrantError::WrongSubject, "grant subject is not connecting RemoteE");
    if (grant.audience_remote_s != expected.audience_remote_s)
        return fail(RelayGrantError::WrongAudience, "grant audience is not this RemoteS");
    if (grant.tenant_namespace != expected.tenant_namespace)
        return fail(RelayGrantError::WrongNamespace, "cross-tenant namespace denied");
    if (grant.scope != expected.required_scope)
        return fail(RelayGrantError::WrongScope, "grant scope denied");
    if (grant.generation != expected.generation)
        return fail(RelayGrantError::WrongGeneration, "stale or future grant generation denied");
    if (expected.now_unix < grant.not_before_unix)
        return fail(RelayGrantError::NotYetValid, "grant is not yet valid");
    if (expected.now_unix >= grant.expires_unix)
        return fail(RelayGrantError::Expired, "grant has expired");
    const auto revocation_status = revocations.status(
        grant.grant_id, grant.issuer_remote_m, grant.subject_remote_e, grant.generation);
    if (revocation_status != GrantRevocationSource::Status::NotRevoked)
        return fail(RelayGrantError::Revoked,
                    revocation_status == GrantRevocationSource::Status::Revoked
                        ? "grant or identity is revoked"
                        : "revocation state is unavailable; default deny");
    return std::monostate{};
}

PossessionChallengeLedger::PossessionChallengeLedger(
    NonceSource& nonce_source, std::size_t capacity, std::int64_t lifetime_seconds)
    : nonce_source_(nonce_source), capacity_(capacity), lifetime_seconds_(lifetime_seconds) {}

std::variant<std::vector<std::uint8_t>, RelayGrantFailure>
canonical_possession_message(const RelayGrant& grant,
                             const PossessionChallenge& challenge) {
    return make_possession_message(grant, challenge);
}

std::variant<std::vector<std::uint8_t>, RelayGrantFailure>
sign_possession_proof(const RelayGrant& grant,
                      const PossessionChallenge& challenge,
                      MessageSigner& subject_signer) {
    const auto message = make_possession_message(grant, challenge);
    const auto* bytes = std::get_if<std::vector<std::uint8_t>>(&message);
    if (bytes == nullptr) return std::get<RelayGrantFailure>(message);
    std::vector<std::uint8_t> signature;
    if (!subject_signer.sign(*bytes, signature) || signature.empty() || signature.size() > kMaxSignatureSize)
        return fail(RelayGrantError::SigningFailed, "subject possession signing failed");
    return signature;
}

std::variant<PossessionChallenge, RelayGrantFailure> PossessionChallengeLedger::issue(
    const GrantId& grant_id, const PublicKeyId& subject_remote_e, std::int64_t now_unix) {
    if (capacity_ == 0 || lifetime_seconds_ <= 0 || lifetime_seconds_ > 300 || now_unix < 0 ||
        all_zero(grant_id) || all_zero(subject_remote_e))
        return fail(RelayGrantError::InvalidField, "invalid challenge parameters");
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = pending_.begin(); it != pending_.end();) {
        if (it->second.expires_unix <= now_unix) it = pending_.erase(it);
        else ++it;
    }
    if (pending_.size() >= capacity_)
        return fail(RelayGrantError::CapacityExceeded, "challenge ledger is full");
    if (now_unix > std::numeric_limits<std::int64_t>::max() - lifetime_seconds_)
        return fail(RelayGrantError::InvalidField, "challenge expiry overflow");
    PossessionChallenge challenge{grant_id, subject_remote_e, {}, now_unix + lifetime_seconds_};
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (!nonce_source_.fill(challenge.nonce))
            return fail(RelayGrantError::RandomFailed, "cryptographic nonce provider failed");
        if (all_zero(challenge.nonce)) continue;
        const auto key = nonce_key(challenge.nonce);
        if (pending_.find(key) == pending_.end()) {
            pending_.emplace(key, Pending{grant_id, subject_remote_e, challenge.expires_unix});
            return challenge;
        }
    }
    return fail(RelayGrantError::RandomFailed, "nonce provider repeated or returned zero");
}

std::variant<std::monostate, RelayGrantFailure>
PossessionChallengeLedger::verify_and_consume(
    const RelayGrant& grant, const PossessionChallenge& challenge,
    std::int64_t now_unix, const std::vector<std::uint8_t>& proof,
    MessageVerifier& subject_verifier) {
    const auto key = nonce_key(challenge.nonce);
    Pending pending;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = pending_.find(key);
        if (found == pending_.end())
            return fail(RelayGrantError::UnknownChallenge,
                        "challenge is unknown or already consumed");
        pending = found->second;
        pending_.erase(found);
    }
    if (now_unix < 0 || now_unix >= pending.expires_unix ||
        challenge.expires_unix != pending.expires_unix)
        return fail(RelayGrantError::ChallengeExpired, "challenge has expired");
    if (challenge.grant_id != pending.grant_id || challenge.subject_remote_e != pending.subject ||
        grant.grant_id != pending.grant_id || grant.subject_remote_e != pending.subject)
        return fail(RelayGrantError::ChallengeMismatch, "challenge binding mismatch");
    if (proof.empty() || proof.size() > kMaxSignatureSize)
        return fail(RelayGrantError::PossessionInvalid, "invalid proof size");
    const auto canonical = canonical_relay_grant(grant);
    if (const auto* invalid = std::get_if<RelayGrantFailure>(&canonical)) return *invalid;
    const auto message_result = make_possession_message(grant, challenge);
    const auto* message = std::get_if<std::vector<std::uint8_t>>(&message_result);
    if (message == nullptr) return std::get<RelayGrantFailure>(message_result);
    if (!subject_verifier.verify_spki(grant.subject_remote_e,
                                      grant.subject_spki_der,
                                      *message, proof))
        return fail(RelayGrantError::PossessionInvalid, "subject possession proof rejected");
    return std::monostate{};
}

}  // namespace rmt::authorization
