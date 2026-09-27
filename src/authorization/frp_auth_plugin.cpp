#include "rmt/authorization/frp_auth_plugin.h"

#include <asio.hpp>

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <limits>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include "rmt/config/strict_json.h"
#include "rmt/config/json_writer.h"

namespace rmt::authorization {
namespace {

using config::JsonObject;
using config::JsonValue;

constexpr std::string_view kApiVersion = "0.1.0";
constexpr std::string_view kFrpVersion = "0.69.1";
constexpr std::string_view kDeniedReason = "authorization denied";
constexpr std::size_t kMaxSignatureBytes = 512;

struct ParsedRequest {
    std::string op;
    JsonObject content;
};

bool exact_fields(const JsonObject& object,
                  std::initializer_list<std::string_view> allowed,
                  std::initializer_list<std::string_view> required = {}) {
    for (const auto required_name : required) {
        if (std::none_of(object.begin(), object.end(), [&](const auto& item) {
                return item.first == required_name;
            })) return false;
    }
    for (const auto& item : object) {
        if (std::none_of(allowed.begin(), allowed.end(), [&](const auto name) {
                return item.first == name;
            })) return false;
    }
    return true;
}

const std::string* string_field(const JsonObject& object,
                                std::string_view name) {
    const auto it = std::find_if(object.begin(), object.end(), [&](const auto& v) {
        return v.first == name;
    });
    return it == object.end() ? nullptr : it->second.try_as_string();
}

const JsonValue* field(const JsonObject& object, std::string_view name) {
    const auto it = std::find_if(object.begin(), object.end(), [&](const auto& v) {
        return v.first == name;
    });
    return it == object.end() ? nullptr : &it->second;
}

bool valid_run_id(std::string_view value) {
    return !value.empty() && value.size() <= 128U &&
           std::all_of(value.begin(), value.end(), [](unsigned char c) {
               return std::isalnum(c) != 0 || c == '-' || c == '_';
           });
}

bool valid_namespace(std::string_view value) {
    return !value.empty() && value.size() <= 64U &&
           std::all_of(value.begin(), value.end(), [](unsigned char c) {
               return std::isalnum(c) != 0 || c == '-' || c == '_';
           });
}

bool valid_opaque(std::string_view value, std::size_t maximum) {
    return !value.empty() && value.size() <= maximum &&
           std::all_of(value.begin(), value.end(), [](unsigned char c) {
               return std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.';
           });
}

std::optional<ParsedRequest> parse_request(std::string_view body) {
    auto parsed = config::parse_json(body, {16, 1024});
    const auto* root = config::try_get_json_value(parsed);
    const auto* object = root == nullptr ? nullptr : root->try_as_object();
    if (object == nullptr ||
        !exact_fields(*object, {"version", "op", "content"},
                      {"version", "op", "content"})) return std::nullopt;
    const auto* version = string_field(*object, "version");
    const auto* op = string_field(*object, "op");
    const auto* content_value = field(*object, "content");
    const auto* content = content_value == nullptr
                              ? nullptr
                              : content_value->try_as_object();
    if (version == nullptr || *version != kApiVersion || op == nullptr ||
        content == nullptr || (*op != "Login" && *op != "NewProxy" &&
                               *op != "NewWorkConn")) return std::nullopt;
    return ParsedRequest{*op, *content};
}

std::optional<std::vector<std::uint8_t>> decode_base64url(
    std::string_view text, std::size_t maximum) {
    if (text.empty() || text.size() > ((maximum + 2U) / 3U) * 4U) return std::nullopt;
    if (text.find('=') != std::string_view::npos) return std::nullopt;
    std::string normalized;
    normalized.reserve(text.size() + 3U);
    for (const char c : text) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9')) normalized.push_back(c);
        else if (c == '-') normalized.push_back('+');
        else if (c == '_') normalized.push_back('/');
        else return std::nullopt;
    }
    const std::size_t remainder = normalized.size() % 4U;
    if (remainder == 1U) return std::nullopt;
    if (remainder != 0U) normalized.append(4U - remainder, '=');

    auto digit = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<std::uint8_t> output;
    output.reserve((normalized.size() / 4U) * 3U);
    for (std::size_t i = 0; i < normalized.size(); i += 4U) {
        const int a = digit(normalized[i]);
        const int b = digit(normalized[i + 1U]);
        const int c = normalized[i + 2U] == '=' ? -2 : digit(normalized[i + 2U]);
        const int d = normalized[i + 3U] == '=' ? -2 : digit(normalized[i + 3U]);
        if (a < 0 || b < 0 || c == -1 || d == -1 ||
            (c == -2 && d != -2) || (c == -2 && (b & 15) != 0) ||
            (d == -2 && c >= 0 && (c & 3) != 0)) return std::nullopt;
        output.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
        if (c >= 0) {
            output.push_back(static_cast<std::uint8_t>((b << 4) | (c >> 2)));
            if (d >= 0) output.push_back(static_cast<std::uint8_t>((c << 6) | d));
        }
    }
    if (output.size() > maximum) return std::nullopt;
    return output;
}

std::string encode_base64url(const std::uint8_t* data, std::size_t size) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string output;
    output.reserve((size * 4U + 2U) / 3U);
    std::uint32_t accumulator = 0;
    int bits = 0;
    for (std::size_t i = 0; i < size; ++i) {
        accumulator = (accumulator << 8U) | data[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            output.push_back(kAlphabet[(accumulator >> bits) & 63U]);
        }
    }
    if (bits != 0)
        output.push_back(kAlphabet[(accumulator << (6 - bits)) & 63U]);
    return output;
}

std::optional<std::string> generate_run_id() {
    std::array<std::uint8_t, 24> bytes{};
    if (!BCRYPT_SUCCESS(::BCryptGenRandom(nullptr, bytes.data(),
        static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ||
        std::all_of(bytes.begin(), bytes.end(),
                    [](std::uint8_t byte) { return byte == 0U; }))
        return std::nullopt;
    return encode_base64url(bytes.data(), bytes.size());
}

template <std::size_t N>
bool all_zero(const std::array<std::uint8_t, N>& value) {
    return std::all_of(value.begin(), value.end(),
                       [](std::uint8_t byte) { return byte == 0U; });
}

template <std::size_t N>
void append_bytes(std::vector<std::uint8_t>& out,
                  const std::array<std::uint8_t, N>& value) {
    out.insert(out.end(), value.begin(), value.end());
}

void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>(value >> shift));
}

void append_string(std::vector<std::uint8_t>& out, std::string_view value) {
    out.push_back(static_cast<std::uint8_t>(value.size() >> 8U));
    out.push_back(static_cast<std::uint8_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
}

std::string success_response() {
    return "{\"reject\":false,\"reject_reason\":\"\",\"unchange\":true,\"content\":null}";
}

std::string changed_success_response(const JsonObject& content) {
    const auto encoded = config::write_json(JsonValue::make_object(content));
    if (encoded.empty()) return {};
    return "{\"reject\":false,\"reject_reason\":\"\",\"unchange\":false,\"content\":" +
           encoded + "}";
}

std::string reject_response() {
    return "{\"reject\":true,\"reject_reason\":\"authorization denied\",\"unchange\":true,\"content\":null}";
}

bool string_map(const JsonValue* value, std::size_t maximum_entries,
                std::size_t maximum_value) {
    const auto* object = value == nullptr ? nullptr : value->try_as_object();
    if (object == nullptr || object->size() > maximum_entries) return false;
    for (const auto& entry : *object) {
        if (!valid_opaque(entry.first, 64U)) return false;
        const auto* text = entry.second.try_as_string();
        if (text == nullptr || text->size() > maximum_value) return false;
    }
    return true;
}

bool auth_metadata_shape(const JsonValue* value, FrpClientRole role) {
    const auto* object = value == nullptr ? nullptr : value->try_as_object();
    if (object == nullptr) return false;
    const auto allowed_m = {std::string_view("rmtRole"),
                            std::string_view("rmtChallenge"),
                            std::string_view("rmtProof")};
    const auto allowed_e = {std::string_view("rmtRole"),
                            std::string_view("rmtGrant"),
                            std::string_view("rmtChallenge"),
                            std::string_view("rmtProof")};
    const auto& allowed = role == FrpClientRole::RemoteM ? allowed_m : allowed_e;
    if (object->size() != allowed.size()) return false;
    for (const auto name : allowed) {
        const auto* text = string_field(*object, name);
        if (text == nullptr || text->empty() || text->size() > 8192U) return false;
    }
    const auto* role_text = string_field(*object, "rmtRole");
    return role_text != nullptr &&
           *role_text == (role == FrpClientRole::RemoteM ? "remote_m" : "remote_e") &&
           std::all_of(object->begin(), object->end(), [&](const auto& entry) {
               return std::find(allowed.begin(), allowed.end(), entry.first) !=
                      allowed.end();
           });
}

struct LoginMetadata {
    FrpClientRole role = FrpClientRole::RemoteE;
    std::string challenge;
    std::string proof;
    std::optional<std::string> grant;
};

std::optional<LoginMetadata> login_metadata(const JsonObject& content) {
    const auto* value = field(content, "metas");
    const auto* metas = value == nullptr ? nullptr : value->try_as_object();
    if (metas == nullptr) return std::nullopt;
    const auto* role = string_field(*metas, "rmtRole");
    const auto* challenge = string_field(*metas, "rmtChallenge");
    const auto* proof = string_field(*metas, "rmtProof");
    if (role == nullptr || challenge == nullptr || proof == nullptr ||
        !valid_opaque(*challenge, 256U) || proof->size() > 1024U) return std::nullopt;
    if (*role == "remote_m") {
        if (!exact_fields(*metas, {"rmtRole", "rmtChallenge", "rmtProof"},
                          {"rmtRole", "rmtChallenge", "rmtProof"})) return std::nullopt;
        return LoginMetadata{FrpClientRole::RemoteM, *challenge, *proof, std::nullopt};
    }
    if (*role == "remote_e") {
        const auto* grant = string_field(*metas, "rmtGrant");
        if (grant == nullptr || grant->size() > 8192U ||
            !exact_fields(*metas,
                          {"rmtRole", "rmtGrant", "rmtChallenge", "rmtProof"},
                          {"rmtRole", "rmtGrant", "rmtChallenge", "rmtProof"}))
            return std::nullopt;
        return LoginMetadata{FrpClientRole::RemoteE, *challenge, *proof, *grant};
    }
    return std::nullopt;
}

bool optional_type(const JsonObject& object, std::string_view name,
                   config::JsonType type) {
    const auto* value = field(object, name);
    return value == nullptr || value->type() == type;
}

bool validate_login_schema(const JsonObject& content) {
    if (!exact_fields(content,
                      {"version", "hostname", "os", "arch", "user",
                       "privilege_key", "timestamp", "run_id", "client_id",
                       "metas", "client_spec", "pool_count", "client_address"},
                      {"version", "user", "client_id", "metas"})) return false;
    const auto* version = string_field(content, "version");
    const auto* user = string_field(content, "user");
    const auto* run_id = string_field(content, "run_id");
    const auto* client_id = string_field(content, "client_id");
    const auto* run_id_value = field(content, "run_id");
    if (version == nullptr || *version != kFrpVersion || user == nullptr ||
        user->size() > 128U || (run_id_value != nullptr && run_id == nullptr) ||
        (run_id != nullptr && !run_id->empty() && !valid_run_id(*run_id)) ||
        client_id == nullptr ||
        !valid_opaque(*client_id, 128U)) return false;
    for (const auto name : {"hostname", "os", "arch", "privilege_key", "client_id",
                            "client_address"}) {
        if (!optional_type(content, name, config::JsonType::String)) return false;
        const auto* text = string_field(content, name);
        if (text != nullptr && text->size() > 512U) return false;
    }
    if (!optional_type(content, "timestamp", config::JsonType::Int) ||
        !optional_type(content, "pool_count", config::JsonType::Int)) return false;
    const auto* spec_value = field(content, "client_spec");
    if (spec_value != nullptr) {
        const auto* spec = spec_value->try_as_object();
        if (spec == nullptr || !spec->empty()) return false;
    }
    return true;
}

bool validate_user_info(const JsonObject& object, std::string_view expected_user,
                        std::string_view expected_run, FrpClientRole role) {
    if (!exact_fields(object, {"user", "metas", "run_id"},
                      {"user", "metas", "run_id"})) return false;
    const auto* user = string_field(object, "user");
    const auto* run = string_field(object, "run_id");
    return user != nullptr && *user == expected_user && run != nullptr &&
           *run == expected_run && auth_metadata_shape(field(object, "metas"), role);
}

bool lower_hex32(std::string_view text) {
    return text.size() == 32U && std::all_of(text.begin(), text.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

}  // namespace

struct WindowsFrpLoginChallengeLedger::Impl {
    std::size_t capacity;
    std::int64_t lifetime_seconds;
    std::mutex mutex;
    std::unordered_map<std::string, FrpLoginChallenge> pending;
    std::unordered_map<std::string, std::int64_t> consumed;

    Impl(std::size_t configured_capacity, std::int64_t configured_lifetime)
        : capacity(configured_capacity), lifetime_seconds(configured_lifetime) {}

    void purge(std::int64_t now) {
        for (auto it = pending.begin(); it != pending.end();) {
            if (it->second.expires_unix <= now) it = pending.erase(it);
            else ++it;
        }
        for (auto it = consumed.begin(); it != consumed.end();) {
            if (it->second <= now) it = consumed.erase(it);
            else ++it;
        }
    }
};

WindowsFrpLoginChallengeLedger::WindowsFrpLoginChallengeLedger(
    std::size_t capacity, std::int64_t lifetime_seconds)
    : impl_(std::make_unique<Impl>(capacity, lifetime_seconds)) {}

WindowsFrpLoginChallengeLedger::~WindowsFrpLoginChallengeLedger() = default;

std::variant<FrpLoginChallenge, FrpChallengeIssueError>
WindowsFrpLoginChallengeLedger::issue(const FrpLoginChallengeSeed& seed,
                                      std::int64_t now_unix) {
    if (impl_->capacity == 0U || impl_->capacity > 65536U ||
        impl_->lifetime_seconds <= 0 || impl_->lifetime_seconds > 3600 ||
        now_unix < 0 ||
        now_unix > std::numeric_limits<std::int64_t>::max() -
                       impl_->lifetime_seconds ||
        !valid_namespace(seed.tenant_namespace) || all_zero(seed.identity) ||
        (seed.role == FrpClientRole::RemoteM &&
         (!all_zero(seed.issuer_remote_m) || !all_zero(seed.grant_id))) ||
        (seed.role == FrpClientRole::RemoteE &&
         (all_zero(seed.issuer_remote_m) || all_zero(seed.grant_id))))
        return FrpChallengeIssueError::InvalidField;

    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->purge(now_unix);
    if (impl_->pending.size() + impl_->consumed.size() >= impl_->capacity)
        return FrpChallengeIssueError::CapacityExceeded;
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::array<std::uint8_t, 32> token_bytes{};
        Nonce nonce{};
        if (!BCRYPT_SUCCESS(::BCryptGenRandom(nullptr, token_bytes.data(),
                static_cast<ULONG>(token_bytes.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ||
            !BCRYPT_SUCCESS(::BCryptGenRandom(nullptr, nonce.data(),
                static_cast<ULONG>(nonce.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
            return FrpChallengeIssueError::RandomUnavailable;
        if (all_zero(token_bytes) || all_zero(nonce)) continue;
        const auto token = encode_base64url(token_bytes.data(), token_bytes.size());
        if (impl_->pending.count(token) != 0U ||
            impl_->consumed.count(token) != 0U) continue;
        FrpLoginChallenge challenge{token, seed.role, seed.identity,
                                    seed.issuer_remote_m, seed.grant_id, nonce,
                                    seed.tenant_namespace,
                                    now_unix + impl_->lifetime_seconds};
        impl_->pending.emplace(token, challenge);
        return challenge;
    }
    return FrpChallengeIssueError::RandomUnavailable;
}

FrpLoginChallengeLedger::Result WindowsFrpLoginChallengeLedger::consume(
    std::string_view token, std::int64_t now_unix) {
    if (token.empty() || token.size() > 256U || now_unix < 0)
        return {Status::Unknown, std::nullopt};
    std::lock_guard<std::mutex> lock(impl_->mutex);
    auto it = impl_->pending.find(std::string(token));
    if (it == impl_->pending.end()) {
        impl_->purge(now_unix);
        return {Status::Unknown, std::nullopt};
    }
    auto challenge = it->second;
    impl_->pending.erase(it);
    if (challenge.expires_unix <= now_unix) {
        impl_->purge(now_unix);
        return {Status::Expired, std::nullopt};
    }
    impl_->purge(now_unix);
    impl_->consumed.emplace(challenge.token, challenge.expires_unix);
    return {Status::Consumed, std::move(challenge)};
}

std::size_t WindowsFrpLoginChallengeLedger::size(
    std::int64_t now_unix) noexcept {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->purge(now_unix);
    return impl_->pending.size() + impl_->consumed.size();
}

std::variant<std::vector<std::uint8_t>, std::string>
canonical_remote_m_login_proof(const FrpLoginChallenge& challenge,
                               std::string_view client_id) {
    if (challenge.role != FrpClientRole::RemoteM ||
        !valid_namespace(challenge.tenant_namespace) ||
        !valid_opaque(client_id, 128U) || challenge.expires_unix <= 0)
        return std::string("invalid remote M login proof fields");
    static constexpr std::string_view domain = "RemoteTool/FRP-Login-M/v1";
    std::vector<std::uint8_t> output(domain.begin(), domain.end());
    output.push_back(0);
    append_bytes(output, challenge.identity);
    append_bytes(output, challenge.nonce);
    append_u64(output, static_cast<std::uint64_t>(challenge.expires_unix));
    append_string(output, challenge.tenant_namespace);
    append_string(output, client_id);
    return output;
}

std::variant<std::vector<std::uint8_t>, std::string>
canonical_remote_e_login_proof(const RelayGrant& grant,
                               const FrpLoginChallenge& challenge,
                               std::string_view client_id) {
    if (challenge.role != FrpClientRole::RemoteE ||
        !valid_opaque(client_id, 128U))
        return std::string("invalid remote E login proof fields");
    PossessionChallenge possession{challenge.grant_id, challenge.identity,
                                   challenge.nonce, challenge.expires_unix};
    auto possession_result = canonical_possession_message(grant, possession);
    const auto* possession_bytes =
        std::get_if<std::vector<std::uint8_t>>(&possession_result);
    if (possession_bytes == nullptr)
        return std::string("invalid remote E possession fields");
    static constexpr std::string_view domain = "RemoteTool/FRP-Login-E/v1";
    std::vector<std::uint8_t> output(domain.begin(), domain.end());
    output.push_back(0);
    append_u64(output, possession_bytes->size());
    output.insert(output.end(), possession_bytes->begin(), possession_bytes->end());
    append_string(output, client_id);
    return output;
}

struct FrpAuthPlugin::Impl {
    struct RelayGrantAuthorization {
        GrantId grant_id{};
        PublicKeyId issuer{};
        PublicKeyId subject{};
        PublicKeyId audience{};
        std::uint64_t generation = 0;
    };

    struct Authorization {
        FrpClientRole role = FrpClientRole::RemoteE;
        std::string tenant_namespace;
        std::int64_t expires_unix = 0;
        PublicKeyId identity{};
        std::string client_id;
        std::optional<RelayGrantAuthorization> relay_grant;
    };

    FrpBindingResolver& bindings;
    MessageVerifier& verifier;
    FrpLoginChallengeLedger& challenges;
    const GrantRevocationSource& revocations;
    FrpAuthClock& clock;
    FrpAuthAuditSink& audit;
    FrpAuthLimits limits;
    std::mutex mutex;
    std::unordered_map<std::string, Authorization> runs;

    bool configured() const noexcept {
        return limits.max_authorized_runs > 0U &&
               limits.max_authorized_runs <= 65536U &&
               limits.remote_m_run_lifetime_seconds > 0 &&
               limits.remote_m_run_lifetime_seconds <= 24 * 60 * 60;
    }

    Impl(FrpBindingResolver& binding_source, MessageVerifier& message_source,
         FrpLoginChallengeLedger& challenge_source,
         const GrantRevocationSource& revocation_source,
         FrpAuthClock& time_source, FrpAuthAuditSink& audit_source,
         FrpAuthLimits configured_limits)
        : bindings(binding_source), verifier(message_source),
          challenges(challenge_source), revocations(revocation_source),
          clock(time_source), audit(audit_source), limits(configured_limits) {}

    FrpAuthDecision decide(std::string_view operation, std::string_view run_id,
                           bool accepted, std::string_view reason) {
        FrpAuthAuditEvent event{std::string(operation), accepted,
                                std::string(reason), std::string(run_id)};
        if (!audit.record(event)) accepted = false;
        return { !accepted, accepted ? success_response() : reject_response() };
    }

    void expire(std::int64_t now) {
        for (auto it = runs.begin(); it != runs.end();) {
            if (it->second.expires_unix <= now) it = runs.erase(it);
            else ++it;
        }
    }

    bool relay_grant_active(const Authorization& authorization) const {
        if (authorization.role != FrpClientRole::RemoteE ||
            !authorization.relay_grant.has_value())
            return false;
        const auto& grant = *authorization.relay_grant;
        if (grant.subject != authorization.identity) return false;
        const auto binding = bindings.resolve_remote_m(
            grant.issuer, authorization.tenant_namespace);
        if (binding.status != FrpBindingResolver::Status::Bound ||
            !binding.binding.has_value() ||
            binding.binding->remote_m != grant.issuer ||
            binding.binding->remote_s != grant.audience ||
            binding.binding->tenant_namespace != authorization.tenant_namespace ||
            binding.binding->generation != grant.generation)
            return false;
        return revocations.status(grant.grant_id, grant.issuer, grant.subject,
                                  grant.generation) ==
               GrantRevocationSource::Status::NotRevoked;
    }

    FrpAuthDecision login(const JsonObject& content) {
        if (!configured()) return decide("Login", "", false, "capacity");
        const auto* run = string_field(content, "run_id");
        const auto* client_id = string_field(content, "client_id");
        if (!validate_login_schema(content))
            return decide("Login", "", false, "malformed");
        const std::string_view requested_run = run == nullptr
                                                   ? std::string_view{}
                                                   : std::string_view(*run);
        const auto metadata = login_metadata(content);
        if (!metadata.has_value())
            return decide("Login", requested_run, false, "denied");
        const auto now = clock.now_unix();
        const auto consumed = challenges.consume(metadata->challenge, now);
        if (consumed.status != FrpLoginChallengeLedger::Status::Consumed ||
            !consumed.challenge.has_value())
            return decide("Login", requested_run, false, "challenge");
        const auto& challenge = *consumed.challenge;
        if (challenge.token != metadata->challenge || challenge.role != metadata->role ||
            challenge.expires_unix <= now || !valid_namespace(challenge.tenant_namespace))
            return decide("Login", requested_run, false, "challenge");
        const auto binding_result =
            bindings.resolve_remote_m(metadata->role == FrpClientRole::RemoteM
                                          ? challenge.identity
                                          : challenge.issuer_remote_m,
                                      challenge.tenant_namespace);
        if (binding_result.status != FrpBindingResolver::Status::Bound ||
            !binding_result.binding.has_value())
            return decide("Login", requested_run, false, "binding");
        const auto& binding = *binding_result.binding;
        if (binding.tenant_namespace != challenge.tenant_namespace ||
            binding.generation == 0)
            return decide("Login", requested_run, false, "binding");
        const std::string expected_user =
            std::string(metadata->role == FrpClientRole::RemoteM ? "m-" : "e-") +
            challenge.tenant_namespace;
        const auto* user = string_field(content, "user");
        if (user == nullptr || *user != expected_user || expected_user.size() > 128U)
            return decide("Login", requested_run, false, "namespace");
        const auto proof = decode_base64url(metadata->proof, kMaxSignatureBytes);
        if (!proof.has_value())
            return decide("Login", requested_run, false, "proof");

        std::int64_t authorization_expiry = challenge.expires_unix;
        std::optional<RelayGrantAuthorization> relay_grant_authorization;
        if (metadata->role == FrpClientRole::RemoteM) {
            if (binding.remote_m != challenge.identity)
                return decide("Login", requested_run, false, "binding");
            auto canonical = canonical_remote_m_login_proof(challenge, *client_id);
            const auto* message = std::get_if<std::vector<std::uint8_t>>(&canonical);
            if (message == nullptr ||
                !verifier.verify(challenge.identity, *message, *proof))
                return decide("Login", requested_run, false, "proof");
            if (limits.remote_m_run_lifetime_seconds <= 0 ||
                now > std::numeric_limits<std::int64_t>::max() -
                          limits.remote_m_run_lifetime_seconds)
                return decide("Login", requested_run, false, "capacity");
            authorization_expiry = now + limits.remote_m_run_lifetime_seconds;
        } else {
            if (!metadata->grant.has_value())
                return decide("Login", requested_run, false, "grant");
            const auto grant_bytes = decode_base64url(*metadata->grant,
                                                       kMaxRelayGrantWireSize);
            if (!grant_bytes.has_value())
                return decide("Login", requested_run, false, "grant");
            const std::string grant_wire(grant_bytes->begin(), grant_bytes->end());
            auto decoded = decode_relay_grant_wire(grant_wire);
            const auto* grant = std::get_if<RelayGrant>(&decoded);
            if (grant == nullptr || grant->grant_id != challenge.grant_id ||
                grant->subject_remote_e != challenge.identity ||
                grant->issuer_remote_m != challenge.issuer_remote_m ||
                grant->audience_remote_s != binding.remote_s)
                return decide("Login", requested_run, false, "grant");
            RelayGrantExpectation expected{binding.remote_m, challenge.identity,
                binding.remote_s, binding.tenant_namespace, RelayScope::StcpRelay,
                binding.generation, now};
            auto grant_check = verify_relay_grant(*grant, expected, verifier, revocations);
            if (std::get_if<RelayGrantFailure>(&grant_check) != nullptr)
                return decide("Login", requested_run, false, "grant");
            auto message_result = canonical_remote_e_login_proof(
                *grant, challenge, *client_id);
            const auto* message =
                std::get_if<std::vector<std::uint8_t>>(&message_result);
            if (message == nullptr ||
                !verifier.verify_spki(challenge.identity,
                                      grant->subject_spki_der,
                                      *message, *proof))
                return decide("Login", requested_run, false, "proof");
            authorization_expiry = grant->expires_unix;
            relay_grant_authorization = RelayGrantAuthorization{
                grant->grant_id, grant->issuer_remote_m,
                grant->subject_remote_e, grant->audience_remote_s,
                grant->generation};
        }

        std::lock_guard<std::mutex> lock(mutex);
        expire(now);
        bool replace_run_id = requested_run.empty();
        std::string effective_run(requested_run);
        if (replace_run_id) {
            if (runs.size() >= limits.max_authorized_runs)
                return decide("Login", "", false, "capacity");
            bool unique_run_id = false;
            for (int attempt = 0; attempt < 3; ++attempt) {
                const auto generated = generate_run_id();
                if (!generated.has_value())
                    return decide("Login", "", false, "capacity");
                if (runs.count(*generated) == 0U) {
                    effective_run = *generated;
                    unique_run_id = true;
                    break;
                }
            }
            if (!unique_run_id)
                return decide("Login", "", false, "capacity");
        } else {
            const auto existing = runs.find(effective_run);
            if (existing == runs.end()) {
                // A fresh single-use challenge and proof may recover after the
                // plugin loses its in-memory run table or an authorization
                // expires. Never trust the stale client-supplied run ID: issue
                // a new server-generated ID and return it in LoginResp.
                replace_run_id = true;
                if (runs.size() >= limits.max_authorized_runs)
                    return decide("Login", requested_run, false, "capacity");
                bool unique_run_id = false;
                for (int attempt = 0; attempt < 3; ++attempt) {
                    const auto generated = generate_run_id();
                    if (!generated.has_value())
                        return decide("Login", requested_run, false, "capacity");
                    if (runs.count(*generated) == 0U) {
                        effective_run = *generated;
                        unique_run_id = true;
                        break;
                    }
                }
                if (!unique_run_id)
                    return decide("Login", requested_run, false, "capacity");
            } else if (existing->second.role != metadata->role ||
                existing->second.tenant_namespace != challenge.tenant_namespace ||
                existing->second.identity != challenge.identity ||
                existing->second.client_id != *client_id)
                return decide("Login", requested_run, false, "run");
        }
        const Authorization authorization{metadata->role,
                                           challenge.tenant_namespace,
                                           authorization_expiry,
                                           challenge.identity,
                                           *client_id,
                                           relay_grant_authorization};
        // The mandatory audit succeeds before authorization becomes visible.
        auto decision = decide("Login", effective_run, true, "accepted");
        if (!decision.reject) {
            if (replace_run_id) {
                JsonObject changed_content = content;
                bool replaced_run_id = false;
                for (auto& item : changed_content) {
                    if (item.first == "run_id") {
                        item.second = JsonValue::make_string(effective_run);
                        replaced_run_id = true;
                    }
                }
                if (!replaced_run_id)
                    changed_content.emplace_back(
                        "run_id", JsonValue::make_string(effective_run));
                decision.response_json = changed_success_response(changed_content);
                if (decision.response_json.empty())
                    return decide("Login", effective_run, false, "malformed");
            }
            runs[effective_run] = authorization;
        }
        return decision;
    }

    FrpAuthDecision new_proxy(const JsonObject& content) {
        static constexpr std::initializer_list<std::string_view> allowed = {
            "user", "proxy_name", "proxy_type", "use_encryption",
            "use_compression", "bandwidth_limit", "bandwidth_limit_mode",
            "group", "group_key", "metas", "annotations", "sk", "allow_users"};
        if (!exact_fields(content, allowed,
                          {"user", "proxy_name", "proxy_type", "sk", "allow_users"}))
            return decide("NewProxy", "", false, "malformed");
        const auto* user_value = field(content, "user");
        const auto* user_object = user_value == nullptr
                                      ? nullptr
                                      : user_value->try_as_object();
        const auto* run = user_object == nullptr ? nullptr
                                                  : string_field(*user_object, "run_id");
        if (run == nullptr || !valid_run_id(*run))
            return decide("NewProxy", "", false, "malformed");
        const auto now = clock.now_unix();
        std::lock_guard<std::mutex> lock(mutex);
        expire(now);
        const auto authorization = runs.find(*run);
        if (authorization == runs.end() ||
            authorization->second.role != FrpClientRole::RemoteE)
            return decide("NewProxy", *run, false, "run");
        if (!relay_grant_active(authorization->second))
            return decide("NewProxy", *run, false, "grant");
        const auto& ns = authorization->second.tenant_namespace;
        const std::string expected_user = "e-" + ns;
        if (!validate_user_info(*user_object, expected_user, *run,
                                FrpClientRole::RemoteE))
            return decide("NewProxy", *run, false, "namespace");
        const auto* name = string_field(content, "proxy_name");
        const auto* type = string_field(content, "proxy_type");
        const auto* secret = string_field(content, "sk");
        const auto* allow_value = field(content, "allow_users");
        const auto* allow = allow_value == nullptr ? nullptr : allow_value->try_as_array();
        const std::string prefix = expected_user + ".";
        if (name == nullptr || name->size() != prefix.size() + 32U ||
            name->compare(0, prefix.size(), prefix) != 0 ||
            !lower_hex32(std::string_view(*name).substr(prefix.size())) ||
            type == nullptr || *type != "stcp" || secret == nullptr ||
            secret->empty() || secret->size() > 256U || allow == nullptr ||
            allow->size() != 1U || allow->front().try_as_string() == nullptr ||
            *allow->front().try_as_string() != "m-" + ns)
            return decide("NewProxy", *run, false, "proxy");
        for (const auto name_field : {"bandwidth_limit", "bandwidth_limit_mode",
                                      "group", "group_key"}) {
            if (!optional_type(content, name_field, config::JsonType::String))
                return decide("NewProxy", *run, false, "malformed");
        }
        for (const auto bool_field : {"use_encryption", "use_compression"}) {
            if (!optional_type(content, bool_field, config::JsonType::Bool))
                return decide("NewProxy", *run, false, "malformed");
        }
        if (field(content, "metas") != nullptr &&
            !string_map(field(content, "metas"), 0U, 0U))
            return decide("NewProxy", *run, false, "malformed");
        if (field(content, "annotations") != nullptr &&
            !string_map(field(content, "annotations"), 0U, 0U))
            return decide("NewProxy", *run, false, "malformed");
        return decide("NewProxy", *run, true, "accepted");
    }

    FrpAuthDecision new_work_conn(const JsonObject& content) {
        if (!exact_fields(content, {"user", "run_id", "privilege_key", "timestamp"},
                          {"user", "run_id"}))
            return decide("NewWorkConn", "", false, "malformed");
        const auto* run = string_field(content, "run_id");
        const auto* user_value = field(content, "user");
        const auto* user = user_value == nullptr ? nullptr : user_value->try_as_object();
        if (run == nullptr || !valid_run_id(*run) || user == nullptr ||
            !optional_type(content, "privilege_key", config::JsonType::String) ||
            !optional_type(content, "timestamp", config::JsonType::Int))
            return decide("NewWorkConn", "", false, "malformed");
        const auto now = clock.now_unix();
        std::lock_guard<std::mutex> lock(mutex);
        expire(now);
        const auto authorization = runs.find(*run);
        if (authorization == runs.end() ||
            authorization->second.role != FrpClientRole::RemoteE)
            return decide("NewWorkConn", *run, false, "run");
        if (!relay_grant_active(authorization->second))
            return decide("NewWorkConn", *run, false, "grant");
        if (!validate_user_info(*user, "e-" + authorization->second.tenant_namespace,
                                *run, FrpClientRole::RemoteE))
            return decide("NewWorkConn", *run, false, "namespace");
        return decide("NewWorkConn", *run, true, "accepted");
    }
};

FrpAuthPlugin::FrpAuthPlugin(FrpBindingResolver& bindings,
                             MessageVerifier& message_verifier,
                             FrpLoginChallengeLedger& challenges,
                             const GrantRevocationSource& revocations,
                             FrpAuthClock& clock, FrpAuthAuditSink& audit,
                             FrpAuthLimits limits)
    : impl_(std::make_unique<Impl>(bindings, message_verifier, challenges,
                                   revocations, clock, audit, limits)) {}

FrpAuthPlugin::~FrpAuthPlugin() = default;

FrpAuthDecision FrpAuthPlugin::authorize_json(std::string_view body) {
    const auto request = parse_request(body);
    if (!request.has_value()) {
        return impl_->decide("Unknown", "", false, "malformed");
    }
    if (request->op == "Login") return impl_->login(request->content);
    if (request->op == "NewProxy") return impl_->new_proxy(request->content);
    return impl_->new_work_conn(request->content);
}

void FrpAuthPlugin::clear_authorizations() noexcept {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->runs.clear();
}

namespace {

struct HttpParseResult {
    enum class State { NeedMore, Complete, Invalid } state = State::NeedMore;
    std::size_t body_offset = 0;
    std::size_t content_length = 0;
    std::string query_op;
};

bool valid_header_name(std::string_view name) {
    return !name.empty() && std::all_of(name.begin(), name.end(), [](unsigned char c) {
        return std::isalnum(c) != 0 || c == '-' || c == '_';
    });
}

std::string ascii_lower(std::string_view value) {
    std::string out(value);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

HttpParseResult parse_http(std::string_view data, std::size_t max_header,
                           std::size_t max_body) {
    HttpParseResult result;
    const auto header_end = data.find("\r\n\r\n");
    if (header_end == std::string_view::npos) {
        if (data.size() > max_header) result.state = HttpParseResult::State::Invalid;
        return result;
    }
    if (header_end + 4U > max_header) {
        result.state = HttpParseResult::State::Invalid;
        return result;
    }
    const auto first_end = data.find("\r\n");
    if (first_end == std::string_view::npos) {
        result.state = HttpParseResult::State::Invalid;
        return result;
    }
    const auto first = data.substr(0, first_end);
    const std::string prefix = "POST /frp-auth?op=";
    const std::string suffix = "&version=0.1.0 HTTP/1.1";
    if (first.size() <= prefix.size() + suffix.size() ||
        first.substr(0, prefix.size()) != prefix ||
        first.substr(first.size() - suffix.size()) != suffix) {
        result.state = HttpParseResult::State::Invalid;
        return result;
    }
    result.query_op = std::string(first.substr(
        prefix.size(), first.size() - prefix.size() - suffix.size()));
    if (result.query_op != "Login" && result.query_op != "NewProxy" &&
        result.query_op != "NewWorkConn") {
        result.state = HttpParseResult::State::Invalid;
        return result;
    }
    bool has_length = false;
    bool has_content_type = false;
    std::size_t cursor = first_end + 2U;
    while (cursor < header_end) {
        const auto end = data.find("\r\n", cursor);
        if (end == std::string_view::npos || end > header_end) {
            result.state = HttpParseResult::State::Invalid;
            return result;
        }
        const auto line = data.substr(cursor, end - cursor);
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0U ||
            colon + 1U >= line.size() || line[colon + 1U] != ' ' ||
            !valid_header_name(line.substr(0, colon))) {
            result.state = HttpParseResult::State::Invalid;
            return result;
        }
        const auto name = ascii_lower(line.substr(0, colon));
        const auto value = line.substr(colon + 2U);
        if (value.empty() || value.front() == ' ' || value.back() == ' ' ||
            std::any_of(value.begin(), value.end(), [](unsigned char c) {
                return c < 0x20U || c >= 0x7fU;
            })) {
            result.state = HttpParseResult::State::Invalid;
            return result;
        }
        if (name == "content-length") {
            if (has_length || value.front() == '+' ||
                (value.size() > 1U && value.front() == '0')) {
                result.state = HttpParseResult::State::Invalid;
                return result;
            }
            std::size_t parsed = 0;
            const auto converted = std::from_chars(value.data(),
                                                    value.data() + value.size(), parsed);
            if (converted.ec != std::errc{} ||
                converted.ptr != value.data() + value.size() || parsed > max_body) {
                result.state = HttpParseResult::State::Invalid;
                return result;
            }
            result.content_length = parsed;
            has_length = true;
        } else if (name == "transfer-encoding" ||
                   (name == "connection" && ascii_lower(value) == "upgrade")) {
            result.state = HttpParseResult::State::Invalid;
            return result;
        } else if (name == "content-type") {
            if (has_content_type || ascii_lower(value) != "application/json") {
                result.state = HttpParseResult::State::Invalid;
                return result;
            }
            has_content_type = true;
        }
        cursor = end + 2U;
    }
    if (!has_length || !has_content_type || result.content_length == 0U) {
        result.state = HttpParseResult::State::Invalid;
        return result;
    }
    result.body_offset = header_end + 4U;
    if (data.size() < result.body_offset + result.content_length) return result;
    if (data.size() != result.body_offset + result.content_length) {
        result.state = HttpParseResult::State::Invalid;
        return result;
    }
    result.state = HttpParseResult::State::Complete;
    return result;
}

}  // namespace

struct FrpAuthPluginServer::Impl {
    struct Session;
    FrpAuthPlugin& plugin;
    std::unique_ptr<asio::io_context> io;
    std::unique_ptr<asio::ip::tcp::acceptor> acceptor;
    std::thread worker;
    FrpAuthHttpServerOptions options;
    std::atomic<bool> is_running{false};
    std::atomic<std::uint16_t> bound_port{0};
    std::size_t active = 0;
    std::recursive_mutex lifecycle;

    explicit Impl(FrpAuthPlugin& value) : plugin(value) {}

    void accept_next();

    struct Session : std::enable_shared_from_this<Session> {
        Impl& owner;
        asio::ip::tcp::socket socket;
        asio::steady_timer timer;
        std::array<char, 2048> buffer{};
        std::string request;
        std::string response;
        bool finished = false;
        bool counted = false;

        explicit Session(Impl& value)
            : owner(value), socket(*value.io), timer(*value.io) {}

        ~Session() {
            if (counted && owner.active > 0U) --owner.active;
        }

        void start() {
            timer.expires_after(owner.options.request_timeout);
            auto self = shared_from_this();
            timer.async_wait([self](const asio::error_code& ec) {
                if (!ec) self->close();
            });
            read();
        }

        void read() {
            auto self = shared_from_this();
            socket.async_read_some(asio::buffer(buffer),
                [self](const asio::error_code& ec, std::size_t count) {
                    if (ec || self->finished) return self->close();
                    if (self->request.size() + count >
                        self->owner.options.max_header_bytes +
                        self->owner.options.max_body_bytes)
                        return self->write_bad_request();
                    self->request.append(self->buffer.data(), count);
                    const auto parsed = parse_http(self->request,
                        self->owner.options.max_header_bytes,
                        self->owner.options.max_body_bytes);
                    if (parsed.state == HttpParseResult::State::Invalid)
                        return self->write_bad_request();
                    if (parsed.state == HttpParseResult::State::NeedMore)
                        return self->read();
                    const std::string_view body(self->request.data() + parsed.body_offset,
                                                parsed.content_length);
                    const auto decoded = parse_request(body);
                    if (!decoded.has_value() || decoded->op != parsed.query_op)
                        return self->write_bad_request();
                    const auto decision = self->owner.plugin.authorize_json(body);
                    self->write_json(decision.response_json);
                });
        }

        void write_bad_request() {
            write_response("400 Bad Request", "{\"error\":\"invalid request\"}");
        }

        void write_json(std::string body) {
            write_response("200 OK", std::move(body));
        }

        void write_response(std::string_view status, std::string body) {
            if (finished) return;
            finished = true;
            response = "HTTP/1.1 " + std::string(status) +
                "\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\n\r\n" + body;
            asio::error_code ignored;
            timer.cancel(ignored);
            auto self = shared_from_this();
            asio::async_write(socket, asio::buffer(response),
                [self](const asio::error_code&, std::size_t) { self->close(); });
        }

        void close() {
            finished = true;
            asio::error_code ignored;
            timer.cancel(ignored);
            socket.cancel(ignored);
            socket.shutdown(asio::ip::tcp::socket::shutdown_both, ignored);
            socket.close(ignored);
        }
    };
};

void FrpAuthPluginServer::Impl::accept_next() {
    if (!is_running.load()) return;
    auto session = std::make_shared<Session>(*this);
    acceptor->async_accept(session->socket,
        [this, session](const asio::error_code& ec) {
            if (!ec && is_running.load()) {
                asio::error_code endpoint_error;
                const auto endpoint = session->socket.remote_endpoint(endpoint_error);
                if (!endpoint_error && active < options.max_connections &&
                    endpoint.address().is_v4() &&
                    endpoint.address().to_v4().is_loopback()) {
                    ++active;
                    session->counted = true;
                    session->start();
                } else {
                    session->close();
                }
            }
            accept_next();
        });
}

FrpAuthPluginServer::FrpAuthPluginServer(FrpAuthPlugin& plugin)
    : impl_(std::make_unique<Impl>(plugin)) {}

FrpAuthPluginServer::~FrpAuthPluginServer() { stop(); }

bool FrpAuthPluginServer::start(const FrpAuthHttpServerOptions& options,
                                std::string& error) {
    std::lock_guard<std::recursive_mutex> lock(impl_->lifecycle);
    if (impl_->is_running.load()) {
        error = "FRP authorization plugin is already running";
        return false;
    }
    if (impl_->io || impl_->acceptor || impl_->worker.joinable()) {
        // An unexpected handler exception can stop io_context::run() without
        // an explicit caller stop. Reap that completed worker and release its
        // listener before attempting to bind a fresh server instance.
        stop();
    }
    if (options.max_header_bytes < 256U || options.max_header_bytes > 65536U ||
        options.max_body_bytes < 256U || options.max_body_bytes > 1024U * 1024U ||
        options.max_connections == 0U || options.max_connections > 1024U ||
        options.request_timeout.count() <= 0) {
        error = "invalid FRP authorization HTTP server limits";
        return false;
    }
    try {
        impl_->options = options;
        impl_->io = std::make_unique<asio::io_context>();
        impl_->acceptor = std::make_unique<asio::ip::tcp::acceptor>(*impl_->io);
        const asio::ip::tcp::endpoint endpoint(asio::ip::address_v4::loopback(),
                                               options.loopback_port);
        impl_->acceptor->open(endpoint.protocol());
        impl_->acceptor->set_option(asio::ip::tcp::acceptor::reuse_address(false));
        impl_->acceptor->bind(endpoint);
        impl_->acceptor->listen(static_cast<int>(
            std::min<std::size_t>(options.max_connections, 128U)));
        impl_->bound_port.store(impl_->acceptor->local_endpoint().port());
        impl_->is_running.store(true);
        impl_->accept_next();
        impl_->worker = std::thread([state = impl_.get()] {
            try { state->io->run(); } catch (...) { state->is_running.store(false); }
        });
        error.clear();
        return true;
    } catch (const std::exception& exception) {
        error = exception.what();
        stop();
        return false;
    }
}

void FrpAuthPluginServer::stop() noexcept {
    std::lock_guard<std::recursive_mutex> lock(impl_->lifecycle);
    impl_->is_running.store(false);
    asio::error_code ignored;
    if (impl_->acceptor) impl_->acceptor->close(ignored);
    if (impl_->io) impl_->io->stop();
    if (impl_->worker.joinable()) {
        if (impl_->worker.get_id() == std::this_thread::get_id()) return;
        impl_->worker.join();
    }
    impl_->acceptor.reset();
    impl_->io.reset();
    impl_->active = 0;
    impl_->bound_port.store(0);
}

bool FrpAuthPluginServer::running() const noexcept {
    return impl_->is_running.load();
}

std::uint16_t FrpAuthPluginServer::port() const noexcept {
    return impl_->bound_port.load();
}

}  // namespace rmt::authorization
