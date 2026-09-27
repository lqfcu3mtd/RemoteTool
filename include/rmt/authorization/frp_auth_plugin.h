#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "rmt/authorization/relay_grant.h"

namespace rmt::authorization {

enum class FrpClientRole { RemoteM, RemoteE };

struct FrpLoginChallenge {
    std::string token;
    FrpClientRole role = FrpClientRole::RemoteE;
    PublicKeyId identity{};
    PublicKeyId issuer_remote_m{};
    GrantId grant_id{};
    Nonce nonce{};
    std::string tenant_namespace;
    std::int64_t expires_unix = 0;
};

// The control channel owns issuance. consume() must atomically remove an
// entry, including on a later signature failure, so a proof guess cannot be
// retried against the same challenge.
class FrpLoginChallengeLedger {
public:
    enum class Status { Consumed, Unknown, Expired, Unavailable };
    struct Result {
        Status status = Status::Unavailable;
        std::optional<FrpLoginChallenge> challenge;
    };
    virtual ~FrpLoginChallengeLedger() = default;
    virtual Result consume(std::string_view token,
                           std::int64_t now_unix) = 0;
};

enum class FrpChallengeIssueError {
    InvalidField,
    CapacityExceeded,
    RandomUnavailable,
};

struct FrpLoginChallengeSeed {
    FrpClientRole role = FrpClientRole::RemoteE;
    PublicKeyId identity{};
    PublicKeyId issuer_remote_m{};
    GrantId grant_id{};
    std::string tenant_namespace;
};

// Production in-memory ledger. Tokens and nonces come from Windows CNG; the
// pending+recently-consumed set is hard bounded. Consumed tokens remain as
// tombstones until their original expiry, preventing even a provider-level
// random collision from resurrecting a challenge during its validity window.
class WindowsFrpLoginChallengeLedger final : public FrpLoginChallengeLedger {
public:
    explicit WindowsFrpLoginChallengeLedger(std::size_t capacity = 1024,
                                            std::int64_t lifetime_seconds = 60);
    ~WindowsFrpLoginChallengeLedger();
    WindowsFrpLoginChallengeLedger(const WindowsFrpLoginChallengeLedger&) = delete;
    WindowsFrpLoginChallengeLedger& operator=(const WindowsFrpLoginChallengeLedger&) = delete;

    [[nodiscard]] std::variant<FrpLoginChallenge, FrpChallengeIssueError>
    issue(const FrpLoginChallengeSeed& seed, std::int64_t now_unix);
    Result consume(std::string_view token, std::int64_t now_unix) override;
    [[nodiscard]] std::size_t size(std::int64_t now_unix) noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct RemoteMBinding {
    PublicKeyId remote_m{};
    PublicKeyId remote_s{};
    std::string tenant_namespace;
    std::uint64_t generation = 0;
};

class FrpBindingResolver {
public:
    enum class Status { Bound, NotBound, Revoked, Unavailable };
    struct Result {
        Status status = Status::Unavailable;
        std::optional<RemoteMBinding> binding;
    };
    virtual ~FrpBindingResolver() = default;
    virtual Result resolve_remote_m(const PublicKeyId& remote_m,
                                    std::string_view tenant_namespace) const = 0;
};

class FrpAuthClock {
public:
    virtual ~FrpAuthClock() = default;
    virtual std::int64_t now_unix() const = 0;
};

struct FrpAuthAuditEvent {
    std::string operation;
    bool accepted = false;
    std::string reason_code;
    std::string run_id;
};

class FrpAuthAuditSink {
public:
    virtual ~FrpAuthAuditSink() = default;
    // A failed mandatory audit write makes the authorization fail closed.
    virtual bool record(const FrpAuthAuditEvent& event) = 0;
};

struct FrpAuthLimits {
    std::size_t max_authorized_runs = 1024;
    // Bounds reuse of a RemoteM FRP run authorization. This does not close an
    // already connected FRP control session; reauthentication after expiry
    // requires a fresh single-use challenge and receives a new run ID.
    std::int64_t remote_m_run_lifetime_seconds = 900;
};

struct FrpAuthDecision {
    bool reject = true;
    std::string response_json;
};

// Protocol engine for the pinned FRP v0.69.1 HTTP plugin request schema.
// user, client_id, hostname and all ordinary FRP metadata are display/runtime
// values only and never establish identity.
class FrpAuthPlugin {
public:
    FrpAuthPlugin(FrpBindingResolver& bindings,
                  MessageVerifier& message_verifier,
                  FrpLoginChallengeLedger& challenges,
                  const GrantRevocationSource& revocations,
                  FrpAuthClock& clock,
                  FrpAuthAuditSink& audit,
                  FrpAuthLimits limits = {});
    ~FrpAuthPlugin();

    FrpAuthPlugin(const FrpAuthPlugin&) = delete;
    FrpAuthPlugin& operator=(const FrpAuthPlugin&) = delete;

    [[nodiscard]] FrpAuthDecision authorize_json(std::string_view body);
    void clear_authorizations() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct FrpAuthHttpServerOptions {
    std::uint16_t loopback_port = 0;
    std::size_t max_header_bytes = 8192;
    std::size_t max_body_bytes = 32768;
    std::size_t max_connections = 32;
    std::chrono::milliseconds request_timeout{2000};
};

// Single-threaded Asio HTTP/1.1 server. It binds IPv4 loopback only, accepts
// exactly POST /frp-auth?op=<op>&version=0.1.0, and never supports keep-alive,
// chunked transfer coding, redirects, proxies or protocol upgrades.
class FrpAuthPluginServer {
public:
    explicit FrpAuthPluginServer(FrpAuthPlugin& plugin);
    ~FrpAuthPluginServer();

    FrpAuthPluginServer(const FrpAuthPluginServer&) = delete;
    FrpAuthPluginServer& operator=(const FrpAuthPluginServer&) = delete;

    [[nodiscard]] bool start(const FrpAuthHttpServerOptions& options,
                             std::string& error);
    void stop() noexcept;
    [[nodiscard]] bool running() const noexcept;
    [[nodiscard]] std::uint16_t port() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::variant<std::vector<std::uint8_t>, std::string>
canonical_remote_m_login_proof(const FrpLoginChallenge& challenge,
                               std::string_view client_id);
[[nodiscard]] std::variant<std::vector<std::uint8_t>, std::string>
canonical_remote_e_login_proof(const RelayGrant& grant,
                               const FrpLoginChallenge& challenge,
                               std::string_view client_id);

}  // namespace rmt::authorization
