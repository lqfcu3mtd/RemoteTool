#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/config/strict_json.h"
#include "rmt/frp/frp_result.h"
#include "rmt/frp/frp_store_models.h"

namespace rmt::frp {

constexpr std::size_t kFrpAdminMaximumHeaderBytes = 64U * 1024U;
constexpr std::size_t kFrpAdminMaximumBodyBytes = 1024U * 1024U;

struct FrpAdminEndpoint {
    std::string host = "127.0.0.1";
    std::uint16_t port = 0;
    std::string user;
    std::string password;
    std::chrono::milliseconds timeout{3000};
};

struct FrpAdminHttpRequest {
    std::string method;
    std::string target;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    std::chrono::milliseconds timeout{3000};
    std::size_t maximum_header_bytes = kFrpAdminMaximumHeaderBytes;
    std::size_t maximum_body_bytes = kFrpAdminMaximumBodyBytes;
};

struct FrpAdminHttpResponse {
    int status = 0;
    std::string body;
};

// Test seam for the fixed loopback transport. Production callers normally do
// not supply one; the built-in transport uses Winsock directly, never resolves
// DNS, follows redirects, or reads proxy environment variables.
class IFrpAdminTransport {
public:
    virtual ~IFrpAdminTransport() = default;

    [[nodiscard]] virtual FrpResult<FrpAdminHttpResponse> request(
        const FrpAdminEndpoint& endpoint,
        const FrpAdminHttpRequest& request) = 0;
};

enum class FrpStorePresence : std::uint8_t {
    Absent = 1,
    Present = 2,
};

struct FrpProxyStoreObservation {
    FrpStorePresence presence = FrpStorePresence::Absent;
    StcpProxyStoreSpec value;
};

struct FrpVisitorStoreObservation {
    FrpStorePresence presence = FrpStorePresence::Absent;
    StcpVisitorStoreSpec value;
};

struct FrpProxyStoreMutationOutcome {
    // mutation_error describes the mutation response/transport only.
    // observation or reconciliation_error is always populated after a
    // locally valid mutation is attempted, even when mutation_error is set.
    std::optional<FrpRuntimeError> mutation_error;
    std::optional<FrpProxyStoreObservation> observation;
    std::optional<FrpRuntimeError> reconciliation_error;
};

struct FrpVisitorStoreMutationOutcome {
    // Same reconciliation contract as FrpProxyStoreMutationOutcome.
    std::optional<FrpRuntimeError> mutation_error;
    std::optional<FrpVisitorStoreObservation> observation;
    std::optional<FrpRuntimeError> reconciliation_error;
};

// Synchronous and bounded. Call from a runtime worker, not a GUI thread.
// Only the pinned v0.69.1 health/status/stop and STCP Store endpoints are
// reachable. Payloads are strict JSON and validated against endpoint-specific
// field allowlists before sending and after receipt.
class FrpAdminClient {
public:
    using CreateResult = FrpResult<FrpAdminClient>;

    [[nodiscard]] static CreateResult create(
        FrpAdminEndpoint endpoint,
        IFrpAdminTransport* test_transport = nullptr) noexcept;

    FrpAdminClient(const FrpAdminClient&) = delete;
    FrpAdminClient& operator=(const FrpAdminClient&) = delete;
    FrpAdminClient(FrpAdminClient&& other) noexcept;
    FrpAdminClient& operator=(FrpAdminClient&& other) noexcept;
    ~FrpAdminClient() noexcept;

    [[nodiscard]] FrpResult<FrpSuccess> health() noexcept;
    [[nodiscard]] FrpResult<config::JsonValue> status() noexcept;
    [[nodiscard]] FrpResult<FrpSuccess> stop() noexcept;
    // Uses the smaller of the endpoint timeout and maximum_wait. This lets a
    // process supervisor keep the Admin request inside its one stop deadline.
    [[nodiscard]] FrpResult<FrpSuccess> stop(
        std::chrono::milliseconds maximum_wait) noexcept;

    [[nodiscard]] FrpResult<std::vector<StcpProxyStoreSpec>>
    list_proxies() noexcept;
    [[nodiscard]] FrpResult<StcpProxyStoreSpec> get_proxy(
        std::string_view name) noexcept;
    [[nodiscard]] FrpResult<StcpProxyStoreSpec> create_proxy(
        const StcpProxyStoreSpec& value) noexcept;
    [[nodiscard]] FrpResult<StcpProxyStoreSpec> update_proxy(
        std::string_view name, const StcpProxyStoreSpec& value) noexcept;
    [[nodiscard]] FrpResult<FrpSuccess> delete_proxy(
        std::string_view name) noexcept;
    [[nodiscard]] FrpProxyStoreMutationOutcome create_proxy_reconciled(
        const StcpProxyStoreSpec& value) noexcept;
    [[nodiscard]] FrpProxyStoreMutationOutcome update_proxy_reconciled(
        std::string_view name, const StcpProxyStoreSpec& value) noexcept;
    [[nodiscard]] FrpProxyStoreMutationOutcome delete_proxy_reconciled(
        std::string_view name) noexcept;

    [[nodiscard]] FrpResult<std::vector<StcpVisitorStoreSpec>>
    list_visitors() noexcept;
    [[nodiscard]] FrpResult<StcpVisitorStoreSpec> get_visitor(
        std::string_view name) noexcept;
    [[nodiscard]] FrpResult<StcpVisitorStoreSpec> create_visitor(
        const StcpVisitorStoreSpec& value) noexcept;
    [[nodiscard]] FrpResult<StcpVisitorStoreSpec> update_visitor(
        std::string_view name, const StcpVisitorStoreSpec& value) noexcept;
    [[nodiscard]] FrpResult<FrpSuccess> delete_visitor(
        std::string_view name) noexcept;
    [[nodiscard]] FrpVisitorStoreMutationOutcome create_visitor_reconciled(
        const StcpVisitorStoreSpec& value) noexcept;
    [[nodiscard]] FrpVisitorStoreMutationOutcome update_visitor_reconciled(
        std::string_view name, const StcpVisitorStoreSpec& value) noexcept;
    [[nodiscard]] FrpVisitorStoreMutationOutcome delete_visitor_reconciled(
        std::string_view name) noexcept;

    // Mutation callers use these reads after any ambiguous transport/server
    // failure. A 404 is an observed Absent state rather than an error.
    [[nodiscard]] FrpResult<FrpProxyStoreObservation> observe_proxy(
        std::string_view name) noexcept;
    [[nodiscard]] FrpResult<FrpVisitorStoreObservation> observe_visitor(
        std::string_view name) noexcept;

private:
    FrpAdminClient(FrpAdminEndpoint endpoint,
                   std::unique_ptr<IFrpAdminTransport> owned_transport,
                   IFrpAdminTransport* transport) noexcept;

    void erase_credentials() noexcept;
    [[nodiscard]] FrpResult<FrpAdminHttpResponse> perform(
        std::string method, std::string target, std::string body,
        bool authenticated,
        std::optional<std::chrono::milliseconds> maximum_wait =
            std::nullopt) noexcept;
    [[nodiscard]] FrpResult<config::JsonValue> perform_status() noexcept;

    FrpAdminEndpoint endpoint_;
    std::unique_ptr<IFrpAdminTransport> owned_transport_;
    IFrpAdminTransport* transport_ = nullptr;
};

}  // namespace rmt::frp
