#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>

namespace rmt::control {

enum class LedgerError {
    InvalidArgument,
    UnauthenticatedPeer,
    StaleGeneration,
    GenerationGap,
    RequestIdConflict,
    CapacityExceeded,
    NotPending,
};

struct LedgerFailure {
    LedgerError code = LedgerError::InvalidArgument;
    std::string context;
};

struct LedgerExecute {};
struct LedgerReplay {
    std::string result;
};
using LedgerBeginResult = std::variant<LedgerExecute, LedgerReplay, LedgerFailure>;

// A bounded in-memory idempotency ledger. Callers must supply the identity
// authenticated by SecureChannel; editable display names are not accepted.
class RequestLedger {
public:
    explicit RequestLedger(std::size_t max_requests = 4096,
                           std::size_t max_resources = 1024);

    LedgerBeginResult begin(std::string_view authenticated_peer,
                            std::string_view request_id,
                            std::string_view resource_id,
                            std::uint64_t generation,
                            std::string_view request_fingerprint);
    std::variant<std::monostate, LedgerFailure> commit(
        std::string_view authenticated_peer,
        std::string_view request_id,
        std::string_view result);
    void abandon(std::string_view authenticated_peer,
                 std::string_view request_id) noexcept;

private:
    struct Entry {
        std::string resource_id;
        std::string fingerprint;
        std::uint64_t generation = 0;
        bool committed = false;
        std::string result;
    };

    std::size_t max_requests_;
    std::size_t max_resources_;
    std::unordered_map<std::string, Entry> requests_;
    std::unordered_map<std::string, std::uint64_t> generations_;
    std::unordered_map<std::string, std::string> pending_resources_;
};

}  // namespace rmt::control
