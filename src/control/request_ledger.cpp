#include "rmt/control/request_ledger.h"

#include <limits>

namespace rmt::control {
namespace {
bool valid_token(std::string_view value) noexcept { return !value.empty() && value.size() <= 128U; }
std::string key(std::string_view peer, std::string_view id) {
    std::string result(peer);
    result.push_back('\0');
    result.append(id);
    return result;
}
LedgerFailure fail(LedgerError code, std::string context) {
    return LedgerFailure{code, std::move(context)};
}
}  // namespace

RequestLedger::RequestLedger(std::size_t max_requests, std::size_t max_resources)
    : max_requests_(max_requests), max_resources_(max_resources) {}

LedgerBeginResult RequestLedger::begin(std::string_view authenticated_peer,
                                       std::string_view request_id,
                                       std::string_view resource_id,
                                       std::uint64_t generation,
                                       std::string_view request_fingerprint) {
    if (authenticated_peer.empty()) return fail(LedgerError::UnauthenticatedPeer, "authenticated peer is required");
    if (!valid_token(authenticated_peer) || !valid_token(request_id) || !valid_token(resource_id) ||
        request_fingerprint.empty() || request_fingerprint.size() > 512U || generation == 0)
        return fail(LedgerError::InvalidArgument, "invalid ledger input");
    const auto request_key = key(authenticated_peer, request_id);
    const auto existing = requests_.find(request_key);
    if (existing != requests_.end()) {
        const auto& entry = existing->second;
        if (entry.resource_id != resource_id || entry.generation != generation ||
            entry.fingerprint != request_fingerprint)
            return fail(LedgerError::RequestIdConflict, "request_id was reused with different authenticated content");
        if (!entry.committed) return fail(LedgerError::RequestIdConflict, "request is already in progress");
        return LedgerReplay{entry.result};
    }
    const auto resource_key = key(authenticated_peer, resource_id);
    if (pending_resources_.find(resource_key) != pending_resources_.end())
        return fail(LedgerError::RequestIdConflict,
                    "another authenticated mutation for this resource is pending");
    const auto current_it = generations_.find(resource_key);
    const std::uint64_t current = current_it == generations_.end() ? 0 : current_it->second;
    if (generation <= current) return fail(LedgerError::StaleGeneration, "generation is not newer than authoritative state");
    if (current == std::numeric_limits<std::uint64_t>::max() || generation != current + 1U)
        return fail(LedgerError::GenerationGap, "generation must advance by exactly one");
    if (requests_.size() >= max_requests_) return fail(LedgerError::CapacityExceeded, "request ledger is full");
    if (current_it == generations_.end() && generations_.size() >= max_resources_)
        return fail(LedgerError::CapacityExceeded, "resource ledger is full");
    requests_.emplace(request_key, Entry{std::string(resource_id), std::string(request_fingerprint),
                                         generation, false, {}});
    // Reserve the generation before the caller performs its side effect. This
    // prevents a second request_id racing the same generation.
    generations_[resource_key] = generation;
    pending_resources_[resource_key] = request_key;
    return LedgerExecute{};
}

std::variant<std::monostate, LedgerFailure> RequestLedger::commit(
    std::string_view authenticated_peer, std::string_view request_id, std::string_view result) {
    if (result.size() > 4096U) return fail(LedgerError::InvalidArgument, "cached result exceeds limit");
    const auto it = requests_.find(key(authenticated_peer, request_id));
    if (it == requests_.end() || it->second.committed)
        return fail(LedgerError::NotPending, "request is not pending");
    it->second.result.assign(result);
    it->second.committed = true;
    pending_resources_.erase(key(authenticated_peer, it->second.resource_id));
    return std::monostate{};
}

void RequestLedger::abandon(std::string_view authenticated_peer,
                            std::string_view request_id) noexcept {
    const auto it = requests_.find(key(authenticated_peer, request_id));
    if (it != requests_.end() && !it->second.committed) {
        const auto resource_key = key(authenticated_peer, it->second.resource_id);
        const auto generation = generations_.find(resource_key);
        if (generation != generations_.end() && generation->second == it->second.generation) {
            if (generation->second == 1) generations_.erase(generation);
            else --generation->second;
        }
        pending_resources_.erase(resource_key);
        requests_.erase(it);
    }
}

}  // namespace rmt::control
