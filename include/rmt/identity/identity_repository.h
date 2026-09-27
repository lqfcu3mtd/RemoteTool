#pragma once

#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "rmt/frp/product_state_store.h"
#include "rmt/identity/pairing_workflow.h"

namespace rmt::identity {

inline constexpr std::size_t kInternalIdentityIdSize = 16;
using InternalIdentityId =
    std::array<std::uint8_t, kInternalIdentityIdSize>;

struct LocalIdentityRecord {
    IdentityRole role = IdentityRole::RemoteE;
    InternalIdentityId internal_id{};
    std::string key_locator;
    PublicIdentity public_identity;
    // The version-1 production policy is deliberately non-exportable.
    bool allow_encrypted_export = false;
};

struct IdentityRepositoryState {
    std::optional<LocalIdentityRecord> local_identity;
    // Active-only authentication view.
    std::vector<IdentityBinding> bindings;
    // Recovery/cleanup only. Pending entries are never authentication data.
    std::vector<IdentityBinding> pending_bindings;
};

enum class IdentityRepositoryErrorCode {
    InvalidState,
    PersistenceFailure,
    KeyUnavailable,
    KeyMismatch,
};

struct IdentityRepositoryError {
    IdentityRepositoryErrorCode code =
        IdentityRepositoryErrorCode::InvalidState;
    std::string message;
};

using IdentityRepositoryLoadResult =
    std::variant<IdentityRepositoryState, IdentityRepositoryError>;

class BoundIdentityLookup {
public:
    virtual ~BoundIdentityLookup() = default;
    [[nodiscard]] virtual bool is_key_bound(
        std::string_view key_locator) const noexcept = 0;
};

// Local authoritative version-1 identity state. ProductStateStore supplies
// bounded strict JSON parsing and atomic replacement. No private-key bytes or
// development-file fallback cross this interface; only opaque CNG locators
// and public SPKI pins are persisted. Service-wide scope and ACL sharing are
// intentionally outside this per-user/process repository (Stage G).
class ProductIdentityRepository final : public IdentityBindingRepository,
                                        public BoundIdentityLookup {
public:
    ProductIdentityRepository(frp::RuntimePaths paths,
                              platform::IAtomicFileWriter& writer);

    [[nodiscard]] IdentityRepositoryLoadResult load_verified();
    [[nodiscard]] CommitBindingResult prepare_if_absent(
        const IdentityBinding& binding) override;
    [[nodiscard]] CommitBindingResult activate(
        const BindingId& binding_id) override;
    void abort_pending(const BindingId& binding_id) noexcept override;
    [[nodiscard]] bool is_key_bound(
        std::string_view key_locator) const noexcept override;

private:
    [[nodiscard]] IdentityRepositoryLoadResult load_verified_locked();

    frp::RuntimePaths paths_;
    platform::IAtomicFileWriter& writer_;
    mutable std::mutex mutex_;
    std::optional<IdentityRepositoryState> cached_state_;
};

}  // namespace rmt::identity
