#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

#include "rmt/control/control_frame.h"
#include "rmt/identity/windows_long_term_identity_provider.h"

namespace rmt::control {

enum class PairingControlAction {
    Offer,
    Claim,
    ComparisonReady,
    LocalConfirmed,
    CommitParameters,
    PublicIdentity,
    CommitProof,
    DurableReady,
    ActivateAck,
    Reject,
};

enum class PairingRejectReason {
    InvalidMessage,
    InvalidState,
    Expired,
    ClaimantConflict,
    ComparisonMismatch,
    UserRejected,
    CryptoFailure,
    PersistenceFailure,
    IdentityConflict,
};

// One exact-schema pairing message. Optional fields are permitted only for
// their owning action and are rejected otherwise by the codec.
struct PairingControlMessage {
    PairingControlAction action = PairingControlAction::Reject;
    std::string request_id;
    security::PairingSessionId session_id{};
    std::optional<identity::PairingKind> kind;
    std::optional<std::int64_t> deadline_unix_ms;
    std::optional<std::string> display_name;
    std::optional<security::PairingSpkiPin> temporary_spki_pin;
    std::optional<identity::PairingWorkflow::CommitParameters>
        commit_parameters;
    std::optional<identity::PublicIdentity> public_identity;
    std::vector<std::uint8_t> commit_proof;
    std::optional<PairingRejectReason> reject_reason;
};

enum class PairingControlErrorCode {
    InvalidJson,
    InvalidSchema,
    InvalidUtf8,
    ResourceLimit,
    RequestIdConflict,
    WorkflowRejected,
};

struct PairingControlError {
    PairingControlErrorCode code = PairingControlErrorCode::InvalidSchema;
    std::string context;
};

using PairingControlDecodeResult =
    std::variant<PairingControlMessage, PairingControlError>;
using PairingControlEncodeResult =
    std::variant<std::string, PairingControlError>;

PairingControlEncodeResult encode_pairing_control_message(
    const PairingControlMessage& message);
PairingControlDecodeResult decode_pairing_control_message(
    std::string_view json);
std::variant<ControlFrame, PairingControlError> encode_pairing_control_frame(
    const PairingControlMessage& message);
PairingControlDecodeResult decode_pairing_control_frame(
    const ControlFrame& frame);

// Drives only authenticated pairing-control transitions. Local UI approval
// and exporter derivation remain explicit local calls on PairingWorkflow; an
// observed comparison code is never accepted from the wire.
class PairingControlDispatcher {
public:
    explicit PairingControlDispatcher(
        identity::PairingWorkflow& workflow) noexcept
        : workflow_(workflow) {}

    using DispatchResult =
        std::variant<std::monostate, PairingControlMessage,
                     PairingControlError>;
    DispatchResult dispatch(const PairingControlMessage& message,
                            identity::PairingWorkflow::SteadyTime now);

    // Controller authorization must use this stronger predicate, never just
    // PairingWorkflow::state()==Paired.
    [[nodiscard]] bool fully_active() const noexcept {
        return local_activated_ && peer_activate_ack_;
    }

private:
    struct CachedRequest {
        std::string encoded_request;
        DispatchResult result;
    };

    identity::PairingWorkflow& workflow_;
    std::unordered_map<std::string, CachedRequest> requests_;
    bool local_activated_ = false;
    bool peer_activate_ack_ = false;
};

}  // namespace rmt::control
