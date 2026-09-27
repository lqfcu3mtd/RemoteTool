#include "rmt/control/pairing_control.h"

#include <algorithm>
#include <array>
#include <unordered_set>
#include <utility>

#include "rmt/common/base64.h"
#include "rmt/config/json_writer.h"
#include "rmt/config/strict_json.h"

namespace rmt::control {
namespace {

using config::JsonObject;
using config::JsonValue;

PairingControlError error(PairingControlErrorCode code, std::string context) {
    return {code, std::move(context)};
}

char hex_digit(std::uint8_t value) {
    return value < 10U ? static_cast<char>('0' + value)
                       : static_cast<char>('a' + value - 10U);
}

template <std::size_t Size>
std::string hex(const std::array<std::uint8_t, Size>& value) {
    std::string out;
    out.reserve(Size * 2U);
    for (auto byte : value) {
        out.push_back(hex_digit(byte >> 4U));
        out.push_back(hex_digit(byte & 0x0fU));
    }
    return out;
}

int unhex(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    return -1;
}

template <std::size_t Size>
bool parse_hex(std::string_view text,
               std::array<std::uint8_t, Size>& out) {
    if (text.size() != Size * 2U) return false;
    std::uint8_t combined = 0;
    for (std::size_t i = 0; i < Size; ++i) {
        const int high = unhex(text[i * 2U]);
        const int low = unhex(text[i * 2U + 1U]);
        if (high < 0 || low < 0) return false;
        out[i] = static_cast<std::uint8_t>((high << 4) | low);
        combined = static_cast<std::uint8_t>(combined | out[i]);
    }
    return combined != 0U;
}

bool valid_request_id(std::string_view value) {
    return !value.empty() && value.size() <= 64U &&
           std::all_of(value.begin(), value.end(), [](char c) {
               return (c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '_';
           });
}

const char* action_name(PairingControlAction action) {
    switch (action) {
        case PairingControlAction::Offer: return "offer";
        case PairingControlAction::Claim: return "claim";
        case PairingControlAction::ComparisonReady: return "comparison_ready";
        case PairingControlAction::LocalConfirmed: return "local_confirmed";
        case PairingControlAction::CommitParameters: return "commit_parameters";
        case PairingControlAction::PublicIdentity: return "public_identity";
        case PairingControlAction::CommitProof: return "commit_proof";
        case PairingControlAction::DurableReady: return "durable_ready";
        case PairingControlAction::ActivateAck: return "activate_ack";
        case PairingControlAction::Reject: return "reject";
    }
    return "";
}

std::optional<PairingControlAction> parse_action(std::string_view action) {
    for (int raw = static_cast<int>(PairingControlAction::Offer);
         raw <= static_cast<int>(PairingControlAction::Reject); ++raw) {
        const auto value = static_cast<PairingControlAction>(raw);
        if (action == action_name(value)) return value;
    }
    return std::nullopt;
}

const char* reason_name(PairingRejectReason reason) {
    switch (reason) {
        case PairingRejectReason::InvalidMessage: return "INVALID_MESSAGE";
        case PairingRejectReason::InvalidState: return "INVALID_STATE";
        case PairingRejectReason::Expired: return "EXPIRED";
        case PairingRejectReason::ClaimantConflict: return "CLAIMANT_CONFLICT";
        case PairingRejectReason::ComparisonMismatch: return "COMPARISON_MISMATCH";
        case PairingRejectReason::UserRejected: return "USER_REJECTED";
        case PairingRejectReason::CryptoFailure: return "CRYPTO_FAILURE";
        case PairingRejectReason::PersistenceFailure: return "PERSISTENCE_FAILURE";
        case PairingRejectReason::IdentityConflict: return "IDENTITY_CONFLICT";
    }
    return "";
}

std::optional<PairingRejectReason> parse_reason(std::string_view reason) {
    for (int raw = static_cast<int>(PairingRejectReason::InvalidMessage);
         raw <= static_cast<int>(PairingRejectReason::IdentityConflict);
         ++raw) {
        const auto value = static_cast<PairingRejectReason>(raw);
        if (reason == reason_name(value)) return value;
    }
    return std::nullopt;
}

PairingRejectReason map_reason(identity::PairingErrorCode code) {
    using E = identity::PairingErrorCode;
    switch (code) {
        case E::Expired: return PairingRejectReason::Expired;
        case E::ClaimantConflict: return PairingRejectReason::ClaimantConflict;
        case E::ComparisonMismatch: return PairingRejectReason::ComparisonMismatch;
        case E::UserRejected: return PairingRejectReason::UserRejected;
        case E::CryptoFailure: return PairingRejectReason::CryptoFailure;
        case E::PersistenceFailure: return PairingRejectReason::PersistenceFailure;
        case E::IdentityConflict: return PairingRejectReason::IdentityConflict;
        case E::InvalidArgument:
        case E::InvalidState:
        case E::Cancelled: return PairingRejectReason::InvalidState;
    }
    return PairingRejectReason::InvalidState;
}

void add_string(JsonObject& object, std::string key, std::string value) {
    object.emplace_back(std::move(key), JsonValue::make_string(std::move(value)));
}

const std::string* string_field(const JsonValue& root, const char* key) {
    const JsonValue* value = root.find(key);
    return value == nullptr ? nullptr : value->try_as_string();
}

bool exact_fields(const JsonValue& root,
                  std::initializer_list<std::string_view> expected) {
    const auto* object = root.try_as_object();
    if (object == nullptr || object->size() != expected.size()) return false;
    std::unordered_set<std::string_view> names(expected.begin(), expected.end());
    return std::all_of(object->begin(), object->end(), [&](const auto& field) {
        return names.erase(field.first) == 1U;
    });
}

bool common_valid(const PairingControlMessage& message) {
    std::uint8_t session = 0;
    for (auto byte : message.session_id) session |= byte;
    return valid_request_id(message.request_id) && session != 0U;
}

}  // namespace

PairingControlEncodeResult encode_pairing_control_message(
    const PairingControlMessage& message) {
    if (!common_valid(message)) {
        return error(PairingControlErrorCode::InvalidSchema,
                     "pairing request/session identifier is invalid");
    }
    JsonObject root;
    add_string(root, "action", action_name(message.action));
    add_string(root, "request_id", message.request_id);
    add_string(root, "session_id", hex(message.session_id));
    auto no_extra = [&] {
        return !message.kind && !message.deadline_unix_ms &&
               !message.display_name && !message.temporary_spki_pin &&
               !message.commit_parameters && !message.public_identity &&
               message.commit_proof.empty() && !message.reject_reason;
    };
    switch (message.action) {
        case PairingControlAction::Offer:
            if (!message.kind || !message.deadline_unix_ms ||
                !message.display_name || !message.temporary_spki_pin ||
                (*message.kind != identity::PairingKind::RemoteMRemoteE &&
                 *message.kind != identity::PairingKind::RemoteMRemoteS) ||
                message.display_name->empty() ||
                message.display_name->size() > 128U) break;
            add_string(root, "kind", *message.kind == identity::PairingKind::RemoteMRemoteE ? "m_e" : "m_s");
            root.emplace_back("deadline_unix_ms", JsonValue::make_int(*message.deadline_unix_ms));
            add_string(root, "display_name", *message.display_name);
            add_string(root, "temporary_spki_pin", hex(*message.temporary_spki_pin));
            return config::write_json(JsonValue::make_object(std::move(root)));
        case PairingControlAction::Claim:
            if (!message.temporary_spki_pin) break;
            add_string(root, "temporary_spki_pin", hex(*message.temporary_spki_pin));
            return config::write_json(JsonValue::make_object(std::move(root)));
        case PairingControlAction::ComparisonReady:
        case PairingControlAction::LocalConfirmed:
            if (!no_extra()) break;
            return config::write_json(JsonValue::make_object(std::move(root)));
        case PairingControlAction::CommitParameters:
        case PairingControlAction::DurableReady:
        case PairingControlAction::ActivateAck:
            if (!message.commit_parameters) break;
            add_string(root, "binding_id", hex(message.commit_parameters->binding_id));
            if (message.action == PairingControlAction::CommitParameters) {
                if (message.commit_parameters->remote_m_namespace) {
                    add_string(root, "remote_m_namespace",
                               hex(*message.commit_parameters->remote_m_namespace));
                } else {
                    root.emplace_back("remote_m_namespace", JsonValue::make_null());
                }
            }
            return config::write_json(JsonValue::make_object(std::move(root)));
        case PairingControlAction::PublicIdentity: {
            if (!message.public_identity ||
                !identity::validate_public_identity(*message.public_identity)) break;
            add_string(root, "algorithm", "ecdsa-p256");
            add_string(root, "spki_sha256", hex(message.public_identity->spki_sha256));
            auto encoded = common::base64_encode(
                message.public_identity->canonical_spki_der.data(),
                message.public_identity->canonical_spki_der.size());
            auto* value = common::base64_encoded_value(encoded);
            if (value == nullptr) break;
            add_string(root, "spki_der", std::move(*value));
            return config::write_json(JsonValue::make_object(std::move(root)));
        }
        case PairingControlAction::CommitProof: {
            if (message.commit_proof.size() != 64U) break;
            auto encoded = common::base64_encode(message.commit_proof.data(),
                                                 message.commit_proof.size());
            auto* value = common::base64_encoded_value(encoded);
            if (value == nullptr) break;
            add_string(root, "proof", std::move(*value));
            return config::write_json(JsonValue::make_object(std::move(root)));
        }
        case PairingControlAction::Reject:
            if (!message.reject_reason) break;
            add_string(root, "reason", reason_name(*message.reject_reason));
            return config::write_json(JsonValue::make_object(std::move(root)));
    }
    return error(PairingControlErrorCode::InvalidSchema,
                 "pairing action fields are missing, extraneous, or invalid");
}

PairingControlDecodeResult decode_pairing_control_message(std::string_view json) {
    if (json.size() > 4096U) {
        return error(PairingControlErrorCode::ResourceLimit,
                     "pairing message exceeds 4096 bytes");
    }
    const auto framing_check = encode_control_frame(
        {ControlMessageType::Pairing, std::string(json)});
    if (const auto* framing_error =
            std::get_if<ControlFrameFailure>(&framing_check)) {
        return error(framing_error->code == ControlFrameError::InvalidUtf8
                         ? PairingControlErrorCode::InvalidUtf8
                         : PairingControlErrorCode::InvalidJson,
                     framing_error->context);
    }
    const auto parsed = config::parse_json(json, {6U, 32U});
    const JsonValue* root = config::try_get_json_value(parsed);
    if (root == nullptr || root->try_as_object() == nullptr) {
        return error(PairingControlErrorCode::InvalidJson,
                     "pairing message is not strict JSON");
    }
    const auto* action_text = string_field(*root, "action");
    const auto* request_id = string_field(*root, "request_id");
    const auto* session_text = string_field(*root, "session_id");
    const auto action = action_text == nullptr ? std::nullopt
                                               : parse_action(*action_text);
    PairingControlMessage message;
    if (!action || request_id == nullptr || session_text == nullptr ||
        !valid_request_id(*request_id) ||
        !parse_hex(*session_text, message.session_id)) {
        return error(PairingControlErrorCode::InvalidSchema,
                     "pairing message common fields are invalid");
    }
    message.action = *action;
    message.request_id = *request_id;
    switch (*action) {
        case PairingControlAction::Offer: {
            if (!exact_fields(*root, {"action", "request_id", "session_id", "kind", "deadline_unix_ms", "display_name", "temporary_spki_pin"})) break;
            const auto* kind = string_field(*root, "kind");
            const auto* display = string_field(*root, "display_name");
            const auto* pin = string_field(*root, "temporary_spki_pin");
            const auto* deadline = root->find("deadline_unix_ms");
            if (kind == nullptr || display == nullptr || display->empty() ||
                display->size() > 128U || pin == nullptr || deadline == nullptr ||
                !deadline->as_int().has_value() || *deadline->as_int() <= 0 ||
                !parse_hex(*pin, message.temporary_spki_pin.emplace())) break;
            if (*kind == "m_e") message.kind = identity::PairingKind::RemoteMRemoteE;
            else if (*kind == "m_s") message.kind = identity::PairingKind::RemoteMRemoteS;
            else break;
            message.deadline_unix_ms = *deadline->as_int();
            message.display_name = *display;
            return message;
        }
        case PairingControlAction::Claim: {
            if (!exact_fields(*root, {"action", "request_id", "session_id", "temporary_spki_pin"})) break;
            const auto* pin = string_field(*root, "temporary_spki_pin");
            if (pin != nullptr && parse_hex(*pin, message.temporary_spki_pin.emplace())) return message;
            break;
        }
        case PairingControlAction::ComparisonReady:
        case PairingControlAction::LocalConfirmed:
            if (exact_fields(*root, {"action", "request_id", "session_id"})) return message;
            break;
        case PairingControlAction::CommitParameters:
        case PairingControlAction::DurableReady:
        case PairingControlAction::ActivateAck: {
            const bool parameters = *action == PairingControlAction::CommitParameters;
            if (!exact_fields(*root, parameters
                    ? std::initializer_list<std::string_view>{"action", "request_id", "session_id", "binding_id", "remote_m_namespace"}
                    : std::initializer_list<std::string_view>{"action", "request_id", "session_id", "binding_id"})) break;
            identity::PairingWorkflow::CommitParameters fields;
            const auto* binding = string_field(*root, "binding_id");
            if (binding == nullptr || !parse_hex(*binding, fields.binding_id)) break;
            if (parameters) {
                const auto* namespace_value = root->find("remote_m_namespace");
                if (namespace_value == nullptr) break;
                if (!namespace_value->is_null()) {
                    const auto* text = namespace_value->try_as_string();
                    if (text == nullptr || !parse_hex(*text, fields.remote_m_namespace.emplace())) break;
                }
            }
            message.commit_parameters = fields;
            return message;
        }
        case PairingControlAction::PublicIdentity: {
            if (!exact_fields(*root, {"action", "request_id", "session_id", "algorithm", "spki_sha256", "spki_der"})) break;
            const auto* algorithm = string_field(*root, "algorithm");
            const auto* pin = string_field(*root, "spki_sha256");
            const auto* der = string_field(*root, "spki_der");
            identity::PublicIdentity identity;
            if (algorithm == nullptr || *algorithm != "ecdsa-p256" ||
                pin == nullptr || !parse_hex(*pin, identity.spki_sha256) ||
                der == nullptr) break;
            auto decoded = common::base64_decode(*der);
            auto* bytes = common::base64_decoded_value(decoded);
            if (bytes == nullptr || bytes->empty() || bytes->size() > 1024U) break;
            identity.canonical_spki_der = std::move(*bytes);
            if (!identity::validate_public_identity(identity)) break;
            message.public_identity = std::move(identity);
            return message;
        }
        case PairingControlAction::CommitProof: {
            if (!exact_fields(*root, {"action", "request_id", "session_id", "proof"})) break;
            const auto* proof = string_field(*root, "proof");
            if (proof == nullptr) break;
            auto decoded = common::base64_decode(*proof);
            auto* bytes = common::base64_decoded_value(decoded);
            if (bytes == nullptr || bytes->size() != 64U) break;
            message.commit_proof = std::move(*bytes);
            return message;
        }
        case PairingControlAction::Reject: {
            if (!exact_fields(*root, {"action", "request_id", "session_id", "reason"})) break;
            const auto* reason = string_field(*root, "reason");
            if (reason != nullptr) message.reject_reason = parse_reason(*reason);
            if (message.reject_reason) return message;
            break;
        }
    }
    return error(PairingControlErrorCode::InvalidSchema,
                 "pairing action has unknown, missing, duplicate, or wrongly typed fields");
}

std::variant<ControlFrame, PairingControlError> encode_pairing_control_frame(
    const PairingControlMessage& message) {
    auto encoded = encode_pairing_control_message(message);
    auto* json = std::get_if<std::string>(&encoded);
    if (json == nullptr) return std::get<PairingControlError>(encoded);
    const bool identity =
        message.action == PairingControlAction::PublicIdentity ||
        message.action == PairingControlAction::CommitProof;
    return ControlFrame{identity ? ControlMessageType::IdentityProof
                                 : ControlMessageType::Pairing,
                        std::move(*json)};
}

PairingControlDecodeResult decode_pairing_control_frame(
    const ControlFrame& frame) {
    auto decoded = decode_pairing_control_message(frame.json_payload);
    auto* message = std::get_if<PairingControlMessage>(&decoded);
    if (message == nullptr) return decoded;
    const bool identity =
        message->action == PairingControlAction::PublicIdentity ||
        message->action == PairingControlAction::CommitProof;
    const ControlMessageType expected = identity
                                            ? ControlMessageType::IdentityProof
                                            : ControlMessageType::Pairing;
    if (frame.type != expected) {
        return error(PairingControlErrorCode::InvalidSchema,
                     "pairing action used the wrong RMC1 message type");
    }
    return std::move(*message);
}

PairingControlDispatcher::DispatchResult PairingControlDispatcher::dispatch(
    const PairingControlMessage& message,
    identity::PairingWorkflow::SteadyTime now) {
    const auto validation = encode_pairing_control_message(message);
    const auto* encoded_request = std::get_if<std::string>(&validation);
    if (encoded_request == nullptr)
        return std::get<PairingControlError>(validation);
    if (message.session_id != workflow_.session_id())
        return error(PairingControlErrorCode::WorkflowRejected,
                     "pairing session id does not match the active workflow");
    const auto existing = requests_.find(message.request_id);
    if (existing != requests_.end()) {
        if (existing->second.encoded_request != *encoded_request)
            return error(PairingControlErrorCode::RequestIdConflict,
                         "request_id was reused with different pairing content");
        return existing->second.result;
    }
    constexpr std::size_t kMaxCachedRequests = 32U;
    if (requests_.size() >= kMaxCachedRequests)
        return error(PairingControlErrorCode::ResourceLimit,
                     "pairing request cache is full");

    std::optional<DispatchResult> explicit_result;
    std::optional<identity::PairingError> workflow_error;
    switch (message.action) {
        case PairingControlAction::Claim:
            workflow_error = workflow_.claim_peer(*message.temporary_spki_pin, now);
            break;
        case PairingControlAction::CommitParameters:
            workflow_error = workflow_.accept_commit_parameters(
                *message.commit_parameters, now);
            break;
        case PairingControlAction::PublicIdentity:
            workflow_error = workflow_.accept_remote_public_identity(
                *message.public_identity, now);
            break;
        case PairingControlAction::CommitProof:
            workflow_error = workflow_.accept_remote_commit_proof(
                message.commit_proof.data(), message.commit_proof.size(), now);
            break;
        case PairingControlAction::DurableReady: {
            if (!workflow_.binding() ||
                workflow_.binding()->binding_id !=
                    message.commit_parameters->binding_id) {
                workflow_error = identity::PairingError{
                    identity::PairingErrorCode::InvalidArgument,
                    "durable-ready binding mismatch"};
                break;
            }
            workflow_error = workflow_.accept_remote_durable_ready(now);
            if (!workflow_error) {
                local_activated_ = true;
                PairingControlMessage ack;
                ack.action = PairingControlAction::ActivateAck;
                ack.request_id = message.request_id;
                ack.session_id = message.session_id;
                ack.commit_parameters = *message.commit_parameters;
                explicit_result = DispatchResult(std::move(ack));
            }
            break;
        }
        case PairingControlAction::ActivateAck:
            if (!workflow_.binding() ||
                workflow_.binding()->binding_id !=
                    message.commit_parameters->binding_id ||
                workflow_.state() != identity::PairingState::Paired) {
                workflow_error = identity::PairingError{
                    identity::PairingErrorCode::InvalidState,
                    "activate acknowledgement is not expected"};
            } else {
                peer_activate_ack_ = true;
            }
            break;
        case PairingControlAction::Reject:
            workflow_error = workflow_.cancel(now);
            if (workflow_error &&
                workflow_error->code == identity::PairingErrorCode::Cancelled) {
                workflow_error.reset();
            }
            break;
        case PairingControlAction::Offer:
        case PairingControlAction::ComparisonReady:
        case PairingControlAction::LocalConfirmed:
            explicit_result = DispatchResult(error(
                PairingControlErrorCode::WorkflowRejected,
                "pairing action requires explicit local orchestration"));
            break;
    }
    if (workflow_error) {
        PairingControlMessage rejected;
        rejected.action = PairingControlAction::Reject;
        rejected.request_id = message.request_id;
        rejected.session_id = message.session_id;
        rejected.reject_reason = map_reason(workflow_error->code);
        explicit_result = DispatchResult(std::move(rejected));
    }
    if (!explicit_result) explicit_result = std::monostate{};
    requests_.emplace(message.request_id,
                      CachedRequest{*encoded_request, *explicit_result});
    return std::move(*explicit_result);
}

}  // namespace rmt::control
