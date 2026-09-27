#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include <asio.hpp>
#include <bcrypt.h>
#include <windows.h>

#include "rmt/control/pairing_control.h"
#include "rmt/control/secure_control_channel.h"
#include "rmt/identity/identity_repository.h"
#include "rmt/identity/windows_long_term_identity_provider.h"
#include "rmt/platform/atomic_file_writer.h"
#include "rmt/security/pairing_transcript.h"
#include "rmt/security/secure_channel.h"
#include "rmt/security/windows_tls_identity.h"
#include "rmt/test.h"

namespace {

namespace fs = std::filesystem;
using rmt::identity::IdentityBinding;
using rmt::identity::IdentityRepositoryState;
using rmt::identity::IdentityRole;
using rmt::identity::PairingError;
using rmt::identity::PairingErrorCode;
using rmt::identity::PairingKind;
using rmt::identity::PairingState;
using rmt::identity::PairingWorkflow;
using rmt::identity::ProductIdentityRepository;
using rmt::identity::WindowsLongTermIdentityProvider;
using rmt::identity::WindowsPairingCommitVerifier;
using rmt::control::PairingControlAction;
using rmt::control::PairingControlDispatcher;
using rmt::control::PairingControlMessage;
using rmt::control::SecureControlChannel;
using rmt::control::SecureControlPurpose;
using rmt::security::PairingSessionId;
using rmt::security::SecureChannel;
using rmt::security::SecureChannelError;
using rmt::security::SecureChannelOptions;
using rmt::security::SecureChannelPeerAuthentication;
using rmt::security::SecureChannelRole;
using rmt::security::WindowsTlsIdentity;
using tcp = asio::ip::tcp;

constexpr auto kTimeout = std::chrono::seconds(10);

template <typename Predicate>
bool run_until(asio::io_context& io, Predicate predicate,
               std::chrono::steady_clock::duration timeout = kTimeout) {
    if (predicate()) return true;
    auto expired = std::make_shared<bool>(false);
    auto timer = std::make_shared<asio::steady_timer>(io);
    timer->expires_after(timeout);
    timer->async_wait([expired, timer](const std::error_code& error) {
        if (!error) *expired = true;
    });
    while (!predicate() && !*expired) {
        io.restart();
        io.run_one();
    }
    std::error_code ignored;
    timer->cancel(ignored);
    return predicate();
}

class WindowsRandom final : public rmt::identity::SecureRandomSource {
public:
    bool fill(std::uint8_t* output, std::size_t size) noexcept override {
        return output != nullptr && size != 0U && size <= ULONG_MAX &&
               ::BCryptGenRandom(nullptr, output, static_cast<ULONG>(size),
                                 BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
    }
};

class TempDirectory {
public:
    TempDirectory() {
        std::array<std::uint8_t, 8> random{};
        RMT_CHECK(::BCryptGenRandom(nullptr, random.data(),
                                   static_cast<ULONG>(random.size()),
                                   BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0);
        static constexpr char hex[] = "0123456789abcdef";
        std::string suffix;
        for (const auto value : random) {
            suffix.push_back(hex[value >> 4U]);
            suffix.push_back(hex[value & 0x0fU]);
        }
        root_ = fs::temp_directory_path() /
                ("rmt-stage-e-pairing-" +
                 std::to_string(::GetCurrentProcessId()) + "-" + suffix);
        std::error_code error;
        fs::create_directories(root_ / "state", error);
        RMT_CHECK_MSG(!error, "failed to create private pairing test root");
        fs::create_directories(root_ / "runtime-state", error);
        RMT_CHECK_MSG(!error, "failed to create runtime-state test root");
        fs::create_directories(root_ / "runtime", error);
        fs::create_directories(root_ / "logs", error);
    }

    ~TempDirectory() {
        std::error_code ignored;
        if (root_.filename().wstring().find(L"rmt-stage-e-pairing-") == 0U) {
            fs::remove_all(root_, ignored);
        }
    }

    rmt::frp::RuntimePaths paths() const {
        return {root_, root_ / "runtime", root_ / "state",
                root_ / "runtime-state", root_ / "logs"};
    }

private:
    fs::path root_;
};

struct EndpointState {
    TempDirectory directory;
    rmt::platform::WindowsAtomicFileWriter writer;
    ProductIdentityRepository repository;

    EndpointState() : repository(directory.paths(), writer) {}
};

rmt::security::PersistentIdentityRole persistent_role(IdentityRole role) {
    if (role == IdentityRole::RemoteM) {
        return rmt::security::PersistentIdentityRole::RemoteM;
    }
    if (role == IdentityRole::RemoteS) {
        return rmt::security::PersistentIdentityRole::RemoteS;
    }
    return rmt::security::PersistentIdentityRole::RemoteE;
}

void delete_binding_key(const IdentityBinding& binding) {
    const auto error = WindowsTlsIdentity::delete_persistent(
        binding.local_key_reference);
    RMT_CHECK_MSG(!error.has_value(), "persistent CNG test key deletion failed");
}

std::shared_ptr<WindowsTlsIdentity> create_temporary_identity() {
    auto created = WindowsTlsIdentity::create();
    auto* value = rmt::security::windows_tls_identity_value(created);
    RMT_CHECK_MSG(value != nullptr, "temporary TLS identity creation failed");
    return value == nullptr
               ? std::shared_ptr<WindowsTlsIdentity>{}
               : std::make_shared<WindowsTlsIdentity>(std::move(*value));
}

std::shared_ptr<WindowsTlsIdentity> reopen_identity(
    const IdentityBinding& binding) {
    rmt::security::PersistentIdentityOptions options;
    options.role = persistent_role(binding.local_role);
    auto opened = WindowsTlsIdentity::open_persistent(
        binding.local_key_reference, options);
    auto* value = rmt::security::windows_tls_identity_value(opened);
    RMT_CHECK_MSG(value != nullptr, "persistent CNG identity did not reopen");
    return value == nullptr
               ? std::shared_ptr<WindowsTlsIdentity>{}
               : std::make_shared<WindowsTlsIdentity>(std::move(*value));
}

std::pair<tcp::socket, tcp::socket> sockets(asio::io_context& io) {
    tcp::acceptor acceptor(
        io, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    tcp::socket client(io);
    client.connect(acceptor.local_endpoint());
    tcp::socket server(io);
    acceptor.accept(server);
    return {std::move(client), std::move(server)};
}

SecureChannelOptions channel_options(
    SecureChannelRole role,
    SecureChannelPeerAuthentication authentication,
    std::shared_ptr<WindowsTlsIdentity> identity,
    std::optional<rmt::security::TlsSpkiPin> expected = std::nullopt) {
    SecureChannelOptions options;
    options.role = role;
    options.peer_authentication = authentication;
    options.local_identity = std::move(identity);
    options.expected_remote_spki_pin = std::move(expected);
    options.handshake_timeout = std::chrono::seconds(5);
    return options;
}

struct PairCallbacks {
    int count = 0;
    SecureChannelError first;
    SecureChannelError second;
};

bool handshake(asio::io_context& io,
               const std::shared_ptr<SecureChannel>& first,
               const std::shared_ptr<SecureChannel>& second) {
    auto callbacks = std::make_shared<PairCallbacks>();
    first->async_handshake([callbacks](SecureChannelError error) {
        callbacks->first = std::move(error);
        ++callbacks->count;
    });
    second->async_handshake([callbacks](SecureChannelError error) {
        callbacks->second = std::move(error);
        ++callbacks->count;
    });
    const bool completed = run_until(io, [callbacks] {
        return callbacks->count == 2;
    });
    RMT_CHECK_MSG(completed, "SecureChannel handshake timed out");
    RMT_CHECK(!callbacks->first);
    RMT_CHECK(!callbacks->second);
    return completed && !callbacks->first && !callbacks->second;
}

PairingSessionId session_id(std::uint8_t base) {
    PairingSessionId result{};
    for (std::size_t i = 0; i < result.size(); ++i) {
        result[i] = static_cast<std::uint8_t>(base + i);
    }
    return result;
}

std::vector<std::uint8_t> pairing_context(
    const PairingSessionId& id,
    const rmt::security::TlsSpkiPin& remote_m,
    const rmt::security::TlsSpkiPin& peer) {
    rmt::security::PairingTranscriptInput input;
    input.session_id = id;
    input.remote_m_spki_pin = remote_m;
    input.remote_e_spki_pin = peer;
    for (std::size_t i = 0; i < input.remote_m_nonce.size(); ++i) {
        input.remote_m_nonce[i] = static_cast<std::uint8_t>(0x20U + i);
        input.remote_e_nonce[i] = static_cast<std::uint8_t>(0xa0U + i);
    }
    auto built = rmt::security::build_pairing_transcript(input);
    auto* bytes = std::get_if<std::vector<std::uint8_t>>(&built);
    RMT_CHECK(bytes != nullptr);
    return bytes == nullptr ? std::vector<std::uint8_t>{} : *bytes;
}

struct Codes {
    int count = 0;
    SecureChannelError first_error;
    SecureChannelError second_error;
    std::string first;
    std::string second;
};

Codes derive_codes(asio::io_context& io,
                   const std::shared_ptr<SecureChannel>& first,
                   const std::shared_ptr<SecureChannel>& second,
                   const std::vector<std::uint8_t>& context) {
    auto result = std::make_shared<Codes>();
    first->async_derive_pairing_code(
        context, [result](SecureChannelError error, std::string code) {
            result->first_error = std::move(error);
            result->first = std::move(code);
            ++result->count;
        });
    second->async_derive_pairing_code(
        context, [result](SecureChannelError error, std::string code) {
            result->second_error = std::move(error);
            result->second = std::move(code);
            ++result->count;
        });
    RMT_CHECK_MSG(run_until(io, [result] { return result->count == 2; }),
                  "pairing exporter timed out");
    return *result;
}

void confirm_channels(asio::io_context& io,
                      const std::shared_ptr<SecureChannel>& first,
                      const std::shared_ptr<SecureChannel>& second,
                      bool first_accepts = true,
                      bool second_accepts = true) {
    auto result = std::make_shared<PairCallbacks>();
    first->async_confirm_pairing(
        first_accepts, [result](SecureChannelError error) {
            result->first = std::move(error);
            ++result->count;
        });
    second->async_confirm_pairing(
        second_accepts, [result](SecureChannelError error) {
            result->second = std::move(error);
            ++result->count;
        });
    RMT_CHECK_MSG(run_until(io, [result] { return result->count == 2; }),
                  "pairing confirmation timed out");
    if (first_accepts && second_accepts) {
        RMT_CHECK(!result->first);
        RMT_CHECK(!result->second);
    }
}

PairingControlMessage transmit_pairing_message(
    asio::io_context& io,
    const std::shared_ptr<SecureControlChannel>& sender,
    const std::shared_ptr<SecureControlChannel>& receiver,
    PairingControlMessage message) {
    const auto encoded = rmt::control::encode_pairing_control_frame(message);
    const auto* wire_frame = std::get_if<rmt::control::ControlFrame>(&encoded);
    RMT_CHECK_MSG(wire_frame != nullptr, "pairing control encode failed");
    if (wire_frame == nullptr) return {};
    struct Result {
        int callbacks = 0;
        std::optional<rmt::control::SecureControlError> send_error;
        std::variant<rmt::control::ControlFrame,
                     rmt::control::SecureControlError> received{
            rmt::control::SecureControlError{}};
    };
    auto result = std::make_shared<Result>();
    receiver->async_receive([result](auto received) {
        result->received = std::move(received);
        ++result->callbacks;
    });
    sender->async_send(*wire_frame, [result](auto send_error) {
        result->send_error = std::move(send_error);
        ++result->callbacks;
    });
    RMT_CHECK_MSG(run_until(io, [result] { return result->callbacks == 2; }),
                  "pairing control frame transfer timed out");
    RMT_CHECK(!result->send_error.has_value());
    auto* frame = std::get_if<rmt::control::ControlFrame>(&result->received);
    RMT_CHECK_MSG(frame != nullptr, "pairing control receive failed");
    if (frame == nullptr) return {};
    const auto decoded = rmt::control::decode_pairing_control_frame(*frame);
    const auto* value = std::get_if<PairingControlMessage>(&decoded);
    RMT_CHECK_MSG(value != nullptr, "pairing control decode failed");
    return value == nullptr ? PairingControlMessage{} : *value;
}

rmt::control::ControlFrame transmit_control_frame(
    asio::io_context& io,
    const std::shared_ptr<SecureControlChannel>& sender,
    const std::shared_ptr<SecureControlChannel>& receiver,
    rmt::control::ControlFrame frame) {
    struct Result {
        int callbacks = 0;
        std::optional<rmt::control::SecureControlError> send_error;
        std::variant<rmt::control::ControlFrame,
                     rmt::control::SecureControlError> received{
            rmt::control::SecureControlError{}};
    };
    auto result = std::make_shared<Result>();
    receiver->async_receive([result](auto value) {
        result->received = std::move(value);
        ++result->callbacks;
    });
    sender->async_send(std::move(frame), [result](auto error) {
        result->send_error = std::move(error);
        ++result->callbacks;
    });
    RMT_CHECK_MSG(run_until(io, [result] { return result->callbacks == 2; }),
                  "operational control frame timed out");
    RMT_CHECK(!result->send_error);
    auto* received =
        std::get_if<rmt::control::ControlFrame>(&result->received);
    RMT_CHECK(received != nullptr);
    return received == nullptr ? rmt::control::ControlFrame{} : *received;
}

IdentityRepositoryState load_state(ProductIdentityRepository& repository) {
    auto loaded = repository.load_verified();
    auto* state = std::get_if<IdentityRepositoryState>(&loaded);
    RMT_CHECK_MSG(state != nullptr, "identity repository reload failed");
    return state == nullptr ? IdentityRepositoryState{} : *state;
}

struct CompletedPair {
    IdentityBinding remote_m;
    IdentityBinding peer;
    std::string code;
};

CompletedPair complete_pair(EndpointState& m_state,
                            EndpointState& peer_state,
                            IdentityRole peer_role, PairingKind kind,
                            std::uint8_t session_base,
                            std::string display_name) {
    asio::io_context io;
    auto temporary_m = create_temporary_identity();
    auto temporary_peer = create_temporary_identity();
    auto connected = sockets(io);
    auto m_channel = SecureChannel::create(
        std::move(connected.first),
        channel_options(SecureChannelRole::Client,
                        SecureChannelPeerAuthentication::Pairing,
                        temporary_m));
    auto peer_channel = SecureChannel::create(
        std::move(connected.second),
        channel_options(SecureChannelRole::Server,
                        SecureChannelPeerAuthentication::Pairing,
                        temporary_peer));
    RMT_CHECK(handshake(io, m_channel, peer_channel));

    const auto id = session_id(session_base);
    const auto context = pairing_context(
        id, temporary_m->spki_pin(), temporary_peer->spki_pin());
    const Codes codes = derive_codes(io, m_channel, peer_channel, context);
    RMT_CHECK(!codes.first_error);
    RMT_CHECK(!codes.second_error);
    RMT_CHECK(codes.first.size() == 6U);
    RMT_CHECK(codes.first == codes.second);

    WindowsLongTermIdentityProvider m_provider(
        IdentityRole::RemoteM, &m_state.repository);
    WindowsLongTermIdentityProvider peer_provider(
        peer_role, &peer_state.repository);
    const auto existing_m = load_state(m_state.repository);
    if (existing_m.local_identity.has_value()) {
        RMT_CHECK(!m_provider.open_existing(*existing_m.local_identity));
    }
    const auto existing_peer = load_state(peer_state.repository);
    if (existing_peer.local_identity.has_value()) {
        RMT_CHECK(!peer_provider.open_existing(*existing_peer.local_identity));
    }
    WindowsPairingCommitVerifier m_verifier;
    WindowsPairingCommitVerifier peer_verifier;
    WindowsRandom m_random;
    WindowsRandom peer_random;
    PairingWorkflow m_workflow(IdentityRole::RemoteM, m_provider, m_verifier,
                               m_state.repository, m_random);
    PairingWorkflow peer_workflow(peer_role, peer_provider, peer_verifier,
                                  peer_state.repository, peer_random);
    const auto now = PairingWorkflow::SteadyTime{};
    const auto deadline = now + std::chrono::minutes(5);
    // Numeric comparison is local-only. Once both users approve it, the TLS
    // channel becomes Open and the strict Pairing-purpose RMC1 transport is
    // the only path used for protocol messages.
    confirm_channels(io, m_channel, peer_channel);
    auto m_control = SecureControlChannel::create(
        m_channel, SecureControlPurpose::Pairing);
    auto peer_control = SecureControlChannel::create(
        peer_channel, SecureControlPurpose::Pairing);
    RMT_CHECK(m_control != nullptr);
    RMT_CHECK(peer_control != nullptr);

    RMT_CHECK(!m_workflow.start_by_remote_m(
        kind, id, display_name, now, deadline, 1786291200000LL));
    PairingControlMessage offer;
    offer.action = PairingControlAction::Offer;
    offer.request_id = "offer-" + std::to_string(session_base);
    offer.session_id = id;
    offer.kind = kind;
    offer.deadline_unix_ms = 1786291500000LL;
    offer.display_name = display_name;
    offer.temporary_spki_pin = temporary_m->spki_pin();
    const auto received_offer = transmit_pairing_message(
        io, m_control, peer_control, offer);
    RMT_CHECK(!peer_workflow.receive_remote_m_request(
        *received_offer.kind, received_offer.session_id,
        *received_offer.temporary_spki_pin, *received_offer.display_name,
        now, deadline,
        1786291200000LL));

    PairingControlDispatcher m_dispatch(m_workflow);
    PairingControlDispatcher peer_dispatch(peer_workflow);
    PairingControlMessage malformed_claim;
    malformed_claim.action = PairingControlAction::Claim;
    malformed_claim.request_id = "malformed-" + std::to_string(session_base);
    malformed_claim.session_id = id;
    RMT_CHECK(std::holds_alternative<rmt::control::PairingControlError>(
        m_dispatch.dispatch(malformed_claim, now)));
    PairingControlMessage wrong_session_claim;
    wrong_session_claim.action = PairingControlAction::Claim;
    wrong_session_claim.request_id = "wrong-session-" +
                                     std::to_string(session_base);
    wrong_session_claim.session_id = session_id(
        static_cast<std::uint8_t>(session_base + 1U));
    wrong_session_claim.temporary_spki_pin = temporary_peer->spki_pin();
    const auto wrong_session_result =
        m_dispatch.dispatch(wrong_session_claim, now);
    const auto* wrong_session_error =
        std::get_if<rmt::control::PairingControlError>(
            &wrong_session_result);
    RMT_CHECK(wrong_session_error != nullptr &&
              wrong_session_error->code ==
                  rmt::control::PairingControlErrorCode::WorkflowRejected);
    PairingControlMessage claim;
    claim.action = PairingControlAction::Claim;
    claim.request_id = "claim-" + std::to_string(session_base);
    claim.session_id = id;
    claim.temporary_spki_pin = temporary_peer->spki_pin();
    const auto received_claim = transmit_pairing_message(
        io, peer_control, m_control, claim);
    const auto claim_result = m_dispatch.dispatch(received_claim, now);
    RMT_CHECK(std::holds_alternative<std::monostate>(claim_result));
    const auto replayed_claim_result =
        m_dispatch.dispatch(received_claim, now);
    RMT_CHECK(std::holds_alternative<std::monostate>(replayed_claim_result));
    auto conflicting_claim = received_claim;
    (*conflicting_claim.temporary_spki_pin)[0] ^= 1U;
    const auto conflicting_claim_result =
        m_dispatch.dispatch(conflicting_claim, now);
    const auto* conflicting_claim_error =
        std::get_if<rmt::control::PairingControlError>(
            &conflicting_claim_result);
    RMT_CHECK(conflicting_claim_error != nullptr &&
              conflicting_claim_error->code ==
                  rmt::control::PairingControlErrorCode::RequestIdConflict);

    PairingControlMessage comparison;
    comparison.action = PairingControlAction::ComparisonReady;
    comparison.request_id = "compare-" + std::to_string(session_base);
    comparison.session_id = id;
    RMT_CHECK(transmit_pairing_message(io, m_control, peer_control, comparison)
                  .action == PairingControlAction::ComparisonReady);
    comparison.request_id += "-peer";
    RMT_CHECK(transmit_pairing_message(io, peer_control, m_control, comparison)
                  .action == PairingControlAction::ComparisonReady);
    RMT_CHECK(!m_workflow.set_numeric_comparison(codes.first, now));
    RMT_CHECK(!peer_workflow.set_numeric_comparison(codes.second, now));

    // The platform key is created only after each local user explicitly
    // approves the exporter value.
    RMT_CHECK(!m_workflow.confirm_local(true, codes.first, now));
    RMT_CHECK(!peer_workflow.confirm_local(true, codes.second, now));
    PairingControlMessage confirmed;
    confirmed.action = PairingControlAction::LocalConfirmed;
    confirmed.request_id = "confirmed-" + std::to_string(session_base);
    confirmed.session_id = id;
    RMT_CHECK(transmit_pairing_message(io, m_control, peer_control, confirmed)
                  .action == PairingControlAction::LocalConfirmed);
    confirmed.request_id += "-peer";
    RMT_CHECK(transmit_pairing_message(io, peer_control, m_control, confirmed)
                  .action == PairingControlAction::LocalConfirmed);

    PairingControlMessage parameters;
    parameters.action = PairingControlAction::CommitParameters;
    parameters.request_id = "parameters-" + std::to_string(session_base);
    parameters.session_id = id;
    parameters.commit_parameters = *m_workflow.commit_parameters();
    RMT_CHECK(std::holds_alternative<std::monostate>(peer_dispatch.dispatch(
        transmit_pairing_message(io, m_control, peer_control, parameters),
        now)));

    PairingControlMessage m_identity_message;
    m_identity_message.action = PairingControlAction::PublicIdentity;
    m_identity_message.request_id = "m-identity-" +
                                    std::to_string(session_base);
    m_identity_message.session_id = id;
    m_identity_message.public_identity = *m_workflow.local_public_identity();
    RMT_CHECK(std::holds_alternative<std::monostate>(peer_dispatch.dispatch(
        transmit_pairing_message(io, m_control, peer_control,
                                 m_identity_message), now)));
    PairingControlMessage peer_identity_message;
    peer_identity_message.action = PairingControlAction::PublicIdentity;
    peer_identity_message.request_id = "peer-identity-" +
                                       std::to_string(session_base);
    peer_identity_message.session_id = id;
    peer_identity_message.public_identity =
        *peer_workflow.local_public_identity();
    RMT_CHECK(std::holds_alternative<std::monostate>(m_dispatch.dispatch(
        transmit_pairing_message(io, peer_control, m_control,
                                 peer_identity_message), now)));

    auto m_proof = m_workflow.create_local_commit_proof(now);
    auto peer_proof = peer_workflow.create_local_commit_proof(now);
    RMT_CHECK(std::holds_alternative<std::vector<std::uint8_t>>(m_proof));
    RMT_CHECK(std::holds_alternative<std::vector<std::uint8_t>>(peer_proof));
    const auto& m_proof_bytes = std::get<std::vector<std::uint8_t>>(m_proof);
    const auto& peer_proof_bytes =
        std::get<std::vector<std::uint8_t>>(peer_proof);
    PairingControlMessage m_proof_message;
    m_proof_message.action = PairingControlAction::CommitProof;
    m_proof_message.request_id = "m-proof-" + std::to_string(session_base);
    m_proof_message.session_id = id;
    m_proof_message.commit_proof = m_proof_bytes;
    RMT_CHECK(std::holds_alternative<std::monostate>(peer_dispatch.dispatch(
        transmit_pairing_message(io, m_control, peer_control, m_proof_message),
        now)));
    PairingControlMessage peer_proof_message;
    peer_proof_message.action = PairingControlAction::CommitProof;
    peer_proof_message.request_id = "peer-proof-" +
                                    std::to_string(session_base);
    peer_proof_message.session_id = id;
    peer_proof_message.commit_proof = peer_proof_bytes;
    RMT_CHECK(std::holds_alternative<std::monostate>(m_dispatch.dispatch(
        transmit_pairing_message(io, peer_control, m_control,
                                 peer_proof_message), now)));
    RMT_CHECK(m_workflow.state() == PairingState::AwaitingDurableAck);
    RMT_CHECK(peer_workflow.state() == PairingState::AwaitingDurableAck);
    RMT_CHECK(load_state(m_state.repository).bindings.size() ==
              existing_m.bindings.size());
    RMT_CHECK(load_state(peer_state.repository).bindings.size() ==
              existing_peer.bindings.size());

    // Both durable-ready messages exist only after both repositories have
    // prepared. Pending state is deliberately absent from auth lookup.
    PairingControlMessage durable;
    durable.action = PairingControlAction::DurableReady;
    durable.request_id = "durable-" + std::to_string(session_base);
    durable.session_id = id;
    durable.commit_parameters = *m_workflow.commit_parameters();
    const auto m_durable_message = transmit_pairing_message(
        io, peer_control, m_control, durable);
    auto m_ack_result = m_dispatch.dispatch(m_durable_message, now);
    const auto replayed_m_ack_result =
        m_dispatch.dispatch(m_durable_message, now);
    durable.request_id += "-peer";
    auto peer_ack_result = peer_dispatch.dispatch(
        transmit_pairing_message(io, m_control, peer_control, durable), now);
    auto* m_ack = std::get_if<PairingControlMessage>(&m_ack_result);
    const auto* replayed_m_ack =
        std::get_if<PairingControlMessage>(&replayed_m_ack_result);
    auto* peer_ack = std::get_if<PairingControlMessage>(&peer_ack_result);
    RMT_CHECK(m_ack != nullptr);
    RMT_CHECK(replayed_m_ack != nullptr);
    RMT_CHECK(peer_ack != nullptr);
    if (m_ack != nullptr)
        RMT_CHECK(m_ack->commit_parameters.has_value());
    if (replayed_m_ack != nullptr)
        RMT_CHECK(replayed_m_ack->commit_parameters.has_value());
    if (m_ack != nullptr && replayed_m_ack != nullptr) {
        RMT_CHECK(replayed_m_ack->action == m_ack->action);
        RMT_CHECK(replayed_m_ack->request_id == m_ack->request_id);
        RMT_CHECK(replayed_m_ack->session_id == m_ack->session_id);
        if (replayed_m_ack->commit_parameters.has_value() &&
            m_ack->commit_parameters.has_value()) {
            RMT_CHECK(replayed_m_ack->commit_parameters->binding_id ==
                      m_ack->commit_parameters->binding_id);
        }
    }
    RMT_CHECK(m_workflow.state() == PairingState::Paired);
    RMT_CHECK(peer_workflow.state() == PairingState::Paired);
    if (m_ack != nullptr && peer_ack != nullptr) {
        RMT_CHECK(std::holds_alternative<std::monostate>(
            peer_dispatch.dispatch(transmit_pairing_message(
                io, m_control, peer_control, *m_ack), now)));
        RMT_CHECK(std::holds_alternative<std::monostate>(
            m_dispatch.dispatch(transmit_pairing_message(
                io, peer_control, m_control, *peer_ack), now)));
    }
    RMT_CHECK(m_dispatch.fully_active());
    RMT_CHECK(peer_dispatch.fully_active());
    RMT_CHECK(m_workflow.binding().has_value());
    RMT_CHECK(peer_workflow.binding().has_value());
    m_control->cancel();
    peer_control->cancel();
    return {*m_workflow.binding(), *peer_workflow.binding(), codes.first};
}

void verify_paired_channel(const CompletedPair& pair) {
    // Destroyed workflow/provider instances above are intentionally not
    // reused. Reopening the CNG keys and completing pinned mTLS proves both
    // endpoints still possess their non-exportable private keys.
    auto m_identity = reopen_identity(pair.remote_m);
    auto peer_identity = reopen_identity(pair.peer);
    asio::io_context io;
    auto connected = sockets(io);
    auto m = SecureChannel::create(
        std::move(connected.first),
        channel_options(SecureChannelRole::Client,
                        SecureChannelPeerAuthentication::Paired, m_identity,
                        peer_identity->spki_pin()));
    auto peer = SecureChannel::create(
        std::move(connected.second),
        channel_options(SecureChannelRole::Server,
                        SecureChannelPeerAuthentication::Paired,
                        peer_identity, m_identity->spki_pin()));
    RMT_CHECK(handshake(io, m, peer));
    auto m_control = SecureControlChannel::create(
        m, SecureControlPurpose::Operational);
    auto peer_control = SecureControlChannel::create(
        peer, SecureControlPurpose::Operational);
    RMT_CHECK(m_control != nullptr);
    RMT_CHECK(peer_control != nullptr);
    const auto at_peer = transmit_control_frame(
        io, m_control, peer_control,
        {rmt::control::ControlMessageType::Heartbeat,
         R"({"request_id":"m-heartbeat","status":"alive"})"});
    RMT_CHECK(at_peer.type == rmt::control::ControlMessageType::Heartbeat);
    RMT_CHECK(at_peer.json_payload ==
              R"({"request_id":"m-heartbeat","status":"alive"})");
    const auto at_m = transmit_control_frame(
        io, peer_control, m_control,
        {rmt::control::ControlMessageType::Heartbeat,
         R"({"request_id":"peer-heartbeat","status":"alive"})"});
    RMT_CHECK(at_m.type == rmt::control::ControlMessageType::Heartbeat);
    RMT_CHECK(at_m.json_payload ==
              R"({"request_id":"peer-heartbeat","status":"alive"})");
    auto close_callbacks = std::make_shared<std::array<int, 2>>();
    auto peer_close_error =
        std::make_shared<std::optional<rmt::control::SecureControlError>>();
    peer_control->async_receive(
        [close_callbacks, peer_close_error](auto value) {
            ++(*close_callbacks)[1];
            if (auto* error =
                    std::get_if<rmt::control::SecureControlError>(&value)) {
                *peer_close_error = *error;
            }
        });
    m_control->async_close([close_callbacks](auto error) {
        ++(*close_callbacks)[0];
        RMT_CHECK(!error.has_value());
    });
    RMT_CHECK_MSG(run_until(io, [close_callbacks] {
                      return (*close_callbacks)[0] == 1 &&
                             (*close_callbacks)[1] == 1;
                  }), "bounded control close did not complete both callbacks");
    RMT_CHECK((*close_callbacks)[0] == 1);
    RMT_CHECK((*close_callbacks)[1] == 1);
    RMT_CHECK(peer_close_error->has_value());
    peer_control->cancel();
}

void test_remote_m_remote_e_pairing_and_reopen() {
    EndpointState m_state;
    EndpointState e_state;
    const auto pair = complete_pair(m_state, e_state, IdentityRole::RemoteE,
                                    PairingKind::RemoteMRemoteE, 1U,
                                    "same display is metadata");
    RMT_CHECK(pair.remote_m.remote_m_namespace == std::nullopt);
    RMT_CHECK(pair.peer.remote_m_namespace == std::nullopt);
    RMT_CHECK(pair.remote_m.remote_m_identity.spki_sha256 ==
              pair.peer.remote_m_identity.spki_sha256);
    RMT_CHECK(pair.remote_m.peer_identity.spki_sha256 ==
              pair.peer.peer_identity.spki_sha256);
    verify_paired_channel(pair);
    delete_binding_key(pair.remote_m);
    delete_binding_key(pair.peer);
}

void test_same_display_different_key_does_not_overwrite() {
    EndpointState m_state;
    EndpointState first_e_state;
    EndpointState second_e_state;
    const auto first = complete_pair(
        m_state, first_e_state, IdentityRole::RemoteE,
        PairingKind::RemoteMRemoteE, 91U, "duplicate display name");
    const auto second = complete_pair(
        m_state, second_e_state, IdentityRole::RemoteE,
        PairingKind::RemoteMRemoteE, 111U, "duplicate display name");
    const auto loaded = load_state(m_state.repository);
    RMT_CHECK(loaded.bindings.size() == 2U);
    RMT_CHECK(first.remote_m.binding_id != second.remote_m.binding_id);
    RMT_CHECK(first.remote_m.peer_identity.spki_sha256 !=
              second.remote_m.peer_identity.spki_sha256);
    RMT_CHECK(loaded.bindings[0].binding_id == first.remote_m.binding_id);
    RMT_CHECK(loaded.bindings[1].binding_id == second.remote_m.binding_id);
    delete_binding_key(first.remote_m);
    delete_binding_key(first.peer);
    delete_binding_key(second.peer);
}

void expect_pairing_error(const std::optional<PairingError>& actual,
                          PairingErrorCode expected) {
    RMT_CHECK(actual.has_value());
    if (actual) RMT_CHECK(actual->code == expected);
}

void test_wrong_code_rejection_timeout_and_duplicate_claim() {
    auto pin = [](std::uint8_t base) {
        rmt::security::PairingSpkiPin result{};
        for (std::size_t i = 0; i < result.size(); ++i) {
            result[i] = static_cast<std::uint8_t>(base + i);
        }
        return result;
    };
    auto run_until_comparison = [&](PairingWorkflow& m, PairingWorkflow& e,
                                    PairingWorkflow::SteadyTime now) {
        const auto id = session_id(7U);
        const auto deadline = now + std::chrono::minutes(1);
        RMT_CHECK(!m.start_by_remote_m(PairingKind::RemoteMRemoteE, id,
                                       "metadata", now, deadline, 1));
        RMT_CHECK(!e.receive_remote_m_request(
            PairingKind::RemoteMRemoteE, id, pin(0x10U), "metadata", now,
            deadline, 1));
        RMT_CHECK(!m.claim_peer(pin(0x80U), now));
        RMT_CHECK(!m.set_numeric_comparison("314159", now));
        RMT_CHECK(!e.set_numeric_comparison("314159", now));
    };

    {
        EndpointState m_state;
        EndpointState e_state;
        WindowsLongTermIdentityProvider mp(IdentityRole::RemoteM,
                                           &m_state.repository);
        WindowsLongTermIdentityProvider ep(IdentityRole::RemoteE,
                                           &e_state.repository);
        WindowsPairingCommitVerifier mv, ev;
        WindowsRandom mr, er;
        PairingWorkflow m(IdentityRole::RemoteM, mp, mv, m_state.repository,
                          mr);
        PairingWorkflow e(IdentityRole::RemoteE, ep, ev, e_state.repository,
                          er);
        const PairingWorkflow::SteadyTime now{};
        run_until_comparison(m, e, now);
        expect_pairing_error(e.confirm_local(true, "314158", now),
                             PairingErrorCode::ComparisonMismatch);
        RMT_CHECK(!load_state(e_state.repository).local_identity);
    }
    {
        EndpointState m_state;
        EndpointState e_state;
        WindowsLongTermIdentityProvider mp(IdentityRole::RemoteM,
                                           &m_state.repository);
        WindowsLongTermIdentityProvider ep(IdentityRole::RemoteE,
                                           &e_state.repository);
        WindowsPairingCommitVerifier mv, ev;
        WindowsRandom mr, er;
        PairingWorkflow m(IdentityRole::RemoteM, mp, mv, m_state.repository,
                          mr);
        PairingWorkflow e(IdentityRole::RemoteE, ep, ev, e_state.repository,
                          er);
        const PairingWorkflow::SteadyTime now{};
        run_until_comparison(m, e, now);
        expect_pairing_error(e.confirm_local(false, "314159", now),
                             PairingErrorCode::UserRejected);
        RMT_CHECK(!load_state(e_state.repository).local_identity);
    }
    {
        EndpointState state;
        WindowsLongTermIdentityProvider provider(IdentityRole::RemoteM,
                                                 &state.repository);
        WindowsPairingCommitVerifier verifier;
        WindowsRandom random;
        PairingWorkflow workflow(IdentityRole::RemoteM, provider, verifier,
                                 state.repository, random);
        const PairingWorkflow::SteadyTime now{};
        RMT_CHECK(!workflow.start_by_remote_m(
            PairingKind::RemoteMRemoteE, session_id(21U), "metadata", now,
            now + std::chrono::seconds(1), 1));
        expect_pairing_error(
            workflow.check_timeout(now + std::chrono::seconds(1)),
            PairingErrorCode::Expired);
    }
    {
        EndpointState state;
        WindowsLongTermIdentityProvider provider(IdentityRole::RemoteM,
                                                 &state.repository);
        WindowsPairingCommitVerifier verifier;
        WindowsRandom random;
        PairingWorkflow workflow(IdentityRole::RemoteM, provider, verifier,
                                 state.repository, random);
        const PairingWorkflow::SteadyTime now{};
        RMT_CHECK(!workflow.start_by_remote_m(
            PairingKind::RemoteMRemoteE, session_id(41U), "metadata", now,
            now + std::chrono::minutes(1), 1));
        RMT_CHECK(!workflow.claim_peer(pin(0x40U), now));
        expect_pairing_error(workflow.claim_peer(pin(0x60U), now),
                             PairingErrorCode::ClaimantConflict);
    }
}

void test_pairing_codec_strict_rejection() {
    RMT_CHECK(std::holds_alternative<rmt::control::PairingControlError>(
        rmt::control::decode_pairing_control_message(
            R"({"action":"claim","request_id":"r","session_id":"0102030405060708090a0b0c0d0e0f10","temporary_spki_pin":"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f","device_id":"not-identity"})")));
    RMT_CHECK(std::holds_alternative<rmt::control::PairingControlError>(
        rmt::control::decode_pairing_control_message(
            R"({"action":"claim","action":"offer","request_id":"r","session_id":"0102030405060708090a0b0c0d0e0f10","temporary_spki_pin":"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"})")));
    std::string oversized(4097U, 'x');
    RMT_CHECK(std::holds_alternative<rmt::control::PairingControlError>(
        rmt::control::decode_pairing_control_message(oversized)));

    PairingControlMessage invalid_offer;
    invalid_offer.action = PairingControlAction::Offer;
    invalid_offer.request_id = "invalid-kind";
    invalid_offer.session_id = session_id(9U);
    invalid_offer.kind = static_cast<PairingKind>(0xff);
    invalid_offer.deadline_unix_ms = 10;
    invalid_offer.display_name = "metadata";
    invalid_offer.temporary_spki_pin = rmt::security::PairingSpkiPin{};
    RMT_CHECK(std::holds_alternative<rmt::control::PairingControlError>(
        rmt::control::encode_pairing_control_message(invalid_offer)));
}

class FailingRepository final
    : public rmt::identity::IdentityBindingRepository {
public:
    rmt::identity::CommitBindingResult prepare_if_absent(
        const IdentityBinding&) override {
        ++prepare_calls;
        return PairingError{PairingErrorCode::PersistenceFailure,
                            "injected durable prepare failure"};
    }
    rmt::identity::CommitBindingResult activate(
        const rmt::identity::BindingId&) override {
        return PairingError{PairingErrorCode::PersistenceFailure,
                            "activation must not follow failed prepare"};
    }
    void abort_pending(const rmt::identity::BindingId&) noexcept override {
        ++abort_calls;
    }
    int prepare_calls = 0;
    int abort_calls = 0;
};

void test_tampered_proof_and_persistence_failure_never_activate() {
    auto run_attempt = [](bool tamper_proof, bool fail_peer_persistence) {
        EndpointState m_state;
        EndpointState e_state;
        FailingRepository failing_repository;
        rmt::identity::IdentityBindingRepository& e_repository =
            fail_peer_persistence
                ? static_cast<rmt::identity::IdentityBindingRepository&>(
                      failing_repository)
                : static_cast<rmt::identity::IdentityBindingRepository&>(
                      e_state.repository);
        WindowsLongTermIdentityProvider m_provider(IdentityRole::RemoteM,
                                                   &m_state.repository);
        WindowsLongTermIdentityProvider e_provider(IdentityRole::RemoteE,
                                                   nullptr);
        WindowsPairingCommitVerifier m_verifier, e_verifier;
        WindowsRandom m_random, e_random;
        PairingWorkflow m(IdentityRole::RemoteM, m_provider, m_verifier,
                          m_state.repository, m_random);
        PairingWorkflow e(IdentityRole::RemoteE, e_provider, e_verifier,
                          e_repository, e_random);
        const PairingWorkflow::SteadyTime now{};
        const auto id = session_id(tamper_proof ? 131U : 151U);
        rmt::security::PairingSpkiPin m_temporary{};
        rmt::security::PairingSpkiPin e_temporary{};
        for (std::size_t i = 0; i < m_temporary.size(); ++i) {
            m_temporary[i] = static_cast<std::uint8_t>(0x10U + i);
            e_temporary[i] = static_cast<std::uint8_t>(0x80U + i);
        }
        const auto deadline = now + std::chrono::minutes(1);
        RMT_CHECK(!m.start_by_remote_m(PairingKind::RemoteMRemoteE, id,
                                       "metadata", now, deadline, 1));
        RMT_CHECK(!e.receive_remote_m_request(
            PairingKind::RemoteMRemoteE, id, m_temporary, "metadata", now,
            deadline, 1));
        RMT_CHECK(!m.claim_peer(e_temporary, now));
        RMT_CHECK(!m.set_numeric_comparison("271828", now));
        RMT_CHECK(!e.set_numeric_comparison("271828", now));
        RMT_CHECK(!m.confirm_local(true, "271828", now));
        RMT_CHECK(!e.confirm_local(true, "271828", now));
        RMT_CHECK(!e.accept_commit_parameters(*m.commit_parameters(), now));
        RMT_CHECK(!m.accept_remote_public_identity(
            *e.local_public_identity(), now));
        RMT_CHECK(!e.accept_remote_public_identity(
            *m.local_public_identity(), now));
        auto m_proof_result = m.create_local_commit_proof(now);
        auto e_proof_result = e.create_local_commit_proof(now);
        auto m_proof = std::get<std::vector<std::uint8_t>>(m_proof_result);
        auto e_proof = std::get<std::vector<std::uint8_t>>(e_proof_result);
        if (tamper_proof) {
            e_proof[0] ^= 0x01U;
            expect_pairing_error(
                m.accept_remote_commit_proof(e_proof.data(), e_proof.size(),
                                             now),
                PairingErrorCode::CryptoFailure);
            expect_pairing_error(e.cancel(now), PairingErrorCode::Cancelled);
            RMT_CHECK(m.state() == PairingState::Rejected);
            RMT_CHECK(e.state() == PairingState::Cancelled);
        } else {
            // Fail the E prepare first. M has not prepared, so after the
            // stable rejection/cancel exchange neither repository is active.
            expect_pairing_error(
                e.accept_remote_commit_proof(m_proof.data(), m_proof.size(),
                                             now),
                PairingErrorCode::PersistenceFailure);
            expect_pairing_error(m.cancel(now), PairingErrorCode::Cancelled);
            RMT_CHECK(failing_repository.prepare_calls == 1);
            RMT_CHECK(e.state() == PairingState::Failed);
            RMT_CHECK(m.state() == PairingState::Cancelled);
        }
        RMT_CHECK(load_state(m_state.repository).bindings.empty());
        RMT_CHECK(load_state(e_state.repository).bindings.empty());
    };
    run_attempt(true, false);
    run_attempt(false, true);
}

void test_secure_control_limits_purpose_and_lifecycle() {
    auto first_identity = create_temporary_identity();
    auto second_identity = create_temporary_identity();
    asio::io_context io;
    auto connected = sockets(io);
    auto first = SecureChannel::create(
        std::move(connected.first),
        channel_options(SecureChannelRole::Client,
                        SecureChannelPeerAuthentication::Paired,
                        first_identity, second_identity->spki_pin()));
    auto second = SecureChannel::create(
        std::move(connected.second),
        channel_options(SecureChannelRole::Server,
                        SecureChannelPeerAuthentication::Paired,
                        second_identity, first_identity->spki_pin()));
    RMT_CHECK(handshake(io, first, second));

    auto small = SecureControlChannel::create(
        first, SecureControlPurpose::Operational,
        rmt::control::kControlHeaderSize, 1U);
    RMT_CHECK(small != nullptr);
    int callbacks = 0;
    small->async_send(
        {rmt::control::ControlMessageType::Heartbeat, R"({"x":1})"},
        [&](auto error) {
            ++callbacks;
            RMT_CHECK(error.has_value());
            if (error) {
                RMT_CHECK(error->code ==
                          rmt::control::SecureControlErrorCode::QueueLimit);
            }
            // Re-entering from an immediate rejection must not run under the
            // wrapper mutex.
            small->async_send(
                {rmt::control::ControlMessageType::Pairing, R"({})"},
                [&](auto nested) {
                    ++callbacks;
                    RMT_CHECK(nested.has_value());
                    if (nested) {
                        RMT_CHECK(nested->code ==
                                  rmt::control::SecureControlErrorCode::ProtocolFailure);
                    }
                });
        });
    RMT_CHECK(callbacks == 2);
    small->cancel();
    second->cancel();

    // A PairingPending SecureChannel is never accepted by the RMC1 wrapper.
    asio::io_context pending_io;
    auto pending_sockets = sockets(pending_io);
    auto pending_first = SecureChannel::create(
        std::move(pending_sockets.first),
        channel_options(SecureChannelRole::Client,
                        SecureChannelPeerAuthentication::Pairing,
                        first_identity));
    auto pending_second = SecureChannel::create(
        std::move(pending_sockets.second),
        channel_options(SecureChannelRole::Server,
                        SecureChannelPeerAuthentication::Pairing,
                        second_identity));
    RMT_CHECK(handshake(pending_io, pending_first, pending_second));
    RMT_CHECK(SecureControlChannel::create(
                  pending_first, SecureControlPurpose::Pairing) == nullptr);
    pending_first->cancel();
    pending_second->cancel();

    // One SecureChannel plaintext write containing two RMC1 frames must fail
    // closed when the receive queue permits only one frame; no frame is
    // silently dropped.
    asio::io_context coalesced_io;
    auto coalesced_sockets = sockets(coalesced_io);
    auto raw_sender = SecureChannel::create(
        std::move(coalesced_sockets.first),
        channel_options(SecureChannelRole::Client,
                        SecureChannelPeerAuthentication::Paired,
                        first_identity, second_identity->spki_pin()));
    auto wrapped_receiver_channel = SecureChannel::create(
        std::move(coalesced_sockets.second),
        channel_options(SecureChannelRole::Server,
                        SecureChannelPeerAuthentication::Paired,
                        second_identity, first_identity->spki_pin()));
    RMT_CHECK(handshake(coalesced_io, raw_sender, wrapped_receiver_channel));
    auto receiver = SecureControlChannel::create(
        wrapped_receiver_channel, SecureControlPurpose::Operational,
        4096U, 1U);
    auto encoded = rmt::control::encode_control_frame(
        {rmt::control::ControlMessageType::Heartbeat, R"({"x":1})"});
    auto bytes = std::get<std::vector<std::uint8_t>>(encoded);
    const auto second_frame = bytes;
    bytes.insert(bytes.end(), second_frame.begin(), second_frame.end());
    auto read_result = std::make_shared<std::optional<
        std::variant<rmt::control::ControlFrame,
                     rmt::control::SecureControlError>>>();
    auto write_done = std::make_shared<bool>(false);
    receiver->async_receive([read_result](auto value) {
        *read_result = std::move(value);
    });
    raw_sender->async_write(std::move(bytes),
                            [write_done](SecureChannelError, std::size_t) {
                                *write_done = true;
                            });
    RMT_CHECK_MSG(run_until(coalesced_io, [&] {
                      return read_result->has_value() && *write_done;
                  }), "coalesced queue overflow did not complete");
    auto* queue_error = read_result->has_value()
                            ? std::get_if<rmt::control::SecureControlError>(
                                  &**read_result)
                            : nullptr;
    RMT_CHECK(queue_error != nullptr);
    if (queue_error) {
        RMT_CHECK(queue_error->code ==
                  rmt::control::SecureControlErrorCode::QueueLimit);
    }
    receiver->cancel();
    raw_sender->cancel();
}

void test_secure_control_cancel_races_pending_read() {
    auto first_identity = create_temporary_identity();
    auto second_identity = create_temporary_identity();
    asio::io_context io;
    auto connected = sockets(io);
    auto first = SecureChannel::create(
        std::move(connected.first),
        channel_options(SecureChannelRole::Client,
                        SecureChannelPeerAuthentication::Paired,
                        first_identity, second_identity->spki_pin()));
    auto second = SecureChannel::create(
        std::move(connected.second),
        channel_options(SecureChannelRole::Server,
                        SecureChannelPeerAuthentication::Paired,
                        second_identity, first_identity->spki_pin()));
    RMT_CHECK(handshake(io, first, second));

    auto sender = SecureControlChannel::create(
        first, SecureControlPurpose::Operational, 128U * 1024U, 8U);
    auto receiver = SecureControlChannel::create(
        second, SecureControlPurpose::Operational, 128U * 1024U, 8U);
    RMT_CHECK(sender != nullptr && receiver != nullptr);
    if (sender == nullptr || receiver == nullptr) return;

    std::atomic<unsigned> read_callbacks{0};
    std::atomic<unsigned> write_callbacks{0};
    receiver->async_receive([&](auto) { ++read_callbacks; });
    const std::string payload = "{\"data\":\"" +
        std::string(60000U, 'x') + "\"}";
    sender->async_send(
        {rmt::control::ControlMessageType::Heartbeat, payload},
        [&](auto) { ++write_callbacks; });

    // The control channel's read completion runs on the io_context thread,
    // while cancellation is deliberately issued concurrently from this one.
    std::thread canceller([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        receiver->cancel();
        sender->cancel();
    });
    io.run();
    canceller.join();
    io.restart();
    io.run();
    RMT_CHECK(read_callbacks.load() == 1U);
    RMT_CHECK(write_callbacks.load() == 1U);
}

void test_remote_m_remote_s_namespace_isolation() {
    EndpointState first_m_state;
    EndpointState second_m_state;
    EndpointState s_state;
    const auto first = complete_pair(
        first_m_state, s_state, IdentityRole::RemoteS,
        PairingKind::RemoteMRemoteS, 31U, "relay display");
    const auto second = complete_pair(
        second_m_state, s_state, IdentityRole::RemoteS,
        PairingKind::RemoteMRemoteS, 61U, "relay display");
    RMT_CHECK(first.remote_m.remote_m_namespace.has_value());
    RMT_CHECK(first.remote_m.remote_m_namespace ==
              first.peer.remote_m_namespace);
    RMT_CHECK(second.remote_m.remote_m_namespace.has_value());
    RMT_CHECK(second.remote_m.remote_m_namespace ==
              second.peer.remote_m_namespace);
    RMT_CHECK(first.remote_m.remote_m_namespace !=
              second.remote_m.remote_m_namespace);
    const auto s_loaded = load_state(s_state.repository);
    RMT_CHECK(s_loaded.bindings.size() == 2U);
    verify_paired_channel(first);
    verify_paired_channel(second);
    delete_binding_key(first.remote_m);
    delete_binding_key(second.remote_m);
    // Both S bindings intentionally share one endpoint key.
    delete_binding_key(first.peer);
}

}  // namespace

int main() {
    test_remote_m_remote_e_pairing_and_reopen();
    test_same_display_different_key_does_not_overwrite();
    test_wrong_code_rejection_timeout_and_duplicate_claim();
    test_pairing_codec_strict_rejection();
    test_tampered_proof_and_persistence_failure_never_activate();
    test_secure_control_limits_purpose_and_lifecycle();
    test_secure_control_cancel_races_pending_read();
    test_remote_m_remote_s_namespace_isolation();
    auto& context = rmt::test::ctx();
    std::printf("stage_e_pairing_loopback_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
