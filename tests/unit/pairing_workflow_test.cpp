#include <algorithm>
#include <chrono>
#include <cstdio>
#include <map>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "rmt/identity/pairing_workflow.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"

namespace {

using rmt::identity::CommitBindingResult;
using rmt::identity::CommitSuccess;
using rmt::identity::GenerateIdentityResult;
using rmt::identity::IdentityBinding;
using rmt::identity::IdentityRole;
using rmt::identity::PairingError;
using rmt::identity::PairingErrorCode;
using rmt::identity::PairingKind;
using rmt::identity::PairingState;
using rmt::identity::PairingWorkflow;
using rmt::identity::PendingLongTermIdentity;

class FakeIdentityProvider final
    : public rmt::identity::LongTermIdentityProvider {
public:
    explicit FakeIdentityProvider(std::uint8_t base) : base_(base) {}

    GenerateIdentityResult generate_local_ecdsa_p256(
        PairingKind, IdentityRole) override {
        ++generate_calls;
        if (fail_generation) {
            return PairingError{PairingErrorCode::CryptoFailure,
                                "injected generation failure"};
        }
        PendingLongTermIdentity result;
        result.key_reference = "local-key-" + std::to_string(generate_calls);
        static constexpr std::uint8_t prefix[] = {
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48,
            0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48,
            0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
        result.public_identity.canonical_spki_der.assign(
            std::begin(prefix), std::end(prefix));
        for (std::size_t index = 0; index < 64U; ++index) {
            result.public_identity.canonical_spki_der.push_back(
                static_cast<std::uint8_t>(base_ + index + generate_calls));
        }
        const auto digest = rmt::platform::sha256_bytes(
            std::string_view(reinterpret_cast<const char*>(
                                 result.public_identity.canonical_spki_der.data()),
                             result.public_identity.canonical_spki_der.size()));
        result.public_identity.spki_sha256 =
            *rmt::frp::frp_value(digest);
        keys[result.key_reference] = result.public_identity;
        return result;
    }

    std::variant<std::vector<std::uint8_t>, PairingError> sign_ecdsa_p256(
        std::string_view key_reference, const std::uint8_t* message,
        std::size_t message_size) override {
        ++sign_calls;
        const auto found = keys.find(std::string(key_reference));
        if (fail_signing || found == keys.end() || message == nullptr ||
            message_size == 0U) {
            return PairingError{PairingErrorCode::CryptoFailure,
                                "injected signing failure"};
        }
        std::vector<std::uint8_t> proof;
        proof.reserve(message_size + 1U);
        proof.push_back(found->second.spki_sha256[0]);
        proof.insert(proof.end(), message, message + message_size);
        return proof;
    }

    void discard_unbound(std::string_view key_reference) noexcept override {
        discarded.emplace_back(key_reference);
    }

    int generate_calls = 0;
    int sign_calls = 0;
    bool fail_generation = false;
    bool fail_signing = false;
    std::map<std::string, rmt::identity::PublicIdentity> keys;
    std::vector<std::string> discarded;

private:
    std::uint8_t base_;
};

class FakeVerifier final : public rmt::identity::PairingCommitVerifier {
public:
    bool verify_ecdsa_p256(
        const rmt::identity::PublicIdentity& claimed_identity,
        const std::uint8_t* message, std::size_t message_size,
        const std::uint8_t* signature,
        std::size_t signature_size) noexcept override {
        ++calls;
        return !reject && message != nullptr && message_size != 0U &&
               signature != nullptr && signature_size == message_size + 1U &&
               signature[0] == claimed_identity.spki_sha256[0] &&
               std::equal(message, message + message_size, signature + 1U);
    }
    int calls = 0;
    bool reject = false;
};

class FakeRepository final
    : public rmt::identity::IdentityBindingRepository {
public:
    CommitBindingResult prepare_if_absent(
        const IdentityBinding& binding) override {
        ++commit_calls;
        if (fail_commit) {
            return PairingError{PairingErrorCode::PersistenceFailure,
                                "injected persistence failure"};
        }
        bindings.push_back(binding);
        return CommitSuccess{};
    }
    CommitBindingResult activate(
        const rmt::identity::BindingId& binding_id) override {
        ++activate_calls;
        if (fail_activate || bindings.empty() ||
            bindings.back().binding_id != binding_id) {
            return PairingError{PairingErrorCode::PersistenceFailure,
                                "injected activation failure"};
        }
        return CommitSuccess{};
    }
    void abort_pending(
        const rmt::identity::BindingId& binding_id) noexcept override {
        ++abort_calls;
        bindings.erase(std::remove_if(bindings.begin(), bindings.end(),
                                      [&binding_id](const IdentityBinding& item) {
                                          return item.binding_id == binding_id;
                                      }),
                       bindings.end());
    }
    int commit_calls = 0;
    int activate_calls = 0;
    int abort_calls = 0;
    bool fail_commit = false;
    bool fail_activate = false;
    std::vector<IdentityBinding> bindings;
};

class FakeRandom final : public rmt::identity::SecureRandomSource {
public:
    bool fill(std::uint8_t* output, std::size_t size) noexcept override {
        ++calls;
        if (fail) {
            return false;
        }
        for (std::size_t index = 0; index < size; ++index) {
            output[index] = static_cast<std::uint8_t>(next++);
            if (output[index] == 0U) {
                output[index] = static_cast<std::uint8_t>(next++);
            }
        }
        return true;
    }
    int calls = 0;
    bool fail = false;
    unsigned int next = 1;
};

rmt::security::PairingSessionId session_id() {
    rmt::security::PairingSessionId result{};
    for (std::size_t index = 0; index < result.size(); ++index) {
        result[index] = static_cast<std::uint8_t>(index + 1U);
    }
    return result;
}

rmt::security::PairingSpkiPin temporary_pin(std::uint8_t base) {
    rmt::security::PairingSpkiPin result{};
    for (std::size_t index = 0; index < result.size(); ++index) {
        result[index] = static_cast<std::uint8_t>(base + index);
    }
    return result;
}

void expect_error(const std::optional<PairingError>& error,
                  PairingErrorCode code) {
    RMT_CHECK(error.has_value());
    if (error.has_value()) {
        RMT_CHECK(error->code == code);
    }
}

struct Endpoint {
    FakeIdentityProvider provider;
    FakeVerifier verifier;
    FakeRepository repository;
    FakeRandom random;
    PairingWorkflow workflow;

    Endpoint(IdentityRole role, std::uint8_t key_base)
        : provider(key_base),
          workflow(role, provider, verifier, repository, random) {}
};

void ready_pair(Endpoint& remote_m, Endpoint& peer, PairingKind kind,
                PairingWorkflow::SteadyTime now) {
    const auto id = session_id();
    const auto deadline = now + std::chrono::minutes(5);
    RMT_CHECK(!remote_m.workflow
                   .start_by_remote_m(kind, id, "same display is metadata",
                                      now, deadline, 1786291200000LL)
                   .has_value());
    RMT_CHECK(!peer.workflow
                   .receive_remote_m_request(kind, id, temporary_pin(0x10U),
                                             "same display is metadata", now,
                                             deadline, 1786291200000LL)
                   .has_value());
    RMT_CHECK(!remote_m.workflow.claim_peer(temporary_pin(0x80U), now)
                   .has_value());
    RMT_CHECK(!remote_m.workflow.set_numeric_comparison("314159", now)
                   .has_value());
    RMT_CHECK(!peer.workflow.set_numeric_comparison("314159", now)
                   .has_value());
}

void exchange_and_prepare(Endpoint& remote_m, Endpoint& peer,
                          PairingWorkflow::SteadyTime now) {
    RMT_CHECK(!remote_m.workflow.confirm_local(true, "314159", now)
                   .has_value());
    RMT_CHECK(!peer.workflow.confirm_local(true, "314159", now).has_value());
    RMT_CHECK(remote_m.provider.generate_calls == 1);
    RMT_CHECK(peer.provider.generate_calls == 1);
    RMT_CHECK(!peer.workflow
                   .accept_commit_parameters(
                       *remote_m.workflow.commit_parameters(), now)
                   .has_value());
    RMT_CHECK(!remote_m.workflow
                   .accept_remote_public_identity(
                       *peer.workflow.local_public_identity(), now)
                   .has_value());
    RMT_CHECK(!peer.workflow
                   .accept_remote_public_identity(
                       *remote_m.workflow.local_public_identity(), now)
                   .has_value());
    auto m_proof = remote_m.workflow.create_local_commit_proof(now);
    auto peer_proof = peer.workflow.create_local_commit_proof(now);
    RMT_CHECK(std::holds_alternative<std::vector<std::uint8_t>>(m_proof));
    RMT_CHECK(std::holds_alternative<std::vector<std::uint8_t>>(peer_proof));
    const auto& m_bytes = std::get<std::vector<std::uint8_t>>(m_proof);
    const auto& peer_bytes = std::get<std::vector<std::uint8_t>>(peer_proof);
    RMT_CHECK(!remote_m.workflow
                   .accept_remote_commit_proof(peer_bytes.data(),
                                               peer_bytes.size(), now)
                   .has_value());
    RMT_CHECK(!peer.workflow
                   .accept_remote_commit_proof(m_bytes.data(), m_bytes.size(),
                                               now)
                   .has_value());
    RMT_CHECK(remote_m.workflow.state() == PairingState::AwaitingDurableAck);
    RMT_CHECK(peer.workflow.state() == PairingState::AwaitingDurableAck);
}

void exchange_and_commit(Endpoint& remote_m, Endpoint& peer,
                         PairingWorkflow::SteadyTime now) {
    exchange_and_prepare(remote_m, peer, now);
    RMT_CHECK(!remote_m.workflow.accept_remote_durable_ready(now).has_value());
    RMT_CHECK(!peer.workflow.accept_remote_durable_ready(now).has_value());
}

void test_two_endpoints_generate_only_local_keys_and_prove_possession() {
    Endpoint remote_m(IdentityRole::RemoteM, 0x10U);
    Endpoint remote_e(IdentityRole::RemoteE, 0x80U);
    PairingWorkflow::SteadyTime now{};
    ready_pair(remote_m, remote_e, PairingKind::RemoteMRemoteE, now);
    RMT_CHECK(remote_e.provider.generate_calls == 0);
    RMT_CHECK(remote_e.repository.commit_calls == 0);

    exchange_and_commit(remote_m, remote_e, now);
    RMT_CHECK(remote_m.workflow.state() == PairingState::Paired);
    RMT_CHECK(remote_e.workflow.state() == PairingState::Paired);
    RMT_CHECK(remote_m.repository.commit_calls == 1);
    RMT_CHECK(remote_e.repository.commit_calls == 1);
    RMT_CHECK(remote_m.verifier.calls == 1);
    RMT_CHECK(remote_e.verifier.calls == 1);
    RMT_CHECK(remote_m.workflow.binding()->local_role == IdentityRole::RemoteM);
    RMT_CHECK(remote_e.workflow.binding()->local_role == IdentityRole::RemoteE);
    RMT_CHECK(remote_m.workflow.binding()->local_key_reference == "local-key-1");
    RMT_CHECK(remote_e.workflow.binding()->local_key_reference == "local-key-1");
    RMT_CHECK(remote_m.workflow.binding()->remote_m_identity.spki_sha256 ==
              remote_e.workflow.binding()->remote_m_identity.spki_sha256);
    RMT_CHECK(remote_m.workflow.binding()->peer_identity.spki_sha256 ==
              remote_e.workflow.binding()->peer_identity.spki_sha256);
}

void test_peer_rejection_prevents_e_key_generation() {
    Endpoint remote_m(IdentityRole::RemoteM, 0x10U);
    Endpoint remote_e(IdentityRole::RemoteE, 0x80U);
    PairingWorkflow::SteadyTime now{};
    ready_pair(remote_m, remote_e, PairingKind::RemoteMRemoteE, now);
    expect_error(remote_e.workflow.confirm_local(false, "314159", now),
                 PairingErrorCode::UserRejected);
    RMT_CHECK(remote_e.provider.generate_calls == 0);
    RMT_CHECK(remote_e.repository.commit_calls == 0);
}

void test_wrong_code_duplicate_claimant_timeout_and_cancel() {
    PairingWorkflow::SteadyTime now{};
    Endpoint remote_m(IdentityRole::RemoteM, 0x10U);
    Endpoint remote_e(IdentityRole::RemoteE, 0x80U);
    ready_pair(remote_m, remote_e, PairingKind::RemoteMRemoteE, now);
    expect_error(remote_e.workflow.confirm_local(true, "314158", now),
                 PairingErrorCode::ComparisonMismatch);
    RMT_CHECK(remote_e.provider.generate_calls == 0);

    Endpoint duplicate(IdentityRole::RemoteM, 0x20U);
    RMT_CHECK(!duplicate.workflow
                   .start_by_remote_m(PairingKind::RemoteMRemoteE, session_id(),
                                      "display", now,
                                      now + std::chrono::minutes(5), 1)
                   .has_value());
    RMT_CHECK(!duplicate.workflow.claim_peer(temporary_pin(0x40U), now)
                   .has_value());
    expect_error(duplicate.workflow.claim_peer(temporary_pin(0x60U), now),
                 PairingErrorCode::ClaimantConflict);

    Endpoint expired(IdentityRole::RemoteM, 0x30U);
    RMT_CHECK(!expired.workflow
                   .start_by_remote_m(PairingKind::RemoteMRemoteE, session_id(),
                                      "display", now,
                                      now + std::chrono::seconds(1), 1)
                   .has_value());
    expect_error(expired.workflow.check_timeout(now + std::chrono::seconds(1)),
                 PairingErrorCode::Expired);

    Endpoint cancelled(IdentityRole::RemoteE, 0x90U);
    RMT_CHECK(!cancelled.workflow
                   .receive_remote_m_request(
                       PairingKind::RemoteMRemoteE, session_id(),
                       temporary_pin(0x10U), "display", now,
                       now + std::chrono::minutes(5), 1)
                   .has_value());
    expect_error(cancelled.workflow.cancel(now), PairingErrorCode::Cancelled);
}

void test_tampered_proof_and_persistence_failure_discard_local_key() {
    PairingWorkflow::SteadyTime now{};
    Endpoint remote_m(IdentityRole::RemoteM, 0x10U);
    Endpoint remote_e(IdentityRole::RemoteE, 0x80U);
    ready_pair(remote_m, remote_e, PairingKind::RemoteMRemoteE, now);
    RMT_CHECK(!remote_m.workflow.confirm_local(true, "314159", now)
                   .has_value());
    RMT_CHECK(!remote_e.workflow.confirm_local(true, "314159", now)
                   .has_value());
    RMT_CHECK(!remote_e.workflow
                   .accept_commit_parameters(
                       *remote_m.workflow.commit_parameters(), now)
                   .has_value());
    RMT_CHECK(!remote_m.workflow
                   .accept_remote_public_identity(
                       *remote_e.workflow.local_public_identity(), now)
                   .has_value());
    RMT_CHECK(!remote_e.workflow
                   .accept_remote_public_identity(
                       *remote_m.workflow.local_public_identity(), now)
                   .has_value());
    auto m_proof = remote_m.workflow.create_local_commit_proof(now);
    auto e_proof = remote_e.workflow.create_local_commit_proof(now);
    auto tampered = std::get<std::vector<std::uint8_t>>(e_proof);
    RMT_CHECK(std::holds_alternative<std::vector<std::uint8_t>>(m_proof));
    tampered[0] ^= 1U;
    expect_error(remote_m.workflow.accept_remote_commit_proof(
                     tampered.data(), tampered.size(), now),
                 PairingErrorCode::CryptoFailure);
    RMT_CHECK(remote_m.repository.commit_calls == 0);
    RMT_CHECK(remote_m.provider.discarded.size() == 1U);

    Endpoint second_m(IdentityRole::RemoteM, 0x20U);
    Endpoint second_e(IdentityRole::RemoteE, 0xA0U);
    ready_pair(second_m, second_e, PairingKind::RemoteMRemoteE, now);
    second_e.repository.fail_commit = true;
    RMT_CHECK(!second_m.workflow.confirm_local(true, "314159", now)
                   .has_value());
    RMT_CHECK(!second_e.workflow.confirm_local(true, "314159", now)
                   .has_value());
    RMT_CHECK(!second_e.workflow
                   .accept_commit_parameters(
                       *second_m.workflow.commit_parameters(), now)
                   .has_value());
    RMT_CHECK(!second_m.workflow
                   .accept_remote_public_identity(
                       *second_e.workflow.local_public_identity(), now)
                   .has_value());
    RMT_CHECK(!second_e.workflow
                   .accept_remote_public_identity(
                       *second_m.workflow.local_public_identity(), now)
                   .has_value());
    auto second_m_proof = second_m.workflow.create_local_commit_proof(now);
    auto second_e_proof = second_e.workflow.create_local_commit_proof(now);
    const auto& second_m_bytes =
        std::get<std::vector<std::uint8_t>>(second_m_proof);
    expect_error(second_e.workflow.accept_remote_commit_proof(
                     second_m_bytes.data(), second_m_bytes.size(), now),
                 PairingErrorCode::PersistenceFailure);
    RMT_CHECK(second_e.provider.discarded.size() == 1U);
}

void test_remote_m_remote_s_gets_signed_namespace() {
    Endpoint remote_m(IdentityRole::RemoteM, 0x10U);
    Endpoint remote_s(IdentityRole::RemoteS, 0xC0U);
    PairingWorkflow::SteadyTime now{};
    ready_pair(remote_m, remote_s, PairingKind::RemoteMRemoteS, now);
    exchange_and_commit(remote_m, remote_s, now);
    RMT_CHECK(remote_m.workflow.binding()->remote_m_namespace.has_value());
    RMT_CHECK(remote_s.workflow.binding()->remote_m_namespace ==
              remote_m.workflow.binding()->remote_m_namespace);
    RMT_CHECK(remote_s.workflow.binding()->local_role == IdentityRole::RemoteS);
}

void test_commit_parameters_are_covered_by_both_proofs() {
    Endpoint remote_m(IdentityRole::RemoteM, 0x10U);
    Endpoint remote_e(IdentityRole::RemoteE, 0x80U);
    PairingWorkflow::SteadyTime now{};
    ready_pair(remote_m, remote_e, PairingKind::RemoteMRemoteE, now);
    RMT_CHECK(!remote_m.workflow.confirm_local(true, "314159", now)
                   .has_value());
    RMT_CHECK(!remote_e.workflow.confirm_local(true, "314159", now)
                   .has_value());
    auto altered = *remote_m.workflow.commit_parameters();
    altered.binding_id[0] ^= 1U;
    RMT_CHECK(!remote_e.workflow.accept_commit_parameters(altered, now)
                   .has_value());
    RMT_CHECK(!remote_m.workflow
                   .accept_remote_public_identity(
                       *remote_e.workflow.local_public_identity(), now)
                   .has_value());
    RMT_CHECK(!remote_e.workflow
                   .accept_remote_public_identity(
                       *remote_m.workflow.local_public_identity(), now)
                   .has_value());
    auto m_proof = remote_m.workflow.create_local_commit_proof(now);
    auto e_proof = remote_e.workflow.create_local_commit_proof(now);
    const auto& e_bytes = std::get<std::vector<std::uint8_t>>(e_proof);
    expect_error(remote_m.workflow.accept_remote_commit_proof(
                     e_bytes.data(), e_bytes.size(), now),
                 PairingErrorCode::CryptoFailure);
    RMT_CHECK(std::holds_alternative<std::vector<std::uint8_t>>(m_proof));
    RMT_CHECK(remote_m.repository.commit_calls == 0);
}

void test_pending_is_not_paired_and_activation_failure_aborts() {
    Endpoint remote_m(IdentityRole::RemoteM, 0x10U);
    Endpoint remote_e(IdentityRole::RemoteE, 0x80U);
    PairingWorkflow::SteadyTime now{};
    ready_pair(remote_m, remote_e, PairingKind::RemoteMRemoteE, now);
    exchange_and_prepare(remote_m, remote_e, now);
    RMT_CHECK(!remote_m.workflow.binding().has_value() ||
              remote_m.workflow.state() != PairingState::Paired);
    remote_m.repository.fail_activate = true;
    expect_error(remote_m.workflow.accept_remote_durable_ready(now),
                 PairingErrorCode::PersistenceFailure);
    RMT_CHECK(remote_m.workflow.state() == PairingState::Failed);
    RMT_CHECK(remote_m.repository.abort_calls == 1);
    expect_error(remote_e.workflow.cancel(now), PairingErrorCode::Cancelled);
    RMT_CHECK(remote_e.repository.abort_calls == 1);
}

void test_invalid_pairing_kind_is_rejected_before_state_change() {
    Endpoint remote_m(IdentityRole::RemoteM, 0x10U);
    const PairingWorkflow::SteadyTime now{};
    const auto invalid_kind = static_cast<PairingKind>(0xff);
    expect_error(remote_m.workflow.start_by_remote_m(
                     invalid_kind, session_id(), "metadata", now,
                     now + std::chrono::minutes(1), 1),
                 PairingErrorCode::InvalidArgument);
    RMT_CHECK(remote_m.workflow.state() == PairingState::Idle);
    RMT_CHECK(remote_m.provider.generate_calls == 0);
}

}  // namespace

int main() {
    test_two_endpoints_generate_only_local_keys_and_prove_possession();
    test_peer_rejection_prevents_e_key_generation();
    test_wrong_code_duplicate_claimant_timeout_and_cancel();
    test_tampered_proof_and_persistence_failure_discard_local_key();
    test_remote_m_remote_s_gets_signed_namespace();
    test_commit_parameters_are_covered_by_both_proofs();
    test_pending_is_not_paired_and_activation_failure_aborts();
    test_invalid_pairing_kind_is_rejected_before_state_change();
    auto& context = rmt::test::ctx();
    std::printf("pairing_workflow_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
