#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "rmt/identity/identity_binding.h"

namespace rmt::identity {

enum class PairingState {
    Idle,
    AwaitingClaimant,
    AwaitingComparison,
    AwaitingConfirmations,
    ExchangingCommit,
    AwaitingDurableAck,
    Paired,
    Rejected,
    Cancelled,
    TimedOut,
    Failed,
};

enum class PairingErrorCode {
    InvalidArgument,
    InvalidState,
    Expired,
    Cancelled,
    ClaimantConflict,
    ComparisonMismatch,
    UserRejected,
    CryptoFailure,
    PersistenceFailure,
    IdentityConflict,
};

struct PairingError {
    PairingErrorCode code = PairingErrorCode::InvalidArgument;
    std::string message;
};

struct PendingLongTermIdentity {
    // Opaque provider reference only. Private key bytes never cross this seam.
    std::string key_reference;
    PublicIdentity public_identity;
};

using GenerateIdentityResult =
    std::variant<PendingLongTermIdentity, PairingError>;

class LongTermIdentityProvider {
public:
    virtual ~LongTermIdentityProvider() = default;

    // Production implementations must generate a non-exportable signing key
    // using a mature platform provider (CNG on Windows). This core does not
    // implement signatures, key generation, or private-key serialization.
    virtual GenerateIdentityResult generate_local_ecdsa_p256(
        PairingKind kind, IdentityRole local_role) = 0;
    virtual std::variant<std::vector<std::uint8_t>, PairingError>
    sign_ecdsa_p256(std::string_view key_reference,
                   const std::uint8_t* message, std::size_t message_size) = 0;
    virtual void discard_unbound(std::string_view key_reference) noexcept = 0;
};

class PairingCommitVerifier {
public:
    virtual ~PairingCommitVerifier() = default;
    virtual bool verify_ecdsa_p256(
        const PublicIdentity& claimed_identity, const std::uint8_t* message,
        std::size_t message_size, const std::uint8_t* signature,
        std::size_t signature_size) noexcept = 0;
};

struct CommitSuccess {};
using CommitBindingResult = std::variant<CommitSuccess, PairingError>;

class IdentityBindingRepository {
public:
    virtual ~IdentityBindingRepository() = default;

    // Must atomically reject an existing binding id or an existing
    // cryptographic peer identity. Display names are never uniqueness keys.
    virtual CommitBindingResult prepare_if_absent(
        const IdentityBinding& binding) = 0;
    virtual CommitBindingResult activate(const BindingId& binding_id) = 0;
    virtual void abort_pending(const BindingId& binding_id) noexcept = 0;
};

class SecureRandomSource {
public:
    virtual ~SecureRandomSource() = default;
    virtual bool fill(std::uint8_t* output, std::size_t size) noexcept = 0;
};

class PairingWorkflow {
public:
    using SteadyTime = std::chrono::steady_clock::time_point;

    PairingWorkflow(IdentityRole local_role,
                    LongTermIdentityProvider& identity_provider,
                    PairingCommitVerifier& commit_verifier,
                    IdentityBindingRepository& repository,
                    SecureRandomSource& random_source) noexcept;
    ~PairingWorkflow();

    PairingWorkflow(const PairingWorkflow&) = delete;
    PairingWorkflow& operator=(const PairingWorkflow&) = delete;

    // Only RemoteM can create a workflow. device_id is intentionally not an
    // input: display_name is untrusted UI metadata and never an identity.
    [[nodiscard]] std::optional<PairingError> start_by_remote_m(
        PairingKind kind, security::PairingSessionId session_id,
        std::string peer_display_name, SteadyTime now, SteadyTime deadline,
        std::int64_t created_unix_ms);

    // RemoteE/RemoteS accepts only a request explicitly initiated by RemoteM.
    [[nodiscard]] std::optional<PairingError> receive_remote_m_request(
        PairingKind kind, security::PairingSessionId session_id,
        security::PairingSpkiPin temporary_remote_m_pin,
        std::string local_display_name, SteadyTime now, SteadyTime deadline,
        std::int64_t created_unix_ms);

    // Claims the already-created, limited pairing session using the
    // temporary SecureChannel peer identity. A second claimant fails closed.
    [[nodiscard]] std::optional<PairingError> claim_peer(
        security::PairingSpkiPin temporary_peer_pin, SteadyTime now);

    // Code is the six-digit SecureChannel exporter result. Connection codes
    // are locator data and are not accepted by this API as key material.
    [[nodiscard]] std::optional<PairingError> set_numeric_comparison(
        std::string six_digit_code, SteadyTime now);
    [[nodiscard]] std::optional<PairingError> confirm_local(
        bool locally_authorized, std::string_view observed_code,
        SteadyTime now);

    struct CommitParameters {
        BindingId binding_id{};
        std::optional<NamespaceId> remote_m_namespace;
    };
    [[nodiscard]] const std::optional<CommitParameters>& commit_parameters()
        const noexcept { return commit_parameters_; }
    [[nodiscard]] std::optional<PairingError> accept_commit_parameters(
        CommitParameters parameters, SteadyTime now);
    [[nodiscard]] const std::optional<PublicIdentity>& local_public_identity()
        const noexcept { return local_public_identity_; }
    [[nodiscard]] std::optional<PairingError> accept_remote_public_identity(
        PublicIdentity identity, SteadyTime now);
    [[nodiscard]] std::variant<std::vector<std::uint8_t>, PairingError>
    create_local_commit_proof(SteadyTime now);
    [[nodiscard]] std::optional<PairingError> accept_remote_commit_proof(
        const std::uint8_t* proof, std::size_t proof_size, SteadyTime now);
    [[nodiscard]] std::optional<PairingError> accept_remote_durable_ready(
        SteadyTime now);

    [[nodiscard]] std::optional<PairingError> cancel(SteadyTime now);
    [[nodiscard]] std::optional<PairingError> check_timeout(SteadyTime now);

    [[nodiscard]] PairingState state() const noexcept { return state_; }
    [[nodiscard]] const security::PairingSessionId& session_id() const noexcept {
        return session_id_;
    }
    [[nodiscard]] const std::optional<IdentityBinding>& binding() const noexcept {
        return binding_;
    }
    [[nodiscard]] const std::optional<PairingError>& terminal_error() const noexcept {
        return terminal_error_;
    }

private:
    [[nodiscard]] std::optional<PairingError> check_active(SteadyTime now);
    [[nodiscard]] std::optional<PairingError> reject(PairingError error,
                                                     PairingState state);
    [[nodiscard]] std::optional<PairingError> maybe_prepare();
    [[nodiscard]] std::variant<std::vector<std::uint8_t>, PairingError>
    build_commit_transcript() const;
    void discard_pending() noexcept;

    IdentityRole local_role_;
    LongTermIdentityProvider& identity_provider_;
    PairingCommitVerifier& commit_verifier_;
    IdentityBindingRepository& repository_;
    SecureRandomSource& random_source_;
    PairingState state_ = PairingState::Idle;
    PairingKind kind_ = PairingKind::RemoteMRemoteE;
    security::PairingSessionId session_id_{};
    security::PairingSpkiPin temporary_peer_pin_{};
    std::string peer_display_name_;
    std::string numeric_code_;
    SteadyTime deadline_{};
    std::int64_t created_unix_ms_ = 0;
    bool local_confirmed_ = false;
    bool local_proof_created_ = false;
    bool remote_proof_verified_ = false;
    std::optional<PendingLongTermIdentity> local_pending_;
    std::optional<PublicIdentity> local_public_identity_;
    std::optional<PublicIdentity> remote_public_identity_;
    std::optional<CommitParameters> commit_parameters_;
    std::optional<IdentityBinding> binding_;
    std::optional<PairingError> terminal_error_;
};

}  // namespace rmt::identity
