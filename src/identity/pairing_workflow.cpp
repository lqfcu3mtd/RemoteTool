#include "rmt/identity/pairing_workflow.h"

#include <algorithm>
#include <utility>

namespace rmt::identity {
namespace {

template <std::size_t Size>
bool all_zero(const std::array<std::uint8_t, Size>& bytes) noexcept {
    std::uint8_t value = 0;
    for (const std::uint8_t byte : bytes) {
        value = static_cast<std::uint8_t>(value | byte);
    }
    return value == 0;
}

PairingError make_error(PairingErrorCode code, std::string message) {
    return {code, std::move(message)};
}

bool valid_code(std::string_view code) noexcept {
    return code.size() == 6U &&
           std::all_of(code.begin(), code.end(), [](char character) {
               return character >= '0' && character <= '9';
           });
}

bool codes_equal(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != 6U || rhs.size() != 6U) {
        return false;
    }
    unsigned int difference = 0;
    for (std::size_t index = 0; index < 6U; ++index) {
        difference |= static_cast<unsigned char>(lhs[index]) ^
                      static_cast<unsigned char>(rhs[index]);
    }
    return difference == 0U;
}

bool valid_pending_identity(const PendingLongTermIdentity& identity) noexcept {
    return !identity.key_reference.empty() &&
           identity.key_reference.size() <= 256U &&
           validate_public_identity(identity.public_identity);
}

bool role_matches_kind(IdentityRole role, PairingKind kind) noexcept {
    return role == IdentityRole::RemoteM ||
           (role == IdentityRole::RemoteE &&
            kind == PairingKind::RemoteMRemoteE) ||
           (role == IdentityRole::RemoteS &&
            kind == PairingKind::RemoteMRemoteS);
}

bool valid_pairing_kind(PairingKind kind) noexcept {
    return kind == PairingKind::RemoteMRemoteE ||
           kind == PairingKind::RemoteMRemoteS;
}

template <std::size_t Size>
void append(std::vector<std::uint8_t>& output,
            const std::array<std::uint8_t, Size>& bytes) {
    output.insert(output.end(), bytes.begin(), bytes.end());
}

}  // namespace

PairingWorkflow::PairingWorkflow(
    IdentityRole local_role, LongTermIdentityProvider& identity_provider,
    PairingCommitVerifier& commit_verifier,
    IdentityBindingRepository& repository,
    SecureRandomSource& random_source) noexcept
    : local_role_(local_role),
      identity_provider_(identity_provider),
      commit_verifier_(commit_verifier),
      repository_(repository),
      random_source_(random_source) {}

PairingWorkflow::~PairingWorkflow() { discard_pending(); }

std::optional<PairingError> PairingWorkflow::start_by_remote_m(
    PairingKind kind, security::PairingSessionId session_id,
    std::string peer_display_name, SteadyTime now, SteadyTime deadline,
    std::int64_t created_unix_ms) {
    if (local_role_ != IdentityRole::RemoteM) {
        return make_error(PairingErrorCode::InvalidState,
                          "only RemoteM can initiate pairing");
    }
    if (state_ != PairingState::Idle) {
        return make_error(PairingErrorCode::InvalidState,
                          "pairing workflow has already been started");
    }
    if (!valid_pairing_kind(kind) || all_zero(session_id) ||
        peer_display_name.empty() ||
        peer_display_name.size() > 128U || created_unix_ms <= 0 ||
        deadline <= now || deadline - now > std::chrono::minutes(10)) {
        return make_error(PairingErrorCode::InvalidArgument,
                          "pairing request fields or deadline are invalid");
    }
    kind_ = kind;
    session_id_ = session_id;
    peer_display_name_ = std::move(peer_display_name);
    deadline_ = deadline;
    created_unix_ms_ = created_unix_ms;
    state_ = PairingState::AwaitingClaimant;
    return std::nullopt;
}

std::optional<PairingError> PairingWorkflow::receive_remote_m_request(
    PairingKind kind, security::PairingSessionId session_id,
    security::PairingSpkiPin temporary_remote_m_pin,
    std::string local_display_name, SteadyTime now, SteadyTime deadline,
    std::int64_t created_unix_ms) {
    if (local_role_ == IdentityRole::RemoteM ||
        !role_matches_kind(local_role_, kind)) {
        return make_error(PairingErrorCode::InvalidState,
                          "local role cannot accept this RemoteM request");
    }
    if (state_ != PairingState::Idle) {
        if (state_ == PairingState::AwaitingComparison ||
            state_ == PairingState::AwaitingConfirmations ||
            state_ == PairingState::ExchangingCommit) {
            return reject(make_error(PairingErrorCode::ClaimantConflict,
                                     "a second RemoteM attempted to claim the "
                                     "pairing session"),
                          PairingState::Rejected);
        }
        return make_error(PairingErrorCode::InvalidState,
                          "pairing workflow has already been started");
    }
    if (all_zero(session_id) || all_zero(temporary_remote_m_pin) ||
        local_display_name.empty() || local_display_name.size() > 128U ||
        created_unix_ms <= 0 || deadline <= now ||
        deadline - now > std::chrono::minutes(10)) {
        return make_error(PairingErrorCode::InvalidArgument,
                          "RemoteM pairing request fields are invalid");
    }
    kind_ = kind;
    session_id_ = session_id;
    temporary_peer_pin_ = temporary_remote_m_pin;
    peer_display_name_ = std::move(local_display_name);
    deadline_ = deadline;
    created_unix_ms_ = created_unix_ms;
    state_ = PairingState::AwaitingComparison;
    return std::nullopt;
}

std::optional<PairingError> PairingWorkflow::claim_peer(
    security::PairingSpkiPin temporary_peer_pin, SteadyTime now) {
    if (const auto active = check_active(now)) {
        return active;
    }
    if (local_role_ != IdentityRole::RemoteM) {
        return make_error(PairingErrorCode::InvalidState,
                          "only RemoteM accepts the peer claimant");
    }
    if (state_ == PairingState::AwaitingComparison ||
        state_ == PairingState::AwaitingConfirmations ||
        state_ == PairingState::ExchangingCommit) {
        return reject(make_error(PairingErrorCode::ClaimantConflict,
                                 "a second claimant attempted to take the "
                                 "pairing session"),
                      PairingState::Rejected);
    }
    if (state_ != PairingState::AwaitingClaimant) {
        return make_error(PairingErrorCode::InvalidState,
                          "pairing session is not accepting a claimant");
    }
    if (all_zero(temporary_peer_pin)) {
        return reject(make_error(PairingErrorCode::InvalidArgument,
                                 "temporary claimant identity is invalid"),
                      PairingState::Rejected);
    }
    temporary_peer_pin_ = temporary_peer_pin;
    state_ = PairingState::AwaitingComparison;
    return std::nullopt;
}

std::optional<PairingError> PairingWorkflow::set_numeric_comparison(
    std::string six_digit_code, SteadyTime now) {
    if (const auto active = check_active(now)) {
        return active;
    }
    if (state_ != PairingState::AwaitingComparison) {
        return make_error(PairingErrorCode::InvalidState,
                          "numeric comparison is not expected now");
    }
    if (!valid_code(six_digit_code)) {
        return reject(make_error(PairingErrorCode::InvalidArgument,
                                 "numeric comparison must contain six digits"),
                      PairingState::Rejected);
    }
    numeric_code_ = std::move(six_digit_code);
    state_ = PairingState::AwaitingConfirmations;
    return std::nullopt;
}

std::optional<PairingError> PairingWorkflow::confirm_local(
    bool locally_authorized, std::string_view observed_code, SteadyTime now) {
    if (const auto active = check_active(now)) {
        return active;
    }
    if (state_ != PairingState::AwaitingConfirmations || local_confirmed_) {
        return make_error(PairingErrorCode::InvalidState,
                          "local confirmation is not expected now");
    }
    if (!locally_authorized) {
        return reject(make_error(PairingErrorCode::UserRejected,
                                 "local user rejected pairing"),
                      PairingState::Rejected);
    }
    if (!codes_equal(numeric_code_, observed_code)) {
        return reject(make_error(PairingErrorCode::ComparisonMismatch,
                                 "local user rejected the numeric comparison"),
                      PairingState::Rejected);
    }

    GenerateIdentityResult generated = make_error(
        PairingErrorCode::CryptoFailure,
        "local long-term identity generation did not complete");
    try {
        generated =
            identity_provider_.generate_local_ecdsa_p256(kind_, local_role_);
    } catch (...) {
        return reject(make_error(PairingErrorCode::CryptoFailure,
                                 "local identity provider raised an exception"),
                      PairingState::Failed);
    }
    PendingLongTermIdentity* identity =
        std::get_if<PendingLongTermIdentity>(&generated);
    if (identity == nullptr || !valid_pending_identity(*identity)) {
        const PairingError* provider_error = std::get_if<PairingError>(&generated);
        return reject(provider_error == nullptr
                          ? make_error(PairingErrorCode::CryptoFailure,
                                       "identity provider returned an invalid "
                                       "local key reference")
                          : *provider_error,
                      PairingState::Failed);
    }
    local_pending_ = std::move(*identity);
    local_public_identity_ = local_pending_->public_identity;
    local_confirmed_ = true;

    if (local_role_ == IdentityRole::RemoteM) {
        CommitParameters parameters;
        if (!random_source_.fill(parameters.binding_id.data(),
                                 parameters.binding_id.size()) ||
            all_zero(parameters.binding_id)) {
            return reject(make_error(PairingErrorCode::CryptoFailure,
                                     "secure binding id generation failed"),
                          PairingState::Failed);
        }
        if (kind_ == PairingKind::RemoteMRemoteS) {
            NamespaceId namespace_id{};
            if (!random_source_.fill(namespace_id.data(), namespace_id.size()) ||
                all_zero(namespace_id)) {
                return reject(make_error(PairingErrorCode::CryptoFailure,
                                         "secure namespace generation failed"),
                              PairingState::Failed);
            }
            parameters.remote_m_namespace = namespace_id;
        }
        commit_parameters_ = parameters;
    }
    state_ = PairingState::ExchangingCommit;
    return std::nullopt;
}

std::optional<PairingError> PairingWorkflow::accept_commit_parameters(
    CommitParameters parameters, SteadyTime now) {
    if (const auto active = check_active(now)) {
        return active;
    }
    if (local_role_ == IdentityRole::RemoteM ||
        state_ != PairingState::ExchangingCommit ||
        commit_parameters_.has_value()) {
        return make_error(PairingErrorCode::InvalidState,
                          "commit parameters are not expected now");
    }
    const bool namespace_valid =
        kind_ == PairingKind::RemoteMRemoteS
            ? parameters.remote_m_namespace.has_value() &&
                  !all_zero(*parameters.remote_m_namespace)
            : !parameters.remote_m_namespace.has_value();
    if (all_zero(parameters.binding_id) || !namespace_valid) {
        return reject(make_error(PairingErrorCode::InvalidArgument,
                                 "commit parameters are invalid for this role"),
                      PairingState::Rejected);
    }
    commit_parameters_ = std::move(parameters);
    return std::nullopt;
}

std::optional<PairingError> PairingWorkflow::accept_remote_public_identity(
    PublicIdentity identity, SteadyTime now) {
    if (const auto active = check_active(now)) {
        return active;
    }
    if (state_ != PairingState::ExchangingCommit ||
        !local_public_identity_.has_value() ||
        !commit_parameters_.has_value() || remote_public_identity_.has_value()) {
        return make_error(PairingErrorCode::InvalidState,
                          "remote public identity is not expected now");
    }
    if (!validate_public_identity(identity) ||
        identity.spki_sha256 == local_public_identity_->spki_sha256) {
        return reject(make_error(PairingErrorCode::IdentityConflict,
                                 "remote public identity is invalid or conflicts"),
                      PairingState::Rejected);
    }
    remote_public_identity_ = std::move(identity);
    return std::nullopt;
}

std::variant<std::vector<std::uint8_t>, PairingError>
PairingWorkflow::create_local_commit_proof(SteadyTime now) {
    if (const auto active = check_active(now)) {
        return *active;
    }
    if (state_ != PairingState::ExchangingCommit ||
        !local_pending_.has_value() || !remote_public_identity_.has_value() ||
        local_proof_created_) {
        return make_error(PairingErrorCode::InvalidState,
                          "local commit proof is not ready");
    }
    auto transcript_result = build_commit_transcript();
    const auto* transcript =
        std::get_if<std::vector<std::uint8_t>>(&transcript_result);
    if (transcript == nullptr) {
        return std::get<PairingError>(std::move(transcript_result));
    }
    std::variant<std::vector<std::uint8_t>, PairingError> proof = make_error(
        PairingErrorCode::CryptoFailure, "local signature was not produced");
    try {
        proof = identity_provider_.sign_ecdsa_p256(
            local_pending_->key_reference, transcript->data(),
            transcript->size());
    } catch (...) {
        return reject(make_error(PairingErrorCode::CryptoFailure,
                                 "local signing provider raised an exception"),
                      PairingState::Failed)
            .value();
    }
    auto* proof_bytes = std::get_if<std::vector<std::uint8_t>>(&proof);
    if (proof_bytes == nullptr || proof_bytes->empty() ||
        proof_bytes->size() > 512U) {
        PairingError signing_error =
            proof_bytes == nullptr
                ? std::get<PairingError>(proof)
                : make_error(PairingErrorCode::CryptoFailure,
                             "local signature size is invalid");
        return reject(std::move(signing_error), PairingState::Failed).value();
    }
    local_proof_created_ = true;
    return std::move(*proof_bytes);
}

std::optional<PairingError> PairingWorkflow::accept_remote_commit_proof(
    const std::uint8_t* proof, std::size_t proof_size, SteadyTime now) {
    if (const auto active = check_active(now)) {
        return active;
    }
    if (state_ != PairingState::ExchangingCommit || !local_proof_created_ ||
        !remote_public_identity_.has_value() || remote_proof_verified_) {
        return make_error(PairingErrorCode::InvalidState,
                          "remote commit proof is not expected now");
    }
    if (proof == nullptr || proof_size == 0U || proof_size > 512U) {
        return reject(make_error(PairingErrorCode::CryptoFailure,
                                 "remote commit proof size is invalid"),
                      PairingState::Rejected);
    }
    auto transcript_result = build_commit_transcript();
    const auto* transcript =
        std::get_if<std::vector<std::uint8_t>>(&transcript_result);
    if (transcript == nullptr) {
        return reject(std::get<PairingError>(std::move(transcript_result)),
                      PairingState::Failed);
    }
    if (!commit_verifier_.verify_ecdsa_p256(
            *remote_public_identity_, transcript->data(), transcript->size(),
            proof, proof_size)) {
        return reject(make_error(PairingErrorCode::CryptoFailure,
                                 "remote private-key possession proof failed"),
                      PairingState::Rejected);
    }
    remote_proof_verified_ = true;
    return maybe_prepare();
}

std::optional<PairingError> PairingWorkflow::accept_remote_durable_ready(
    SteadyTime now) {
    if (const auto active = check_active(now)) {
        return active;
    }
    if (state_ != PairingState::AwaitingDurableAck || !binding_.has_value()) {
        return make_error(PairingErrorCode::InvalidState,
                          "remote durable-ready is not expected now");
    }
    CommitBindingResult activated = make_error(
        PairingErrorCode::PersistenceFailure,
        "binding repository did not activate the prepared binding");
    try {
        activated = repository_.activate(binding_->binding_id);
    } catch (...) {
        return reject(make_error(PairingErrorCode::PersistenceFailure,
                                 "binding activation raised an exception"),
                      PairingState::Failed);
    }
    if (const PairingError* activation_error =
            std::get_if<PairingError>(&activated)) {
        return reject(*activation_error, PairingState::Failed);
    }
    local_pending_.reset();
    numeric_code_.clear();
    state_ = PairingState::Paired;
    return std::nullopt;
}

std::optional<PairingError> PairingWorkflow::cancel(SteadyTime now) {
    if (const auto active = check_active(now)) {
        return active;
    }
    return reject(make_error(PairingErrorCode::Cancelled,
                             "pairing was cancelled"),
                  PairingState::Cancelled);
}

std::optional<PairingError> PairingWorkflow::check_timeout(SteadyTime now) {
    return check_active(now);
}

std::optional<PairingError> PairingWorkflow::check_active(SteadyTime now) {
    if (state_ == PairingState::Idle) {
        return make_error(PairingErrorCode::InvalidState,
                          "pairing workflow has not been started");
    }
    if (state_ == PairingState::Paired || state_ == PairingState::Rejected ||
        state_ == PairingState::Cancelled || state_ == PairingState::TimedOut ||
        state_ == PairingState::Failed) {
        return make_error(PairingErrorCode::InvalidState,
                          "pairing workflow is already terminal");
    }
    if (now >= deadline_) {
        return reject(make_error(PairingErrorCode::Expired,
                                 "pairing session expired"),
                      PairingState::TimedOut);
    }
    return std::nullopt;
}

std::optional<PairingError> PairingWorkflow::reject(PairingError error,
                                                    PairingState state) {
    if (binding_.has_value() && state_ == PairingState::AwaitingDurableAck) {
        try {
            repository_.abort_pending(binding_->binding_id);
        } catch (...) {
            // Pending is not authentication data. A failed cleanup is safe to
            // recover or remove on restart and must not become Active.
        }
        binding_.reset();
    }
    discard_pending();
    numeric_code_.clear();
    state_ = state;
    terminal_error_ = std::move(error);
    return terminal_error_;
}

std::variant<std::vector<std::uint8_t>, PairingError>
PairingWorkflow::build_commit_transcript() const {
    if (!commit_parameters_.has_value() || !local_public_identity_.has_value() ||
        !remote_public_identity_.has_value()) {
        return make_error(PairingErrorCode::InvalidState,
                          "pairing commit transcript is incomplete");
    }
    const PublicIdentity& remote_m =
        local_role_ == IdentityRole::RemoteM ? *local_public_identity_
                                             : *remote_public_identity_;
    const PublicIdentity& peer =
        local_role_ == IdentityRole::RemoteM ? *remote_public_identity_
                                             : *local_public_identity_;
    std::vector<std::uint8_t> transcript;
    static constexpr char kLabel[] = "RMT-PAIR-COMMIT-V1";
    transcript.insert(transcript.end(), kLabel, kLabel + sizeof(kLabel) - 1U);
    transcript.push_back(kind_ == PairingKind::RemoteMRemoteE ? 1U : 2U);
    append(transcript, session_id_);
    append(transcript, commit_parameters_->binding_id);
    transcript.push_back(commit_parameters_->remote_m_namespace.has_value()
                             ? 1U
                             : 0U);
    NamespaceId namespace_id{};
    if (commit_parameters_->remote_m_namespace.has_value()) {
        namespace_id = *commit_parameters_->remote_m_namespace;
    }
    append(transcript, namespace_id);
    append(transcript, remote_m.spki_sha256);
    append(transcript, peer.spki_sha256);
    return transcript;
}

std::optional<PairingError> PairingWorkflow::maybe_prepare() {
    if (!local_proof_created_ || !remote_proof_verified_ ||
        !local_pending_.has_value() || !remote_public_identity_.has_value() ||
        !commit_parameters_.has_value()) {
        return std::nullopt;
    }
    IdentityBinding candidate;
    candidate.binding_id = commit_parameters_->binding_id;
    candidate.kind = kind_;
    candidate.local_role = local_role_;
    candidate.local_key_reference = local_pending_->key_reference;
    candidate.remote_m_identity =
        local_role_ == IdentityRole::RemoteM ? local_pending_->public_identity
                                             : *remote_public_identity_;
    candidate.peer_identity =
        local_role_ == IdentityRole::RemoteM ? *remote_public_identity_
                                             : local_pending_->public_identity;
    candidate.peer_display_name = peer_display_name_;
    candidate.remote_m_namespace = commit_parameters_->remote_m_namespace;
    candidate.created_unix_ms = created_unix_ms_;
    if (const auto validation = validate_identity_binding(candidate)) {
        return reject(make_error(PairingErrorCode::PersistenceFailure,
                                 "generated binding failed strict validation: " +
                                     validation->message),
                      PairingState::Failed);
    }

    CommitBindingResult committed = make_error(
        PairingErrorCode::PersistenceFailure,
        "binding repository did not complete the commit");
    try {
        committed = repository_.prepare_if_absent(candidate);
    } catch (...) {
        return reject(make_error(PairingErrorCode::PersistenceFailure,
                                 "binding repository raised an exception"),
                      PairingState::Failed);
    }
    if (const PairingError* commit_error = std::get_if<PairingError>(&committed)) {
        PairingError normalized = *commit_error;
        if (normalized.code != PairingErrorCode::IdentityConflict &&
            normalized.code != PairingErrorCode::PersistenceFailure) {
            normalized = make_error(PairingErrorCode::PersistenceFailure,
                                    "binding repository rejected the commit");
        }
        return reject(std::move(normalized), PairingState::Failed);
    }
    binding_ = std::move(candidate);
    state_ = PairingState::AwaitingDurableAck;
    return std::nullopt;
}

void PairingWorkflow::discard_pending() noexcept {
    if (local_pending_.has_value()) {
        identity_provider_.discard_unbound(local_pending_->key_reference);
        local_pending_.reset();
    }
}

}  // namespace rmt::identity
