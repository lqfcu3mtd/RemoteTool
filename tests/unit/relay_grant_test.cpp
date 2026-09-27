#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <mutex>
#include <variant>
#include <vector>
#include <thread>

#include "rmt/authorization/relay_grant.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"

using namespace rmt::authorization;

namespace {
template <std::size_t N>
std::array<std::uint8_t, N> bytes(std::uint8_t seed) {
    std::array<std::uint8_t, N> value{};
    for (std::size_t i = 0; i < N; ++i) value[i] = static_cast<std::uint8_t>(seed + i);
    return value;
}

std::vector<std::uint8_t> test_tag(const std::vector<std::uint8_t>& message) {
    std::uint32_t state = 2166136261U;
    for (auto byte : message) state = (state ^ byte) * 16777619U;
    return {static_cast<std::uint8_t>(state >> 24U), static_cast<std::uint8_t>(state >> 16U),
            static_cast<std::uint8_t>(state >> 8U), static_cast<std::uint8_t>(state)};
}

// Deterministic test double only. Production must inject CNG/another mature
// signature implementation through MessageSigner/MessageVerifier.
class TestSigner final : public MessageSigner {
public:
    bool fail = false;
    bool sign(const std::vector<std::uint8_t>& message,
              std::vector<std::uint8_t>& signature) override {
        if (fail) return false;
        signature = test_tag(message);
        return true;
    }
};

class TestVerifier final : public MessageVerifier {
public:
    bool force_reject = false;
    bool possession_mode = false;
    PublicKeyId expected_key{};
    std::size_t calls = 0;
    bool verify(const PublicKeyId& key, const std::vector<std::uint8_t>& message,
                const std::vector<std::uint8_t>& signature) override {
        ++calls;
        if (force_reject || key != expected_key || message.empty()) return false;
        return possession_mode ? signature == std::vector<std::uint8_t>{0x99}
                               : signature == test_tag(message);
    }
    bool verify_spki(const PublicKeyId& key,
                     const std::vector<std::uint8_t>&,
                     const std::vector<std::uint8_t>& message,
                     const std::vector<std::uint8_t>& signature) override {
        return verify(key, message, signature);
    }
};

class TestRevocations final : public GrantRevocationSource {
public:
    Status current = Status::NotRevoked;
    Status status(const GrantId&, const PublicKeyId&, const PublicKeyId&,
                  std::uint64_t) const override { return current; }
};

class TestNonceSource final : public NonceSource {
public:
    std::uint8_t next = 1;
    bool fail = false;
    bool zero = false;
    bool fill(Nonce& nonce) override {
        if (fail) return false;
        nonce.fill(zero ? 0 : next++);
        return true;
    }
};

RelayGrant make_unsigned() {
    RelayGrant grant;
    grant.grant_id = bytes<16>(1);
    grant.issuer_remote_m = bytes<32>(20);
    static constexpr std::uint8_t prefix[] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE,
        0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
    grant.subject_spki_der.assign(std::begin(prefix), std::end(prefix));
    for (std::size_t i = 0; i < 64U; ++i)
        grant.subject_spki_der.push_back(static_cast<std::uint8_t>(60U + i));
    const auto digest = rmt::platform::sha256_bytes(
        grant.subject_spki_der.data(), grant.subject_spki_der.size());
    grant.subject_remote_e = *rmt::frp::frp_value(digest);
    grant.audience_remote_s = bytes<32>(100);
    grant.tenant_namespace = "tenant-A";
    grant.scope = RelayScope::StcpRelay;
    grant.generation = 7;
    grant.not_before_unix = 1000;
    grant.expires_unix = 2000;
    return grant;
}

RelayGrantExpectation expectation(const RelayGrant& grant) {
    return {grant.issuer_remote_m, grant.subject_remote_e, grant.audience_remote_s,
            grant.tenant_namespace, grant.scope, grant.generation, 1500};
}

RelayGrantFailure* error_of(std::variant<std::monostate, RelayGrantFailure>& result) {
    return std::get_if<RelayGrantFailure>(&result);
}

std::string replace_once(std::string value, const std::string& needle,
                         const std::string& replacement) {
    const auto position = value.find(needle);
    if (position != std::string::npos) value.replace(position, needle.size(), replacement);
    return value;
}
}  // namespace

int main() {
    TestSigner signer;
    auto signed_result = sign_relay_grant(make_unsigned(), signer);
    auto* grant = std::get_if<RelayGrant>(&signed_result);
    RMT_CHECK(grant != nullptr);
    if (grant == nullptr) return 1;
    RMT_CHECK(!grant->signature.empty());
    auto wire_result = encode_relay_grant_wire(*grant);
    const auto* wire = std::get_if<std::string>(&wire_result);
    RMT_CHECK(wire != nullptr && wire->size() <= kMaxRelayGrantWireSize);
    if (wire != nullptr) {
        auto decoded_result = decode_relay_grant_wire(*wire);
        const auto* decoded = std::get_if<RelayGrant>(&decoded_result);
        RMT_CHECK(decoded != nullptr);
        if (decoded != nullptr) {
            RMT_CHECK(decoded->grant_id == grant->grant_id);
            RMT_CHECK(decoded->issuer_remote_m == grant->issuer_remote_m);
            RMT_CHECK(decoded->subject_remote_e == grant->subject_remote_e);
            RMT_CHECK(decoded->subject_spki_der == grant->subject_spki_der);
            RMT_CHECK(decoded->audience_remote_s == grant->audience_remote_s);
            RMT_CHECK(decoded->tenant_namespace == grant->tenant_namespace);
            RMT_CHECK(decoded->generation == grant->generation);
            RMT_CHECK(decoded->not_before_unix == grant->not_before_unix);
            RMT_CHECK(decoded->expires_unix == grant->expires_unix);
            RMT_CHECK(decoded->signature == grant->signature);
        }
        const auto unknown_wire = replace_once(*wire, "{\"version\":1,", "{\"unknown\":1,\"version\":1,");
        auto bad = decode_relay_grant_wire(unknown_wire);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
        const auto wrong_version = replace_once(*wire, "\"version\":1", "\"version\":2");
        bad = decode_relay_grant_wire(wrong_version);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
        const auto wrong_type = replace_once(*wire, "\"generation\":7", "\"generation\":\"7\"");
        bad = decode_relay_grant_wire(wrong_type);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
        const auto wrong_scope = replace_once(*wire, "\"scope\":\"stcp-relay\"", "\"scope\":\"tcp\"");
        bad = decode_relay_grant_wire(wrong_scope);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
        const auto uppercase_hex = replace_once(*wire, "\"grant_id\":\"01", "\"grant_id\":\"A1");
        bad = decode_relay_grant_wire(uppercase_hex);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
        const auto short_subject = replace_once(*wire, "\"subject_remote_e\":\"", "\"subject_remote_e\":\"00");
        bad = decode_relay_grant_wire(short_subject);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
        const auto bad_spki = replace_once(*wire, "\"subject_spki_der\":\"30",
                                           "\"subject_spki_der\":\"31");
        bad = decode_relay_grant_wire(bad_spki);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
        const auto duplicate_field = replace_once(*wire, "{\"version\":1,", "{\"version\":1,\"version\":1,");
        bad = decode_relay_grant_wire(duplicate_field);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
        std::string oversized(kMaxRelayGrantWireSize + 1U, 'x');
        bad = decode_relay_grant_wire(oversized);
        RMT_CHECK(std::get_if<RelayGrantFailure>(&bad) != nullptr);
    }
    auto canonical1 = canonical_relay_grant(*grant);
    auto copy = *grant;
    copy.signature = {9, 9, 9};
    auto canonical2 = canonical_relay_grant(copy);
    RMT_CHECK(std::get<std::vector<std::uint8_t>>(canonical1) ==
              std::get<std::vector<std::uint8_t>>(canonical2));

    TestVerifier issuer;
    issuer.expected_key = grant->issuer_remote_m;
    TestRevocations revocations;
    auto expected = expectation(*grant);
    auto verified = verify_relay_grant(*grant, expected, issuer, revocations);
    RMT_CHECK(std::holds_alternative<std::monostate>(verified));

    auto wrong = expected;
    wrong.audience_remote_s = bytes<32>(199);
    verified = verify_relay_grant(*grant, wrong, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::WrongAudience);
    wrong = expected; wrong.subject_remote_e = bytes<32>(201);
    verified = verify_relay_grant(*grant, wrong, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::WrongSubject);
    wrong = expected; wrong.tenant_namespace = "other";
    verified = verify_relay_grant(*grant, wrong, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::WrongNamespace);
    wrong = expected; wrong.generation = 8;
    verified = verify_relay_grant(*grant, wrong, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::WrongGeneration);
    wrong = expected; wrong.now_unix = 999;
    verified = verify_relay_grant(*grant, wrong, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::NotYetValid);
    wrong = expected; wrong.now_unix = 2000;
    verified = verify_relay_grant(*grant, wrong, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::Expired);
    revocations.current = GrantRevocationSource::Status::Revoked;
    verified = verify_relay_grant(*grant, expected, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::Revoked);
    revocations.current = GrantRevocationSource::Status::Unavailable;
    verified = verify_relay_grant(*grant, expected, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::Revoked);
    revocations.current = GrantRevocationSource::Status::NotRevoked;
    issuer.force_reject = true;
    verified = verify_relay_grant(*grant, expected, issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::SignatureInvalid);
    issuer.force_reject = false;

    auto tampered = *grant;
    tampered.generation++;
    verified = verify_relay_grant(tampered, expectation(tampered), issuer, revocations);
    RMT_CHECK(error_of(verified) != nullptr && error_of(verified)->code == RelayGrantError::SignatureInvalid);

    TestSigner failed_signer; failed_signer.fail = true;
    auto failed_signature = sign_relay_grant(make_unsigned(), failed_signer);
    RMT_CHECK(std::get_if<RelayGrantFailure>(&failed_signature) != nullptr);
    auto invalid = make_unsigned(); invalid.grant_id.fill(0);
    auto invalid_result = sign_relay_grant(invalid, signer);
    RMT_CHECK(std::get_if<RelayGrantFailure>(&invalid_result) != nullptr);
    invalid = make_unsigned(); invalid.expires_unix = invalid.not_before_unix + 86401;
    invalid_result = sign_relay_grant(invalid, signer);
    RMT_CHECK(std::get_if<RelayGrantFailure>(&invalid_result) != nullptr);
    invalid = make_unsigned(); invalid.subject_spki_der.back() ^= 1U;
    invalid_result = sign_relay_grant(invalid, signer);
    RMT_CHECK(std::get_if<RelayGrantFailure>(&invalid_result) != nullptr);

    TestNonceSource nonce_source;
    PossessionChallengeLedger challenges(nonce_source, 2, 60);
    auto issued = challenges.issue(grant->grant_id, grant->subject_remote_e, 1500);
    auto* challenge = std::get_if<PossessionChallenge>(&issued);
    RMT_CHECK(challenge != nullptr);
    TestVerifier subject;
    subject.expected_key = grant->subject_remote_e;
    subject.possession_mode = true;
    if (challenge != nullptr) {
        auto message = canonical_possession_message(*grant, *challenge);
        RMT_CHECK(std::get_if<std::vector<std::uint8_t>>(&message) != nullptr);
        TestSigner proof_signer;
        auto signed_proof = sign_possession_proof(*grant, *challenge, proof_signer);
        RMT_CHECK(std::get_if<std::vector<std::uint8_t>>(&signed_proof) != nullptr);
        subject.possession_mode = false;
        auto proof = challenges.verify_and_consume(
            *grant, *challenge, 1501, std::get<std::vector<std::uint8_t>>(signed_proof), subject);
        RMT_CHECK(std::holds_alternative<std::monostate>(proof));
        auto replay = challenges.verify_and_consume(
            *grant, *challenge, 1502, std::get<std::vector<std::uint8_t>>(signed_proof), subject);
        RMT_CHECK(error_of(replay) != nullptr && error_of(replay)->code == RelayGrantError::UnknownChallenge);
    }

    auto expiring = challenges.issue(grant->grant_id, grant->subject_remote_e, 1600);
    challenge = std::get_if<PossessionChallenge>(&expiring);
    subject.possession_mode = true;
    if (challenge != nullptr) {
        auto expired = challenges.verify_and_consume(*grant, *challenge, 1660, {0x99}, subject);
        RMT_CHECK(error_of(expired) != nullptr && error_of(expired)->code == RelayGrantError::ChallengeExpired);
    } else { RMT_CHECK(false); }

    auto mismatch_issue = challenges.issue(grant->grant_id, grant->subject_remote_e, 1700);
    challenge = std::get_if<PossessionChallenge>(&mismatch_issue);
    if (challenge != nullptr) {
        auto mismatch = *challenge; mismatch.subject_remote_e = bytes<32>(240);
        auto denied = challenges.verify_and_consume(*grant, mismatch, 1701, {0x99}, subject);
        RMT_CHECK(error_of(denied) != nullptr && error_of(denied)->code == RelayGrantError::ChallengeMismatch);
    } else { RMT_CHECK(false); }

    TestNonceSource concurrent_nonce_source;
    PossessionChallengeLedger concurrent_challenges(concurrent_nonce_source,
                                                     2, 60);
    auto concurrent_issue = concurrent_challenges.issue(
        grant->grant_id, grant->subject_remote_e, 1800);
    const auto* concurrent_challenge =
        std::get_if<PossessionChallenge>(&concurrent_issue);
    RMT_CHECK(concurrent_challenge != nullptr);
    if (concurrent_challenge != nullptr) {
        TestSigner concurrent_proof_signer;
        const auto concurrent_proof_result = sign_possession_proof(
            *grant, *concurrent_challenge, concurrent_proof_signer);
        const auto* concurrent_proof =
            std::get_if<std::vector<std::uint8_t>>(&concurrent_proof_result);
        RMT_CHECK(concurrent_proof != nullptr);
        if (concurrent_proof != nullptr) {
            TestVerifier first_subject;
            TestVerifier second_subject;
            first_subject.expected_key = grant->subject_remote_e;
            second_subject.expected_key = grant->subject_remote_e;
            std::mutex gate_mutex;
            std::condition_variable gate_changed;
            int ready = 0;
            bool release = false;
            std::atomic<int> accepted{0};
            std::atomic<int> replay_rejected{0};
            std::atomic<int> unexpected{0};
            auto attempt = [&](TestVerifier& subject_verifier) {
                {
                    std::unique_lock<std::mutex> lock(gate_mutex);
                    ++ready;
                    gate_changed.notify_all();
                    gate_changed.wait(lock, [&] { return release; });
                }
                const auto result = concurrent_challenges.verify_and_consume(
                    *grant, *concurrent_challenge, 1801, *concurrent_proof,
                    subject_verifier);
                if (std::holds_alternative<std::monostate>(result)) {
                    ++accepted;
                    return;
                }
                const auto* failure = std::get_if<RelayGrantFailure>(&result);
                if (failure != nullptr &&
                    failure->code == RelayGrantError::UnknownChallenge) {
                    ++replay_rejected;
                } else {
                    ++unexpected;
                }
            };
            std::thread first_attempt(attempt, std::ref(first_subject));
            std::thread second_attempt(attempt, std::ref(second_subject));
            {
                std::unique_lock<std::mutex> lock(gate_mutex);
                gate_changed.wait(lock, [&] { return ready == 2; });
                release = true;
            }
            gate_changed.notify_all();
            first_attempt.join();
            second_attempt.join();
            RMT_CHECK(accepted.load() == 1);
            RMT_CHECK(replay_rejected.load() == 1);
            RMT_CHECK(unexpected.load() == 0);
        }
    }

    TestNonceSource bad_random; bad_random.fail = true;
    PossessionChallengeLedger bad_challenges(bad_random);
    auto no_nonce = bad_challenges.issue(grant->grant_id, grant->subject_remote_e, 1);
    RMT_CHECK(std::get_if<RelayGrantFailure>(&no_nonce) != nullptr);
    TestNonceSource zero_random; zero_random.zero = true;
    PossessionChallengeLedger zero_challenges(zero_random);
    auto zero_nonce = zero_challenges.issue(grant->grant_id, grant->subject_remote_e, 1);
    RMT_CHECK(std::get_if<RelayGrantFailure>(&zero_nonce) != nullptr);

    std::printf("relay_grant_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
