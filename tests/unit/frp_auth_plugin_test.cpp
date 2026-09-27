#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <variant>

#include "rmt/authorization/frp_auth_plugin.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"

using namespace rmt::authorization;

namespace {

template <std::size_t N>
std::array<std::uint8_t, N> bytes(std::uint8_t first) {
    std::array<std::uint8_t, N> value{};
    for (std::size_t i = 0; i < N; ++i)
        value[i] = static_cast<std::uint8_t>(first + i);
    return value;
}

std::vector<std::uint8_t> tag(const std::vector<std::uint8_t>& message) {
    std::uint32_t value = 2166136261U;
    for (const auto byte : message) value = (value ^ byte) * 16777619U;
    return {static_cast<std::uint8_t>(value >> 24U),
            static_cast<std::uint8_t>(value >> 16U),
            static_cast<std::uint8_t>(value >> 8U),
            static_cast<std::uint8_t>(value)};
}

class Crypto final : public MessageSigner, public MessageVerifier {
public:
    bool reject = false;
    bool sign(const std::vector<std::uint8_t>& message,
              std::vector<std::uint8_t>& signature) override {
        signature = tag(message);
        return true;
    }
    bool verify(const PublicKeyId&, const std::vector<std::uint8_t>& message,
                const std::vector<std::uint8_t>& signature) override {
        return !reject && signature == tag(message);
    }
    bool verify_spki(const PublicKeyId& key,
                     const std::vector<std::uint8_t>&,
                     const std::vector<std::uint8_t>& message,
                     const std::vector<std::uint8_t>& signature) override {
        return verify(key, message, signature);
    }
};

class Bindings final : public FrpBindingResolver {
public:
    Status status = Status::Bound;
    RemoteMBinding binding{bytes<32>(20), bytes<32>(100), "tenant-A", 7};
    Result resolve_remote_m(const PublicKeyId& key,
                            std::string_view ns) const override {
        if (status != Status::Bound) return {status, std::nullopt};
        if (key != binding.remote_m || ns != binding.tenant_namespace)
            return {Status::NotBound, std::nullopt};
        return {Status::Bound, binding};
    }
};

class Challenges final : public FrpLoginChallengeLedger {
public:
    bool unavailable = false;
    std::map<std::string, FrpLoginChallenge> values;
    std::set<std::string> consumed;
    Result consume(std::string_view token, std::int64_t now) override {
        if (unavailable) return {Status::Unavailable, std::nullopt};
        if (consumed.count(std::string(token)) != 0U)
            return {Status::Unknown, std::nullopt};
        auto it = values.find(std::string(token));
        if (it == values.end()) return {Status::Unknown, std::nullopt};
        auto result = it->second;
        values.erase(it);
        consumed.insert(std::string(token));
        if (result.expires_unix <= now) return {Status::Expired, std::nullopt};
        return {Status::Consumed, result};
    }
};

class Revocations final : public GrantRevocationSource {
public:
    Status value = Status::NotRevoked;
    Status status(const GrantId&, const PublicKeyId&, const PublicKeyId&,
                  std::uint64_t) const override { return value; }
};

class Clock final : public FrpAuthClock {
public:
    std::int64_t value = 1500;
    std::int64_t now_unix() const override { return value; }
};

class Audit final : public FrpAuthAuditSink {
public:
    bool available = true;
    std::vector<FrpAuthAuditEvent> events;
    bool record(const FrpAuthAuditEvent& event) override {
        events.push_back(event);
        return available;
    }
};

std::string b64url(const std::vector<std::uint8_t>& input) {
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string output;
    std::uint32_t accumulator = 0;
    int bits = 0;
    for (const auto byte : input) {
        accumulator = (accumulator << 8U) | byte;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            output.push_back(alphabet[(accumulator >> bits) & 63U]);
        }
    }
    if (bits > 0) output.push_back(alphabet[(accumulator << (6 - bits)) & 63U]);
    return output;
}

std::string b64url(std::string_view input) {
    return b64url(std::vector<std::uint8_t>(input.begin(), input.end()));
}

RelayGrant make_grant(Crypto& crypto) {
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
    const auto subject_digest = rmt::platform::sha256_bytes(
        grant.subject_spki_der.data(), grant.subject_spki_der.size());
    grant.subject_remote_e = *rmt::frp::frp_value(subject_digest);
    grant.audience_remote_s = bytes<32>(100);
    grant.tenant_namespace = "tenant-A";
    grant.generation = 7;
    grant.not_before_unix = 1000;
    grant.expires_unix = 2000;
    auto signed_grant = sign_relay_grant(grant, crypto);
    return std::get<RelayGrant>(std::move(signed_grant));
}

FrpLoginChallenge e_challenge(const RelayGrant& grant, std::int64_t now_unix) {
    return {"challengeE", FrpClientRole::RemoteE, grant.subject_remote_e,
            grant.issuer_remote_m, grant.grant_id, bytes<32>(140),
            grant.tenant_namespace,
            std::min(grant.expires_unix, now_unix + 100)};
}

FrpLoginChallenge m_challenge(std::int64_t now_unix) {
    return {"challengeM", FrpClientRole::RemoteM, bytes<32>(20), {}, {},
            bytes<32>(180), "tenant-A", now_unix + 100};
}

std::string login_body(std::string_view user, std::string_view run,
                       std::string_view role, std::string_view challenge,
                       std::string_view proof,
                       std::string_view grant = {}) {
    std::string metas = "\"rmtRole\":\"" + std::string(role) +
        "\",\"rmtChallenge\":\"" + std::string(challenge) +
        "\",\"rmtProof\":\"" + std::string(proof) + "\"";
    if (!grant.empty()) metas += ",\"rmtGrant\":\"" + std::string(grant) + "\"";
    return "{\"version\":\"0.1.0\",\"op\":\"Login\",\"content\":{"
        "\"version\":\"0.69.1\",\"user\":\"" + std::string(user) +
        "\"," + (run.empty() ? std::string{} :
            "\"run_id\":\"" + std::string(run) + "\",") +
        "\"client_id\":\"" +
        std::string(role == "remote_m" ? "clientM" : "clientE") +
        "\",\"metas\":{" + metas + "},\"client_spec\":{}}}";
}

std::string new_proxy(std::string_view run, std::string_view ns,
                      std::string_view name, std::string_view type = "stcp") {
    return "{\"version\":\"0.1.0\",\"op\":\"NewProxy\",\"content\":{"
        "\"user\":{\"user\":\"e-" + std::string(ns) +
        "\",\"metas\":{\"rmtRole\":\"remote_e\",\"rmtGrant\":\"x\","
        "\"rmtChallenge\":\"x\",\"rmtProof\":\"x\"},\"run_id\":\"" + std::string(run) +
        "\"},\"proxy_name\":\"" + std::string(name) +
        "\",\"proxy_type\":\"" + std::string(type) +
        "\",\"sk\":\"opaque-secret\",\"allow_users\":[\"m-" +
        std::string(ns) + "\"]}}";
}

std::string new_work(std::string_view run, std::string_view ns) {
    return "{\"version\":\"0.1.0\",\"op\":\"NewWorkConn\",\"content\":{"
        "\"user\":{\"user\":\"e-" + std::string(ns) +
        "\",\"metas\":{\"rmtRole\":\"remote_e\",\"rmtGrant\":\"x\","
        "\"rmtChallenge\":\"x\",\"rmtProof\":\"x\"},\"run_id\":\"" + std::string(run) +
        "\"},\"run_id\":\"" + std::string(run) + "\"}}";
}

struct Fixture {
    Crypto crypto;
    Bindings bindings;
    Challenges challenges;
    Revocations revocations;
    Clock clock;
    Audit audit;
    FrpAuthPlugin plugin{bindings, crypto, challenges, revocations, clock, audit};
    int sequence = 0;

    std::string valid_e_login(std::string run = {}) {
        const auto grant = make_grant(crypto);
        auto challenge = e_challenge(grant, clock.value);
        challenge.token += std::to_string(sequence++);
        challenges.values[challenge.token] = challenge;
        const auto message = std::get<std::vector<std::uint8_t>>(
            canonical_remote_e_login_proof(grant, challenge, "clientE"));
        const auto wire = std::get<std::string>(encode_relay_grant_wire(grant));
        return login_body("e-tenant-A", run, "remote_e", challenge.token,
                          b64url(tag(message)), b64url(wire));
    }

    std::string valid_m_login(std::string run = {}) {
        auto challenge = m_challenge(clock.value);
        challenge.token += std::to_string(sequence++);
        challenges.values[challenge.token] = challenge;
        const auto message = std::get<std::vector<std::uint8_t>>(
            canonical_remote_m_login_proof(challenge, "clientM"));
        return login_body("m-tenant-A", run, "remote_m", challenge.token,
                          b64url(tag(message)));
    }
};

bool accepted(const FrpAuthDecision& decision) {
    return !decision.reject && decision.response_json.find("\"reject\":false") !=
                                   std::string::npos;
}

std::string generated_run(const FrpAuthDecision& decision) {
    const std::string marker = "\"run_id\":\"";
    const auto begin = decision.response_json.find(marker);
    if (begin == std::string::npos) return {};
    const auto value_begin = begin + marker.size();
    const auto end = decision.response_json.find('"', value_begin);
    return end == std::string::npos ? std::string{}
                                    : decision.response_json.substr(value_begin,
                                                                    end - value_begin);
}

}  // namespace

int main() {
    {
        Fixture fixture;
        const auto m_decision = fixture.plugin.authorize_json(fixture.valid_m_login());
        RMT_CHECK_MSG(accepted(m_decision), fixture.audit.events.back().reason_code);
        RMT_CHECK(m_decision.response_json.find("\"unchange\":false") !=
                  std::string::npos);
        RMT_CHECK(!generated_run(m_decision).empty());
        const auto e_decision = fixture.plugin.authorize_json(fixture.valid_e_login());
        RMT_CHECK_MSG(accepted(e_decision), fixture.audit.events.back().reason_code);
        RMT_CHECK(e_decision.response_json.find("\"unchange\":false") !=
                  std::string::npos);
        const auto e_run = generated_run(e_decision);
        RMT_CHECK(e_run.size() == 32U);
        const std::string proxy_name =
            "e-tenant-A.0123456789abcdef0123456789abcdef";
        RMT_CHECK(accepted(fixture.plugin.authorize_json(
            new_proxy(e_run, "tenant-A", proxy_name))));
        RMT_CHECK(accepted(fixture.plugin.authorize_json(
            new_work(e_run, "tenant-A"))));
        RMT_CHECK(fixture.plugin.authorize_json(
            new_proxy("runM", "tenant-A", proxy_name)).reject);
        RMT_CHECK(fixture.audit.events.size() == 5U);
        RMT_CHECK(std::all_of(fixture.audit.events.begin(), fixture.audit.events.end(),
            [](const auto& event) {
                return event.reason_code.find("secret") == std::string::npos;
            }));
    }
    {
        Fixture fixture;
        const auto login = fixture.valid_e_login();
        const auto initial = fixture.plugin.authorize_json(login);
        RMT_CHECK(accepted(initial));
        RMT_CHECK(fixture.plugin.authorize_json(login).reject);  // replay
        const auto run = generated_run(initial);
        const auto reconnect = fixture.valid_e_login(run);
        const auto reconnect_decision = fixture.plugin.authorize_json(reconnect);
        RMT_CHECK(accepted(reconnect_decision));
        RMT_CHECK(reconnect_decision.response_json.find("\"unchange\":true") !=
                  std::string::npos);
        RMT_CHECK(fixture.plugin.authorize_json(reconnect).reject);
        const auto unknown_run_login = fixture.plugin.authorize_json(
            fixture.valid_e_login("unknownRun"));
        RMT_CHECK(accepted(unknown_run_login));
        RMT_CHECK(generated_run(unknown_run_login) != "unknownRun");
        RMT_CHECK(unknown_run_login.response_json.find("\"unchange\":false") !=
                  std::string::npos);
    }
    {
        Fixture fixture;
        const auto initial = fixture.plugin.authorize_json(fixture.valid_m_login());
        RMT_CHECK(accepted(initial));
        const auto stale_run = generated_run(initial);
        fixture.clock.value = 2400;
        const auto refreshed = fixture.plugin.authorize_json(
            fixture.valid_m_login(stale_run));
        RMT_CHECK(accepted(refreshed));
        RMT_CHECK(generated_run(refreshed) != stale_run);
        RMT_CHECK(refreshed.response_json.find("\"unchange\":false") !=
                  std::string::npos);
    }
    {
        Fixture fixture;
        auto login = fixture.valid_e_login();
        const auto position = login.find("\"rmtProof\":\"") + 12U;
        login[position] = login[position] == 'A' ? 'B' : 'A';
        RMT_CHECK(fixture.plugin.authorize_json(login).reject);
        RMT_CHECK(fixture.plugin.authorize_json(login).reject);
    }
    {
        Fixture fixture;
        fixture.crypto.reject = true;
        const auto login = fixture.valid_e_login();
        RMT_CHECK(fixture.plugin.authorize_json(login).reject);
        fixture.crypto.reject = false;
        RMT_CHECK(fixture.plugin.authorize_json(login).reject);
    }
    {
        Fixture fixture;
        fixture.bindings.status = FrpBindingResolver::Status::Revoked;
        RMT_CHECK(fixture.plugin.authorize_json(fixture.valid_e_login()).reject);
    }
    {
        Fixture fixture;
        fixture.revocations.value = GrantRevocationSource::Status::Revoked;
        RMT_CHECK(fixture.plugin.authorize_json(fixture.valid_e_login()).reject);
    }
    {
        Fixture fixture;
        const auto login = fixture.plugin.authorize_json(fixture.valid_e_login());
        RMT_CHECK(accepted(login));
        const auto run = generated_run(login);
        const std::string proxy_name =
            "e-tenant-A.0123456789abcdef0123456789abcdef";
        fixture.revocations.value = GrantRevocationSource::Status::Revoked;
        RMT_CHECK(fixture.plugin.authorize_json(
            new_proxy(run, "tenant-A", proxy_name)).reject);
        RMT_CHECK(fixture.plugin.authorize_json(
            new_work(run, "tenant-A")).reject);
        fixture.revocations.value = GrantRevocationSource::Status::Unavailable;
        RMT_CHECK(fixture.plugin.authorize_json(
            new_proxy(run, "tenant-A", proxy_name)).reject);
        RMT_CHECK(fixture.plugin.authorize_json(
            new_work(run, "tenant-A")).reject);
    }
    {
        Fixture fixture;
        const auto login = fixture.plugin.authorize_json(fixture.valid_e_login());
        RMT_CHECK(accepted(login));
        const auto run = generated_run(login);
        const std::string proxy_name =
            "e-tenant-A.0123456789abcdef0123456789abcdef";
        ++fixture.bindings.binding.generation;
        RMT_CHECK(fixture.plugin.authorize_json(
            new_proxy(run, "tenant-A", proxy_name)).reject);
        RMT_CHECK(fixture.plugin.authorize_json(
            new_work(run, "tenant-A")).reject);
    }
    {
        Fixture fixture;
        fixture.clock.value = 2000;
        RMT_CHECK(fixture.plugin.authorize_json(fixture.valid_e_login()).reject);
    }
    {
        Fixture fixture;
        fixture.audit.available = false;
        RMT_CHECK(fixture.plugin.authorize_json(fixture.valid_e_login()).reject);
        fixture.audit.available = true;
        RMT_CHECK(fixture.plugin.authorize_json(new_work("runE", "tenant-A")).reject);
    }
    {
        for (int index = 0; index < 12; ++index) {
            Fixture fixture;
            auto body = fixture.valid_e_login();
            switch (index) {
                case 0: body = "{}"; break;
                case 1: body = "[]"; break;
                case 2: body = "null"; break;
                case 3: body = "{\"version\":\"0.2.0\",\"op\":\"Login\",\"content\":{}}"; break;
                case 4: body = "{\"version\":\"0.1.0\",\"op\":\"Ping\",\"content\":{}}"; break;
                case 5: body.pop_back(); break;
                case 6: body.replace(body.find("\"content\""), 9, "\"unknown\""); break;
                case 7: body.replace(body.find("0.69.1"), 6, "0.68.0"); break;
                case 8: body.replace(body.find("e-tenant-A"), 10, "e-otherxxx"); break;
                case 9: body.replace(body.find("remote_e"), 8, "remote_x"); break;
                case 10: body.replace(body.find("\"metas\":{"), 9,
                                      "\"extra\":1,\"metas\":{"); break;
                case 11: body.replace(body.find("rmtProof"), 8, "unknownx"); break;
            }
            RMT_CHECK(fixture.plugin.authorize_json(body).reject);
        }
    }
    {
        Fixture fixture;
        const auto login_decision = fixture.plugin.authorize_json(fixture.valid_e_login());
        RMT_CHECK(accepted(login_decision));
        const auto active_run = generated_run(login_decision);
        const std::string good = "e-tenant-A.0123456789abcdef0123456789abcdef";
        RMT_CHECK(fixture.plugin.authorize_json(new_proxy("wrong", "tenant-A", good)).reject);
        RMT_CHECK(fixture.plugin.authorize_json(new_proxy(active_run, "other", good)).reject);
        RMT_CHECK(fixture.plugin.authorize_json(new_proxy(active_run, "tenant-A",
            "e-tenant-A.0123456789ABCDEF0123456789ABCDEF")).reject);
        RMT_CHECK(fixture.plugin.authorize_json(new_proxy(active_run, "tenant-A", good,
                                                          "tcp")).reject);
        RMT_CHECK(fixture.plugin.authorize_json(new_work("wrong", "tenant-A")).reject);
        fixture.clock.value = 2001;
        RMT_CHECK(fixture.plugin.authorize_json(new_proxy(active_run, "tenant-A", good)).reject);
        RMT_CHECK(fixture.plugin.authorize_json(new_work(active_run, "tenant-A")).reject);
    }
    {
        Fixture fixture;
        auto canonical = canonical_remote_m_login_proof(m_challenge(1500), "clientM");
        RMT_CHECK(std::get_if<std::vector<std::uint8_t>>(&canonical) != nullptr);
        auto invalid = m_challenge(1500);
        invalid.role = FrpClientRole::RemoteE;
        canonical = canonical_remote_m_login_proof(invalid, "clientM");
        RMT_CHECK(std::get_if<std::string>(&canonical) != nullptr);
    }
    {
        WindowsFrpLoginChallengeLedger ledger(3, 60);
        FrpLoginChallengeSeed m_seed;
        m_seed.role = FrpClientRole::RemoteM;
        m_seed.identity = bytes<32>(20);
        m_seed.tenant_namespace = "tenant-A";
        auto first_result = ledger.issue(m_seed, 1000);
        auto second_result = ledger.issue(m_seed, 1000);
        const auto* first = std::get_if<FrpLoginChallenge>(&first_result);
        const auto* second = std::get_if<FrpLoginChallenge>(&second_result);
        RMT_CHECK(first != nullptr && second != nullptr);
        RMT_CHECK(first != nullptr && second != nullptr && first->token != second->token);
        RMT_CHECK(ledger.size(1000) == 2U);
        if (first != nullptr) {
            auto consumed = ledger.consume(first->token, 1001);
            RMT_CHECK(consumed.status == FrpLoginChallengeLedger::Status::Consumed);
            RMT_CHECK(ledger.consume(first->token, 1001).status ==
                      FrpLoginChallengeLedger::Status::Unknown);
        }
        auto third_result = ledger.issue(m_seed, 1001);
        auto full_result = ledger.issue(m_seed, 1001);
        RMT_CHECK(std::get_if<FrpLoginChallenge>(&third_result) != nullptr);
        RMT_CHECK(std::get_if<FrpChallengeIssueError>(&full_result) != nullptr);
        RMT_CHECK(ledger.size(1061) == 0U);
    }
    {
        WindowsFrpLoginChallengeLedger ledger(8, 1);
        FrpLoginChallengeSeed e_seed;
        e_seed.role = FrpClientRole::RemoteE;
        e_seed.identity = bytes<32>(60);
        e_seed.issuer_remote_m = bytes<32>(20);
        e_seed.grant_id = bytes<16>(1);
        e_seed.tenant_namespace = "tenant-A";
        auto result = ledger.issue(e_seed, 1000);
        const auto* challenge_value = std::get_if<FrpLoginChallenge>(&result);
        RMT_CHECK(challenge_value != nullptr);
        if (challenge_value != nullptr) {
            RMT_CHECK(ledger.consume(challenge_value->token, 1001).status ==
                      FrpLoginChallengeLedger::Status::Expired);
        }
        e_seed.grant_id.fill(0);
        auto invalid_issue = ledger.issue(e_seed, 1000);
        RMT_CHECK(std::get_if<FrpChallengeIssueError>(&invalid_issue) != nullptr);
    }
    {
        WindowsFrpLoginChallengeLedger ledger(8, 60);
        FrpLoginChallengeSeed seed;
        seed.role = FrpClientRole::RemoteM;
        seed.identity = bytes<32>(20);
        seed.tenant_namespace = "tenant-A";
        auto issued = ledger.issue(seed, 1000);
        const auto* challenge_value = std::get_if<FrpLoginChallenge>(&issued);
        RMT_CHECK(challenge_value != nullptr);
        if (challenge_value != nullptr) {
            std::array<FrpLoginChallengeLedger::Status, 2> statuses{};
            std::thread one([&] { statuses[0] = ledger.consume(challenge_value->token, 1001).status; });
            std::thread two([&] { statuses[1] = ledger.consume(challenge_value->token, 1001).status; });
            one.join();
            two.join();
            const auto consumed_count = std::count(statuses.begin(), statuses.end(),
                FrpLoginChallengeLedger::Status::Consumed);
            RMT_CHECK(consumed_count == 1);
        }
    }

    std::printf("frp_auth_plugin_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
