#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "rmt/authorization/frp_auth_plugin.h"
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

class Winsock {
public:
    Winsock() { status = ::WSAStartup(MAKEWORD(2, 2), &data); }
    ~Winsock() { if (status == 0) ::WSACleanup(); }
    WSADATA data{};
    int status = -1;
};

class Bindings final : public FrpBindingResolver {
public:
    Result resolve_remote_m(const PublicKeyId& key,
                            std::string_view ns) const override {
        if (key != bytes<32>(20) || ns != "tenant-A")
            return {Status::NotBound, std::nullopt};
        return {Status::Bound,
                RemoteMBinding{bytes<32>(20), bytes<32>(100), "tenant-A", 7}};
    }
};

class Verifier final : public MessageVerifier {
public:
    bool verify(const PublicKeyId&, const std::vector<std::uint8_t>& message,
                const std::vector<std::uint8_t>& signature) override {
        return !message.empty() && signature == std::vector<std::uint8_t>{1};
    }
    bool verify_spki(const PublicKeyId& key,
                     const std::vector<std::uint8_t>&,
                     const std::vector<std::uint8_t>& message,
                     const std::vector<std::uint8_t>& signature) override {
        return verify(key, message, signature);
    }
};

class Challenges final : public FrpLoginChallengeLedger {
public:
    std::map<std::string, FrpLoginChallenge> entries;
    Result consume(std::string_view token, std::int64_t now) override {
        auto it = entries.find(std::string(token));
        if (it == entries.end()) return {Status::Unknown, std::nullopt};
        auto value = it->second;
        entries.erase(it);
        if (value.expires_unix <= now) return {Status::Expired, std::nullopt};
        return {Status::Consumed, value};
    }
};

class Revocations final : public GrantRevocationSource {
public:
    Status status(const GrantId&, const PublicKeyId&, const PublicKeyId&,
                  std::uint64_t) const override { return Status::NotRevoked; }
};

class Clock final : public FrpAuthClock {
public:
    std::int64_t now_unix() const override { return 1500; }
};

class ThrowOnceClock final : public FrpAuthClock {
public:
    std::int64_t now_unix() const override {
        if (throw_next.exchange(false))
            throw std::runtime_error("injected clock failure");
        return 1500;
    }

private:
    mutable std::atomic<bool> throw_next{true};
};

class Audit final : public FrpAuthAuditSink {
public:
    bool record(const FrpAuthAuditEvent&) override { return true; }
};

std::string valid_body(std::string run, std::string challenge) {
    return std::string("{\"version\":\"0.1.0\",\"op\":\"Login\",\"content\":{"
           "\"version\":\"0.69.1\",\"user\":\"m-tenant-A\",") +
           (run.empty() ? std::string{} :
               "\"run_id\":\"" + run + "\",") +
           "\"client_id\":\"clientM\",\"metas\":{"
           "\"rmtRole\":\"remote_m\",\"rmtChallenge\":\"" + challenge +
           "\",\"rmtProof\":\"AQ\"},\"client_spec\":{}}}";
}

std::string http_request(std::string_view body, std::string_view query = "Login",
                         std::string_view extra_headers = {}) {
    return "POST /frp-auth?op=" + std::string(query) +
           "&version=0.1.0 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
           "Content-Type: application/json\r\nContent-Length: " +
           std::to_string(body.size()) + "\r\n" + std::string(extra_headers) +
           "\r\n" + std::string(body);
}

SOCKET connect_to(std::uint16_t port) {
    SOCKET socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socket == INVALID_SOCKET) return socket;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if (::connect(socket, reinterpret_cast<const sockaddr*>(&address),
                  sizeof(address)) != 0) {
        ::closesocket(socket);
        return INVALID_SOCKET;
    }
    DWORD timeout = 3000;
    ::setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO,
                 reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    return socket;
}

std::string transact(std::uint16_t port, const std::string& request,
                     std::size_t fragment = 0) {
    SOCKET socket = connect_to(port);
    if (socket == INVALID_SOCKET) return {};
    if (fragment != 0U) {
        const int no_delay = 1;
        if (::setsockopt(socket, IPPROTO_TCP, TCP_NODELAY,
                         reinterpret_cast<const char*>(&no_delay),
                         sizeof(no_delay)) != 0) {
            ::closesocket(socket);
            return {};
        }
    }
    const std::size_t chunk = fragment == 0U ? request.size() : fragment;
    for (std::size_t offset = 0; offset < request.size();) {
        const auto count = std::min(chunk, request.size() - offset);
        const int sent = ::send(socket, request.data() + offset,
                                static_cast<int>(count), 0);
        if (sent <= 0) break;
        offset += static_cast<std::size_t>(sent);
    }
    std::string response;
    std::array<char, 2048> buffer{};
    for (;;) {
        const int count = ::recv(socket, buffer.data(),
                                 static_cast<int>(buffer.size()), 0);
        if (count <= 0) break;
        response.append(buffer.data(), static_cast<std::size_t>(count));
    }
    ::closesocket(socket);
    return response;
}

FrpLoginChallenge challenge(std::string token, std::uint8_t nonce_seed = 1) {
    return {std::move(token), FrpClientRole::RemoteM, bytes<32>(20), {}, {},
            bytes<32>(nonce_seed), "tenant-A", 1600};
}

}  // namespace

int main() {
    Winsock winsock;
    RMT_CHECK(winsock.status == 0);
    Bindings bindings;
    Verifier verifier;
    Challenges challenges;
    Revocations revocations;
    Clock clock;
    Audit audit;
    FrpAuthPlugin plugin(bindings, verifier, challenges, revocations, clock, audit);
    FrpAuthPluginServer server(plugin);
    FrpAuthHttpServerOptions options;
    options.loopback_port = 0;
    options.max_header_bytes = 1024;
    options.max_body_bytes = 8192;
    options.max_connections = 4;
    options.request_timeout = std::chrono::milliseconds(2000);
    std::string error;
    RMT_CHECK(server.start(options, error));
    RMT_CHECK(error.empty());
    RMT_CHECK(server.running());
    RMT_CHECK(server.port() != 0);

    challenges.entries["fragmented"] = challenge("fragmented");
    auto body = valid_body("", "fragmented");
    auto response = transact(server.port(), http_request(body), 1);
    RMT_CHECK(response.find("HTTP/1.1 200 OK") == 0U);
    RMT_CHECK(response.find("\"reject\":false") != std::string::npos);
    RMT_CHECK(response.find("\"unchange\":false") != std::string::npos);
    const std::string run_marker = "\"run_id\":\"";
    const auto run_marker_at = response.find(run_marker);
    RMT_CHECK(run_marker_at != std::string::npos);
    if (run_marker_at != std::string::npos) {
        const auto run_begin = run_marker_at + run_marker.size();
        const auto run_end = response.find('"', run_begin);
        RMT_CHECK(run_end != std::string::npos && run_end - run_begin == 32U);
    }

    const std::array<std::string, 8> malformed = {
        "GET /frp-auth?op=Login&version=0.1.0 HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        "POST /wrong?op=Login&version=0.1.0 HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        http_request("{}", "Ping"),
        "POST /frp-auth?op=Login&version=0.1.0 HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        "POST /frp-auth?op=Login&version=0.1.0 HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n0\r\n\r\n",
        "POST /frp-auth?op=Login&version=0.1.0 HTTP/1.1\r\nContent-Length : 2\r\nContent-Type: application/json\r\n\r\n{}",
        "POST /frp-auth?version=0.1.0&op=Login HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        http_request("{}", "Login", "Content-Type: application/json\r\n")};
    for (std::size_t index = 0; index < malformed.size(); ++index) {
        // The valid Login above exercises byte-at-a-time HTTP framing. Send
        // malformed schemas in one write so a scheduler delay cannot turn a
        // parser rejection assertion into a slow-client deadline assertion.
        response = transact(server.port(), malformed[index]);
        const std::string failure_context =
            "malformed HTTP case " + std::to_string(index) +
            " returned: " + response;
        RMT_CHECK_MSG(response.find("HTTP/1.1 400 Bad Request") == 0U,
                      failure_context);
    }

    std::string oversized(2000, 'a');
    response = transact(server.port(), oversized);
    RMT_CHECK(response.find("HTTP/1.1 400 Bad Request") == 0U);

    SOCKET slow = connect_to(server.port());
    RMT_CHECK(slow != INVALID_SOCKET);
    const std::string partial = "POST /frp-auth?op=Login&version=0.1.0 HTTP/1.1\r\n";
    RMT_CHECK(::send(slow, partial.data(), static_cast<int>(partial.size()), 0) ==
              static_cast<int>(partial.size()));
    std::this_thread::sleep_for(std::chrono::milliseconds(2200));
    std::array<char, 8> ignored{};
    RMT_CHECK(::recv(slow, ignored.data(), static_cast<int>(ignored.size()), 0) <= 0);
    ::closesocket(slow);

    std::vector<SOCKET> pending;
    for (int i = 0; i < 4; ++i) {
        auto socket = connect_to(server.port());
        RMT_CHECK(socket != INVALID_SOCKET);
        if (socket != INVALID_SOCKET) pending.push_back(socket);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    SOCKET excess = connect_to(server.port());
    RMT_CHECK(excess != INVALID_SOCKET);
    if (excess != INVALID_SOCKET) {
        RMT_CHECK(::recv(excess, ignored.data(), static_cast<int>(ignored.size()), 0) <= 0);
        ::closesocket(excess);
    }
    const auto before_stop = std::chrono::steady_clock::now();
    std::thread stop_one([&] { server.stop(); });
    std::thread stop_two([&] { server.stop(); });
    stop_one.join();
    stop_two.join();
    const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - before_stop).count();
    RMT_CHECK(stop_ms < 1000);
    RMT_CHECK(!server.running());
    RMT_CHECK(server.port() == 0);
    for (const auto socket : pending) ::closesocket(socket);
    server.stop();

    RMT_CHECK(server.start(options, error));
    RMT_CHECK(server.running());
    server.stop();

    // An exception escaping an Asio handler stops run() and leaves the
    // completed worker joinable. A direct restart must reap it and release
    // the old listener rather than assigning over a joinable std::thread.
    ThrowOnceClock throw_once_clock;
    FrpAuthPlugin throwing_plugin(bindings, verifier, challenges, revocations,
                                  throw_once_clock, audit);
    FrpAuthPluginServer recovering_server(throwing_plugin);
    RMT_CHECK(recovering_server.start(options, error));
    const auto recovery_body = valid_body("", "after-handler-exception");
    challenges.entries["after-handler-exception"] =
        challenge("after-handler-exception");
    response = transact(recovering_server.port(),
                        http_request(recovery_body));
    RMT_CHECK(response.empty());
    RMT_CHECK(!recovering_server.running());
    RMT_CHECK(recovering_server.port() != 0);
    RMT_CHECK(recovering_server.start(options, error));
    RMT_CHECK(recovering_server.running());
    challenges.entries["after-handler-exception"] =
        challenge("after-handler-exception");
    response = transact(recovering_server.port(),
                        http_request(recovery_body));
    RMT_CHECK(response.find("HTTP/1.1 200 OK") == 0U);
    RMT_CHECK(response.find("\"reject\":false") != std::string::npos);
    recovering_server.stop();
    RMT_CHECK(!recovering_server.running());

    std::printf("frp_auth_plugin_loopback_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
