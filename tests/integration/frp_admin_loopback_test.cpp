#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "rmt/frp/frp_admin_client.h"
#include "rmt/test.h"

using namespace rmt::frp;

namespace {

class WinsockFixture {
public:
    WinsockFixture() { status = ::WSAStartup(MAKEWORD(2, 2), &data); }
    ~WinsockFixture() {
        if (status == 0) {
            (void)::WSACleanup();
        }
    }
    WSADATA data{};
    int status = -1;
};

WinsockFixture& winsock() {
    static WinsockFixture value;
    return value;
}

class ScriptedLoopbackServer {
public:
    ScriptedLoopbackServer(
        std::string response, std::size_t fragment_size = 0,
        std::chrono::milliseconds response_delay =
            std::chrono::milliseconds(0),
        std::chrono::milliseconds fragment_delay =
            std::chrono::milliseconds(0))
        : response_(std::move(response)),
          fragment_size_(fragment_size),
          response_delay_(response_delay),
          fragment_delay_(fragment_delay) {
        RMT_CHECK(winsock().status == 0);
        listen_socket_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        RMT_CHECK(listen_socket_ != INVALID_SOCKET);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        RMT_CHECK(::bind(listen_socket_,
                         reinterpret_cast<const sockaddr*>(&address),
                         sizeof(address)) == 0);
        RMT_CHECK(::listen(listen_socket_, 1) == 0);
        int size = sizeof(address);
        RMT_CHECK(::getsockname(listen_socket_,
                                reinterpret_cast<sockaddr*>(&address),
                                &size) == 0);
        port_ = ntohs(address.sin_port);
        worker_ = std::thread([this] { serve(); });
    }

    ScriptedLoopbackServer(const ScriptedLoopbackServer&) = delete;
    ScriptedLoopbackServer& operator=(const ScriptedLoopbackServer&) = delete;

    ~ScriptedLoopbackServer() {
        wait();
        if (listen_socket_ != INVALID_SOCKET) {
            (void)::closesocket(listen_socket_);
        }
    }

    void wait() {
        if (worker_.joinable()) {
            worker_.join();
        }
    }

    std::uint16_t port() const noexcept { return port_; }
    const std::string& request() const noexcept { return request_; }
    int accepted_connections() const noexcept { return accepted_connections_; }

private:
    void serve() noexcept {
        SOCKET client = ::accept(listen_socket_, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            return;
        }
        ++accepted_connections_;
        std::array<char, 2048> buffer{};
        while (request_.find("\r\n\r\n") == std::string::npos &&
               request_.size() < 65536) {
            const int read = ::recv(client, buffer.data(),
                                    static_cast<int>(buffer.size()), 0);
            if (read <= 0) {
                break;
            }
            request_.append(buffer.data(), static_cast<std::size_t>(read));
        }
        if (response_delay_.count() > 0) {
            ::Sleep(static_cast<DWORD>(response_delay_.count()));
        }
        const std::size_t fragment =
            fragment_size_ == 0 ? response_.size() : fragment_size_;
        std::size_t sent = 0;
        while (sent < response_.size()) {
            const std::size_t count =
                std::min(fragment, response_.size() - sent);
            const int result = ::send(client, response_.data() + sent,
                                      static_cast<int>(count), 0);
            if (result <= 0) {
                break;
            }
            sent += static_cast<std::size_t>(result);
            if (fragment_delay_.count() > 0 && sent < response_.size()) {
                ::Sleep(static_cast<DWORD>(fragment_delay_.count()));
            }
        }
        (void)::shutdown(client, SD_BOTH);
        (void)::closesocket(client);
    }

    std::string response_;
    std::size_t fragment_size_ = 0;
    std::chrono::milliseconds response_delay_{};
    std::chrono::milliseconds fragment_delay_{};
    SOCKET listen_socket_ = INVALID_SOCKET;
    std::uint16_t port_ = 0;
    std::thread worker_;
    std::string request_;
    int accepted_connections_ = 0;
};

FrpAdminClient make_client(std::uint16_t port,
                           std::chrono::milliseconds timeout =
                               std::chrono::milliseconds(1000)) {
    auto created = FrpAdminClient::create(
        {"127.0.0.1", port, "admin", "pass", timeout});
    RMT_CHECK(frp_value(created) != nullptr);
    return std::move(*frp_value(created));
}

template <typename T>
void expect_error(const FrpResult<T>& result, FrpRuntimeErrorCode code,
                  int status = 0) {
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == code);
        RMT_CHECK(error->http_status == status);
        RMT_CHECK(!error->message.empty());
    }
}

void fragmented_and_chunked_success_tests() {
    {
        ScriptedLoopbackServer server(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", 1);
        auto client = make_client(server.port());
        auto result = client.status();
        RMT_CHECK(frp_value(result) != nullptr);
        server.wait();
        RMT_CHECK(server.request().find("GET /api/status HTTP/1.1\r\n") == 0);
        RMT_CHECK(server.request().find(
                      "Authorization: Basic YWRtaW46cGFzcw==\r\n") !=
                  std::string::npos);
    }
    {
        ScriptedLoopbackServer server(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            "1\r\n{\r\n1\r\n}\r\n0\r\n\r\n",
            3);
        auto client = make_client(server.port());
        auto result = client.status();
        RMT_CHECK(frp_value(result) != nullptr);
        server.wait();
    }
}

void framing_rejection_tests() {
    const std::vector<std::string> responses = {
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nBad Header: x\r\n"
        "Content-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\n: nameless\r\n"
        "Content-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
        "Content-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "3\r\n{}\r\n0\r\n\r\n"};
    for (const std::string& response : responses) {
        ScriptedLoopbackServer server(response);
        auto client = make_client(server.port());
        expect_error(client.status(), FrpRuntimeErrorCode::HttpProtocolError);
    }
}

void limit_redirect_and_deadline_tests() {
    {
        const std::string response =
            "HTTP/1.1 200 OK\r\nX-Oversized: " +
            std::string(kFrpAdminMaximumHeaderBytes, 'a');
        ScriptedLoopbackServer server(response);
        auto client = make_client(server.port());
        expect_error(client.status(), FrpRuntimeErrorCode::HttpProtocolError);
    }
    {
        const std::string body(kFrpAdminMaximumBodyBytes + 1, 'x');
        const std::string response =
            "HTTP/1.1 200 OK\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body;
        ScriptedLoopbackServer server(response);
        auto client = make_client(server.port(),
                                  std::chrono::milliseconds(3000));
        expect_error(client.status(), FrpRuntimeErrorCode::HttpProtocolError);
    }
    {
        ScriptedLoopbackServer server(
            "HTTP/1.1 302 Found\r\nLocation: http://example.invalid/\r\n"
            "Content-Length: 0\r\n\r\n");
        auto client = make_client(server.port());
        expect_error(client.status(), FrpRuntimeErrorCode::FrpRejected, 302);
        server.wait();
        RMT_CHECK(server.accepted_connections() == 1);
    }
    {
        ScriptedLoopbackServer server(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", 0,
            std::chrono::milliseconds(250));
        auto client = make_client(server.port(),
                                  std::chrono::milliseconds(80));
        const auto before = std::chrono::steady_clock::now();
        auto result = client.status();
        const auto elapsed = std::chrono::steady_clock::now() - before;
        expect_error(result, FrpRuntimeErrorCode::HttpTimeout);
        RMT_CHECK(elapsed < std::chrono::milliseconds(220));
    }
}

}  // namespace

int main() {
    fragmented_and_chunked_success_tests();
    framing_rejection_tests();
    limit_redirect_and_deadline_tests();
    std::printf("frp_admin_loopback_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
