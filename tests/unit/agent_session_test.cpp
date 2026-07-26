// AgentSession unit tests - simplified
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <asio.hpp>

#include "rmt/common/error_code.h"
#include "rmt/protocol/frame.h"
#include "rmt/protocol/messages.h"
#include "rmt/test.h"
#include "rmt/tunnel/agent_session.h"
#include "rmt/tunnel/connection.h"

using rmt::ErrorCode;
using rmt::protocol::Frame;
using rmt::tunnel::AgentSession;
using rmt::tunnel::SessionState;
using rmt::tunnel::TunnelConnection;

namespace {

using TcpSocket = std::shared_ptr<asio::ip::tcp::socket>;

void start_echo(TcpSocket sock) {
    auto b = std::make_shared<std::vector<std::uint8_t>>(16384);
    sock->async_read_some(asio::buffer(*b),
        [sock, b](const asio::error_code& ec, std::size_t len) {
            if (ec) return;
            asio::async_write(*sock, asio::buffer(b->data(), len),
                [sock, b](const asio::error_code& ec2, std::size_t) {
                    if (ec2) return;
                    start_echo(sock);
                });
        });
}

void start_collect_until_eof(
    TcpSocket sock,
    std::shared_ptr<std::vector<std::uint8_t>> received,
    std::shared_ptr<bool> eof_seen) {
    auto buf = std::make_shared<std::vector<std::uint8_t>>(16384);
    sock->async_read_some(asio::buffer(*buf),
        [sock, received, eof_seen, buf](const asio::error_code& ec,
                                        std::size_t len) {
            if (len > 0) {
                received->insert(received->end(), buf->begin(),
                                 buf->begin() + static_cast<std::ptrdiff_t>(len));
            }
            if (ec == asio::error::eof) {
                *eof_seen = true;
                return;
            }
            if (ec) return;
            start_collect_until_eof(sock, received, eof_seen);
        });
}

// ---- tests using io_context directly (no thread) ----

void test_open_allowed() {
    asio::io_context io;

    // echo
    auto ea = std::make_shared<asio::ip::tcp::acceptor>(
        io, asio::ip::tcp::endpoint(asio::ip::make_address("::1"), 0));
    int ep = ea->local_endpoint().port();
    auto es = std::make_shared<asio::ip::tcp::socket>(io);
    ea->async_accept(*es, [ea, es](const asio::error_code& ec) {
        if (!ec) start_echo(es);
    });

    // tunnel
    auto ta = std::make_shared<asio::ip::tcp::acceptor>(io);
    ta->open(asio::ip::tcp::v6());
    ta->set_option(asio::ip::tcp::acceptor::reuse_address(true));
    ta->bind(asio::ip::tcp::endpoint(asio::ip::make_address("::1"), 0));
    ta->listen();
    int tp = ta->local_endpoint().port();

    auto cs = std::make_shared<asio::ip::tcp::socket>(io);
    asio::error_code ec;
    cs->connect(asio::ip::tcp::endpoint(asio::ip::make_address("::1"), tp), ec);
    RMT_CHECK(!ec);

    auto as = std::make_shared<asio::ip::tcp::socket>(io);
    ta->accept(*as, ec);
    RMT_CHECK(!ec);

    auto tunnel = std::make_shared<TunnelConnection>(io, std::move(*as));
    tunnel->begin_receive();

    auto session = std::make_shared<AgentSession>(io, tunnel);

    auto s = session;
    tunnel->set_on_frame([s](const Frame& f) {
        if (s && f.header.session_id == s->session_id()) s->on_session_frame(f);
    });

    rmt::protocol::OpenSessionMessage open;
    open.mapping_id = "test1";
    open.target_host = "::1";
    open.target_port = ep;
    open.connect_timeout_ms = 5000;
    session->on_open_session(open, 42);

    // Run to complete connect
    io.run_for(std::chrono::milliseconds(1000));

    RMT_CHECK_MSG(session->state() == SessionState::Connected,
                  "should be Connected");
    RMT_CHECK_MSG(session->session_id() == 42, "session_id = 42");

    // Cleanup: close sockets first so run_for returns
    session.reset();
    asio::error_code i;
    es->close(i);
    cs->close(i);
    tunnel->close();
    io.run_for(std::chrono::milliseconds(50));
}

// Disabled per STATUS.md (async chain hang; replaced by Phase 3 integration
// tests). Kept for reference; [[maybe_unused]] silences the unused-function
// warning while the test is not registered in main().
[[maybe_unused]] void test_bidirectional() {
    asio::io_context io;

    auto ea = std::make_shared<asio::ip::tcp::acceptor>(
        io, asio::ip::tcp::endpoint(asio::ip::make_address("::1"), 0));
    int ep = ea->local_endpoint().port();
    auto es = std::make_shared<asio::ip::tcp::socket>(io);
    ea->async_accept(*es, [ea, es](const asio::error_code& ec) {
        if (!ec) start_echo(es);
    });

    auto ta = std::make_shared<asio::ip::tcp::acceptor>(io);
    ta->open(asio::ip::tcp::v6());
    ta->set_option(asio::ip::tcp::acceptor::reuse_address(true));
    ta->bind(asio::ip::tcp::endpoint(asio::ip::make_address("::1"), 0));
    ta->listen();
    int tp = ta->local_endpoint().port();

    auto cs = std::make_shared<asio::ip::tcp::socket>(io);
    asio::error_code ec;
    cs->connect(asio::ip::tcp::endpoint(asio::ip::make_address("::1"), tp), ec);
    RMT_CHECK(!ec);

    auto as = std::make_shared<asio::ip::tcp::socket>(io);
    ta->accept(*as, ec);
    RMT_CHECK(!ec);

    auto tunnel = std::make_shared<TunnelConnection>(io, std::move(*as));
    tunnel->begin_receive();

    auto session = std::make_shared<AgentSession>(io, tunnel);

    auto s = session;
    tunnel->set_on_frame([s](const Frame& f) {
        if (s && f.header.session_id == s->session_id()) s->on_session_frame(f);
    });

    rmt::protocol::OpenSessionMessage open;
    open.mapping_id = "b1";
    open.target_host = "::1";
    open.target_port = ep;
    open.connect_timeout_ms = 5000;
    session->on_open_session(open, 100);

    io.run_for(std::chrono::milliseconds(1000));
    RMT_CHECK(session->state() == SessionState::Connected);

    // Write test data to client socket and let it forward through
    const std::string td = "TEST_DATA_123";
    auto df = rmt::protocol::encode_session_data(
        100, reinterpret_cast<const std::uint8_t*>(td.data()), td.size());
    df.header.session_id = 100;
    auto enc = rmt::protocol::encode_frame(df);
    asio::write(*cs, asio::buffer(enc), ec);
    RMT_CHECK(!ec);

    io.run_for(std::chrono::milliseconds(1000));

    // Check stats after forwarding
    RMT_CHECK_MSG(session->bytes_to_target() >= td.size(),
                  "bytes_to_target should accumulate");
    RMT_CHECK_MSG(session->bytes_from_target() >= td.size(),
                  "bytes_from_target should accumulate");

    session.reset();
    asio::error_code i;
    es->close(i);
    cs->close(i);
    tunnel->close();
    io.run_for(std::chrono::milliseconds(50));
}

void test_close_session() {
    asio::io_context io;

    auto ea = std::make_shared<asio::ip::tcp::acceptor>(
        io, asio::ip::tcp::endpoint(asio::ip::make_address("::1"), 0));
    int ep = ea->local_endpoint().port();
    auto es = std::make_shared<asio::ip::tcp::socket>(io);
    ea->async_accept(*es, [ea, es](const asio::error_code& ec) {
        if (!ec) start_echo(es);
    });

    auto ta = std::make_shared<asio::ip::tcp::acceptor>(io);
    ta->open(asio::ip::tcp::v6());
    ta->set_option(asio::ip::tcp::acceptor::reuse_address(true));
    ta->bind(asio::ip::tcp::endpoint(asio::ip::make_address("::1"), 0));
    ta->listen();
    int tp = ta->local_endpoint().port();

    auto cs = std::make_shared<asio::ip::tcp::socket>(io);
    asio::error_code ec;
    cs->connect(asio::ip::tcp::endpoint(asio::ip::make_address("::1"), tp), ec);
    RMT_CHECK(!ec);

    auto as = std::make_shared<asio::ip::tcp::socket>(io);
    ta->accept(*as, ec);
    RMT_CHECK(!ec);

    auto tunnel = std::make_shared<TunnelConnection>(io, std::move(*as));
    tunnel->begin_receive();

    auto session = std::make_shared<AgentSession>(io, tunnel);

    auto s = session;
    tunnel->set_on_frame([s](const Frame& f) {
        if (s && f.header.session_id == s->session_id()) s->on_session_frame(f);
    });

    rmt::protocol::OpenSessionMessage open;
    open.mapping_id = "c1";
    open.target_host = "::1";
    open.target_port = ep;
    open.connect_timeout_ms = 5000;
    session->on_open_session(open, 200);

    io.run_for(std::chrono::milliseconds(1000));
    RMT_CHECK(session->state() == SessionState::Connected);

    // Send CLOSE_SESSION
    rmt::protocol::CloseSessionMessage cm;
    cm.reason = "NORMAL";
    cm.message = "";
    auto cf = rmt::protocol::encode_close_session(cm);
    cf.header.session_id = 200;
    auto enc = rmt::protocol::encode_frame(cf);
    asio::write(*cs, asio::buffer(enc), ec);
    RMT_CHECK(!ec);

    io.run_for(std::chrono::milliseconds(500));
    RMT_CHECK(session->state() == SessionState::Closed);

    session.reset();
    asio::error_code i;
    es->close(i);
    cs->close(i);
    tunnel->close();
    io.run_for(std::chrono::milliseconds(50));
}

void test_half_close() {
    asio::io_context io;

    auto ea = std::make_shared<asio::ip::tcp::acceptor>(
        io, asio::ip::tcp::endpoint(asio::ip::make_address("::1"), 0));
    int ep = ea->local_endpoint().port();
    auto es = std::make_shared<asio::ip::tcp::socket>(io);
    ea->async_accept(*es, [ea, es](const asio::error_code& ec) {
        if (!ec) start_echo(es);
    });

    auto ta = std::make_shared<asio::ip::tcp::acceptor>(io);
    ta->open(asio::ip::tcp::v6());
    ta->set_option(asio::ip::tcp::acceptor::reuse_address(true));
    ta->bind(asio::ip::tcp::endpoint(asio::ip::make_address("::1"), 0));
    ta->listen();
    int tp = ta->local_endpoint().port();

    auto cs = std::make_shared<asio::ip::tcp::socket>(io);
    asio::error_code ec;
    cs->connect(asio::ip::tcp::endpoint(asio::ip::make_address("::1"), tp), ec);
    RMT_CHECK(!ec);

    auto as = std::make_shared<asio::ip::tcp::socket>(io);
    ta->accept(*as, ec);
    RMT_CHECK(!ec);

    auto tunnel = std::make_shared<TunnelConnection>(io, std::move(*as));
    tunnel->begin_receive();

    auto session = std::make_shared<AgentSession>(io, tunnel);

    auto s = session;
    tunnel->set_on_frame([s](const Frame& f) {
        if (s && f.header.session_id == s->session_id()) s->on_session_frame(f);
    });

    rmt::protocol::OpenSessionMessage open;
    open.mapping_id = "h1";
    open.target_host = "::1";
    open.target_port = ep;
    open.connect_timeout_ms = 5000;
    session->on_open_session(open, 300);

    io.run_for(std::chrono::milliseconds(1000));
    RMT_CHECK(session->state() == SessionState::Connected);

    // Send HALF_CLOSE
    rmt::protocol::SessionHalfCloseMessage hc;
    hc.direction = "write";
    auto hcf = rmt::protocol::encode_session_half_close(hc);
    hcf.header.session_id = 300;
    auto enc = rmt::protocol::encode_frame(hcf);
    asio::write(*cs, asio::buffer(enc), ec);
    RMT_CHECK(!ec);

    io.run_for(std::chrono::milliseconds(500));
    RMT_CHECK(session->state() == SessionState::HalfClosedLocal
              || session->state() == SessionState::Closed);

    session.reset();
    asio::error_code i;
    es->close(i);
    cs->close(i);
    tunnel->close();
    io.run_for(std::chrono::milliseconds(50));
}

// Regression: the target may half-close its write direction before the local
// client has finished uploading. DATA frames preceding the client's
// HALF_CLOSE must be fully drained to the target, and the manager-facing
// closed callback must fire exactly once afterwards.
void test_target_eof_then_client_data_and_half_close_drains_before_close() {
    asio::io_context io;

    auto acceptor = std::make_shared<asio::ip::tcp::acceptor>(
        io, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
    auto target_peer = std::make_shared<asio::ip::tcp::socket>(io);
    acceptor->async_accept(*target_peer,
        [acceptor](const asio::error_code&) {});

    auto tunnel = std::make_shared<TunnelConnection>(io);
    auto session = std::make_shared<AgentSession>(io, tunnel);
    int closed_calls = 0;
    session->set_on_closed(
        [&](std::uint32_t sid) {
            if (sid == 400) ++closed_calls;
        });

    rmt::protocol::OpenSessionMessage open;
    open.mapping_id = "target-eof-first";
    open.target_host = "127.0.0.1";
    open.target_port = acceptor->local_endpoint().port();
    open.connect_timeout_ms = 5000;
    session->on_open_session(open, 400);
    io.run_for(std::chrono::milliseconds(500));
    RMT_CHECK(session->state() == SessionState::Connected);

    asio::error_code ignored;
    target_peer->shutdown(asio::ip::tcp::socket::shutdown_send, ignored);
    io.restart();
    io.run_for(std::chrono::milliseconds(200));
    RMT_CHECK_MSG(session->state() == SessionState::HalfClosedRemote,
                  "target EOF should leave client-to-target direction open");

    constexpr std::size_t kChunkSize = 16384;
    constexpr std::size_t kChunkCount = 128;
    std::vector<std::uint8_t> expected(kChunkSize * kChunkCount);
    for (std::size_t i = 0; i < expected.size(); ++i) {
        expected[i] = static_cast<std::uint8_t>((i * 29 + 17) & 0xFF);
    }
    for (std::size_t offset = 0; offset < expected.size();
         offset += kChunkSize) {
        auto frame = rmt::protocol::encode_session_data(
            400, expected.data() + offset, kChunkSize);
        session->on_session_frame(frame);
    }

    rmt::protocol::SessionHalfCloseMessage half_close;
    half_close.direction = "write";
    auto half_close_frame =
        rmt::protocol::encode_session_half_close(half_close);
    half_close_frame.header.session_id = 400;
    session->on_session_frame(half_close_frame);

    auto received = std::make_shared<std::vector<std::uint8_t>>();
    auto eof_seen = std::make_shared<bool>(false);
    start_collect_until_eof(target_peer, received, eof_seen);
    io.restart();
    io.run_for(std::chrono::seconds(5));

    RMT_CHECK_MSG(*received == expected,
                  "queued client DATA must reach target before final close");
    RMT_CHECK_MSG(*eof_seen, "target should receive EOF after queued DATA");
    RMT_CHECK_MSG(closed_calls == 1,
                  "AgentSession closed callback should fire exactly once");
    RMT_CHECK_MSG(session->state() == SessionState::Closed,
                  "AgentSession should be Closed after both half-closes");

    target_peer->close(ignored);
    tunnel->close();
}

}  // namespace

int main() {
    test_open_allowed();
    // test_bidirectional();  /* disabled */
    test_close_session();
    test_half_close();
    test_target_eof_then_client_data_and_half_close_drains_before_close();

    auto& ctx = rmt::test::ctx();
    std::printf("\nagent_session_test: %d passed, %d failed\n",
                ctx.passed, ctx.failed);
    return ctx.ok() ? 0 : 1;
}
