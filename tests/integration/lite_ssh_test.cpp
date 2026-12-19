#include "model.h"

#include <asio.hpp>

#include <array>
#include <chrono>
#include <cstdio>
#include <exception>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace {
using namespace rmt::lite;
using namespace std::chrono_literals;
using Tcp = asio::ip::tcp;
using Clock = std::chrono::steady_clock;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); return 1; \
} } while (false)

constexpr auto kHost = L"127.0.0.1";
constexpr auto kClient = "SSH-2.0-TestClient\r\n";
constexpr auto kServer = "SSH-2.0-LocalTest\r\n";

int test_parser() {
    const auto targets = parse_ssh_targets(
        L"127.0.0.1:1,10.1.2.3:22，172.16.0.1:22,172.31.255.254:22,"
        L"192.168.0.1:22,192.168.0.1:443,10.255.255.254:22,127.0.0.1:65535");
    CHECK(targets.size() == 8);
    CHECK(targets.front().address == kHost && targets.front().port == 1);
    CHECK(targets.back().address == kHost && targets.back().port == 65535);
    CHECK(targets[1].address != targets[2].address && targets[1].port == targets[2].port);
    CHECK(targets[4].address == targets[5].address && targets[4].port != targets[5].port);
    for (const auto& target : targets) CHECK(target.local == 0);
    for (const auto* text : {
             L"", L"127.0.0.1", L":22", L"localhost:22", L"::1:22", L"127.0.0.2:22",
             L"0.0.0.0:22", L"255.255.255.255:22", L"224.0.0.1:22", L"169.254.1.1:22",
             L"172.15.255.254:22", L"172.32.0.1:22", L"192.169.0.1:22", L"203.0.113.1:22",
             L"10.0.0.256:22", L"10.0.01.1:22", L"127.1:22", L"0x7f000001:22",
             L"127.0.0.1:", L"127.0.0.1:0", L"127.0.0.1:-1", L"127.0.0.1:65536",
             L"127.0.0.1:22a", L"127.0.0.1:22,", L"10.0.0.1:22,,10.0.0.2:22",
             L"10.0.0.1:22，10.0.0.1:22", L"127.0.0.1:22,192.0.2.1:22",
             L"10.0.0.1:1,10.0.0.1:2,10.0.0.1:3,10.0.0.1:4,10.0.0.1:5,"
             L"10.0.0.1:6,10.0.0.1:7,10.0.0.1:8,10.0.0.1:9"}) {
        CHECK(parse_ssh_targets(text).empty());
    }
    std::puts("PASS SSH target parsing, exact pairs, limits and invalid batch rejection");
    return 0;
}

Tcp::endpoint local(int port = 0) {
    return {asio::ip::address_v4::loopback(), static_cast<unsigned short>(port)};
}

struct Fixture {
    asio::io_context io;
    Model m{true}, e{false};
    const Clock::time_point deadline = Clock::now() + 28s;

    template<class Predicate>
    bool wait(Predicate ready) {
        const auto end = Clock::now() + 6s;
        while (Clock::now() < end && Clock::now() < deadline) {
            m.pump();
            e.pump();
            if (io.stopped()) io.restart();
            io.poll();
            if (ready()) return true;
            std::this_thread::sleep_for(2ms);
        }
        return false;
    }

    bool both(Phase phase) const {
        const auto left = m.view(), right = e.view();
        return left.sites.size() == 1 && right.sites.size() == 1 &&
               left.sites.front().phase == phase && right.sites.front().phase == phase;
    }

    bool row(std::size_t index, Stage expected) {
        return wait([&] {
            for (const Model* app : {&m, &e}) {
                const auto view = app->view();
                if (view.sites.size() != 1 || view.sites.front().rows.size() <= index ||
                    view.sites.front().rows[index].stage != expected) return false;
            }
            return true;
        });
    }

    bool pair() {
        if (!wait([&] { return both(Phase::Compare); })) return false;
        const auto a = m.view().sites.front(), b = e.view().sites.front();
        if (a.digits.size() != 6 || a.digits != b.digits) return false;
        return m.confirm(a.id).empty() && e.confirm(b.id).empty() &&
               wait([&] { return both(Phase::Online); });
    }
};

// A single synthetic identification line is the only data these test sockets
// send. Never implement authentication or connect to an actual SSH server.
struct Probe : std::enable_shared_from_this<Probe> {
    Tcp::socket socket;
    const std::string line;
    std::array<char, 128> buffer{};
    std::string received;
    std::error_code result;
    bool connected = false;
    bool closed = false;
    bool sent = false;

    Probe(asio::io_context& io, const char* text) : socket(io), line(text) {}

    void read() {
        socket.async_read_some(asio::buffer(buffer),
            [self = shared_from_this()](std::error_code ec, std::size_t count) {
                self->received.append(self->buffer.data(), count);
                if (ec) {
                    self->result = ec;
                    self->closed = true;
                } else if (self->received.size() < self->buffer.size()) {
                    self->read();
                }
            });
    }

    auto ready() {
        return [self = shared_from_this()](std::error_code ec) {
            if (ec) {
                self->result = ec;
                self->closed = true;
                return;
            }
            self->connected = true;
            self->read();
            asio::async_write(self->socket, asio::buffer(self->line),
                [self](std::error_code error, std::size_t count) {
                    self->sent = !error && count == self->line.size();
                });
        };
    }
};

bool no_contact(Tcp::acceptor& listener) {
    listener.non_blocking(true);
    std::error_code ec;
    Tcp::socket socket(listener.get_executor());
    listener.accept(socket, ec);
    return ec == asio::error::would_block || ec == asio::error::try_again;
}

int test_model() {
    Fixture f;
    auto& m = f.m;
    auto& e = f.e;
    Tcp::acceptor control(f.io, local()), service(f.io, local()), unknown(f.io, local());
    Tcp::acceptor malformed(f.io, local());
    const int port = control.local_endpoint().port();
    const Target good{service.local_endpoint().port(), 0, kHost};
    const Target bad_client{malformed.local_endpoint().port(), 0, kHost};
    const Target undeclared{unknown.local_endpoint().port(), 0, kHost};
    const std::vector<Target> registered{good, bad_client};

    CHECK(!m.start_ssh(kHost, port, registered).empty());
    CHECK(!e.start_ssh(kHost, port, {}).empty());
    CHECK(!e.start_ssh(kHost, port, {good, good}).empty());
    CHECK(!e.start_ssh(kHost, port, {{good.port, 1, kHost}}).empty());
    CHECK(!e.start_ssh(kHost, port, {{0, 0, kHost}}).empty());
    CHECK(!e.start_ssh(kHost, port, {{65536, 0, kHost}}).empty());
    CHECK(!e.start_ssh(kHost, port, {{good.port, 0, L"203.0.113.1"}}).empty());
    std::vector<Target> excess;
    for (int n = 1; n <= 9; ++n) excess.push_back({n, 0, kHost});
    CHECK(!e.start_ssh(kHost, port, excess).empty());
    CHECK(!m.view().running && !e.view().running);
    control.close();
    CHECK(m.start_ssh(kHost, port, {}).empty());
    CHECK(e.start_ssh(kHost, port, registered).empty());
    CHECK(f.pair());
    const auto m_id = m.view().sites.front().id;
    const auto e_id = e.view().sites.front().id;
    e.set_reuse(true);
    CHECK(!e.set_approve_new(e_id, true).empty());
    for (const Model* app : {&m, &e}) {
        const auto snapshot = app->view();
        CHECK(snapshot.ssh && !snapshot.presence && !snapshot.reuse && !snapshot.approve_new);
        CHECK(snapshot.remembered.empty());
    }
    CHECK(!m.submit(m_id, {good, good}, L"duplicate").empty());
    CHECK(!m.submit(m_id, {{good.port, 0, L""}}, L"missing IP").empty());
    CHECK(!m.submit(m_id, {{good.port, -1, kHost}}, L"invalid local port").empty());
    CHECK(m.view().sites.front().rows.empty());

    // This private address is only an unregistered request value. No test
    // socket is created for it and it cannot receive approval.
    const Target wrong_ip{good.port, 0, L"192.168.12.34"};
    CHECK(m.submit(m_id, {wrong_ip, undeclared, good, bad_client}, L"test").empty());
    CHECK(f.row(0, Stage::Rejected) && f.row(1, Stage::Rejected));
    CHECK(f.row(2, Stage::Pending) && f.row(3, Stage::Pending));
    const auto rows = e.view().sites.front().rows;
    CHECK(rows[0].target.address == wrong_ip.address && rows[2].target.address == kHost);
    CHECK(no_contact(service) && no_contact(unknown) && no_contact(malformed));
    CHECK(!e.decide(e_id, rows[2].id, true, true).empty());
    CHECK(f.row(2, Stage::Pending) && e.view().remembered.empty());
    CHECK(e.decide(e_id, rows[2].id, false, false).empty());
    CHECK(f.row(2, Stage::Rejected) && f.row(3, Stage::Pending));
    CHECK(no_contact(service) && no_contact(unknown));
    std::puts("PASS exact registration, no implicit approvals and explicit rejection");

    CHECK(e.decide(e_id, rows[3].id, true, false).empty());
    CHECK(f.row(3, Stage::Active));
    const int invalid_port = m.view().sites.front().rows[3].target.local;
    CHECK(invalid_port > 0 && invalid_port <= 65535 && invalid_port != bad_client.port);
    const auto bad = std::make_shared<Probe>(f.io, "NOT-SSH\r\n");
    const auto observer = std::make_shared<Probe>(f.io, kServer);
    malformed.async_accept(observer->socket, observer->ready());
    bad->socket.async_connect(local(invalid_port), bad->ready());
    CHECK(f.wait([&] { return bad->closed; }));
    CHECK(bad->connected && bad->sent && f.row(3, Stage::Active));
    malformed.cancel();
    CHECK(f.wait([&] { return observer->closed; }));
    CHECK(observer->received.empty());
    e.revoke(e_id, rows[3].id);
    CHECK(f.row(3, Stage::Stopped));
    std::puts("PASS non-SSH client closed without delivering client bytes");

    CHECK(m.submit(m_id, {good}, L"local identification").empty());
    CHECK(f.row(4, Stage::Pending));
    const auto approved = e.view().sites.front().rows[4].id;
    CHECK(e.decide(e_id, approved, true, false).empty());
    CHECK(f.row(4, Stage::Active));
    const int assigned = m.view().sites.front().rows[4].target.local;
    CHECK(assigned > 0 && assigned <= 65535 && assigned != good.port);
    const auto client = std::make_shared<Probe>(f.io, kClient);
    const auto server = std::make_shared<Probe>(f.io, kServer);
    service.async_accept(server->socket, server->ready());
    client->socket.async_connect(local(assigned), client->ready());
    CHECK(f.wait([&] {
        return client->sent && server->sent &&
               client->received == kServer && server->received == kClient;
    }));
    CHECK(client->socket.remote_endpoint() == local(assigned));
    CHECK(server->socket.remote_endpoint().address() == asio::ip::address_v4::loopback());
    CHECK(!client->closed && !server->closed);
    e.revoke(e_id, approved);
    CHECK(f.row(4, Stage::Stopped));
    CHECK(f.wait([&] { return client->closed && server->closed; }));
    const auto blocked = std::make_shared<Probe>(f.io, kClient);
    blocked->socket.async_connect(local(assigned), blocked->ready());
    CHECK(f.wait([&] { return blocked->closed; }));
    CHECK(!blocked->connected && blocked->result == asio::error::connection_refused);
    CHECK(no_contact(unknown));
    std::puts("PASS loopback identification exchange, active revoke and closed listener");

    Tcp::acceptor occupied(f.io, local());
    const Target collision{good.port, occupied.local_endpoint().port(), kHost};
    CHECK(m.submit(m_id, {collision}, L"port conflict").empty());
    CHECK(f.row(5, Stage::Pending));
    CHECK(e.decide(e_id, e.view().sites.front().rows[5].id, true, false).empty());
    CHECK(f.row(5, Stage::Failed));
    CHECK(no_contact(service) && no_contact(occupied));
    CHECK(f.both(Phase::Online));
    std::puts("PASS occupied local endpoint fails on both peers without target contact");

    CHECK(m.submit(m_id, {good}, L"invalid server identification").empty());
    CHECK(f.row(6, Stage::Pending));
    const auto server_check = e.view().sites.front().rows[6].id;
    CHECK(e.decide(e_id, server_check, true, false).empty());
    CHECK(f.row(6, Stage::Active));
    const int test_port = m.view().sites.front().rows[6].target.local;
    CHECK(test_port > 0 && test_port <= 65535 && test_port != good.port);
    const auto valid_client = std::make_shared<Probe>(f.io, kClient);
    const auto invalid_server = std::make_shared<Probe>(f.io, "NOT-SSH\r\n");
    service.async_accept(invalid_server->socket, invalid_server->ready());
    valid_client->socket.async_connect(local(test_port), valid_client->ready());
    CHECK(f.wait([&] { return valid_client->closed && invalid_server->closed; }));
    CHECK(valid_client->connected && valid_client->sent);
    CHECK(invalid_server->connected && invalid_server->sent);
    CHECK(invalid_server->received.empty() && valid_client->received.empty());
    CHECK(f.row(6, Stage::Active));
    e.revoke(e_id, server_check);
    CHECK(f.row(6, Stage::Stopped));
    std::puts("PASS invalid server identification receives no client bytes");

    e.disconnect(e_id);
    CHECK(f.wait([&] { return !e.view().running && m.view().sites.empty(); }));
    CHECK(e.start_ssh(kHost, port, registered).empty());
    CHECK(f.pair());
    const auto fresh = m.view().sites.front();
    CHECK(fresh.rows.empty() && e.view().remembered.empty() && !e.view().approve_new);
    CHECK(m.submit(fresh.id, {good}, L"fresh consent").empty());
    CHECK(f.row(0, Stage::Pending));
    CHECK(no_contact(service));
    CHECK(m.submit(fresh.id, {bad_client}, L"second SSH service").empty());
    CHECK(f.row(1, Stage::Pending));
    const auto current = e.view().sites.front();
    CHECK(e.decide(current.id, current.rows[1].id, true, false).empty());
    CHECK(f.row(1, Stage::Active));
    CHECK(f.row(0, Stage::Pending));
    CHECK(e.decide(current.id, current.rows[0].id, true, false).empty());
    CHECK(f.row(0, Stage::Active));
    const auto active = m.view().sites.front().rows;
    CHECK(active[0].target.local != active[1].target.local);
    auto c0 = std::make_shared<Probe>(f.io, "SSH-2.0-ClientZero\r\n");
    auto c1 = std::make_shared<Probe>(f.io, "SSH-2.0-ClientOne\r\n");
    auto s0 = std::make_shared<Probe>(f.io, "SSH-2.0-ServerZero\r\n");
    auto s1 = std::make_shared<Probe>(f.io, "SSH-2.0-ServerOne\r\n");
    service.async_accept(s0->socket, s0->ready());
    malformed.async_accept(s1->socket, s1->ready());
    c0->socket.async_connect(local(active[0].target.local), c0->ready());
    c1->socket.async_connect(local(active[1].target.local), c1->ready());
    CHECK(f.wait([&] {
        return c0->received == s0->line && c1->received == s1->line &&
               s0->received == c0->line && s1->received == c1->line;
    }));
    m.revoke(fresh.id, active[0].id);
    CHECK(f.row(0, Stage::Stopped) && f.row(1, Stage::Active));
    CHECK(f.wait([&] { return c0->closed && s0->closed; }));
    CHECK(!c1->closed && !s1->closed);
    m.stop();
    CHECK(f.wait([&] { return !e.view().running && c1->closed && s1->closed; }));
    std::puts("PASS fresh consent, concurrent grants, separate revocation and site shutdown");
    return 0;
}
}  // namespace

int main() {
    try {
        if (test_parser() != 0) return 1;
        return test_model();
    } catch (const std::exception&) {
        std::fputs("FAIL unexpected error in local SSH test\n", stderr);
        return 1;
    }
}
