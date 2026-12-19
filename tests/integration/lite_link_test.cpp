#include "link.h"

#include <array>
#include <chrono>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "rmt/test.h"

namespace {

using namespace std::chrono_literals;
using Tcp = asio::ip::tcp;
using Clock = std::chrono::steady_clock;
using rmt::control::ControlFrame;
using rmt::control::ControlMessageType;
using rmt::lite::Link;
using rmt::lite::LinkMode;
using rmt::security::WindowsTlsIdentity;
using Identity = std::shared_ptr<WindowsTlsIdentity>;

Identity make_identity() {
    auto result = WindowsTlsIdentity::create();
    auto value = rmt::security::windows_tls_identity_value(result);
    RMT_CHECK(value != nullptr);
    return value ? std::make_shared<WindowsTlsIdentity>(std::move(*value)) : Identity{};
}

template <typename Predicate>
bool wait_for(asio::io_context& io, Predicate done, Clock::duration limit = 5s) {
    const auto end = Clock::now() + limit;
    io.restart();
    while (!done() && Clock::now() < end && io.run_one_until(end) != 0) {}
    const bool completed = done();
    RMT_CHECK_MSG(completed, "bounded Lite link wait did not complete");
    return completed;
}

struct Observed {
    int compares = 0;
    int ready = 0;
    int failures = 0;
    std::string digits;
    std::wstring reason;
    rmt::security::TlsSpkiPin pin{};
    std::vector<ControlFrame> frames;
};

rmt::lite::Callbacks handlers(const std::shared_ptr<Observed>& observed) {
    return {
        [observed](std::string digits) {
            observed->digits = std::move(digits);
            ++observed->compares;
        },
        [observed](auto pin) {
            observed->pin = pin;
            ++observed->ready;
        },
        [observed](ControlFrame frame) {
            observed->frames.push_back(std::move(frame));
        },
        [observed](std::wstring reason) {
            observed->reason = std::move(reason);
            ++observed->failures;
        },
    };
}

struct Pair {
    asio::io_context io;
    Tcp::socket socket_m{io};
    Tcp::socket socket_e{io};
    std::shared_ptr<Observed> m = std::make_shared<Observed>();
    std::shared_ptr<Observed> e = std::make_shared<Observed>();
    std::shared_ptr<Link> left;
    std::shared_ptr<Link> right;

    ~Pair() {
        if (left) left->stop();
        if (right) right->stop();
        left.reset();
        right.reset();
        io.restart();
        io.run_for(1s);
        RMT_CHECK(io.stopped());
    }

    bool connect() {
        Tcp::acceptor acceptor(io, {asio::ip::address_v4::loopback(), 0});
        auto complete = std::make_shared<int>(0);
        auto on_io = [complete](std::error_code error) {
            RMT_CHECK(!error);
            if (!error) ++*complete;
        };
        acceptor.async_accept(socket_m, on_io);
        socket_e.async_connect(acceptor.local_endpoint(), on_io);
        return wait_for(io, [complete] { return *complete == 2; });
    }

    bool start(const Identity& first, const Identity& second,
               LinkMode m_mode, LinkMode e_mode) {
        if (!connect()) return false;
        left = rmt::lite::make_link(std::move(socket_m), true, first, handlers(m), m_mode);
        right = rmt::lite::make_link(std::move(socket_e), false, second, handlers(e), e_mode);
        left->start();
        right->start();
        return true;
    }

    bool compare(const Identity& first, const Identity& second,
                 LinkMode mode = LinkMode::Loopback) {
        if (!start(first, second, mode, mode)) return false;
        if (!wait_for(io, [&] {
                return (m->compares && e->compares) || m->failures || e->failures;
            })) return false;
        RMT_CHECK(m->compares == 1 && e->compares == 1);
        RMT_CHECK(m->failures == 0 && e->failures == 0);
        RMT_CHECK(m->digits.size() == 6U && m->digits == e->digits);
        RMT_CHECK(m->ready == 0 && e->ready == 0);
        return m->digits.size() == 6U && m->digits == e->digits;
    }

    bool approve(const Identity& first, const Identity& second,
                 LinkMode mode = LinkMode::Loopback) {
        if (!compare(first, second, mode)) return false;
        left->confirm();
        io.run_for(70ms);
        RMT_CHECK(m->ready == 0 && e->ready == 0);
        RMT_CHECK(m->frames.empty() && e->frames.empty());
        right->confirm();
        if (!wait_for(io, [&] { return m->ready && e->ready; })) return false;
        RMT_CHECK(m->ready == 1 && e->ready == 1);
        RMT_CHECK(m->pin == second->spki_pin());
        RMT_CHECK(e->pin == first->spki_pin());
        return true;
    }
};

void test_cross_mode_rejection(const Identity& m, const Identity& e) {
    constexpr LinkMode modes[] = {LinkMode::Loopback, LinkMode::Presence, LinkMode::Ssh};
    for (auto company_mode : modes) for (auto field_mode : modes) {
        if (field_mode == company_mode) continue;
        Pair pair;
        if (!pair.start(m, e, company_mode, field_mode)) return;
        if (!wait_for(pair.io, [&] { return pair.m->failures && pair.e->failures; })) return;
        for (const auto& side : {pair.m, pair.e}) {
            RMT_CHECK(side->failures == 1 && side->reason.find(L"L08") == 0);
            RMT_CHECK(side->compares == 0 && side->ready == 0 && side->frames.empty());
        }
    }
}

void test_ssh_control(const Identity& m, const Identity& e) {
    for (bool company : {false, true}) {
        Pair pair;
        if (!pair.approve(m, e, LinkMode::Ssh)) return;
        const auto& sender = company ? pair.m : pair.e;
        (company ? pair.left : pair.right)->send({
            company ? ControlMessageType::Approval : ControlMessageType::MappingMutation, "{}"});
        if (!wait_for(pair.io, [&] { return sender->failures == 1; })) return;
        RMT_CHECK(sender->reason.find(L"L07") == 0);
        RMT_CHECK(pair.m->frames.empty() && pair.e->frames.empty());
    }
}

void test_presence_names(const Identity& m, const Identity& e) {
    const std::string hostname = R"({"name":"LINE-01-PC"})";
    {
        Pair pair;
        if (!pair.compare(m, e, LinkMode::Presence)) return;
        pair.left->confirm();
        pair.right->send({ControlMessageType::Status, hostname});
        if (!wait_for(pair.io, [&] { return pair.e->failures != 0; })) return;
        RMT_CHECK(pair.e->reason.find(L"L07") == 0);
        RMT_CHECK(pair.m->ready == 0 && pair.e->ready == 0);
        RMT_CHECK(pair.m->frames.empty() && pair.e->frames.empty());
    }
    Pair pair;
    if (!pair.approve(m, e, LinkMode::Presence)) return;
    const std::string renamed = u8R"({"name":"现场设备 01"})";
    pair.right->send({ControlMessageType::Status, hostname});
    pair.right->send({ControlMessageType::Status, renamed});
    if (!wait_for(pair.io, [&] { return pair.m->frames.size() == 2U; })) return;
    RMT_CHECK(pair.m->frames[0].type == ControlMessageType::Status);
    RMT_CHECK(pair.m->frames[0].json_payload == hostname);
    RMT_CHECK(pair.m->frames[1].type == ControlMessageType::Status);
    RMT_CHECK(pair.m->frames[1].json_payload == renamed);
    RMT_CHECK(pair.e->frames.empty());
    RMT_CHECK(pair.m->failures == 0 && pair.e->failures == 0);
}

void test_presence_disconnect(const Identity& m, const Identity& e) {
    for (bool company : {false, true}) {
        Pair pair;
        if (!pair.compare(m, e, LinkMode::Presence)) return;
        const auto& survivor = company ? pair.e : pair.m;
        (company ? pair.left : pair.right)->stop();
        if (!wait_for(pair.io, [&] { return survivor->failures != 0; })) return;
        RMT_CHECK(survivor->failures == 1 && survivor->reason.find(L"L19") == 0);
        RMT_CHECK(survivor->ready == 0 && survivor->frames.empty());
    }
    Pair pair;
    if (!pair.approve(m, e, LinkMode::Presence)) return;
    for (unsigned i = 0; i < 17; ++i)
        pair.right->send({ControlMessageType::Status, R"({"name":"E"})"});
    if (!wait_for(pair.io, [&] { return pair.m->failures != 0; })) return;
    RMT_CHECK(pair.m->reason.find(L"L24") == 0 && pair.m->frames.size() == 16U);
}

void test_presence_forbidden(const Identity& m, const Identity& e) {
    const auto reject = [&](bool company, ControlFrame frame) {
        Pair pair;
        if (!pair.approve(m, e, LinkMode::Presence)) return;
        const auto& sender = company ? pair.m : pair.e;
        (company ? pair.left : pair.right)->send(std::move(frame));
        if (!wait_for(pair.io, [&] { return sender->failures != 0; })) return;
        RMT_CHECK(sender->failures == 1 && sender->reason.find(L"L07") == 0);
        RMT_CHECK(pair.m->frames.empty() && pair.e->frames.empty());
    };
    reject(true, {ControlMessageType::Status, R"({"name":"M-01"})"});
    reject(false, {ControlMessageType::Status, R"({"id":1,"local":2222})"});
    reject(false, {ControlMessageType::Status, R"({"name":"E-01","id":1})"});
    reject(false, {ControlMessageType::Status, R"({"name":"E","name":"F"})"});
    reject(false, {ControlMessageType::Status, R"({"name":1})"});
    reject(false, {ControlMessageType::Status, R"({"name":""})"});
    reject(false, {ControlMessageType::Status,
                   "{\"name\":\"" + std::string(129, 'a') + "\"}"});
    for (bool company : {false, true}) {
        for (auto type : {ControlMessageType::MappingMutation, ControlMessageType::Approval,
                          ControlMessageType::Revocation, ControlMessageType::Error}) {
            // A valid name body must never authorize another message type.
            reject(company, {type, R"({"name":"E-01"})"});
        }
    }
}

void test_frames_and_disconnect(const Identity& m, const Identity& e) {
    Pair pair;
    if (!pair.approve(m, e)) return;
    for (int i = 0; i < 8; ++i) {
        pair.left->send({ControlMessageType::Status,
                         "{\"index\":" + std::to_string(i) + "}"});
    }
    pair.right->send({ControlMessageType::Approval, R"({"ok":true})"});
    if (!wait_for(pair.io, [&] {
            return pair.e->frames.size() == 8U && pair.m->frames.size() == 1U;
        })) return;
    RMT_CHECK(pair.m->frames.front().type == ControlMessageType::Approval);
    RMT_CHECK(pair.m->frames.front().json_payload == R"({"ok":true})");
    for (std::size_t i = 0; i < pair.e->frames.size(); ++i) {
        RMT_CHECK(pair.e->frames[i].json_payload ==
                  "{\"index\":" + std::to_string(i) + "}");
    }
    pair.right->stop();
    pair.right->stop();
    wait_for(pair.io, [&] { return pair.m->failures != 0; });
    pair.io.run_for(80ms);
    RMT_CHECK(pair.m->failures == 1 && pair.e->failures == 0);
    RMT_CHECK(!pair.m->reason.empty());
}

void test_rejection(const Identity& m, const Identity& e) {
    Pair pair;
    if (!pair.compare(m, e)) return;
    pair.left->confirm();
    pair.right->stop();  // Local user rejected the comparison.
    wait_for(pair.io, [&] { return pair.m->failures != 0; });
    RMT_CHECK(pair.m->ready == 0 && pair.e->ready == 0);
    RMT_CHECK(pair.m->failures == 1 && pair.e->failures == 0);
    RMT_CHECK(pair.m->frames.empty() && pair.e->frames.empty());
}

void test_illegal_send(const Identity& m, const Identity& e,
                       bool approve, ControlFrame invalid) {
    Pair pair;
    if (approve ? !pair.approve(m, e) : !pair.compare(m, e)) return;
    pair.left->send(std::move(invalid));
    RMT_CHECK(pair.m->failures == 0);
    wait_for(pair.io, [&] { return pair.m->failures != 0; });
    RMT_CHECK(pair.m->failures == 1 && pair.e->frames.empty());
}

void test_early_stop(const Identity& m) {
    Pair pair;
    if (!pair.connect()) return;
    pair.left = rmt::lite::make_link(std::move(pair.socket_m), true, m, handlers(pair.m));
    std::weak_ptr<Link> reference = pair.left;
    pair.left->start();
    pair.left.reset();
    RMT_CHECK(reference.expired());
    pair.io.run_for(250ms);
    RMT_CHECK(pair.io.stopped());
    RMT_CHECK(pair.m->failures == 0 && pair.m->compares == 0);
}

void test_preflight(const Identity& m) {
    {
        Pair pair;
        pair.left = rmt::lite::make_link(std::move(pair.socket_m), true, m, handlers(pair.m));
        pair.left->start();
        wait_for(pair.io, [&] { return pair.m->failures == 1; });
        RMT_CHECK(pair.m->reason.find(L"L01") == 0);
    }
    {
        std::array<unsigned char, 37> malformed{'R', 'L', 'T', '1', 'E'};
        Pair pair;
        if (!pair.connect()) return;
        pair.left = rmt::lite::make_link(std::move(pair.socket_m), true, m, handlers(pair.m));
        pair.left->start();
        asio::async_write(pair.socket_e, asio::buffer(malformed),
            [](std::error_code error, std::size_t count) {
                RMT_CHECK(!error && count == 37U);
            });
        wait_for(pair.io, [&] { return pair.m->failures == 1; });
        RMT_CHECK(pair.m->reason.find(L"L08") == 0 && pair.m->compares == 0);
    }
    {
        Pair pair;
        if (!pair.connect()) return;
        pair.left = rmt::lite::make_link(std::move(pair.socket_m), true, m, handlers(pair.m));
        pair.left->start();
        wait_for(pair.io, [&] { return pair.m->failures == 1; }, 15s);
        RMT_CHECK(pair.m->reason.find(L"L02") == 0 && pair.m->compares == 0);
    }
}

}  // namespace

int main() {
    auto m = make_identity();
    auto e = make_identity();
    if (!m || !e) return 1;
    test_cross_mode_rejection(m, e);
    test_ssh_control(m, e);
    test_presence_names(m, e);
    test_presence_disconnect(m, e);
    test_presence_forbidden(m, e);
    test_frames_and_disconnect(m, e);
    test_rejection(m, e);
    test_illegal_send(m, e, false, {ControlMessageType::Status, "{}"});
    test_illegal_send(m, e, true, {ControlMessageType::Heartbeat, "{}"});
    test_illegal_send(m, e, true,
                      {ControlMessageType::Status, "{\"x\":\"" + std::string(8185, 'a') + "\"}"});
    test_early_stop(m);
    test_preflight(m);
    const auto& context = rmt::test::ctx();
    std::printf("lite_link_test: %d passed, %d failed\n", context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
