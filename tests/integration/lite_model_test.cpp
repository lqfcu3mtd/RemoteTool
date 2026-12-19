#include "model.h"

#include <asio.hpp>

#include <chrono>
#include <cstdio>
#include <thread>

namespace {
using Tcp = asio::ip::tcp;
using namespace rmt::lite;
using namespace std::chrono_literals;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #expr); return 1; \
} } while (false)

template<class Predicate>
bool wait_for(Model& m, Model& e, Model& other, Predicate done) {
    auto limit = std::chrono::steady_clock::now() + 5s;
    while (std::chrono::steady_clock::now() < limit) {
        m.pump();
        e.pump();
        other.pump();
        if (done()) return true;
        std::this_thread::sleep_for(2ms);
    }
    return false;
}

bool phase(const Model& m, std::size_t i, Phase expected) {
    const auto view = m.view();
    return view.sites.size() > i && view.sites[i].phase == expected;
}

bool last(const Model& m, std::size_t i, Stage stage) {
    const auto view = m.view();
    return view.sites.size() > i && !view.sites[i].rows.empty() &&
           view.sites[i].rows.back().stage == stage;
}

int test_presence() {
    asio::io_context io;
    Tcp::acceptor reservation(io, {asio::ip::address_v4::loopback(), 0});
    const auto port = reservation.local_endpoint().port();
    Model m(true), e(false), other(false);
    auto wait = [&](auto check) { return wait_for(m, e, other, check); };
    for (const auto* host : {L"", L"0.0.0.0", L"255.255.255.255", L"224.0.0.1", L"127.1",
                             L"127.0.0.256", L"0x7f000001", L"0177.0.0.1", L"::1",
                             L"-a.net", L"a-.net", L"a..net", L"a.net.", L"example.org:443",
                             L" http://example.org", L"abc/d", L"用户@地址", L"abc def"}) {
        CHECK(!e.start_presence(host, port).empty());
        CHECK(!e.view().running);
    }
    CHECK(!e.start_presence(std::wstring(64, L'a') + L".com", port).empty());
    CHECK(!e.start_presence(std::wstring(254, L'a'), port).empty());
    CHECK(!e.start_presence(L"localhost", 65536).empty());
    CHECK(!m.start_presence(L"127.0.0.1", 0).empty());
    CHECK(!m.start_presence(L"localhost", port).empty());
    CHECK(!m.start_presence(L"0.0.0.0", port).empty());
    CHECK(!m.start_presence(L"127.0.0.1", port).empty());
    reservation.close();
    CHECK(m.start_presence(L"127.0.0.1", port).empty());
    CHECK(!m.start(port).empty());
    CHECK(e.rename(0, L"核验现场").empty());
    CHECK(e.start_presence(L"localhost", port).empty());
    e.stop();  // A cancelled resolution must not attach to the next session.
    CHECK(e.start_presence(L"localhost", port).empty());
    CHECK(!e.start(port).empty());
    CHECK(m.view().presence && e.view().presence && !e.view().reuse);
    CHECK(wait([&] { return phase(m, 0, Phase::Compare) && phase(e, 0, Phase::Compare); }));
    CHECK(m.view().sites.size() == 1 && m.view().sites[0].digits == e.view().sites[0].digits);
    CHECK(m.view().sites[0].address == L"127.0.0.1" && e.view().sites[0].address == L"127.0.0.1");
    CHECK(m.confirm(1).empty());
    CHECK(phase(m, 0, Phase::Waiting) && m.view().sites[0].name != e.view().name);
    CHECK(e.confirm(1).empty());
    CHECK(wait([&] { return phase(m, 0, Phase::Online) && phase(e, 0, Phase::Online) &&
                            m.view().sites[0].name == e.view().name; }));
    CHECK(m.submit(1, {{22, 0}}, L"禁止映射").find(L"P08") == 0);
    CHECK(!e.decide(1, 1, true, true).empty());
    CHECK(!e.set_approve_new(1, true).empty());
    e.set_reuse(false);
    CHECK(!e.view().approve_new && e.view().remembered.empty());
    CHECK(m.view().sites[0].rows.empty() && e.view().sites[0].rows.empty());
    CHECK(m.rename(1, L"备注").empty() && e.rename(0, L"更名").empty());
    CHECK(wait([&] { return phase(m, 0, Phase::Online) && m.view().sites[0].name == L"更名"; }));
    CHECK(m.view().sites[0].alias == L"备注");
    CHECK(other.start_presence(L"127.0.0.1", port).empty());
    CHECK(wait([&] { return phase(m, 1, Phase::Compare) && phase(other, 0, Phase::Compare); }));
    CHECK(m.confirm(2).empty() && other.confirm(1).empty());
    CHECK(wait([&] { return phase(m, 1, Phase::Online) && phase(other, 0, Phase::Online); }));
    m.disconnect(1);
    CHECK(wait([&] { return !e.view().running && m.view().sites.size() == 1; }));
    CHECK(e.view().reuse && !e.view().presence && phase(other, 0, Phase::Online));
    m.stop();
    CHECK(wait([&] { return !other.view().running; }));
    CHECK(m.start(port).empty() && e.start(port).empty());
    CHECK(wait([&] { return phase(m, 0, Phase::Compare) && phase(e, 0, Phase::Compare); }));
    CHECK(!m.view().presence && !e.view().presence);
    std::puts("PASS address validation, DNS cancellation, two presence peers, mode isolation and restart");
    return 0;
}
}  // namespace

int main() {
    if (test_presence() != 0) return 1;
    asio::io_context io;
    const auto loop = asio::ip::address_v4::loopback();
    Tcp::acceptor control(io, {loop, 0});
    Tcp::acceptor target(io, {loop, 0});
    Tcp::acceptor occupied(io, {loop, 0});
    const auto port = control.local_endpoint().port();
    const auto dest = target.local_endpoint().port();
    const auto busy = occupied.local_endpoint().port();
    Model m(true), e(false), other(false);
    CHECK(!m.start(-1).empty() && !e.start(65536).empty());
    CHECK(!m.start(port).empty());
    control.close();
    CHECK(m.start(port).empty());
    CHECK(!m.start(port).empty());
    CHECK(!e.view().name.empty() && e.view().reuse);
    CHECK(!e.rename(0, L"bad\nname").empty());
    CHECK(e.rename(0, L"相同名称").empty() && other.rename(0, L"相同名称").empty());
    CHECK(e.start(port).empty());
    auto wait = [&](auto check) { return wait_for(m, e, other, check); };
    CHECK(wait([&] { return phase(m, 0, Phase::Compare) && phase(e, 0, Phase::Compare); }));
    CHECK(m.view().sites[0].digits == e.view().sites[0].digits);
    CHECK(!m.submit(1, {{dest, 0}}, L"提前申请").empty());
    CHECK(m.confirm(1).empty() && e.confirm(1).empty());
    CHECK(wait([&] { return phase(m, 0, Phase::Online) && m.view().sites[0].name == L"相同名称"; }));
    CHECK(m.rename(1, L"公司备注").empty());
    CHECK(other.start(port).empty());
    CHECK(wait([&] { return phase(m, 1, Phase::Compare) && phase(other, 0, Phase::Compare); }));
    CHECK(m.confirm(2).empty() && other.confirm(1).empty());
    CHECK(wait([&] { return phase(m, 1, Phase::Online) && m.view().sites[1].name == L"相同名称"; }));
    CHECK(m.view().sites[1].alias.empty());
    CHECK(!m.submit(1, {{dest, 0}, {dest, 0}}, L"重复").empty());
    CHECK(!m.submit(1, {{dest, 0}, {65536, 0}}, L"越界").empty());
    CHECK(!m.submit(1, {{port, 0}}, L"控制端口").empty());
    CHECK(!m.submit(1, {{dest, dest}}, L"回环冲突").empty());
    CHECK(!m.submit(1, {{dest, 0}}, L"  ").empty());
    CHECK(m.view().sites[0].rows.empty());
    CHECK(m.submit(1, {{dest, 0}}, L"临时授权测试").empty());
    CHECK(wait([&] { return last(e, 0, Stage::Pending); }));
    CHECK(e.decide(1, 1, true, true).empty());
    CHECK(wait([&] { return last(m, 0, Stage::Active) && last(e, 0, Stage::Active); }));
    const auto bound = m.view().sites[0].rows[0].target.local;
    CHECK(bound > 0 && bound != dest);
    for (int reserved : {static_cast<int>(port), bound}) {
        Tcp::acceptor duplicate(io, Tcp::v4());
        duplicate.set_option(Tcp::acceptor::reuse_address(true));
        std::error_code ec;
        duplicate.bind({loop, static_cast<unsigned short>(reserved)}, ec);
        CHECK(ec);
    }
    CHECK(!m.submit(2, {{dest, bound}}, L"本机端口冲突").empty());
    CHECK(m.submit(2, {{dest, 0}}, L"同名现场隔离").empty());
    CHECK(wait([&] { return last(other, 0, Stage::Pending); }));
    CHECK(other.view().remembered.empty());
    CHECK(other.decide(1, 1, false, false).empty());
    CHECK(wait([&] { return last(m, 1, Stage::Rejected); }));
    CHECK(last(m, 0, Stage::Active));
    m.revoke(1, 1);
    CHECK(wait([&] { return last(e, 0, Stage::Stopped); }));
    CHECK(m.submit(1, {{dest, 0}}, L"已批准目标").empty());
    CHECK(wait([&] { return last(m, 0, Stage::Active) && last(e, 0, Stage::Active); }));
    e.set_reuse(false);
    CHECK(wait([&] { return last(m, 0, Stage::Stopped); }));
    CHECK(m.submit(1, {{dest, busy}}, L"被占用端口").empty());
    CHECK(wait([&] { return last(e, 0, Stage::Pending); }));
    CHECK(e.decide(1, 3, true, false).empty());
    CHECK(wait([&] { return last(m, 0, Stage::Failed) && last(e, 0, Stage::Failed); }));
    e.set_reuse(true);
    CHECK(m.submit(1, {{dest, 0}}, L"撤销").empty());
    CHECK(wait([&] { return last(m, 0, Stage::Active) && last(e, 0, Stage::Active); }));
    e.forget(dest);
    CHECK(wait([&] { return last(m, 0, Stage::Stopped); }));
    CHECK(e.view().remembered.empty());
    CHECK(m.submit(1, {{dest, 0}}, L"重新审批").empty());
    CHECK(wait([&] { return last(e, 0, Stage::Pending); }));
    CHECK(e.decide(1, 5, true, true).empty());
    CHECK(wait([&] { return last(m, 0, Stage::Active); }));
    CHECK(e.rename(0, L"").empty());
    CHECK(wait([&] { return m.view().sites[0].name == e.view().name; }));
    CHECK(m.view().sites[0].alias == L"公司备注");
    // Fill history, then cross a local stop with a remote stop for the
    // oldest row. Its late revocation must not disconnect the remaining site.
    Tcp::acceptor extra(io, {loop, 0});
    const int fresh = extra.local_endpoint().port();
    CHECK(!m.set_approve_new(1, true).empty());
    CHECK(!e.view().approve_new);
    CHECK(m.submit(1, {{fresh, 0}}, L"启动前的申请").empty());
    CHECK(wait([&] { return last(e, 0, Stage::Pending); }));
    CHECK(e.set_approve_new(1, true).empty());
    CHECK(last(e, 0, Stage::Pending));
    CHECK(e.decide(1, 6, false, false).empty());
    CHECK(wait([&] { return last(m, 0, Stage::Rejected); }));
    for (unsigned id = 7; id <= 36; ++id) {
        CHECK(m.submit(1, {{fresh, 0}}, L"拒绝优先").empty());
        CHECK(wait([&] { return last(e, 0, Stage::Pending); }));
        CHECK(e.decide(1, id, false, false).empty());
        CHECK(wait([&] { return last(m, 0, Stage::Rejected); }));
    }
    CHECK(m.view().sites[0].rows.front().id == 5);
    m.revoke(1, 5);
    e.revoke(1, 5);
    CHECK(m.submit(1, {{fresh, 0}}, L"终态裁剪").empty());
    CHECK(wait([&] { return last(e, 0, Stage::Pending); }));
    CHECK(e.decide(1, 37, false, false).empty());
    CHECK(wait([&] { return last(m, 0, Stage::Rejected); }));
    CHECK(m.view().sites[0].rows.size() == 32);
    e.stop();
    CHECK(e.view().remembered.empty() && !e.view().approve_new);
    CHECK(wait([&] { return m.view().sites.size() == 1 && m.view().sites[0].id == 2; }));
    CHECK(phase(other, 0, Phase::Online));
    m.stop();
    CHECK(wait([&] { return !other.view().running; }));
    std::puts("PASS two peers, strict batches, encrypted mapping, port conflict, reuse, revoke, shutdown");
    return 0;
}
