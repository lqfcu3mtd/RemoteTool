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
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <asio/error_code.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/address_v4.hpp>
#include <asio/ip/address_v6.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/ip/udp.hpp>
#include <asio/ip/v6_only.hpp>

#include "rmt/frp/frp_result.h"
#include "rmt/frp/windows_listener_audit.h"
#include "rmt/test.h"

namespace {

using rmt::frp::ListenerIpFamily;
using rmt::frp::ListenerTransportProtocol;
using rmt::frp::WindowsListenerEndpoint;
using rmt::frp::WindowsListenerRule;
using rmt::frp::WindowsProcessListenerPolicy;

bool is_permission_error(const rmt::frp::FrpRuntimeError& error) {
    return error.code == rmt::frp::FrpRuntimeErrorCode::AuditUnavailable &&
           (error.native_code == static_cast<int>(ERROR_ACCESS_DENIED) ||
            error.native_code == static_cast<int>(ERROR_PRIVILEGE_NOT_HELD));
}

WindowsListenerRule make_rule(ListenerTransportProtocol protocol,
                              ListenerIpFamily family,
                              std::string address, std::uint16_t port) {
    WindowsListenerRule rule;
    rule.protocol = protocol;
    rule.family = family;
    rule.local_address = std::move(address);
    rule.local_port = port;
    return rule;
}

WindowsProcessListenerPolicy make_policy(
    std::uint32_t process_id, std::vector<WindowsListenerRule> allowed) {
    WindowsProcessListenerPolicy policy;
    policy.process_id = process_id;
    policy.allowed = std::move(allowed);
    return policy;
}

WindowsListenerRule to_rule(const WindowsListenerEndpoint& endpoint) {
    return make_rule(endpoint.protocol, endpoint.family,
                     endpoint.local_address, endpoint.local_port);
}

bool same_endpoint(const WindowsListenerEndpoint& left,
                   const WindowsListenerEndpoint& right) {
    return left.process_id == right.process_id &&
           left.protocol == right.protocol && left.family == right.family &&
           left.local_address == right.local_address &&
           left.local_port == right.local_port;
}

void check_invalid_policy(
    const std::vector<WindowsProcessListenerPolicy>& policies,
    const std::vector<WindowsListenerEndpoint>& snapshot) {
    const auto result =
        rmt::frp::audit_windows_listener_snapshot(policies, snapshot);
    const rmt::frp::FrpRuntimeError* error = rmt::frp::frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code ==
                  rmt::frp::FrpRuntimeErrorCode::InvalidArgument);
        RMT_CHECK(!error->message.empty());
    }
}

struct BoundSockets {
    explicit BoundSockets(asio::io_context& io)
        : tcp4(io), udp4(io) {}

    asio::ip::tcp::acceptor tcp4;
    asio::ip::udp::socket udp4;
    std::optional<asio::ip::tcp::acceptor> tcp6;
    std::optional<asio::ip::udp::socket> udp6;
};

bool bind_test_sockets(asio::io_context& io, BoundSockets* sockets,
                       std::vector<WindowsListenerRule>* expected) {
    asio::error_code error;
    sockets->tcp4.open(asio::ip::tcp::v4(), error);
    if (error) {
        return false;
    }
    sockets->tcp4.bind(
        asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), 0), error);
    if (error) {
        return false;
    }
    sockets->tcp4.listen(asio::socket_base::max_listen_connections, error);
    if (error) {
        return false;
    }
    expected->push_back(make_rule(
        ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4, "127.0.0.1",
        sockets->tcp4.local_endpoint().port()));

    sockets->udp4.open(asio::ip::udp::v4(), error);
    if (error) {
        return false;
    }
    sockets->udp4.bind(
        asio::ip::udp::endpoint(asio::ip::address_v4::loopback(), 0), error);
    if (error) {
        return false;
    }
    expected->push_back(make_rule(
        ListenerTransportProtocol::Udp, ListenerIpFamily::Ipv4, "127.0.0.1",
        sockets->udp4.local_endpoint().port()));

    // IPv6 is exercised on hosts where the stack permits loopback binds. The
    // IPv4 assertions remain mandatory and synthetic IPv6 policy coverage is
    // run below even when IPv6 is disabled by the host.
    sockets->tcp6.emplace(io);
    sockets->tcp6->open(asio::ip::tcp::v6(), error);
    if (!error) {
        sockets->tcp6->set_option(asio::ip::v6_only(true), error);
    }
    if (!error) {
        sockets->tcp6->bind(
            asio::ip::tcp::endpoint(asio::ip::address_v6::loopback(), 0),
            error);
    }
    if (!error) {
        sockets->tcp6->listen(asio::socket_base::max_listen_connections,
                              error);
    }
    if (!error) {
        expected->push_back(make_rule(
            ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv6, "::1",
            sockets->tcp6->local_endpoint().port()));
    } else {
        sockets->tcp6.reset();
        error.clear();
    }

    sockets->udp6.emplace(io);
    sockets->udp6->open(asio::ip::udp::v6(), error);
    if (!error) {
        sockets->udp6->set_option(asio::ip::v6_only(true), error);
    }
    if (!error) {
        sockets->udp6->bind(
            asio::ip::udp::endpoint(asio::ip::address_v6::loopback(), 0),
            error);
    }
    if (!error) {
        expected->push_back(make_rule(
            ListenerTransportProtocol::Udp, ListenerIpFamily::Ipv6, "::1",
            sockets->udp6->local_endpoint().port()));
    } else {
        sockets->udp6.reset();
    }
    return true;
}

int run_live_audit_tests() {
    asio::io_context io;
    BoundSockets sockets(io);
    std::vector<WindowsListenerRule> expected;
    RMT_CHECK(bind_test_sockets(io, &sockets, &expected));
    if (expected.size() < 2U) {
        return 1;
    }

    const std::uint32_t process_id = ::GetCurrentProcessId();
    const std::vector<WindowsProcessListenerPolicy> policy{
        make_policy(process_id, expected)};

    const auto enumerate_result =
        rmt::frp::enumerate_windows_listeners({process_id});
    const auto* snapshot = rmt::frp::frp_value(enumerate_result);
    if (snapshot == nullptr) {
        const auto* error = rmt::frp::frp_error(enumerate_result);
        if (error != nullptr && is_permission_error(*error)) {
            std::fprintf(stderr,
                         "windows_listener_audit_test: SKIP: listener table "
                         "enumeration denied (native=%d)\n",
                         error->native_code);
            return 77;
        }
        RMT_CHECK_MSG(false, "listener enumeration failed");
        return 1;
    }
    RMT_CHECK(snapshot->size() == expected.size());

    const auto live_result = rmt::frp::audit_windows_listeners(policy);
    const auto* live_report = rmt::frp::frp_value(live_result);
    RMT_CHECK(live_report != nullptr);
    if (live_report == nullptr) {
        return 1;
    }
    RMT_CHECK(live_report->compliant);
    RMT_CHECK(live_report->missing.empty());
    RMT_CHECK(live_report->unexpected.empty());
    RMT_CHECK(live_report->observed.size() == expected.size());

    const auto exact_result =
        rmt::frp::audit_windows_listener_snapshot(policy, *snapshot);
    const auto* exact = rmt::frp::frp_value(exact_result);
    RMT_CHECK(exact != nullptr);
    if (exact == nullptr) {
        return 1;
    }
    RMT_CHECK(exact->compliant);

    auto missing_policy = policy;
    missing_policy.front().allowed.push_back(make_rule(
        ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4, "127.0.0.1",
        expected.front().local_port == 65535U
            ? static_cast<std::uint16_t>(65534U)
            : static_cast<std::uint16_t>(expected.front().local_port + 1U)));
    const auto missing_result = rmt::frp::audit_windows_listener_snapshot(
        missing_policy, *snapshot);
    const auto* missing = rmt::frp::frp_value(missing_result);
    RMT_CHECK(missing != nullptr);
    if (missing != nullptr) {
        RMT_CHECK(!missing->compliant);
        RMT_CHECK(missing->missing.size() == 1U);
        RMT_CHECK(missing->unexpected.empty());
    }

    auto extra_policy = policy;
    const auto udp_rule = std::find_if(
        extra_policy.front().allowed.begin(),
        extra_policy.front().allowed.end(), [](const WindowsListenerRule& rule) {
            return rule.protocol == ListenerTransportProtocol::Udp;
        });
    RMT_CHECK(udp_rule != extra_policy.front().allowed.end());
    if (udp_rule != extra_policy.front().allowed.end()) {
        extra_policy.front().allowed.erase(udp_rule);
    }
    const auto extra_result =
        rmt::frp::audit_windows_listener_snapshot(extra_policy, *snapshot);
    const auto* extra = rmt::frp::frp_value(extra_result);
    RMT_CHECK(extra != nullptr);
    if (extra != nullptr) {
        RMT_CHECK(!extra->compliant);
        RMT_CHECK(extra->missing.empty());
        RMT_CHECK(extra->unexpected.size() == 1U);
    }

    auto address_policy = policy;
    const auto tcp4_rule = std::find_if(
        address_policy.front().allowed.begin(),
        address_policy.front().allowed.end(), [](const WindowsListenerRule& rule) {
            return rule.protocol == ListenerTransportProtocol::Tcp &&
                   rule.family == ListenerIpFamily::Ipv4;
        });
    RMT_CHECK(tcp4_rule != address_policy.front().allowed.end());
    if (tcp4_rule != address_policy.front().allowed.end()) {
        tcp4_rule->local_address = "127.0.0.2";
    }
    const auto address_result =
        rmt::frp::audit_windows_listener_snapshot(address_policy, *snapshot);
    const auto* address_report = rmt::frp::frp_value(address_result);
    RMT_CHECK(address_report != nullptr);
    if (address_report != nullptr) {
        RMT_CHECK(!address_report->compliant);
        RMT_CHECK(address_report->missing.size() == 1U);
        RMT_CHECK(address_report->unexpected.size() == 1U);
    }

    std::vector<WindowsListenerRule> wrong_pid_rules;
    for (const WindowsListenerEndpoint& endpoint : *snapshot) {
        wrong_pid_rules.push_back(to_rule(endpoint));
    }
    const std::vector<WindowsProcessListenerPolicy> wrong_pid_policy{
        make_policy(process_id + 1U, std::move(wrong_pid_rules))};
    const auto wrong_pid_result =
        rmt::frp::audit_windows_listener_snapshot(wrong_pid_policy, *snapshot);
    const auto* wrong_pid = rmt::frp::frp_value(wrong_pid_result);
    RMT_CHECK(wrong_pid != nullptr);
    if (wrong_pid != nullptr) {
        RMT_CHECK(!wrong_pid->compliant);
        RMT_CHECK(wrong_pid->missing.size() == snapshot->size());
        RMT_CHECK(wrong_pid->unexpected.size() == snapshot->size());
    }

    auto reversed_snapshot = *snapshot;
    std::reverse(reversed_snapshot.begin(), reversed_snapshot.end());
    reversed_snapshot.push_back(reversed_snapshot.front());
    const auto sorted_result =
        rmt::frp::audit_windows_listener_snapshot(policy, reversed_snapshot);
    const auto* sorted = rmt::frp::frp_value(sorted_result);
    RMT_CHECK(sorted != nullptr);
    if (sorted != nullptr) {
        RMT_CHECK(sorted->compliant);
        RMT_CHECK(sorted->observed.size() == snapshot->size());
        RMT_CHECK(std::equal(sorted->observed.begin(), sorted->observed.end(),
                             snapshot->begin(), same_endpoint));
    }

    return 0;
}

void run_policy_rejection_tests() {
    const std::uint32_t process_id = ::GetCurrentProcessId();
    const WindowsListenerEndpoint snapshot_endpoint{
        process_id, ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4,
        "127.0.0.1", 23456};
    const std::vector<WindowsListenerEndpoint> snapshot{snapshot_endpoint};

    check_invalid_policy({}, snapshot);
    check_invalid_policy({make_policy(0, {})}, snapshot);
    check_invalid_policy(
        {make_policy(process_id,
                     {make_rule(ListenerTransportProtocol::Tcp,
                                ListenerIpFamily::Ipv4, "127.0.0.1", 0)})},
        snapshot);
    check_invalid_policy(
        {make_policy(process_id,
                     {make_rule(ListenerTransportProtocol::Tcp,
                                ListenerIpFamily::Ipv4, "0.0.0.0", 80)})},
        snapshot);
    check_invalid_policy(
        {make_policy(process_id,
                     {make_rule(ListenerTransportProtocol::Tcp,
                                ListenerIpFamily::Ipv6, "::", 80)})},
        snapshot);
    check_invalid_policy(
        {make_policy(process_id,
                     {make_rule(ListenerTransportProtocol::Tcp,
                                ListenerIpFamily::Ipv4, "::1", 80)})},
        snapshot);
    const WindowsListenerRule duplicate = make_rule(
        ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4, "127.0.0.1",
        23456);
    check_invalid_policy(
        {make_policy(process_id, {duplicate, duplicate})}, snapshot);
    check_invalid_policy(
        {make_policy(process_id, {duplicate}),
         make_policy(process_id, {})},
        snapshot);

    const std::vector<WindowsProcessListenerPolicy> ipv6_policy{make_policy(
        process_id,
        {make_rule(ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv6,
                   "2001:0db8:0:0:0:0:0:1", 443)})};
    const std::vector<WindowsListenerEndpoint> ipv6_snapshot{{
        process_id, ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv6,
        "2001:db8::1", 443}};
    const auto ipv6_result = rmt::frp::audit_windows_listener_snapshot(
        ipv6_policy, ipv6_snapshot);
    const auto* ipv6_report = rmt::frp::frp_value(ipv6_result);
    RMT_CHECK(ipv6_report != nullptr);
    if (ipv6_report != nullptr) {
        RMT_CHECK(ipv6_report->compliant);
    }
}

}  // namespace

int main() {
    const int live_result = run_live_audit_tests();
    if (live_result == 77) {
        return 77;
    }
    run_policy_rejection_tests();

    auto& context = rmt::test::ctx();
    std::printf("windows_listener_audit_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() && live_result == 0 ? 0 : 1;
}
