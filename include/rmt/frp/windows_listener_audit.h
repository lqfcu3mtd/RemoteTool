#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "rmt/frp/frp_result.h"

namespace rmt::frp {

enum class ListenerTransportProtocol : int {
    Tcp = 1,
    Udp = 2,
};

enum class ListenerIpFamily : int {
    Ipv4 = 1,
    Ipv6 = 2,
};

struct WindowsListenerEndpoint {
    std::uint32_t process_id = 0;
    ListenerTransportProtocol protocol = ListenerTransportProtocol::Tcp;
    ListenerIpFamily family = ListenerIpFamily::Ipv4;
    std::string local_address;
    std::uint16_t local_port = 0;
};

struct WindowsListenerRule {
    ListenerTransportProtocol protocol = ListenerTransportProtocol::Tcp;
    ListenerIpFamily family = ListenerIpFamily::Ipv4;
    std::string local_address;
    std::uint16_t local_port = 0;
};

// One policy entry is required for every FRP child that is audited. An empty
// allowed set explicitly requires that the process own no TCP listeners or UDP
// binds. Wildcard addresses and port zero are never valid expectations.
struct WindowsProcessListenerPolicy {
    std::uint32_t process_id = 0;
    std::vector<WindowsListenerRule> allowed;
};

struct WindowsListenerAuditReport {
    bool compliant = false;
    // All vectors use the stable order PID, protocol, address family, numeric
    // address, port. Enumeration treats duplicate table rows as one endpoint.
    std::vector<WindowsListenerEndpoint> observed;
    std::vector<WindowsListenerEndpoint> missing;
    std::vector<WindowsListenerEndpoint> unexpected;
};

// Enumerates TCP LISTEN rows and UDP binds owned by the requested PIDs. Other
// processes are deliberately outside the snapshot; their unrelated listeners
// cannot make an FRP-child audit fail.
[[nodiscard]] FrpResult<std::vector<WindowsListenerEndpoint>>
enumerate_windows_listeners(
    const std::vector<std::uint32_t>& process_ids);

// Deterministic set comparison used by the live audit and contract tests. A
// snapshot row for a PID absent from policies is unexpected (default deny).
[[nodiscard]] FrpResult<WindowsListenerAuditReport>
audit_windows_listener_snapshot(
    const std::vector<WindowsProcessListenerPolicy>& policies,
    const std::vector<WindowsListenerEndpoint>& snapshot);

// Validates the policy, enumerates only its PIDs, and performs an exact set
// comparison. Operational enumeration failures are returned as
// AuditUnavailable; a policy mismatch is a successful report with
// compliant=false.
[[nodiscard]] FrpResult<WindowsListenerAuditReport> audit_windows_listeners(
    const std::vector<WindowsProcessListenerPolicy>& policies);

}  // namespace rmt::frp
