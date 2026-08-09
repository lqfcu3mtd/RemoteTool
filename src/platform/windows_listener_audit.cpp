#include "rmt/frp/windows_listener_audit.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace rmt::frp {
namespace {

constexpr DWORD kMaximumTableBytes = 16U * 1024U * 1024U;
constexpr int kMaximumTableAttempts = 4;

FrpRuntimeError make_error(FrpRuntimeErrorCode code, const char* message,
                           int native_code = 0) {
    FrpRuntimeError error;
    error.code = code;
    error.message = message;
    error.native_code = native_code;
    return error;
}

class WsaSession final {
public:
    WsaSession() noexcept {
        WSADATA data{};
        error_ = ::WSAStartup(MAKEWORD(2, 2), &data);
        started_ = error_ == 0;
    }

    ~WsaSession() {
        if (started_) {
            ::WSACleanup();
        }
    }

    WsaSession(const WsaSession&) = delete;
    WsaSession& operator=(const WsaSession&) = delete;

    [[nodiscard]] bool ok() const noexcept { return started_; }
    [[nodiscard]] int error() const noexcept { return error_; }

private:
    bool started_ = false;
    int error_ = 0;
};

bool valid_protocol(ListenerTransportProtocol protocol) noexcept {
    return protocol == ListenerTransportProtocol::Tcp ||
           protocol == ListenerTransportProtocol::Udp;
}

bool valid_family(ListenerIpFamily family) noexcept {
    return family == ListenerIpFamily::Ipv4 ||
           family == ListenerIpFamily::Ipv6;
}

bool endpoint_less(const WindowsListenerEndpoint& left,
                   const WindowsListenerEndpoint& right) noexcept {
    return std::tie(left.process_id, left.protocol, left.family,
                    left.local_address, left.local_port) <
           std::tie(right.process_id, right.protocol, right.family,
                    right.local_address, right.local_port);
}

bool endpoint_equal(const WindowsListenerEndpoint& left,
                    const WindowsListenerEndpoint& right) noexcept {
    return !endpoint_less(left, right) && !endpoint_less(right, left);
}

bool parse_scope_id(const std::string& value, std::uint32_t* scope_id) {
    if (value.empty() || scope_id == nullptr) {
        return false;
    }
    std::uint64_t parsed = 0;
    for (char character : value) {
        if (character < '0' || character > '9') {
            return false;
        }
        parsed = parsed * 10U +
                 static_cast<unsigned int>(character - '0');
        if (parsed > (std::numeric_limits<std::uint32_t>::max)()) {
            return false;
        }
    }
    if (parsed == 0) {
        return false;
    }
    *scope_id = static_cast<std::uint32_t>(parsed);
    return true;
}

bool canonicalize_address(ListenerIpFamily family, const std::string& input,
                          bool allow_wildcard, std::string* output) {
    if (input.empty() || output == nullptr || !valid_family(family)) {
        return false;
    }

    char text[INET6_ADDRSTRLEN]{};
    if (family == ListenerIpFamily::Ipv4) {
        if (input.find('%') != std::string::npos) {
            return false;
        }
        IN_ADDR address{};
        if (::InetPtonA(AF_INET, input.c_str(), &address) != 1 ||
            (!allow_wildcard && address.S_un.S_addr == INADDR_ANY) ||
            ::InetNtopA(AF_INET, &address, text,
                        static_cast<DWORD>(sizeof(text))) == nullptr) {
            return false;
        }
        *output = text;
        return true;
    }

    std::string address_text = input;
    std::uint32_t scope_id = 0;
    const std::size_t scope_separator = input.find('%');
    if (scope_separator != std::string::npos) {
        if (input.find('%', scope_separator + 1U) != std::string::npos ||
            !parse_scope_id(input.substr(scope_separator + 1U), &scope_id)) {
            return false;
        }
        address_text = input.substr(0, scope_separator);
    }

    IN6_ADDR address{};
    if (::InetPtonA(AF_INET6, address_text.c_str(), &address) != 1 ||
        (!allow_wildcard && IN6_IS_ADDR_UNSPECIFIED(&address)) ||
        ::InetNtopA(AF_INET6, &address, text,
                    static_cast<DWORD>(sizeof(text))) == nullptr) {
        return false;
    }
    *output = text;
    if (scope_id != 0) {
        output->append("%");
        output->append(std::to_string(scope_id));
    }
    return true;
}

struct NormalizedPolicy {
    std::vector<std::uint32_t> process_ids;
    std::vector<WindowsListenerEndpoint> expected;
};

FrpResult<NormalizedPolicy> normalize_policies(
    const std::vector<WindowsProcessListenerPolicy>& policies) {
    if (policies.empty()) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "listener audit policy is empty");
    }

    NormalizedPolicy normalized;
    normalized.process_ids.reserve(policies.size());
    for (const WindowsProcessListenerPolicy& policy : policies) {
        if (policy.process_id == 0) {
            return make_error(FrpRuntimeErrorCode::InvalidArgument,
                              "listener audit policy has an invalid PID");
        }
        normalized.process_ids.push_back(policy.process_id);

        for (const WindowsListenerRule& rule : policy.allowed) {
            if (!valid_protocol(rule.protocol) || !valid_family(rule.family) ||
                rule.local_port == 0) {
                return make_error(
                    FrpRuntimeErrorCode::InvalidArgument,
                    "listener audit policy has an invalid endpoint");
            }
            WindowsListenerEndpoint endpoint;
            endpoint.process_id = policy.process_id;
            endpoint.protocol = rule.protocol;
            endpoint.family = rule.family;
            endpoint.local_port = rule.local_port;
            if (!canonicalize_address(rule.family, rule.local_address, false,
                                      &endpoint.local_address)) {
                return make_error(
                    FrpRuntimeErrorCode::InvalidArgument,
                    "listener audit policy address is not a numeric, explicit bind");
            }
            normalized.expected.push_back(std::move(endpoint));
        }
    }

    std::sort(normalized.process_ids.begin(), normalized.process_ids.end());
    if (std::adjacent_find(normalized.process_ids.begin(),
                           normalized.process_ids.end()) !=
        normalized.process_ids.end()) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "listener audit policy contains a duplicate PID");
    }

    std::sort(normalized.expected.begin(), normalized.expected.end(),
              endpoint_less);
    if (std::adjacent_find(normalized.expected.begin(),
                           normalized.expected.end(), endpoint_equal) !=
        normalized.expected.end()) {
        return make_error(
            FrpRuntimeErrorCode::InvalidArgument,
            "listener audit policy contains a duplicate endpoint");
    }
    return normalized;
}

template <typename Query>
FrpResult<std::vector<std::uint8_t>> query_table(Query query) {
    DWORD size = 0;
    DWORD status = query(nullptr, &size);
    if (status == ERROR_NO_DATA) {
        return std::vector<std::uint8_t>{};
    }
    if (status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR) {
        return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                          "Windows listener table query failed",
                          static_cast<int>(status));
    }
    if (size == 0) {
        return std::vector<std::uint8_t>{};
    }
    if (size > kMaximumTableBytes) {
        return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                          "Windows listener table exceeds the audit limit");
    }

    for (int attempt = 0; attempt < kMaximumTableAttempts; ++attempt) {
        std::vector<std::uint8_t> bytes(size);
        DWORD actual_size = size;
        status = query(bytes.data(), &actual_size);
        if (status == NO_ERROR) {
            bytes.resize(actual_size);
            return bytes;
        }
        if (status == ERROR_NO_DATA) {
            return std::vector<std::uint8_t>{};
        }
        if (status != ERROR_INSUFFICIENT_BUFFER) {
            return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                              "Windows listener table read failed",
                              static_cast<int>(status));
        }
        if (actual_size <= size || actual_size > kMaximumTableBytes) {
            return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                              "Windows listener table changed beyond its limit",
                              static_cast<int>(status));
        }
        size = actual_size;
    }
    return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                      "Windows listener table did not stabilize");
}

template <typename Table, typename Row>
bool table_rows_fit(const std::vector<std::uint8_t>& bytes,
                    const Table* table) noexcept {
    constexpr std::size_t kHeaderBytes = offsetof(Table, table);
    if (bytes.size() < kHeaderBytes) {
        return false;
    }
    const std::size_t available = bytes.size() - kHeaderBytes;
    return static_cast<std::size_t>(table->dwNumEntries) <=
           available / sizeof(Row);
}

bool wanted_pid(const std::vector<std::uint32_t>& process_ids,
                DWORD process_id) noexcept {
    return std::binary_search(process_ids.begin(), process_ids.end(),
                              static_cast<std::uint32_t>(process_id));
}

bool format_ipv4(DWORD raw_address, std::string* output) {
    IN_ADDR address{};
    address.S_un.S_addr = raw_address;
    char text[INET_ADDRSTRLEN]{};
    if (::InetNtopA(AF_INET, &address, text,
                    static_cast<DWORD>(sizeof(text))) == nullptr) {
        return false;
    }
    *output = text;
    return true;
}

bool format_ipv6(const UCHAR* raw_address, DWORD scope_id,
                 std::string* output) {
    char text[INET6_ADDRSTRLEN]{};
    if (::InetNtopA(AF_INET6, raw_address, text,
                    static_cast<DWORD>(sizeof(text))) == nullptr) {
        return false;
    }
    *output = text;
    if (scope_id != 0) {
        output->append("%");
        output->append(std::to_string(scope_id));
    }
    return true;
}

std::uint16_t local_port(DWORD raw_port) noexcept {
    return ::ntohs(static_cast<u_short>(raw_port));
}

FrpRuntimeError malformed_table_error() {
    return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                      "Windows returned a malformed listener table");
}

FrpRuntimeError address_format_error() {
    return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                      "Windows listener address conversion failed",
                      ::WSAGetLastError());
}

}  // namespace

FrpResult<std::vector<WindowsListenerEndpoint>>
enumerate_windows_listeners(
    const std::vector<std::uint32_t>& requested_process_ids) {
    if (requested_process_ids.empty()) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "listener audit PID set is empty");
    }
    std::vector<std::uint32_t> process_ids = requested_process_ids;
    std::sort(process_ids.begin(), process_ids.end());
    if (process_ids.front() == 0 ||
        std::adjacent_find(process_ids.begin(), process_ids.end()) !=
            process_ids.end()) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "listener audit PID set is invalid");
    }

    WsaSession wsa;
    if (!wsa.ok()) {
        return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                          "Winsock initialization failed", wsa.error());
    }

    std::vector<WindowsListenerEndpoint> endpoints;

    auto tcp4_result = query_table([](void* memory, DWORD* size) {
        return ::GetExtendedTcpTable(memory, size, FALSE, AF_INET,
                                     TCP_TABLE_OWNER_PID_LISTENER, 0);
    });
    const auto* tcp4_bytes = frp_value(tcp4_result);
    if (tcp4_bytes == nullptr) {
        return *frp_error(tcp4_result);
    }
    if (!tcp4_bytes->empty()) {
        const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(
            tcp4_bytes->data());
        if (!table_rows_fit<MIB_TCPTABLE_OWNER_PID, MIB_TCPROW_OWNER_PID>(
                *tcp4_bytes, table)) {
            return malformed_table_error();
        }
        for (DWORD index = 0; index < table->dwNumEntries; ++index) {
            const MIB_TCPROW_OWNER_PID& row = table->table[index];
            if (!wanted_pid(process_ids, row.dwOwningPid) ||
                row.dwState != MIB_TCP_STATE_LISTEN) {
                continue;
            }
            WindowsListenerEndpoint endpoint;
            endpoint.process_id = row.dwOwningPid;
            endpoint.protocol = ListenerTransportProtocol::Tcp;
            endpoint.family = ListenerIpFamily::Ipv4;
            endpoint.local_port = local_port(row.dwLocalPort);
            if (!format_ipv4(row.dwLocalAddr, &endpoint.local_address)) {
                return address_format_error();
            }
            endpoints.push_back(std::move(endpoint));
        }
    }

    auto tcp6_result = query_table([](void* memory, DWORD* size) {
        return ::GetExtendedTcpTable(memory, size, FALSE, AF_INET6,
                                     TCP_TABLE_OWNER_PID_LISTENER, 0);
    });
    const auto* tcp6_bytes = frp_value(tcp6_result);
    if (tcp6_bytes == nullptr) {
        return *frp_error(tcp6_result);
    }
    if (!tcp6_bytes->empty()) {
        const auto* table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(
            tcp6_bytes->data());
        if (!table_rows_fit<MIB_TCP6TABLE_OWNER_PID, MIB_TCP6ROW_OWNER_PID>(
                *tcp6_bytes, table)) {
            return malformed_table_error();
        }
        for (DWORD index = 0; index < table->dwNumEntries; ++index) {
            const MIB_TCP6ROW_OWNER_PID& row = table->table[index];
            if (!wanted_pid(process_ids, row.dwOwningPid) ||
                row.dwState != MIB_TCP_STATE_LISTEN) {
                continue;
            }
            WindowsListenerEndpoint endpoint;
            endpoint.process_id = row.dwOwningPid;
            endpoint.protocol = ListenerTransportProtocol::Tcp;
            endpoint.family = ListenerIpFamily::Ipv6;
            endpoint.local_port = local_port(row.dwLocalPort);
            if (!format_ipv6(row.ucLocalAddr, row.dwLocalScopeId,
                             &endpoint.local_address)) {
                return address_format_error();
            }
            endpoints.push_back(std::move(endpoint));
        }
    }

    auto udp4_result = query_table([](void* memory, DWORD* size) {
        return ::GetExtendedUdpTable(memory, size, FALSE, AF_INET,
                                     UDP_TABLE_OWNER_PID, 0);
    });
    const auto* udp4_bytes = frp_value(udp4_result);
    if (udp4_bytes == nullptr) {
        return *frp_error(udp4_result);
    }
    if (!udp4_bytes->empty()) {
        const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(
            udp4_bytes->data());
        if (!table_rows_fit<MIB_UDPTABLE_OWNER_PID, MIB_UDPROW_OWNER_PID>(
                *udp4_bytes, table)) {
            return malformed_table_error();
        }
        for (DWORD index = 0; index < table->dwNumEntries; ++index) {
            const MIB_UDPROW_OWNER_PID& row = table->table[index];
            if (!wanted_pid(process_ids, row.dwOwningPid)) {
                continue;
            }
            WindowsListenerEndpoint endpoint;
            endpoint.process_id = row.dwOwningPid;
            endpoint.protocol = ListenerTransportProtocol::Udp;
            endpoint.family = ListenerIpFamily::Ipv4;
            endpoint.local_port = local_port(row.dwLocalPort);
            if (!format_ipv4(row.dwLocalAddr, &endpoint.local_address)) {
                return address_format_error();
            }
            endpoints.push_back(std::move(endpoint));
        }
    }

    auto udp6_result = query_table([](void* memory, DWORD* size) {
        return ::GetExtendedUdpTable(memory, size, FALSE, AF_INET6,
                                     UDP_TABLE_OWNER_PID, 0);
    });
    const auto* udp6_bytes = frp_value(udp6_result);
    if (udp6_bytes == nullptr) {
        return *frp_error(udp6_result);
    }
    if (!udp6_bytes->empty()) {
        const auto* table = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(
            udp6_bytes->data());
        if (!table_rows_fit<MIB_UDP6TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID>(
                *udp6_bytes, table)) {
            return malformed_table_error();
        }
        for (DWORD index = 0; index < table->dwNumEntries; ++index) {
            const MIB_UDP6ROW_OWNER_PID& row = table->table[index];
            if (!wanted_pid(process_ids, row.dwOwningPid)) {
                continue;
            }
            WindowsListenerEndpoint endpoint;
            endpoint.process_id = row.dwOwningPid;
            endpoint.protocol = ListenerTransportProtocol::Udp;
            endpoint.family = ListenerIpFamily::Ipv6;
            endpoint.local_port = local_port(row.dwLocalPort);
            if (!format_ipv6(row.ucLocalAddr, row.dwLocalScopeId,
                             &endpoint.local_address)) {
                return address_format_error();
            }
            endpoints.push_back(std::move(endpoint));
        }
    }

    std::sort(endpoints.begin(), endpoints.end(), endpoint_less);
    endpoints.erase(std::unique(endpoints.begin(), endpoints.end(),
                                endpoint_equal),
                    endpoints.end());
    return endpoints;
}

FrpResult<WindowsListenerAuditReport> audit_windows_listener_snapshot(
    const std::vector<WindowsProcessListenerPolicy>& policies,
    const std::vector<WindowsListenerEndpoint>& snapshot) {
    WsaSession wsa;
    if (!wsa.ok()) {
        return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                          "Winsock initialization failed", wsa.error());
    }

    auto normalized_result = normalize_policies(policies);
    const NormalizedPolicy* normalized = frp_value(normalized_result);
    if (normalized == nullptr) {
        return *frp_error(normalized_result);
    }

    WindowsListenerAuditReport report;
    report.observed.reserve(snapshot.size());
    for (const WindowsListenerEndpoint& source : snapshot) {
        if (source.process_id == 0 || !valid_protocol(source.protocol) ||
            !valid_family(source.family) || source.local_port == 0) {
            return make_error(FrpRuntimeErrorCode::InvalidArgument,
                              "listener audit snapshot has an invalid endpoint");
        }
        WindowsListenerEndpoint endpoint = source;
        if (!canonicalize_address(source.family, source.local_address, true,
                                  &endpoint.local_address)) {
            return make_error(FrpRuntimeErrorCode::InvalidArgument,
                              "listener audit snapshot address is invalid");
        }
        report.observed.push_back(std::move(endpoint));
    }
    std::sort(report.observed.begin(), report.observed.end(), endpoint_less);
    report.observed.erase(
        std::unique(report.observed.begin(), report.observed.end(),
                    endpoint_equal),
        report.observed.end());

    std::set_difference(normalized->expected.begin(),
                        normalized->expected.end(), report.observed.begin(),
                        report.observed.end(), std::back_inserter(report.missing),
                        endpoint_less);
    std::set_difference(report.observed.begin(), report.observed.end(),
                        normalized->expected.begin(),
                        normalized->expected.end(),
                        std::back_inserter(report.unexpected), endpoint_less);
    report.compliant = report.missing.empty() && report.unexpected.empty();
    return report;
}

FrpResult<WindowsListenerAuditReport> audit_windows_listeners(
    const std::vector<WindowsProcessListenerPolicy>& policies) {
    WsaSession wsa;
    if (!wsa.ok()) {
        return make_error(FrpRuntimeErrorCode::AuditUnavailable,
                          "Winsock initialization failed", wsa.error());
    }
    auto normalized_result = normalize_policies(policies);
    const NormalizedPolicy* normalized = frp_value(normalized_result);
    if (normalized == nullptr) {
        return *frp_error(normalized_result);
    }
    auto snapshot_result =
        enumerate_windows_listeners(normalized->process_ids);
    const auto* snapshot = frp_value(snapshot_result);
    if (snapshot == nullptr) {
        return *frp_error(snapshot_result);
    }
    return audit_windows_listener_snapshot(policies, *snapshot);
}

}  // namespace rmt::frp
