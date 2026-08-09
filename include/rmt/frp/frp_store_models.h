#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "rmt/frp/frp_result.h"

namespace rmt::frp {

struct StcpProxyStoreSpec {
    std::string name;
    std::string local_ip = "127.0.0.1";
    std::uint32_t local_port = 0;
    // FRP's STCP shared secret gates a proxy/visitor route. It is not a
    // RemoteM/RemoteE identity credential and must never be treated as one.
    std::string secret_key;
    std::vector<std::string> allow_users;
    bool enabled = true;
};

struct StcpVisitorStoreSpec {
    std::string name;
    std::string server_user;
    std::string server_name;
    std::string secret_key;
    std::string bind_addr = "127.0.0.1";
    std::uint32_t bind_port = 0;
    bool enabled = true;
};

// Deterministic v0.69.1 POST/PUT request bodies for the frpc Store API.
[[nodiscard]] FrpResult<std::string> serialize_stcp_proxy_store_request(
    const StcpProxyStoreSpec& spec);
[[nodiscard]] FrpResult<std::string> serialize_stcp_visitor_store_request(
    const StcpVisitorStoreSpec& spec);

// Parse the exact response shapes returned by v0.69.1. Response STCP blocks
// include their canonical nested name/type fields in addition to the wrapper.
// Unknown fields, omitted security fields, and non-STCP blocks are rejected.
[[nodiscard]] FrpResult<StcpProxyStoreSpec>
parse_stcp_proxy_store_response(std::string_view json);
[[nodiscard]] FrpResult<StcpVisitorStoreSpec>
parse_stcp_visitor_store_response(std::string_view json);

[[nodiscard]] FrpResult<std::vector<StcpProxyStoreSpec>>
parse_stcp_proxy_store_list_response(std::string_view json);
[[nodiscard]] FrpResult<std::vector<StcpVisitorStoreSpec>>
parse_stcp_visitor_store_list_response(std::string_view json);

// Cross-check the paired proxy/visitor route without promoting secret_key to
// an identity. Product identity is established by SecureChannel pins.
[[nodiscard]] FrpResult<FrpSuccess> validate_stcp_store_pair(
    const StcpProxyStoreSpec& proxy,
    const StcpVisitorStoreSpec& visitor);

}  // namespace rmt::frp
