#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

#include "rmt/frp/frp_result.h"

namespace rmt::frp {

struct ClientTlsFiles {
    std::filesystem::path trusted_ca_file;
    std::filesystem::path cert_file;
    std::filesystem::path key_file;
    std::string server_name;
};

struct ServerTlsFiles {
    std::filesystem::path trusted_ca_file;
    std::filesystem::path cert_file;
    std::filesystem::path key_file;
};

// Base frpc configuration for the RemoteM/RemoteE relay prototype. The API
// deliberately has no raw TOML, transport, plugin, metadata, or fallback
// fields: TCP + wire v2 + mutual TLS + token-file auth are mandatory.
struct FrpcBaseConfig {
    std::string server_addr;
    std::uint32_t server_port = 0;
    std::string user;
    std::string client_id;
    std::filesystem::path auth_token_file;
    std::uint32_t admin_port = 0;
    std::string admin_user;
    std::string admin_password;
    std::filesystem::path store_file;
    ClientTlsFiles tls_files;
};

// Base frps configuration for the single-public-port RemoteS prototype.
// proxy_bind_addr is retained as an explicit invariant and must be loopback.
struct FrpsBaseConfig {
    std::string bind_addr;
    std::uint32_t bind_port = 0;
    std::string proxy_bind_addr = "127.0.0.1";
    std::filesystem::path auth_token_file;
    std::uint32_t admin_port = 0;
    std::string admin_user;
    std::string admin_password;
    ServerTlsFiles tls_files;
};

[[nodiscard]] FrpResult<std::string> generate_frpc_toml(
    const FrpcBaseConfig& config);
[[nodiscard]] FrpResult<std::string> generate_frps_toml(
    const FrpsBaseConfig& config);

}  // namespace rmt::frp
