#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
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

// The only supported frps plugin is the Stage E product authorization
// boundary. Its address, path and operation set are fixed by the generator.
struct FrpsAuthorizationPluginConfig {
    std::uint32_t loopback_port = 0;
};

// Transient, signed Stage E authorization material obtained over the product
// control channel before frpc starts. These values are never identities by
// themselves; RemoteS verifies the grant and the single-use possession proof.
enum class FrpcRelayAuthorizationRole { RemoteM, RemoteE };

struct FrpcRelayAuthorizationMetadata {
    FrpcRelayAuthorizationRole role =
        FrpcRelayAuthorizationRole::RemoteE;
    // Required only for RemoteE. RemoteM proves its already-bound identity.
    std::string grant_base64url;
    std::string challenge_base64url;
    std::string possession_proof_base64url;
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
    std::optional<FrpcRelayAuthorizationMetadata> relay_authorization;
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
    std::optional<FrpsAuthorizationPluginConfig> authorization_plugin;
};

[[nodiscard]] FrpResult<std::string> generate_frpc_toml(
    const FrpcBaseConfig& config);
[[nodiscard]] FrpResult<std::string> generate_frps_toml(
    const FrpsBaseConfig& config);

}  // namespace rmt::frp
