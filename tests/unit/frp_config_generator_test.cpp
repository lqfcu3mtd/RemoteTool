#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "rmt/frp/frp_config_generator.h"
#include "rmt/test.h"

using namespace rmt::frp;

namespace {

constexpr std::string_view kClientId =
    "6f56a777f64c4d3d9904f35f740833146af89756d0bf4ce8a4579968d277a789";
constexpr std::string_view kAdminPassword =
    "D4-admin-password-for-tests";

FrpcBaseConfig valid_frpc_config() {
    FrpcBaseConfig config;
    config.server_addr = "relay.example.test";
    config.server_port = 7000;
    config.user = "u_remote_e";
    config.client_id = std::string(kClientId);
    config.auth_token_file = R"(C:\runtime-state\auth.token)";
    config.admin_port = 17400;
    config.admin_user = "admin-local";
    config.admin_password = std::string(kAdminPassword);
    config.store_file = R"(C:\runtime-state\store.json)";
    config.tls_files.trusted_ca_file = R"(C:\runtime-state\tls\ca.pem)";
    config.tls_files.cert_file = R"(C:\runtime-state\tls\client.pem)";
    config.tls_files.key_file = R"(C:\runtime-state\tls\client-key.pem)";
    config.tls_files.server_name = "relay.example.test";
    return config;
}

FrpsBaseConfig valid_frps_config() {
    FrpsBaseConfig config;
    config.bind_addr = "0.0.0.0";
    config.bind_port = 7000;
    config.proxy_bind_addr = "127.0.0.1";
    config.auth_token_file = R"(C:\runtime-state\auth.token)";
    config.admin_port = 17500;
    config.admin_user = "admin-local";
    config.admin_password = std::string(kAdminPassword);
    config.tls_files.trusted_ca_file = R"(C:\runtime-state\tls\ca.pem)";
    config.tls_files.cert_file = R"(C:\runtime-state\tls\server.pem)";
    config.tls_files.key_file = R"(C:\runtime-state\tls\server-key.pem)";
    return config;
}

template <typename Result>
void expect_error(const Result& result, FrpRuntimeErrorCode code) {
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == code);
        RMT_CHECK(!error->message.empty());
        RMT_CHECK(error->native_code == 0);
        RMT_CHECK(error->http_status == 0);
    }
}

void run_frpc_golden_test() {
    const auto result = generate_frpc_toml(valid_frpc_config());
    const std::string* toml = frp_value(result);
    RMT_CHECK(toml != nullptr);
    if (toml == nullptr) {
        return;
    }

    const std::string expected =
        "serverAddr = \"relay.example.test\"\n"
        "serverPort = 7000\n"
        "user = \"u_remote_e\"\n"
        "clientID = \"6f56a777f64c4d3d9904f35f740833146af89756d0bf4ce8a4579968d277a789\"\n"
        "loginFailExit = false\n"
        "log.to = \"console\"\n"
        "log.level = \"info\"\n"
        "log.disablePrintColor = true\n"
        "transport.protocol = \"tcp\"\n"
        "transport.wireProtocol = \"v2\"\n"
        "transport.tls.enable = true\n"
        "transport.tls.disableCustomTLSFirstByte = true\n"
        "transport.tls.trustedCaFile = \"C:\\\\runtime-state\\\\tls\\\\ca.pem\"\n"
        "transport.tls.certFile = \"C:\\\\runtime-state\\\\tls\\\\client.pem\"\n"
        "transport.tls.keyFile = \"C:\\\\runtime-state\\\\tls\\\\client-key.pem\"\n"
        "transport.tls.serverName = \"relay.example.test\"\n"
        "webServer.addr = \"127.0.0.1\"\n"
        "webServer.port = 17400\n"
        "webServer.user = \"admin-local\"\n"
        "webServer.password = \"D4-admin-password-for-tests\"\n"
        "webServer.pprofEnable = false\n"
        "auth.method = \"token\"\n"
        "auth.additionalScopes = [\"HeartBeats\", \"NewWorkConns\"]\n"
        "auth.tokenSource.type = \"file\"\n"
        "auth.tokenSource.file.path = \"C:\\\\runtime-state\\\\auth.token\"\n"
        "store.path = \"C:\\\\runtime-state\\\\store.json\"\n";
    RMT_CHECK(*toml == expected);
}

void run_frps_golden_test() {
    const auto result = generate_frps_toml(valid_frps_config());
    const std::string* toml = frp_value(result);
    RMT_CHECK(toml != nullptr);
    if (toml == nullptr) {
        return;
    }

    const std::string expected =
        "bindAddr = \"0.0.0.0\"\n"
        "bindPort = 7000\n"
        "proxyBindAddr = \"127.0.0.1\"\n"
        "log.to = \"console\"\n"
        "log.level = \"info\"\n"
        "log.disablePrintColor = true\n"
        "detailedErrorsToClient = false\n"
        "enablePrometheus = false\n"
        "transport.tls.force = true\n"
        "transport.tls.trustedCaFile = \"C:\\\\runtime-state\\\\tls\\\\ca.pem\"\n"
        "transport.tls.certFile = \"C:\\\\runtime-state\\\\tls\\\\server.pem\"\n"
        "transport.tls.keyFile = \"C:\\\\runtime-state\\\\tls\\\\server-key.pem\"\n"
        "webServer.addr = \"127.0.0.1\"\n"
        "webServer.port = 17500\n"
        "webServer.user = \"admin-local\"\n"
        "webServer.password = \"D4-admin-password-for-tests\"\n"
        "webServer.pprofEnable = false\n"
        "auth.method = \"token\"\n"
        "auth.additionalScopes = [\"HeartBeats\", \"NewWorkConns\"]\n"
        "auth.tokenSource.type = \"file\"\n"
        "auth.tokenSource.file.path = \"C:\\\\runtime-state\\\\auth.token\"\n";
    RMT_CHECK(*toml == expected);

    const std::vector<std::string_view> forbidden = {
        "kcpBindPort",          "quicBindPort",
        "vhostHTTPPort",       "vhostHTTPSPort",
        "tcpmuxHTTPConnectPort", "sshTunnelGateway",
        "virtualNet",          "dashboard",
        "plugin",              "metadatas",
    };
    for (std::string_view key : forbidden) {
        RMT_CHECK(toml->find(key) == std::string::npos);
    }
    RMT_CHECK(toml->find("transport.tls.serverName") == std::string::npos);
}

void run_port_and_required_field_tests() {
    {
        auto config = valid_frpc_config();
        config.server_port = 0;
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config.server_port = 65536;
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config.server_port = 65535;
        const auto boundary = generate_frpc_toml(config);
        RMT_CHECK(frp_value(boundary) != nullptr);
    }
    {
        auto config = valid_frps_config();
        config.bind_port = 0;
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config.bind_port = 65536;
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config.bind_port = 65535;
        const auto boundary = generate_frps_toml(config);
        RMT_CHECK(frp_value(boundary) != nullptr);
    }
    {
        auto config = valid_frpc_config();
        config.server_addr.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.user.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.admin_port = 0;
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.client_id.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.admin_user.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.admin_password.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.tls_files.server_name.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.auth_token_file.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.store_file.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.tls_files.trusted_ca_file.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.tls_files.key_file.clear();
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto config = valid_frps_config();
        config.admin_port = 0;
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frps_config();
        config.proxy_bind_addr = "0.0.0.0";
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frps_config();
        config.admin_user.clear();
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frps_config();
        config.admin_password.clear();
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frps_config();
        config.auth_token_file.clear();
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frps_config();
        config.tls_files.trusted_ca_file.clear();
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frps_config();
        config.tls_files.cert_file.clear();
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frps_config();
        config.tls_files.key_file.clear();
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
}

void run_path_and_injection_tests() {
    {
        auto config = valid_frpc_config();
        config.auth_token_file = "relative.token";
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.store_file = "relative-store.json";
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.tls_files.cert_file = "relative-cert.pem";
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto config = valid_frps_config();
        config.auth_token_file = "relative.token";
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frps_config();
        config.tls_files.key_file = "relative-key.pem";
        expect_error(generate_frps_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto config = valid_frpc_config();
        config.server_addr = "relay.example.test\nplugin = true";
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        config.user = "user\"\nplugin";
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
        config = valid_frpc_config();
        std::string bad_path = R"(C:\runtime-state\tok)";
        bad_path.push_back('\0');
        bad_path += "evil";
        config.auth_token_file = std::filesystem::path(bad_path);
        expect_error(generate_frpc_toml(config),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto config = valid_frpc_config();
        config.store_file = R"(C:\runtime-state\quoted"name\store.json)";
        config.admin_password = "Safe-password-16+\"\\suffix";
        const auto result = generate_frpc_toml(config);
        const std::string* toml = frp_value(result);
        RMT_CHECK(toml != nullptr);
        if (toml != nullptr) {
            RMT_CHECK(toml->find(R"(quoted\"name)") != std::string::npos);
            RMT_CHECK(toml->find(R"(16+\"\\suffix)") != std::string::npos);
            RMT_CHECK(toml->find("\nplugin") == std::string::npos);
        }
    }
}

void run_frpc_relay_authorization_tests() {
    auto config = valid_frpc_config();
    config.relay_authorization = FrpcRelayAuthorizationMetadata{
        FrpcRelayAuthorizationRole::RemoteE, "R3JhbnQtYnl0ZXM",
        "Y2hhbGxlbmdl", "c2lnbmF0dXJl"};
    const auto result = generate_frpc_toml(config);
    const auto* toml = frp_value(result);
    RMT_CHECK(toml != nullptr);
    if (toml == nullptr) {
        return;
    }
    RMT_CHECK(toml->find("metadatas.rmtRole = \"remote_e\"\n") !=
              std::string::npos);
    RMT_CHECK(toml->find(
                  "metadatas.rmtGrant = \"R3JhbnQtYnl0ZXM\"\n") !=
              std::string::npos);
    RMT_CHECK(toml->find(
                  "metadatas.rmtChallenge = \"Y2hhbGxlbmdl\"\n") !=
              std::string::npos);
    RMT_CHECK(toml->find(
                  "metadatas.rmtProof = \"c2lnbmF0dXJl\"\n") !=
              std::string::npos);

    config.relay_authorization->grant_base64url = "bad=value";
    const auto invalid = generate_frpc_toml(config);
    expect_error(invalid, FrpRuntimeErrorCode::InvalidArgument);
    const auto* error = frp_error(invalid);
    RMT_CHECK(error != nullptr &&
              error->message.find("bad=value") == std::string::npos);

    config = valid_frpc_config();
    config.relay_authorization = FrpcRelayAuthorizationMetadata{
        FrpcRelayAuthorizationRole::RemoteM, "", "Y2hhbGxlbmdl",
        "c2lnbmF0dXJl"};
    const auto remote_m = generate_frpc_toml(config);
    toml = frp_value(remote_m);
    RMT_CHECK(toml != nullptr);
    if (toml != nullptr) {
        RMT_CHECK(toml->find("metadatas.rmtRole = \"remote_m\"\n") !=
                  std::string::npos);
        RMT_CHECK(toml->find("metadatas.rmtGrant") == std::string::npos);
    }
}

void run_frps_authorization_plugin_tests() {
    auto config = valid_frps_config();
    config.authorization_plugin = FrpsAuthorizationPluginConfig{39091};
    const auto result = generate_frps_toml(config);
    const auto* toml = frp_value(result);
    RMT_CHECK(toml != nullptr);
    if (toml == nullptr) {
        return;
    }
    RMT_CHECK(toml->find("[[httpPlugins]]\n") != std::string::npos);
    RMT_CHECK(toml->find("name = \"remotetool-relay-authorizer\"\n") !=
              std::string::npos);
    RMT_CHECK(toml->find("addr = \"127.0.0.1:39091\"\n") !=
              std::string::npos);
    RMT_CHECK(toml->find("path = \"/frp-auth\"\n") !=
              std::string::npos);
    RMT_CHECK(toml->find(
                  "ops = [\"Login\", \"NewProxy\", \"NewWorkConn\"]\n") !=
              std::string::npos);

    config.authorization_plugin->loopback_port = 0;
    expect_error(generate_frps_toml(config),
                 FrpRuntimeErrorCode::InvalidArgument);
    config.authorization_plugin->loopback_port = config.admin_port;
    expect_error(generate_frps_toml(config),
                 FrpRuntimeErrorCode::InvalidArgument);
    config.authorization_plugin->loopback_port = config.bind_port;
    config.bind_addr = "127.0.0.1";
    expect_error(generate_frps_toml(config),
                 FrpRuntimeErrorCode::InvalidArgument);
}

void run_secret_error_redaction_tests() {
    {
        auto config = valid_frpc_config();
        config.admin_password = "TOP-SECRET\nINJECT";
        const auto result = generate_frpc_toml(config);
        expect_error(result, FrpRuntimeErrorCode::InvalidArgument);
        const FrpRuntimeError* error = frp_error(result);
        RMT_CHECK(error != nullptr &&
                  error->message.find("TOP-SECRET") == std::string::npos);
    }
    {
        auto config = valid_frps_config();
        config.admin_password = "SERVER-SECRET\nINJECT";
        const auto result = generate_frps_toml(config);
        expect_error(result, FrpRuntimeErrorCode::InvalidArgument);
        const FrpRuntimeError* error = frp_error(result);
        RMT_CHECK(error != nullptr &&
                  error->message.find("SERVER-SECRET") == std::string::npos);
    }
}

}  // namespace

int main() {
    run_frpc_golden_test();
    run_frps_golden_test();
    run_port_and_required_field_tests();
    run_path_and_injection_tests();
    run_frpc_relay_authorization_tests();
    run_frps_authorization_plugin_tests();
    run_secret_error_redaction_tests();

    auto& context = rmt::test::ctx();
    std::printf("frp_config_generator_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
