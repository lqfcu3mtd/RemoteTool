#include "rmt/frp/frp_config_generator.h"

#include <algorithm>
#include <sstream>
#include <string>
#include <string_view>

namespace rmt::frp {
namespace {

constexpr std::uint32_t kMaximumPort = 65535;

FrpRuntimeError invalid_argument(std::string message) {
    return FrpRuntimeError{
        FrpRuntimeErrorCode::InvalidArgument, std::move(message), 0, 0};
}

bool is_valid_utf8_without_controls(std::string_view text) noexcept {
    std::size_t index = 0;
    while (index < text.size()) {
        const auto first = static_cast<unsigned char>(text[index]);
        if (first <= 0x7f) {
            if (first < 0x20 || first == 0x7f) {
                return false;
            }
            ++index;
            continue;
        }

        std::size_t continuation_count = 0;
        std::uint32_t codepoint = 0;
        std::uint32_t minimum = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            continuation_count = 1;
            codepoint = first & 0x1f;
            minimum = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            continuation_count = 2;
            codepoint = first & 0x0f;
            minimum = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            continuation_count = 3;
            codepoint = first & 0x07;
            minimum = 0x10000;
        } else {
            return false;
        }

        if (index + continuation_count >= text.size()) {
            return false;
        }
        for (std::size_t offset = 1; offset <= continuation_count; ++offset) {
            const auto byte =
                static_cast<unsigned char>(text[index + offset]);
            if ((byte & 0xc0) != 0x80) {
                return false;
            }
            codepoint = (codepoint << 6) | (byte & 0x3f);
        }
        if (codepoint < minimum || codepoint > 0x10ffff ||
            (codepoint >= 0xd800 && codepoint <= 0xdfff)) {
            return false;
        }
        index += continuation_count + 1;
    }
    return true;
}

bool is_ascii_alphanumeric(char character) noexcept {
    return (character >= 'a' && character <= 'z') ||
           (character >= 'A' && character <= 'Z') ||
           (character >= '0' && character <= '9');
}

bool is_valid_identifier(std::string_view text) noexcept {
    if (text.empty() || text.size() > 128) {
        return false;
    }
    for (char character : text) {
        if (!(is_ascii_alphanumeric(character) || character == '.' ||
              character == '_' || character == '-')) {
            return false;
        }
    }
    return true;
}

bool is_valid_opaque_client_id(std::string_view text) noexcept {
    return text.size() >= 32 && is_valid_identifier(text);
}

bool is_base64url_without_padding(std::string_view text,
                                  std::size_t maximum_size) noexcept {
    if (text.empty() || text.size() > maximum_size) {
        return false;
    }
    return std::all_of(text.begin(), text.end(), [](char character) {
        return is_ascii_alphanumeric(character) || character == '-' ||
               character == '_';
    });
}

bool is_valid_admin_password(std::string_view text) noexcept {
    return text.size() >= 16 && text.size() <= 256 &&
           is_valid_utf8_without_controls(text);
}

bool is_valid_dns_name(std::string_view text) noexcept {
    if (text.empty() || text.size() > 253 || text.front() == '.' ||
        text.back() == '.') {
        return false;
    }

    std::size_t label_size = 0;
    bool previous_hyphen = false;
    for (char character : text) {
        if (character == '.') {
            if (label_size == 0 || previous_hyphen) {
                return false;
            }
            label_size = 0;
            previous_hyphen = false;
            continue;
        }

        if (!(is_ascii_alphanumeric(character) || character == '-')) {
            return false;
        }
        if (label_size == 0 && character == '-') {
            return false;
        }
        ++label_size;
        if (label_size > 63) {
            return false;
        }
        previous_hyphen = character == '-';
    }
    return label_size != 0 && !previous_hyphen;
}

bool is_valid_ipv4(std::string_view text) noexcept {
    std::size_t index = 0;
    for (int part = 0; part < 4; ++part) {
        if (index >= text.size()) {
            return false;
        }
        const std::size_t first_digit = index;
        unsigned value = 0;
        while (index < text.size() && text[index] >= '0' &&
               text[index] <= '9') {
            value = value * 10 + static_cast<unsigned>(text[index] - '0');
            ++index;
            if (index - first_digit > 3) {
                return false;
            }
        }
        if (index == first_digit || value > 255 ||
            (index - first_digit > 1 && text[first_digit] == '0')) {
            return false;
        }
        if (part == 3) {
            return index == text.size();
        }
        if (index >= text.size() || text[index] != '.') {
            return false;
        }
        ++index;
    }
    return false;
}

bool is_valid_server_address(std::string_view text) noexcept {
    return is_valid_ipv4(text) || is_valid_dns_name(text);
}

bool is_valid_port(std::uint32_t port) noexcept {
    return port >= 1 && port <= kMaximumPort;
}

std::string toml_quote(std::string_view text) {
    std::string output;
    output.reserve(text.size() + 2);
    output.push_back('"');
    for (char character : text) {
        if (character == '"' || character == '\\') {
            output.push_back('\\');
        }
        output.push_back(character);
    }
    output.push_back('"');
    return output;
}

FrpResult<std::string> path_text(const std::filesystem::path& path,
                                 std::string_view field_name) {
    if (path.empty() || !path.is_absolute()) {
        return invalid_argument(std::string(field_name) +
                                " must be an absolute path");
    }

    try {
        const std::string text = path.u8string();
        if (text.empty() || !is_valid_utf8_without_controls(text)) {
            return invalid_argument(std::string(field_name) +
                                    " contains invalid path text");
        }
        return text;
    } catch (...) {
        return invalid_argument(std::string(field_name) +
                                " could not be converted to UTF-8");
    }
}

struct ValidatedTlsPaths {
    std::string trusted_ca_file;
    std::string cert_file;
    std::string key_file;
};

template <typename TlsFiles>
FrpResult<ValidatedTlsPaths> collect_tls_paths(const TlsFiles& files) {
    const auto ca = path_text(files.trusted_ca_file, "TLS trusted CA file");
    if (const auto* error = frp_error(ca)) {
        return *error;
    }
    const auto cert = path_text(files.cert_file, "TLS certificate file");
    if (const auto* error = frp_error(cert)) {
        return *error;
    }
    const auto key = path_text(files.key_file, "TLS private key file");
    if (const auto* error = frp_error(key)) {
        return *error;
    }
    return ValidatedTlsPaths{*frp_value(ca), *frp_value(cert),
                             *frp_value(key)};
}

void append_tls_file_paths(std::ostringstream& output,
                           const ValidatedTlsPaths& paths) {
    output << "transport.tls.trustedCaFile = "
           << toml_quote(paths.trusted_ca_file) << '\n'
           << "transport.tls.certFile = " << toml_quote(paths.cert_file)
           << '\n'
           << "transport.tls.keyFile = " << toml_quote(paths.key_file)
           << '\n';
}

void append_client_tls(std::ostringstream& output,
                       const ValidatedTlsPaths& paths,
                       std::string_view server_name) {
    output << "transport.tls.enable = true\n"
           << "transport.tls.disableCustomTLSFirstByte = true\n";
    append_tls_file_paths(output, paths);
    output << "transport.tls.serverName = "
           << toml_quote(server_name) << '\n';
}

void append_server_tls(std::ostringstream& output,
                       const ValidatedTlsPaths& paths) {
    output << "transport.tls.force = true\n";
    append_tls_file_paths(output, paths);
}

void append_token_file(std::ostringstream& output,
                       std::string_view token_file) {
    output << "auth.method = \"token\"\n"
           << "auth.additionalScopes = [\"HeartBeats\", \"NewWorkConns\"]\n"
           << "auth.tokenSource.type = \"file\"\n"
           << "auth.tokenSource.file.path = " << toml_quote(token_file)
           << '\n';
}

void append_admin(std::ostringstream& output,
                  std::uint32_t admin_port,
                  std::string_view admin_user,
                  std::string_view admin_password) {
    output << "webServer.addr = \"127.0.0.1\"\n"
           << "webServer.port = " << admin_port << '\n'
           << "webServer.user = " << toml_quote(admin_user) << '\n'
           << "webServer.password = " << toml_quote(admin_password) << '\n'
           << "webServer.pprofEnable = false\n";
}

}  // namespace

FrpResult<std::string> generate_frpc_toml(const FrpcBaseConfig& config) {
    if (!is_valid_server_address(config.server_addr) ||
        config.server_addr == "0.0.0.0") {
        return invalid_argument(
            "frpc server address must be a concrete IPv4 address or DNS name");
    }
    if (!is_valid_port(config.server_port)) {
        return invalid_argument("frpc server port must be in range 1..65535");
    }
    if (!is_valid_identifier(config.user)) {
        return invalid_argument("frpc user must be a safe internal identifier");
    }
    if (!is_valid_opaque_client_id(config.client_id)) {
        return invalid_argument(
            "frpc client ID must be a high-entropy opaque identifier");
    }
    if (!is_valid_port(config.admin_port)) {
        return invalid_argument("frpc admin port must be in range 1..65535");
    }
    if (!is_valid_identifier(config.admin_user)) {
        return invalid_argument("frpc admin user must be a safe identifier");
    }
    if (!is_valid_admin_password(config.admin_password)) {
        return invalid_argument(
            "frpc admin password does not satisfy the local credential policy");
    }
    if (!is_valid_dns_name(config.tls_files.server_name)) {
        return invalid_argument("TLS server name must be a valid DNS name");
    }
    if (config.relay_authorization.has_value()) {
        const auto& authorization = *config.relay_authorization;
        const bool grant_valid =
            authorization.role == FrpcRelayAuthorizationRole::RemoteM
                ? authorization.grant_base64url.empty()
                : is_base64url_without_padding(
                      authorization.grant_base64url, 16U * 1024U);
        if (!grant_valid ||
            !is_base64url_without_padding(
                authorization.challenge_base64url, 1024U) ||
            !is_base64url_without_padding(
                authorization.possession_proof_base64url, 2048U)) {
            return invalid_argument(
                "frpc relay authorization metadata is invalid");
        }
    }
    const auto tls_paths = collect_tls_paths(config.tls_files);
    if (const auto* error = frp_error(tls_paths)) {
        return *error;
    }

    const auto token =
        path_text(config.auth_token_file, "authentication token file");
    if (const auto* error = frp_error(token)) {
        return *error;
    }
    const auto store = path_text(config.store_file, "FRP Store file");
    if (const auto* error = frp_error(store)) {
        return *error;
    }

    std::ostringstream output;
    output << "serverAddr = " << toml_quote(config.server_addr) << '\n'
           << "serverPort = " << config.server_port << '\n'
           << "user = " << toml_quote(config.user) << '\n'
           << "clientID = " << toml_quote(config.client_id) << '\n'
           << "loginFailExit = false\n"
           << "log.to = \"console\"\n"
           << "log.level = \"info\"\n"
           << "log.disablePrintColor = true\n"
           << "transport.protocol = \"tcp\"\n"
           << "transport.wireProtocol = \"v2\"\n";
    append_client_tls(output, *frp_value(tls_paths),
                      config.tls_files.server_name);
    append_admin(output, config.admin_port, config.admin_user,
                 config.admin_password);
    append_token_file(output, *frp_value(token));
    output << "store.path = " << toml_quote(*frp_value(store)) << '\n';
    if (config.relay_authorization.has_value()) {
        const auto& authorization = *config.relay_authorization;
        output << "metadatas.rmtRole = "
               << toml_quote(
                      authorization.role ==
                              FrpcRelayAuthorizationRole::RemoteM
                          ? "remote_m"
                          : "remote_e")
               << '\n';
        if (authorization.role == FrpcRelayAuthorizationRole::RemoteE) {
            output << "metadatas.rmtGrant = "
                   << toml_quote(authorization.grant_base64url) << '\n';
        }
        output << "metadatas.rmtChallenge = "
               << toml_quote(authorization.challenge_base64url) << '\n'
               << "metadatas.rmtProof = "
               << toml_quote(authorization.possession_proof_base64url)
               << '\n';
    }
    return output.str();
}

FrpResult<std::string> generate_frps_toml(const FrpsBaseConfig& config) {
    if (!is_valid_ipv4(config.bind_addr)) {
        return invalid_argument("frps bind address must be an IPv4 literal");
    }
    if (!is_valid_port(config.bind_port)) {
        return invalid_argument("frps bind port must be in range 1..65535");
    }
    if (config.proxy_bind_addr != "127.0.0.1") {
        return invalid_argument("frps proxy bind address must be loopback");
    }
    if (!is_valid_port(config.admin_port)) {
        return invalid_argument("frps admin port must be in range 1..65535");
    }
    if (!is_valid_identifier(config.admin_user)) {
        return invalid_argument("frps admin user must be a safe identifier");
    }
    if (!is_valid_admin_password(config.admin_password)) {
        return invalid_argument(
            "frps admin password does not satisfy the local credential policy");
    }
    if (config.admin_port == config.bind_port &&
        config.bind_addr == "127.0.0.1") {
        return invalid_argument("frps public and admin ports must be distinct");
    }
    if (config.authorization_plugin.has_value()) {
        const auto plugin_port =
            config.authorization_plugin->loopback_port;
        if (!is_valid_port(plugin_port)) {
            return invalid_argument(
                "frps authorization plugin port must be in range 1..65535");
        }
        if (plugin_port == config.admin_port ||
            (plugin_port == config.bind_port &&
             config.bind_addr == "127.0.0.1")) {
            return invalid_argument(
                "frps authorization plugin port must be distinct");
        }
    }
    const auto tls_paths = collect_tls_paths(config.tls_files);
    if (const auto* error = frp_error(tls_paths)) {
        return *error;
    }

    const auto token =
        path_text(config.auth_token_file, "authentication token file");
    if (const auto* error = frp_error(token)) {
        return *error;
    }

    std::ostringstream output;
    output << "bindAddr = " << toml_quote(config.bind_addr) << '\n'
           << "bindPort = " << config.bind_port << '\n'
           << "proxyBindAddr = \"127.0.0.1\"\n"
           << "log.to = \"console\"\n"
           << "log.level = \"info\"\n"
           << "log.disablePrintColor = true\n"
           << "detailedErrorsToClient = false\n"
           << "enablePrometheus = false\n";
    append_server_tls(output, *frp_value(tls_paths));
    append_admin(output, config.admin_port, config.admin_user,
                 config.admin_password);
    append_token_file(output, *frp_value(token));
    if (config.authorization_plugin.has_value()) {
        output << "[[httpPlugins]]\n"
               << "name = \"remotetool-relay-authorizer\"\n"
               << "addr = \"127.0.0.1:"
               << config.authorization_plugin->loopback_port << "\"\n"
               << "path = \"/frp-auth\"\n"
               << "ops = [\"Login\", \"NewProxy\", \"NewWorkConn\"]\n";
    }
    return output.str();
}

}  // namespace rmt::frp
