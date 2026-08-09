#include "rmt/frp/frp_store_models.h"

#include <algorithm>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/config/json_writer.h"
#include "rmt/config/strict_json.h"

namespace rmt::frp {
namespace {

constexpr std::uint32_t kMaximumPort = 65535;
constexpr std::size_t kMaximumNameBytes = 128;
constexpr std::size_t kMinimumSecretBytes = 32;
constexpr std::size_t kMaximumSecretBytes = 256;
constexpr std::size_t kMaximumAllowedUsers = 16;
constexpr std::size_t kMaximumListEntries = 1024;
constexpr std::size_t kMaximumResponseBytes = 1024 * 1024;

FrpRuntimeError make_error(FrpRuntimeErrorCode code, std::string message) {
    return FrpRuntimeError{code, std::move(message), 0, 0};
}

FrpRuntimeError invalid_argument(std::string message) {
    return make_error(FrpRuntimeErrorCode::InvalidArgument,
                      std::move(message));
}

FrpRuntimeError invalid_json(std::string message) {
    return make_error(FrpRuntimeErrorCode::JsonInvalid, std::move(message));
}

FrpRuntimeError unsupported_store_type() {
    return make_error(
        FrpRuntimeErrorCode::UnsupportedCapability,
        "FRP Store payload must use the STCP capability");
}

bool is_ascii_alphanumeric(char character) noexcept {
    return (character >= 'a' && character <= 'z') ||
           (character >= 'A' && character <= 'Z') ||
           (character >= '0' && character <= '9');
}

bool is_valid_name(std::string_view text) noexcept {
    if (text.empty() || text.size() > kMaximumNameBytes) {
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

bool is_valid_secret(std::string_view text) noexcept {
    if (text.size() < kMinimumSecretBytes ||
        text.size() > kMaximumSecretBytes) {
        return false;
    }
    return std::all_of(text.begin(), text.end(), [](char character) {
        const auto byte = static_cast<unsigned char>(character);
        return byte >= 0x21 && byte <= 0x7e;
    });
}

bool is_valid_port(std::uint32_t port) noexcept {
    return port >= 1 && port <= kMaximumPort;
}

std::optional<FrpRuntimeError> validate_proxy(
    const StcpProxyStoreSpec& spec, bool require_enabled = false) {
    if (require_enabled && !spec.enabled) {
        return invalid_argument("STCP proxy request must be enabled");
    }
    if (!is_valid_name(spec.name)) {
        return invalid_argument(
            "STCP proxy name must be a safe internal identifier");
    }
    if (spec.local_ip != "127.0.0.1") {
        return invalid_argument("STCP proxy local address must be loopback");
    }
    if (!is_valid_port(spec.local_port)) {
        return invalid_argument(
            "STCP proxy local port must be in range 1..65535");
    }
    if (!is_valid_secret(spec.secret_key)) {
        return invalid_argument(
            "STCP proxy secret does not satisfy the opaque-secret policy");
    }
    if (spec.allow_users.empty() ||
        spec.allow_users.size() > kMaximumAllowedUsers) {
        return invalid_argument(
            "STCP proxy allowUsers count is outside the allowed range");
    }
    for (std::size_t index = 0; index < spec.allow_users.size(); ++index) {
        if (!is_valid_name(spec.allow_users[index])) {
            return invalid_argument(
                "STCP proxy allowUsers contains an invalid identifier");
        }
        for (std::size_t earlier = 0; earlier < index; ++earlier) {
            if (spec.allow_users[earlier] == spec.allow_users[index]) {
                return invalid_argument(
                    "STCP proxy allowUsers contains a duplicate identifier");
            }
        }
    }
    return std::nullopt;
}

std::optional<FrpRuntimeError> validate_visitor(
    const StcpVisitorStoreSpec& spec, bool require_enabled = false) {
    if (require_enabled && !spec.enabled) {
        return invalid_argument("STCP visitor request must be enabled");
    }
    if (!is_valid_name(spec.name)) {
        return invalid_argument(
            "STCP visitor name must be a safe internal identifier");
    }
    if (!is_valid_name(spec.server_user)) {
        return invalid_argument(
            "STCP visitor server user must be a safe internal identifier");
    }
    if (!is_valid_name(spec.server_name)) {
        return invalid_argument(
            "STCP visitor server name must be a safe internal identifier");
    }
    if (!is_valid_secret(spec.secret_key)) {
        return invalid_argument(
            "STCP visitor secret does not satisfy the opaque-secret policy");
    }
    if (spec.bind_addr != "127.0.0.1") {
        return invalid_argument("STCP visitor bind address must be loopback");
    }
    if (!is_valid_port(spec.bind_port)) {
        return invalid_argument(
            "STCP visitor bind port must be in range 1..65535");
    }
    return std::nullopt;
}

rmt::config::JsonValue string_value(const std::string& value) {
    return rmt::config::JsonValue::make_string(value);
}

rmt::config::JsonValue string_array(const std::vector<std::string>& values) {
    rmt::config::JsonArray array;
    array.reserve(values.size());
    for (const std::string& value : values) {
        array.push_back(string_value(value));
    }
    return rmt::config::JsonValue::make_array(std::move(array));
}

FrpResult<std::string> write_payload(rmt::config::JsonValue value) {
    std::string json = rmt::config::write_json(value);
    if (json.empty()) {
        return make_error(FrpRuntimeErrorCode::InternalError,
                          "failed to serialize FRP Store payload");
    }
    return json;
}

bool has_exact_keys(
    const rmt::config::JsonValue& value,
    std::initializer_list<std::string_view> expected) noexcept {
    const rmt::config::JsonObject* object = value.try_as_object();
    if (object == nullptr || object->size() != expected.size()) {
        return false;
    }
    for (std::string_view key : expected) {
        if (!value.contains(key)) {
            return false;
        }
    }
    return true;
}

const std::string* get_string(const rmt::config::JsonValue& object,
                              std::string_view key) noexcept {
    const rmt::config::JsonValue* value = object.find(key);
    return value == nullptr ? nullptr : value->try_as_string();
}

std::optional<bool> get_bool(const rmt::config::JsonValue& object,
                             std::string_view key) noexcept {
    const rmt::config::JsonValue* value = object.find(key);
    return value == nullptr ? std::nullopt : value->as_bool();
}

std::optional<std::uint32_t> get_port(
    const rmt::config::JsonValue& object,
    std::string_view key) noexcept {
    const rmt::config::JsonValue* value = object.find(key);
    if (value == nullptr) {
        return std::nullopt;
    }
    const std::optional<long long> integer = value->as_int();
    if (!integer.has_value() || *integer < 1 ||
        *integer > static_cast<long long>(kMaximumPort)) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(*integer);
}

FrpResult<rmt::config::JsonValue> parse_document(std::string_view json) {
    if (json.empty() || json.size() > kMaximumResponseBytes) {
        return invalid_json("FRP Store response size is invalid");
    }
    const rmt::config::JsonParseResult result = rmt::config::parse_json(
        json, rmt::config::JsonParseLimits{16, 20000});
    if (const auto* error = rmt::config::try_get_json_error(result)) {
        return invalid_json("FRP Store response is not strict JSON at byte " +
                            std::to_string(error->offset));
    }
    return *rmt::config::try_get_json_value(result);
}

FrpResult<StcpProxyStoreSpec> parse_proxy_value(
    const rmt::config::JsonValue& root) {
    if (root.try_as_object() == nullptr) {
        return invalid_json("FRP Store proxy response must be an object");
    }
    const std::string* outer_type = get_string(root, "type");
    if (outer_type != nullptr && *outer_type != "stcp") {
        return unsupported_store_type();
    }
    if (!has_exact_keys(root, {"name", "type", "stcp"})) {
        return invalid_json("FRP Store proxy response shape is invalid");
    }

    const std::string* outer_name = get_string(root, "name");
    const rmt::config::JsonValue* block = root.find("stcp");
    if (outer_name == nullptr || outer_type == nullptr || block == nullptr) {
        return invalid_json("FRP Store proxy response fields have invalid types");
    }
    if (!has_exact_keys(*block,
                        {"name", "type", "enabled", "transport",
                         "loadBalancer", "healthCheck", "localIP",
                         "localPort", "plugin", "secretKey",
                         "allowUsers"})) {
        return invalid_json("FRP Store STCP proxy block shape is invalid");
    }

    const std::string* inner_name = get_string(*block, "name");
    const std::string* inner_type = get_string(*block, "type");
    const std::string* local_ip = get_string(*block, "localIP");
    const std::string* secret_key = get_string(*block, "secretKey");
    const std::optional<bool> enabled = get_bool(*block, "enabled");
    const std::optional<std::uint32_t> local_port =
        get_port(*block, "localPort");
    const rmt::config::JsonValue* allow_users_value =
        block->find("allowUsers");
    const rmt::config::JsonArray* allow_users =
        allow_users_value == nullptr ? nullptr
                                     : allow_users_value->try_as_array();
    const rmt::config::JsonValue* transport = block->find("transport");
    const rmt::config::JsonValue* load_balancer =
        block->find("loadBalancer");
    const rmt::config::JsonValue* health_check = block->find("healthCheck");
    const rmt::config::JsonValue* plugin = block->find("plugin");
    const std::string* bandwidth_limit =
        transport == nullptr ? nullptr
                             : get_string(*transport, "bandwidthLimit");
    const std::string* load_balancer_group =
        load_balancer == nullptr ? nullptr
                                 : get_string(*load_balancer, "group");
    const std::string* health_check_type =
        health_check == nullptr ? nullptr
                                : get_string(*health_check, "type");
    const rmt::config::JsonValue* health_interval =
        health_check == nullptr ? nullptr
                                : health_check->find("intervalSeconds");
    if (inner_name == nullptr || inner_type == nullptr ||
        local_ip == nullptr || secret_key == nullptr ||
        !enabled.has_value() || !local_port.has_value() ||
        allow_users == nullptr || *inner_name != *outer_name ||
        *inner_type != "stcp" || transport == nullptr ||
        !has_exact_keys(*transport, {"bandwidthLimit"}) ||
        bandwidth_limit == nullptr || !bandwidth_limit->empty() ||
        load_balancer == nullptr ||
        !has_exact_keys(*load_balancer, {"group"}) ||
        load_balancer_group == nullptr || !load_balancer_group->empty() ||
        health_check == nullptr ||
        !has_exact_keys(*health_check, {"type", "intervalSeconds"}) ||
        health_check_type == nullptr || !health_check_type->empty() ||
        health_interval == nullptr ||
        health_interval->as_int() != std::optional<long long>(0) ||
        plugin == nullptr || !plugin->is_null()) {
        return invalid_json("FRP Store STCP proxy fields are inconsistent");
    }

    StcpProxyStoreSpec spec;
    spec.name = *outer_name;
    spec.local_ip = *local_ip;
    spec.local_port = *local_port;
    spec.secret_key = *secret_key;
    spec.enabled = *enabled;
    if (allow_users->size() > kMaximumAllowedUsers) {
        return invalid_json("FRP Store STCP proxy allowUsers is too large");
    }
    for (const rmt::config::JsonValue& user_value : *allow_users) {
        const std::string* user = user_value.try_as_string();
        if (user == nullptr) {
            return invalid_json(
                "FRP Store STCP proxy allowUsers has an invalid type");
        }
        spec.allow_users.push_back(*user);
    }

    if (validate_proxy(spec).has_value()) {
        return invalid_json("FRP Store STCP proxy violates product policy");
    }
    return spec;
}

FrpResult<StcpVisitorStoreSpec> parse_visitor_value(
    const rmt::config::JsonValue& root) {
    if (root.try_as_object() == nullptr) {
        return invalid_json("FRP Store visitor response must be an object");
    }
    const std::string* outer_type = get_string(root, "type");
    if (outer_type != nullptr && *outer_type != "stcp") {
        return unsupported_store_type();
    }
    if (!has_exact_keys(root, {"name", "type", "stcp"})) {
        return invalid_json("FRP Store visitor response shape is invalid");
    }

    const std::string* outer_name = get_string(root, "name");
    const rmt::config::JsonValue* block = root.find("stcp");
    if (outer_name == nullptr || outer_type == nullptr || block == nullptr) {
        return invalid_json(
            "FRP Store visitor response fields have invalid types");
    }
    if (!has_exact_keys(*block,
                        {"name", "type", "enabled", "transport",
                         "secretKey", "serverUser", "serverName",
                         "bindAddr", "bindPort", "plugin"})) {
        return invalid_json("FRP Store STCP visitor block shape is invalid");
    }

    const std::string* inner_name = get_string(*block, "name");
    const std::string* inner_type = get_string(*block, "type");
    const std::string* secret_key = get_string(*block, "secretKey");
    const std::string* server_user = get_string(*block, "serverUser");
    const std::string* server_name = get_string(*block, "serverName");
    const std::string* bind_addr = get_string(*block, "bindAddr");
    const std::optional<bool> enabled = get_bool(*block, "enabled");
    const std::optional<std::uint32_t> bind_port =
        get_port(*block, "bindPort");
    const rmt::config::JsonValue* transport = block->find("transport");
    const rmt::config::JsonValue* plugin = block->find("plugin");
    if (inner_name == nullptr || inner_type == nullptr ||
        secret_key == nullptr || server_user == nullptr ||
        server_name == nullptr || bind_addr == nullptr ||
        !enabled.has_value() || !bind_port.has_value() ||
        *inner_name != *outer_name || *inner_type != "stcp" ||
        transport == nullptr || !has_exact_keys(*transport, {}) ||
        plugin == nullptr || !plugin->is_null()) {
        return invalid_json("FRP Store STCP visitor fields are inconsistent");
    }

    StcpVisitorStoreSpec spec;
    spec.name = *outer_name;
    spec.server_user = *server_user;
    spec.server_name = *server_name;
    spec.secret_key = *secret_key;
    spec.bind_addr = *bind_addr;
    spec.bind_port = *bind_port;
    spec.enabled = *enabled;
    if (validate_visitor(spec).has_value()) {
        return invalid_json("FRP Store STCP visitor violates product policy");
    }
    return spec;
}

template <typename Spec, typename Parser>
FrpResult<std::vector<Spec>> parse_list(
    std::string_view json,
    std::string_view root_key,
    Parser parser) {
    const auto document = parse_document(json);
    const auto* root = frp_value(document);
    if (root == nullptr) {
        return *frp_error(document);
    }
    if (!has_exact_keys(*root, {root_key})) {
        return invalid_json("FRP Store list response shape is invalid");
    }
    const rmt::config::JsonValue* entries_value = root->find(root_key);
    const rmt::config::JsonArray* entries =
        entries_value == nullptr ? nullptr : entries_value->try_as_array();
    if (entries == nullptr || entries->size() > kMaximumListEntries) {
        return invalid_json("FRP Store list response entries are invalid");
    }

    std::vector<Spec> parsed;
    parsed.reserve(entries->size());
    for (const rmt::config::JsonValue& entry : *entries) {
        auto result = parser(entry);
        const auto* value = frp_value(result);
        if (value == nullptr) {
            return *frp_error(result);
        }
        for (const Spec& existing : parsed) {
            if (existing.name == value->name) {
                return invalid_json(
                    "FRP Store list response contains a duplicate name");
            }
        }
        parsed.push_back(*value);
    }
    return parsed;
}

}  // namespace

FrpResult<std::string> serialize_stcp_proxy_store_request(
    const StcpProxyStoreSpec& spec) {
    if (const auto error = validate_proxy(spec, true)) {
        return *error;
    }

    rmt::config::JsonObject stcp;
    stcp.emplace_back("enabled",
                      rmt::config::JsonValue::make_bool(spec.enabled));
    stcp.emplace_back("localIP", string_value(spec.local_ip));
    stcp.emplace_back(
        "localPort",
        rmt::config::JsonValue::make_int(
            static_cast<long long>(spec.local_port)));
    stcp.emplace_back("secretKey", string_value(spec.secret_key));
    stcp.emplace_back("allowUsers", string_array(spec.allow_users));

    rmt::config::JsonObject root;
    root.emplace_back("name", string_value(spec.name));
    root.emplace_back("type", string_value("stcp"));
    root.emplace_back("stcp",
                      rmt::config::JsonValue::make_object(std::move(stcp)));
    return write_payload(rmt::config::JsonValue::make_object(std::move(root)));
}

FrpResult<std::string> serialize_stcp_visitor_store_request(
    const StcpVisitorStoreSpec& spec) {
    if (const auto error = validate_visitor(spec, true)) {
        return *error;
    }

    rmt::config::JsonObject stcp;
    stcp.emplace_back("enabled",
                      rmt::config::JsonValue::make_bool(spec.enabled));
    stcp.emplace_back("secretKey", string_value(spec.secret_key));
    stcp.emplace_back("serverUser", string_value(spec.server_user));
    stcp.emplace_back("serverName", string_value(spec.server_name));
    stcp.emplace_back("bindAddr", string_value(spec.bind_addr));
    stcp.emplace_back(
        "bindPort",
        rmt::config::JsonValue::make_int(
            static_cast<long long>(spec.bind_port)));

    rmt::config::JsonObject root;
    root.emplace_back("name", string_value(spec.name));
    root.emplace_back("type", string_value("stcp"));
    root.emplace_back("stcp",
                      rmt::config::JsonValue::make_object(std::move(stcp)));
    return write_payload(rmt::config::JsonValue::make_object(std::move(root)));
}

FrpResult<StcpProxyStoreSpec> parse_stcp_proxy_store_response(
    std::string_view json) {
    const auto document = parse_document(json);
    const auto* root = frp_value(document);
    return root == nullptr ? FrpResult<StcpProxyStoreSpec>(*frp_error(document))
                           : parse_proxy_value(*root);
}

FrpResult<StcpVisitorStoreSpec> parse_stcp_visitor_store_response(
    std::string_view json) {
    const auto document = parse_document(json);
    const auto* root = frp_value(document);
    return root == nullptr
               ? FrpResult<StcpVisitorStoreSpec>(*frp_error(document))
               : parse_visitor_value(*root);
}

FrpResult<std::vector<StcpProxyStoreSpec>>
parse_stcp_proxy_store_list_response(std::string_view json) {
    return parse_list<StcpProxyStoreSpec>(json, "proxies", parse_proxy_value);
}

FrpResult<std::vector<StcpVisitorStoreSpec>>
parse_stcp_visitor_store_list_response(std::string_view json) {
    return parse_list<StcpVisitorStoreSpec>(json, "visitors",
                                            parse_visitor_value);
}

FrpResult<FrpSuccess> validate_stcp_store_pair(
    const StcpProxyStoreSpec& proxy,
    const StcpVisitorStoreSpec& visitor) {
    if (const auto error = validate_proxy(proxy, true)) {
        return *error;
    }
    if (const auto error = validate_visitor(visitor, true)) {
        return *error;
    }
    if (visitor.server_name != proxy.name) {
        return invalid_argument(
            "STCP visitor server name does not match the proxy name");
    }
    if (visitor.secret_key != proxy.secret_key) {
        return invalid_argument(
            "STCP proxy and visitor route secrets do not match");
    }
    if (std::find(proxy.allow_users.begin(), proxy.allow_users.end(),
                  visitor.server_user) == proxy.allow_users.end()) {
        return invalid_argument(
            "STCP visitor server user is not allowed by the proxy");
    }
    return FrpSuccess{};
}

}  // namespace rmt::frp
