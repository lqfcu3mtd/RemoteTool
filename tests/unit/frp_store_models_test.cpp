#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "rmt/frp/frp_store_models.h"
#include "rmt/test.h"

using namespace rmt::frp;

namespace {

constexpr std::string_view kSecret =
    "f43b1e97794b42e79190c3d8b4c58bd35c8028d0dfe94aecb28a9f9ae46fc143";

StcpProxyStoreSpec valid_proxy(std::string name = "px_01") {
    StcpProxyStoreSpec spec;
    spec.name = std::move(name);
    spec.local_port = 31001;
    spec.secret_key = std::string(kSecret);
    spec.allow_users = {"u_remote_m"};
    return spec;
}

StcpVisitorStoreSpec valid_visitor(std::string name = "vs_01") {
    StcpVisitorStoreSpec spec;
    spec.name = std::move(name);
    spec.server_user = "u_remote_m";
    spec.server_name = "px_01";
    spec.secret_key = std::string(kSecret);
    spec.bind_port = 32001;
    return spec;
}

std::string proxy_response(std::string_view name = "px_01",
                           std::string_view secret = kSecret,
                           std::string_view user = "u_remote_m") {
    return "{\"name\":\"" + std::string(name) +
           "\",\"type\":\"stcp\",\"stcp\":{"
           "\"name\":\"" + std::string(name) +
           "\",\"type\":\"stcp\",\"enabled\":true,"
           "\"transport\":{\"bandwidthLimit\":\"\"},"
           "\"loadBalancer\":{\"group\":\"\"},"
           "\"healthCheck\":{\"type\":\"\",\"intervalSeconds\":0},"
           "\"localIP\":\"127.0.0.1\",\"localPort\":31001,"
           "\"plugin\":null,\"secretKey\":\"" +
           std::string(secret) + "\",\"allowUsers\":[\"" +
           std::string(user) + "\"]}}";
}

std::string visitor_response(std::string_view name = "vs_01",
                             std::string_view server_name = "px_01",
                             std::string_view secret = kSecret,
                             std::string_view user = "u_remote_m") {
    return "{\"name\":\"" + std::string(name) +
           "\",\"type\":\"stcp\",\"stcp\":{"
           "\"name\":\"" + std::string(name) +
           "\",\"type\":\"stcp\",\"enabled\":true,"
           "\"transport\":{},\"secretKey\":\"" +
           std::string(secret) + "\",\"serverUser\":\"" +
           std::string(user) + "\",\"serverName\":\"" +
           std::string(server_name) +
           "\",\"bindAddr\":\"127.0.0.1\",\"bindPort\":32001,"
           "\"plugin\":null}}";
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

void replace_once(std::string& text,
                  std::string_view from,
                  std::string_view to) {
    const std::size_t position = text.find(from);
    RMT_CHECK(position != std::string::npos);
    if (position != std::string::npos) {
        text.replace(position, from.size(), to);
    }
}

void run_request_golden_tests() {
    const auto proxy_result =
        serialize_stcp_proxy_store_request(valid_proxy());
    const std::string* proxy = frp_value(proxy_result);
    RMT_CHECK(proxy != nullptr);
    if (proxy != nullptr) {
        const std::string expected =
            "{\"name\":\"px_01\",\"type\":\"stcp\",\"stcp\":{"
            "\"enabled\":true,\"localIP\":\"127.0.0.1\","
            "\"localPort\":31001,\"secretKey\":\"" +
            std::string(kSecret) +
            "\",\"allowUsers\":[\"u_remote_m\"]}}";
        RMT_CHECK(*proxy == expected);
        RMT_CHECK(proxy->find("target") == std::string::npos);
        RMT_CHECK(proxy->find("mapping") == std::string::npos);
        RMT_CHECK(proxy->find("plugin") == std::string::npos);
        RMT_CHECK(proxy->find("metadata") == std::string::npos);
    }

    const auto visitor_result =
        serialize_stcp_visitor_store_request(valid_visitor());
    const std::string* visitor = frp_value(visitor_result);
    RMT_CHECK(visitor != nullptr);
    if (visitor != nullptr) {
        const std::string expected =
            "{\"name\":\"vs_01\",\"type\":\"stcp\",\"stcp\":{"
            "\"enabled\":true,\"secretKey\":\"" +
            std::string(kSecret) +
            "\",\"serverUser\":\"u_remote_m\","
            "\"serverName\":\"px_01\","
            "\"bindAddr\":\"127.0.0.1\",\"bindPort\":32001}}";
        RMT_CHECK(*visitor == expected);
        RMT_CHECK(visitor->find("target") == std::string::npos);
        RMT_CHECK(visitor->find("plugin") == std::string::npos);
        RMT_CHECK(visitor->find("metadata") == std::string::npos);
    }
}

void run_request_validation_tests() {
    {
        auto spec = valid_proxy();
        spec.name.clear();
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec = valid_proxy(std::string(129, 'a'));
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec = valid_proxy("display name");
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec = valid_proxy("nonascii-\xc3\xa9");
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto spec = valid_proxy();
        spec.local_port = 0;
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec.local_port = 65536;
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec.local_port = 65535;
        const auto boundary = serialize_stcp_proxy_store_request(spec);
        RMT_CHECK(frp_value(boundary) != nullptr);
        spec = valid_proxy();
        spec.local_ip = "0.0.0.0";
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto spec = valid_proxy();
        spec.secret_key = "short-secret";
        const auto result = serialize_stcp_proxy_store_request(spec);
        expect_error(result, FrpRuntimeErrorCode::InvalidArgument);
        const FrpRuntimeError* error = frp_error(result);
        RMT_CHECK(error != nullptr &&
                  error->message.find("short-secret") == std::string::npos);
        spec = valid_proxy();
        spec.secret_key[10] = '\n';
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto spec = valid_proxy();
        spec.allow_users.clear();
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec.allow_users = {"u_remote_m", "u_remote_m"};
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec.allow_users = {"bad user"};
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec.allow_users.assign(17, "u");
        expect_error(serialize_stcp_proxy_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto spec = valid_visitor();
        spec.name = "visitor\nplugin";
        expect_error(serialize_stcp_visitor_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec = valid_visitor();
        spec.server_user.clear();
        expect_error(serialize_stcp_visitor_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec = valid_visitor();
        spec.server_name = "target/address";
        expect_error(serialize_stcp_visitor_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec = valid_visitor();
        spec.bind_addr = "0.0.0.0";
        expect_error(serialize_stcp_visitor_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
        spec = valid_visitor();
        spec.bind_port = 65536;
        expect_error(serialize_stcp_visitor_store_request(spec),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto proxy = valid_proxy();
        proxy.enabled = false;
        expect_error(serialize_stcp_proxy_store_request(proxy),
                     FrpRuntimeErrorCode::InvalidArgument);
        auto visitor = valid_visitor();
        visitor.enabled = false;
        expect_error(serialize_stcp_visitor_store_request(visitor),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
}

void run_response_and_roundtrip_tests() {
    const auto proxy_result =
        parse_stcp_proxy_store_response(proxy_response());
    const StcpProxyStoreSpec* proxy = frp_value(proxy_result);
    RMT_CHECK(proxy != nullptr);
    if (proxy != nullptr) {
        RMT_CHECK(proxy->name == "px_01");
        RMT_CHECK(proxy->local_ip == "127.0.0.1");
        RMT_CHECK(proxy->local_port == 31001);
        RMT_CHECK(proxy->secret_key == kSecret);
        RMT_CHECK(proxy->allow_users == std::vector<std::string>{"u_remote_m"});
        RMT_CHECK(proxy->enabled);
        const auto roundtrip = serialize_stcp_proxy_store_request(*proxy);
        const auto golden = serialize_stcp_proxy_store_request(valid_proxy());
        RMT_CHECK(frp_value(roundtrip) != nullptr);
        RMT_CHECK(frp_value(golden) != nullptr);
        if (frp_value(roundtrip) != nullptr && frp_value(golden) != nullptr) {
            RMT_CHECK(*frp_value(roundtrip) == *frp_value(golden));
        }
    }

    const auto visitor_result =
        parse_stcp_visitor_store_response(visitor_response());
    const StcpVisitorStoreSpec* visitor = frp_value(visitor_result);
    RMT_CHECK(visitor != nullptr);
    if (visitor != nullptr) {
        RMT_CHECK(visitor->name == "vs_01");
        RMT_CHECK(visitor->server_user == "u_remote_m");
        RMT_CHECK(visitor->server_name == "px_01");
        RMT_CHECK(visitor->secret_key == kSecret);
        RMT_CHECK(visitor->bind_addr == "127.0.0.1");
        RMT_CHECK(visitor->bind_port == 32001);
        RMT_CHECK(visitor->enabled);
        const auto roundtrip = serialize_stcp_visitor_store_request(*visitor);
        const auto golden =
            serialize_stcp_visitor_store_request(valid_visitor());
        RMT_CHECK(frp_value(roundtrip) != nullptr);
        RMT_CHECK(frp_value(golden) != nullptr);
        if (frp_value(roundtrip) != nullptr && frp_value(golden) != nullptr) {
            RMT_CHECK(*frp_value(roundtrip) == *frp_value(golden));
        }
    }

    {
        std::string disabled = proxy_response();
        replace_once(disabled, "\"enabled\":true", "\"enabled\":false");
        const auto result = parse_stcp_proxy_store_response(disabled);
        const auto* value = frp_value(result);
        RMT_CHECK(value != nullptr);
        RMT_CHECK(value != nullptr && !value->enabled);
    }
}

void run_strict_response_tests() {
    expect_error(parse_stcp_proxy_store_response("{"),
                 FrpRuntimeErrorCode::JsonInvalid);
    expect_error(parse_stcp_proxy_store_response(""),
                 FrpRuntimeErrorCode::JsonInvalid);
    expect_error(parse_stcp_proxy_store_response("[]"),
                 FrpRuntimeErrorCode::JsonInvalid);
    expect_error(parse_stcp_proxy_store_response(
                     "{\"name\":\"px_01\",\"name\":\"px_01\","
                     "\"type\":\"stcp\",\"stcp\":{}}"),
                 FrpRuntimeErrorCode::JsonInvalid);
    expect_error(parse_stcp_proxy_store_response(
                     "{\"name\":\"px_01\",\"type\":\"stcp\","
                     "\"stcp\":{},}"),
                 FrpRuntimeErrorCode::JsonInvalid);
    expect_error(parse_stcp_proxy_store_response(
                     "// comment\n" + proxy_response()),
                 FrpRuntimeErrorCode::JsonInvalid);
    {
        std::string deeply_nested;
        for (int depth = 0; depth < 16; ++depth) {
            deeply_nested += "{\"x\":";
        }
        deeply_nested += "0";
        deeply_nested.append(16, '}');
        expect_error(parse_stcp_proxy_store_response(deeply_nested),
                     FrpRuntimeErrorCode::JsonInvalid);
    }

    {
        std::string json = proxy_response();
        replace_once(json, "{\"name\":\"px_01\",",
                     "{\"unknown\":1,\"name\":\"px_01\",");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
    }
    {
        std::string json = proxy_response();
        replace_once(json, "\"type\":\"stcp\"",
                     "\"type\":\"tcp\"");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::UnsupportedCapability);
    }
    {
        std::string json = proxy_response();
        replace_once(json, "\"enabled\":true,",
                     "\"enabled\":true,\"metadatas\":{},");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
    }
    {
        std::string json = proxy_response();
        replace_once(json, "\"bandwidthLimit\":\"\"",
                     "\"bandwidthLimit\":\"1MB\"");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
        json = proxy_response();
        replace_once(json, "\"bandwidthLimit\":\"\"",
                     "\"bandwidthLimit\":\"\",\"useEncryption\":true");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
    }
    {
        std::string json = proxy_response();
        replace_once(json, "\"group\":\"\"", "\"group\":\"g\"");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
        json = proxy_response();
        replace_once(json, "\"type\":\"\",\"intervalSeconds\":0",
                     "\"type\":\"tcp\",\"intervalSeconds\":10");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
        json = proxy_response();
        replace_once(json, "\"plugin\":null",
                     "\"plugin\":{\"type\":\"http2http\"}");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
    }
    {
        std::string json = proxy_response();
        replace_once(json, "\"localPort\":31001", "\"localPort\":0");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
        json = proxy_response();
        replace_once(json, "\"localIP\":\"127.0.0.1\"",
                     "\"localIP\":\"10.0.0.1\"");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
        json = proxy_response();
        replace_once(json, "\"name\":\"px_01\",\"type\":\"stcp\",\"enabled\"",
                     "\"name\":\"other\",\"type\":\"stcp\",\"enabled\"");
        expect_error(parse_stcp_proxy_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
    }
    {
        std::string json = visitor_response();
        replace_once(json, "\"transport\":{}",
                     "\"transport\":{\"useCompression\":true}");
        expect_error(parse_stcp_visitor_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
        json = visitor_response();
        replace_once(json, "\"plugin\":null",
                     "\"plugin\":{\"type\":\"virtual_net\"}");
        expect_error(parse_stcp_visitor_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
        json = visitor_response();
        replace_once(json, "\"bindAddr\":\"127.0.0.1\"",
                     "\"bindAddr\":\"0.0.0.0\"");
        expect_error(parse_stcp_visitor_store_response(json),
                     FrpRuntimeErrorCode::JsonInvalid);
    }
}

void run_list_response_tests() {
    {
        const auto result = parse_stcp_proxy_store_list_response(
            "{\"proxies\":[" + proxy_response("px_01") + "," +
            proxy_response("px_02") + "]}");
        const auto* values = frp_value(result);
        RMT_CHECK(values != nullptr);
        if (values != nullptr) {
            RMT_CHECK(values->size() == 2);
            RMT_CHECK((*values)[0].name == "px_01");
            RMT_CHECK((*values)[1].name == "px_02");
        }
    }
    {
        const auto result = parse_stcp_visitor_store_list_response(
            "{\"visitors\":[" + visitor_response("vs_01") + "," +
            visitor_response("vs_02") + "]}");
        const auto* values = frp_value(result);
        RMT_CHECK(values != nullptr);
        if (values != nullptr) {
            RMT_CHECK(values->size() == 2);
        }
    }
    {
        const auto proxies =
            parse_stcp_proxy_store_list_response("{\"proxies\":[]}");
        RMT_CHECK(frp_value(proxies) != nullptr &&
                  frp_value(proxies)->empty());
        const auto visitors =
            parse_stcp_visitor_store_list_response("{\"visitors\":[]}");
        RMT_CHECK(frp_value(visitors) != nullptr &&
                  frp_value(visitors)->empty());
    }
    expect_error(parse_stcp_proxy_store_list_response(
                     "{\"proxies\":[],\"unknown\":true}"),
                 FrpRuntimeErrorCode::JsonInvalid);
    expect_error(parse_stcp_proxy_store_list_response(
                     "{\"proxies\":[" + proxy_response() + "," +
                     proxy_response() + "]}"),
                 FrpRuntimeErrorCode::JsonInvalid);
    expect_error(parse_stcp_visitor_store_list_response(
                     "{\"visitors\":{},\"unknown\":true}"),
                 FrpRuntimeErrorCode::JsonInvalid);
}

void run_pair_tests() {
    const auto accepted =
        validate_stcp_store_pair(valid_proxy(), valid_visitor());
    RMT_CHECK(frp_value(accepted) != nullptr);

    {
        auto visitor = valid_visitor();
        visitor.server_name = "other_proxy";
        expect_error(validate_stcp_store_pair(valid_proxy(), visitor),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto visitor = valid_visitor();
        visitor.server_user = "u_other_m";
        expect_error(validate_stcp_store_pair(valid_proxy(), visitor),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto visitor = valid_visitor();
        visitor.secret_key =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const auto result =
            validate_stcp_store_pair(valid_proxy(), visitor);
        expect_error(result, FrpRuntimeErrorCode::InvalidArgument);
        const FrpRuntimeError* error = frp_error(result);
        RMT_CHECK(error != nullptr &&
                  error->message.find("aaaaaaaa") == std::string::npos);
    }
    {
        auto proxy = valid_proxy();
        proxy.enabled = false;
        expect_error(validate_stcp_store_pair(proxy, valid_visitor()),
                     FrpRuntimeErrorCode::InvalidArgument);
        auto visitor = valid_visitor();
        visitor.enabled = false;
        expect_error(validate_stcp_store_pair(valid_proxy(), visitor),
                     FrpRuntimeErrorCode::InvalidArgument);
    }

    // Changing the local visitor display/routing name does not change the
    // SecureChannel identity. The STCP secret only has to match the route.
    auto visitor = valid_visitor("another_safe_visitor_name");
    const auto route_only =
        validate_stcp_store_pair(valid_proxy(), visitor);
    RMT_CHECK(frp_value(route_only) != nullptr);
}

}  // namespace

int main() {
    run_request_golden_tests();
    run_request_validation_tests();
    run_response_and_roundtrip_tests();
    run_strict_response_tests();
    run_list_response_tests();
    run_pair_tests();

    auto& context = rmt::test::ctx();
    std::printf("frp_store_models_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
