#include <algorithm>
#include <cstdio>
#include <deque>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/frp/frp_admin_client.h"
#include "rmt/test.h"

using namespace rmt::frp;

namespace {

constexpr std::string_view kSecret =
    "f43b1e97794b42e79190c3d8b4c58bd35c8028d0dfe94aecb28a9f9ae46fc143";

FrpRuntimeError error(FrpRuntimeErrorCode code, std::string message) {
    return {code, std::move(message), 0, 0};
}

class FakeTransport final : public IFrpAdminTransport {
public:
    FrpResult<FrpAdminHttpResponse> request(
        const FrpAdminEndpoint& endpoint,
        const FrpAdminHttpRequest& request) override {
        endpoints.push_back(endpoint);
        requests.push_back(request);
        if (throw_on_request) {
            throw std::runtime_error("transport password=do-not-leak");
        }
        if (responses.empty()) {
            return error(FrpRuntimeErrorCode::InternalError,
                         "unscripted fake transport request");
        }
        auto response = std::move(responses.front());
        responses.pop_front();
        return response;
    }

    void reply(int status, std::string body = {}) {
        responses.emplace_back(
            FrpAdminHttpResponse{status, std::move(body)});
    }

    void fail(FrpRuntimeErrorCode code, std::string message) {
        responses.emplace_back(error(code, std::move(message)));
    }

    std::deque<FrpResult<FrpAdminHttpResponse>> responses;
    std::vector<FrpAdminEndpoint> endpoints;
    std::vector<FrpAdminHttpRequest> requests;
    bool throw_on_request = false;
};

FrpAdminEndpoint valid_endpoint() {
    return {"127.0.0.1", 7400, "admin", "pass",
            std::chrono::milliseconds(1000)};
}

FrpAdminClient make_client(FakeTransport& transport) {
    auto created = FrpAdminClient::create(valid_endpoint(), &transport);
    RMT_CHECK(frp_value(created) != nullptr);
    return std::move(*frp_value(created));
}

StcpProxyStoreSpec valid_proxy() {
    StcpProxyStoreSpec spec;
    spec.name = "px_01";
    spec.local_port = 31001;
    spec.secret_key = std::string(kSecret);
    spec.allow_users = {"u_remote_m"};
    return spec;
}

StcpVisitorStoreSpec valid_visitor() {
    StcpVisitorStoreSpec spec;
    spec.name = "vs_01";
    spec.server_user = "u_remote_m";
    spec.server_name = "px_01";
    spec.secret_key = std::string(kSecret);
    spec.bind_port = 32001;
    return spec;
}

std::string proxy_response() {
    return "{\"name\":\"px_01\",\"type\":\"stcp\",\"stcp\":{"
           "\"name\":\"px_01\",\"type\":\"stcp\",\"enabled\":true,"
           "\"transport\":{\"bandwidthLimit\":\"\"},"
           "\"loadBalancer\":{\"group\":\"\"},"
           "\"healthCheck\":{\"type\":\"\",\"intervalSeconds\":0},"
           "\"localIP\":\"127.0.0.1\",\"localPort\":31001,"
           "\"plugin\":null,\"secretKey\":\"" + std::string(kSecret) +
           "\",\"allowUsers\":[\"u_remote_m\"]}}";
}

std::string visitor_response() {
    return "{\"name\":\"vs_01\",\"type\":\"stcp\",\"stcp\":{"
           "\"name\":\"vs_01\",\"type\":\"stcp\",\"enabled\":true,"
           "\"transport\":{},\"secretKey\":\"" + std::string(kSecret) +
           "\",\"serverUser\":\"u_remote_m\","
           "\"serverName\":\"px_01\",\"bindAddr\":\"127.0.0.1\","
           "\"bindPort\":32001,\"plugin\":null}}";
}

template <typename T>
void expect_error(const FrpResult<T>& result, FrpRuntimeErrorCode code,
                  int status = 0) {
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* value = frp_error(result);
    RMT_CHECK(value != nullptr);
    if (value != nullptr) {
        RMT_CHECK(value->code == code);
        RMT_CHECK(!value->message.empty());
        RMT_CHECK(value->http_status == status);
    }
}

template <typename T>
void expect_success(FrpResult<T> result) {
    RMT_CHECK(frp_value(result) != nullptr);
}

const std::string* header_value(const FrpAdminHttpRequest& request,
                                std::string_view name) {
    for (const auto& header : request.headers) {
        if (header.first == name) {
            return &header.second;
        }
    }
    return nullptr;
}

void endpoint_rejection_tests() {
    const std::vector<std::string> rejected_hosts = {
        "localhost", "0.0.0.0", "::1", "example.invalid"};
    for (const std::string& host : rejected_hosts) {
        auto endpoint = valid_endpoint();
        endpoint.host = host;
        expect_error(FrpAdminClient::create(std::move(endpoint)),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto endpoint = valid_endpoint();
        endpoint.port = 0;
        expect_error(FrpAdminClient::create(std::move(endpoint)),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    for (const std::string credentials : {"", "bad\r\nheader"}) {
        auto endpoint = valid_endpoint();
        endpoint.user = credentials;
        expect_error(FrpAdminClient::create(std::move(endpoint)),
                     FrpRuntimeErrorCode::InvalidArgument);
        endpoint = valid_endpoint();
        endpoint.password = credentials;
        expect_error(FrpAdminClient::create(std::move(endpoint)),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    {
        auto endpoint = valid_endpoint();
        endpoint.user = "name:confusion";
        expect_error(FrpAdminClient::create(std::move(endpoint)),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
}

void authentication_and_status_tests() {
    FakeTransport transport;
    transport.reply(200, "ok");
    transport.reply(
        200,
        "{\"stcp\":[{\"name\":\"px_01\",\"type\":\"stcp\","
        "\"status\":\"running\",\"err\":\"\","
        "\"local_addr\":\"127.0.0.1:31001\",\"plugin\":\"\","
        "\"remote_addr\":\"\",\"source\":\"store\"}]}");
    transport.reply(200);
    auto client = make_client(transport);
    expect_success(client.health());
    expect_success(client.status());
    expect_success(client.stop());
    RMT_CHECK(transport.requests.size() == 3);
    if (transport.requests.size() == 3) {
        RMT_CHECK(transport.requests[0].method == "GET");
        RMT_CHECK(transport.requests[0].target == "/healthz");
        RMT_CHECK(header_value(transport.requests[0], "Authorization") ==
                  nullptr);
        for (std::size_t index = 1; index < 3; ++index) {
            const std::string* authorization =
                header_value(transport.requests[index], "Authorization");
            RMT_CHECK(authorization != nullptr);
            if (authorization != nullptr) {
                RMT_CHECK(*authorization == "Basic YWRtaW46cGFzcw==");
            }
        }
        RMT_CHECK(transport.requests[1].target == "/api/status");
        RMT_CHECK(transport.requests[2].method == "POST");
        RMT_CHECK(transport.requests[2].target == "/api/stop");
    }
}

void strict_status_tests() {
    const std::vector<std::string> invalid = {
        "{\"tcp\":[],\"tcp\":[]}",
        "{\"tcp\":[{\"name\":\"p\",\"type\":\"tcp\","
        "\"status\":\"running\",\"err\":\"\",\"local_addr\":\"\","
        "\"plugin\":\"\",\"remote_addr\":\"\",\"extra\":1}]}",
        "{\"tcp\":{}}", "{} trailing"};
    for (const std::string& body : invalid) {
        FakeTransport transport;
        transport.reply(200, body);
        auto client = make_client(transport);
        expect_error(client.status(), FrpRuntimeErrorCode::JsonInvalid, 200);
    }
}

void store_endpoint_and_typed_payload_tests() {
    FakeTransport transport;
    const std::string proxy = proxy_response();
    const std::string visitor = visitor_response();
    transport.reply(200, "{\"proxies\":[" + proxy + "]}");
    transport.reply(200, proxy);
    transport.reply(200, proxy);
    transport.reply(200, proxy);
    transport.reply(200);
    transport.reply(200, "{\"visitors\":[" + visitor + "]}");
    transport.reply(200, visitor);
    transport.reply(200, visitor);
    transport.reply(200, visitor);
    transport.reply(200);
    auto client = make_client(transport);
    expect_success(client.list_proxies());
    expect_success(client.get_proxy("px_01"));
    expect_success(client.create_proxy(valid_proxy()));
    expect_success(client.update_proxy("px_01", valid_proxy()));
    expect_success(client.delete_proxy("px_01"));
    expect_success(client.list_visitors());
    expect_success(client.get_visitor("vs_01"));
    expect_success(client.create_visitor(valid_visitor()));
    expect_success(client.update_visitor("vs_01", valid_visitor()));
    expect_success(client.delete_visitor("vs_01"));

    const std::vector<std::pair<std::string, std::string>> expected = {
        {"GET", "/api/store/proxies"},
        {"GET", "/api/store/proxies/px_01"},
        {"POST", "/api/store/proxies"},
        {"PUT", "/api/store/proxies/px_01"},
        {"DELETE", "/api/store/proxies/px_01"},
        {"GET", "/api/store/visitors"},
        {"GET", "/api/store/visitors/vs_01"},
        {"POST", "/api/store/visitors"},
        {"PUT", "/api/store/visitors/vs_01"},
        {"DELETE", "/api/store/visitors/vs_01"}};
    RMT_CHECK(transport.requests.size() == expected.size());
    for (std::size_t index = 0;
         index < std::min(transport.requests.size(), expected.size()); ++index) {
        RMT_CHECK(transport.requests[index].method == expected[index].first);
        RMT_CHECK(transport.requests[index].target == expected[index].second);
    }
    if (transport.requests.size() >= 9) {
        RMT_CHECK(transport.requests[2].body.find("\"localIP\":\"127.0.0.1\"") !=
                  std::string::npos);
        RMT_CHECK(transport.requests[7].body.find("\"bindAddr\":\"127.0.0.1\"") !=
                  std::string::npos);
    }

    const std::size_t calls = transport.requests.size();
    for (std::string_view bad : {"bad/name", "bad%2fname", "..",
                                 "bad\r\nname"}) {
        expect_error(client.get_proxy(bad),
                     FrpRuntimeErrorCode::InvalidArgument);
        expect_error(client.get_visitor(bad),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    auto wrong_path_name = valid_proxy();
    wrong_path_name.name = "different";
    expect_error(client.update_proxy("px_01", wrong_path_name),
                 FrpRuntimeErrorCode::InvalidArgument);
    auto invalid_proxy = valid_proxy();
    invalid_proxy.local_ip = "0.0.0.0";
    expect_error(client.create_proxy(invalid_proxy),
                 FrpRuntimeErrorCode::InvalidArgument);
    RMT_CHECK(transport.requests.size() == calls);
}

void error_and_reconciliation_tests() {
    const std::vector<std::pair<int, FrpRuntimeErrorCode>> statuses = {
        {401, FrpRuntimeErrorCode::HttpUnauthorized},
        {404, FrpRuntimeErrorCode::HttpNotFound},
        {409, FrpRuntimeErrorCode::HttpConflict},
        {500, FrpRuntimeErrorCode::FrpRejected}};
    for (const auto& item : statuses) {
        FakeTransport transport;
        transport.reply(item.first, "{\"password\":\"server-secret\"}");
        auto client = make_client(transport);
        auto result = client.status();
        expect_error(result, item.second, item.first);
        const FrpRuntimeError* value = frp_error(result);
        if (value != nullptr) {
            RMT_CHECK(value->message.find("server-secret") ==
                      std::string::npos);
            RMT_CHECK(value->message.find("password") == std::string::npos);
        }
    }
    {
        FakeTransport transport;
        transport.reply(404, "Store API is not enabled");
        auto client = make_client(transport);
        expect_error(client.list_proxies(),
                     FrpRuntimeErrorCode::StoreDisabled, 404);
    }
    {
        FakeTransport transport;
        transport.fail(FrpRuntimeErrorCode::HttpTimeout,
                       "password=transport-secret");
        auto client = make_client(transport);
        auto result = client.status();
        expect_error(result, FrpRuntimeErrorCode::HttpTimeout);
        if (const FrpRuntimeError* value = frp_error(result)) {
            RMT_CHECK(value->message == "FRP Admin request timed out");
        }
    }
    {
        FakeTransport transport;
        transport.reply(500, "ambiguous mutation failure");
        transport.reply(200, proxy_response());
        auto client = make_client(transport);
        const auto outcome = client.create_proxy_reconciled(valid_proxy());
        RMT_CHECK(outcome.mutation_error.has_value());
        if (outcome.mutation_error.has_value()) {
            RMT_CHECK(outcome.mutation_error->code ==
                      FrpRuntimeErrorCode::FrpRejected);
            RMT_CHECK(outcome.mutation_error->http_status == 500);
        }
        RMT_CHECK(outcome.observation.has_value());
        if (outcome.observation.has_value()) {
            RMT_CHECK(outcome.observation->presence ==
                      FrpStorePresence::Present);
            RMT_CHECK(outcome.observation->value.name == "px_01");
        }
        RMT_CHECK(!outcome.reconciliation_error.has_value());
        RMT_CHECK(transport.requests.size() == 2);
        if (transport.requests.size() == 2) {
            RMT_CHECK(transport.requests[0].method == "POST");
            RMT_CHECK(transport.requests[1].method == "GET");
        }
    }
    {
        FakeTransport transport;
        transport.reply(409);
        transport.reply(404);
        auto client = make_client(transport);
        const auto outcome = client.delete_proxy_reconciled("px_01");
        RMT_CHECK(outcome.mutation_error.has_value());
        RMT_CHECK(outcome.observation.has_value());
        if (outcome.observation.has_value()) {
            RMT_CHECK(outcome.observation->presence ==
                      FrpStorePresence::Absent);
        }
        RMT_CHECK(!outcome.reconciliation_error.has_value());
    }
    {
        FakeTransport transport;
        transport.fail(FrpRuntimeErrorCode::HttpTimeout, "secret mutation");
        transport.fail(FrpRuntimeErrorCode::HttpTimeout, "secret observe");
        auto client = make_client(transport);
        const auto outcome = client.update_proxy_reconciled(
            "px_01", valid_proxy());
        RMT_CHECK(outcome.mutation_error.has_value());
        RMT_CHECK(!outcome.observation.has_value());
        RMT_CHECK(outcome.reconciliation_error.has_value());
        if (outcome.mutation_error.has_value()) {
            RMT_CHECK(outcome.mutation_error->message.find("secret") ==
                      std::string::npos);
        }
        if (outcome.reconciliation_error.has_value()) {
            RMT_CHECK(outcome.reconciliation_error->message.find("secret") ==
                      std::string::npos);
        }
    }
    {
        FakeTransport transport;
        transport.reply(200, "{not-json");
        transport.reply(200, proxy_response());
        auto client = make_client(transport);
        const auto outcome = client.create_proxy_reconciled(valid_proxy());
        RMT_CHECK(outcome.mutation_error.has_value());
        if (outcome.mutation_error.has_value()) {
            RMT_CHECK(outcome.mutation_error->code ==
                      FrpRuntimeErrorCode::JsonInvalid);
        }
        RMT_CHECK(outcome.observation.has_value());
    }
    {
        FakeTransport transport;
        transport.reply(200, visitor_response());
        transport.reply(200, visitor_response());
        auto client = make_client(transport);
        const auto outcome =
            client.create_visitor_reconciled(valid_visitor());
        RMT_CHECK(!outcome.mutation_error.has_value());
        RMT_CHECK(outcome.observation.has_value());
        RMT_CHECK(!outcome.reconciliation_error.has_value());
    }
    {
        FakeTransport transport;
        transport.reply(200, visitor_response());
        transport.reply(200, visitor_response());
        auto client = make_client(transport);
        const auto outcome = client.update_visitor_reconciled(
            "vs_01", valid_visitor());
        RMT_CHECK(!outcome.mutation_error.has_value());
        RMT_CHECK(outcome.observation.has_value());
        RMT_CHECK(!outcome.reconciliation_error.has_value());
        RMT_CHECK(transport.requests.size() == 2);
        if (transport.requests.size() == 2) {
            RMT_CHECK(transport.requests[0].method == "PUT");
            RMT_CHECK(transport.requests[1].method == "GET");
        }
    }
    {
        FakeTransport transport;
        transport.reply(500);
        transport.reply(404);
        auto client = make_client(transport);
        const auto outcome =
            client.delete_visitor_reconciled("vs_01");
        RMT_CHECK(outcome.mutation_error.has_value());
        RMT_CHECK(outcome.observation.has_value());
        if (outcome.observation.has_value()) {
            RMT_CHECK(outcome.observation->presence ==
                      FrpStorePresence::Absent);
        }
        RMT_CHECK(!outcome.reconciliation_error.has_value());
        RMT_CHECK(transport.requests.size() == 2);
    }
    {
        FakeTransport transport;
        auto client = make_client(transport);
        auto invalid = valid_proxy();
        invalid.local_ip = "0.0.0.0";
        const auto outcome = client.create_proxy_reconciled(invalid);
        RMT_CHECK(outcome.mutation_error.has_value());
        RMT_CHECK(!outcome.observation.has_value());
        RMT_CHECK(!outcome.reconciliation_error.has_value());
        RMT_CHECK(transport.requests.empty());
        const auto invalid_delete =
            client.delete_visitor_reconciled("bad/name");
        RMT_CHECK(invalid_delete.mutation_error.has_value());
        RMT_CHECK(transport.requests.empty());
    }
    {
        FakeTransport transport;
        transport.reply(404);
        auto client = make_client(transport);
        auto observation = client.observe_visitor("vs_01");
        const FrpVisitorStoreObservation* value = frp_value(observation);
        RMT_CHECK(value != nullptr);
        if (value != nullptr) {
            RMT_CHECK(value->presence == FrpStorePresence::Absent);
        }
    }
    {
        FakeTransport transport;
        transport.reply(200, std::string(kFrpAdminMaximumBodyBytes + 1, 'x'));
        auto client = make_client(transport);
        expect_error(client.status(), FrpRuntimeErrorCode::HttpProtocolError);
    }
    {
        FakeTransport transport;
        transport.throw_on_request = true;
        auto client = make_client(transport);
        auto result = client.status();
        expect_error(result, FrpRuntimeErrorCode::InternalError);
        if (const FrpRuntimeError* value = frp_error(result)) {
            RMT_CHECK(value->message.find("do-not-leak") == std::string::npos);
        }
    }
}

}  // namespace

int main() {
    endpoint_rejection_tests();
    authentication_and_status_tests();
    strict_status_tests();
    store_endpoint_and_typed_payload_tests();
    error_and_reconciliation_tests();
    std::printf("frp_admin_client_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
