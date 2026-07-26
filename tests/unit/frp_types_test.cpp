#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

#include "rmt/frp/frp_result.h"
#include "rmt/frp/frp_types.h"
#include "rmt/test.h"

using namespace rmt::frp;

namespace {

static_assert(static_cast<int>(FrpRuntimeErrorCode::InvalidArgument) == 1);
static_assert(static_cast<int>(FrpRuntimeErrorCode::UnsupportedCapability) == 2);
static_assert(static_cast<int>(FrpRuntimeErrorCode::IoError) == 3);
static_assert(static_cast<int>(FrpRuntimeErrorCode::ManifestInvalid) == 4);
static_assert(static_cast<int>(FrpRuntimeErrorCode::ResourceMissing) == 5);
static_assert(static_cast<int>(FrpRuntimeErrorCode::HashMismatch) == 6);
static_assert(static_cast<int>(FrpRuntimeErrorCode::ArchitectureMismatch) == 7);
static_assert(static_cast<int>(FrpRuntimeErrorCode::VersionMismatch) == 8);
static_assert(static_cast<int>(FrpRuntimeErrorCode::ProcessStartFailed) == 9);
static_assert(static_cast<int>(FrpRuntimeErrorCode::ProcessExited) == 10);
static_assert(static_cast<int>(FrpRuntimeErrorCode::ProcessStopTimeout) == 11);
static_assert(static_cast<int>(FrpRuntimeErrorCode::ProcessCircuitOpen) == 12);
static_assert(static_cast<int>(FrpRuntimeErrorCode::HttpTimeout) == 13);
static_assert(static_cast<int>(FrpRuntimeErrorCode::HttpProtocolError) == 14);
static_assert(static_cast<int>(FrpRuntimeErrorCode::HttpUnauthorized) == 15);
static_assert(static_cast<int>(FrpRuntimeErrorCode::HttpNotFound) == 16);
static_assert(static_cast<int>(FrpRuntimeErrorCode::HttpConflict) == 17);
static_assert(static_cast<int>(FrpRuntimeErrorCode::FrpRejected) == 18);
static_assert(static_cast<int>(FrpRuntimeErrorCode::JsonInvalid) == 19);
static_assert(static_cast<int>(FrpRuntimeErrorCode::StoreDisabled) == 20);
static_assert(static_cast<int>(FrpRuntimeErrorCode::AuditUnavailable) == 21);
static_assert(static_cast<int>(FrpRuntimeErrorCode::InternalError) == 22);

static_assert(static_cast<int>(ProductKind::RemoteM) == 1);
static_assert(static_cast<int>(ProductKind::RemoteS) == 2);
static_assert(static_cast<int>(ProductKind::RemoteE) == 3);
static_assert(static_cast<int>(FrpBinaryKind::Frpc) == 1);
static_assert(static_cast<int>(FrpBinaryKind::Frps) == 2);
static_assert(static_cast<int>(MappingTransport::Tcp) == 1);

static_assert(std::is_empty_v<FrpSuccess>);
static_assert(std::variant_size_v<FrpResult<int>> == 2);
static_assert(std::is_same_v<decltype(frp_value(
                                 std::declval<FrpResult<int>&>())),
                             int*>);
static_assert(std::is_same_v<decltype(frp_value(
                                 std::declval<const FrpResult<int>&>())),
                             const int*>);
static_assert(std::is_same_v<decltype(frp_error(
                                 std::declval<FrpResult<int>&>())),
                             FrpRuntimeError*>);
static_assert(std::is_same_v<decltype(frp_error(
                                 std::declval<const FrpResult<int>&>())),
                             const FrpRuntimeError*>);

void run_result_tests() {
    const FrpResult<int> value_result = 42;
    const int* value = frp_value(value_result);
    RMT_CHECK(value != nullptr);
    if (value != nullptr) {
        RMT_CHECK(*value == 42);
    }
    RMT_CHECK(frp_error(value_result) == nullptr);

    const FrpRuntimeError expected_error{
        FrpRuntimeErrorCode::IoError,
        "read failed",
        123,
        503,
    };
    const FrpResult<int> error_result = expected_error;
    RMT_CHECK(frp_value(error_result) == nullptr);
    const FrpRuntimeError* error = frp_error(error_result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::IoError);
        RMT_CHECK(error->message == "read failed");
        RMT_CHECK(error->native_code == 123);
        RMT_CHECK(error->http_status == 503);
    }

    const FrpResult<FrpSuccess> success_result = FrpSuccess{};
    RMT_CHECK(frp_value(success_result) != nullptr);
    RMT_CHECK(frp_error(success_result) == nullptr);

    const FrpRuntimeError default_error;
    RMT_CHECK(default_error.code == FrpRuntimeErrorCode::InternalError);
    RMT_CHECK(default_error.message.empty());
    RMT_CHECK(default_error.native_code == 0);
    RMT_CHECK(default_error.http_status == 0);

    FrpResult<std::string> mutable_value = std::string("before");
    std::string* mutable_string = frp_value(mutable_value);
    RMT_CHECK(mutable_string != nullptr);
    if (mutable_string != nullptr) {
        *mutable_string = "after";
    }
    RMT_CHECK(frp_value(mutable_value) != nullptr &&
              *frp_value(mutable_value) == "after");

    FrpResult<int> mutable_error = FrpRuntimeError{
        FrpRuntimeErrorCode::InternalError, "before", 0, 0};
    FrpRuntimeError* mutable_error_value = frp_error(mutable_error);
    RMT_CHECK(mutable_error_value != nullptr);
    if (mutable_error_value != nullptr) {
        mutable_error_value->message = "after";
        mutable_error_value->native_code = 87;
    }
    RMT_CHECK(frp_error(mutable_error) != nullptr &&
              frp_error(mutable_error)->message == "after");
    RMT_CHECK(frp_error(mutable_error) != nullptr &&
              frp_error(mutable_error)->native_code == 87);
}

void run_name_tests() {
    RMT_CHECK(product_name(ProductKind::RemoteM) == "RemoteM");
    RMT_CHECK(product_name(ProductKind::RemoteS) == "RemoteS");
    RMT_CHECK(product_name(ProductKind::RemoteE) == "RemoteE");
    RMT_CHECK(product_name(static_cast<ProductKind>(0)).empty());

    RMT_CHECK(binary_file_name(FrpBinaryKind::Frpc) == "frpc.exe");
    RMT_CHECK(binary_file_name(FrpBinaryKind::Frps) == "frps.exe");
    RMT_CHECK(binary_file_name(static_cast<FrpBinaryKind>(0)).empty());

    RMT_CHECK(mapping_transport_name(MappingTransport::Tcp) == "tcp");
    RMT_CHECK(mapping_transport_name(static_cast<MappingTransport>(0)).empty());
}

void run_capability_tests() {
    const FrpCapabilities deny_by_default;
    RMT_CHECK(!deny_by_default.tcp);
    RMT_CHECK(!deny_by_default.udp);
    RMT_CHECK(!deny_by_default.http_vhost);
    RMT_CHECK(!deny_by_default.https_vhost);
    RMT_CHECK(!deny_by_default.ssh_gateway);

    const FrpCapabilities caps = current_frp_capabilities();
    RMT_CHECK(caps.tcp);
    RMT_CHECK(!caps.udp);
    RMT_CHECK(!caps.http_vhost);
    RMT_CHECK(!caps.https_vhost);
    RMT_CHECK(!caps.ssh_gateway);
}

void check_unsupported(std::string_view requested) {
    const auto result = parse_mapping_transport(requested);
    RMT_CHECK(frp_value(result) == nullptr);

    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error == nullptr) {
        return;
    }

    RMT_CHECK(error->code == FrpRuntimeErrorCode::UnsupportedCapability);
    RMT_CHECK(!error->message.empty());
    const std::string diagnostic_name =
        requested.empty() ? "<empty>" : std::string(requested);
    RMT_CHECK(error->message.find(diagnostic_name) != std::string::npos);
    RMT_CHECK(error->native_code == 0);
    RMT_CHECK(error->http_status == 0);
}

void run_transport_parse_tests() {
    const auto implicit_tcp = parse_mapping_transport(std::nullopt);
    const MappingTransport* implicit_value = frp_value(implicit_tcp);
    RMT_CHECK(implicit_value != nullptr);
    if (implicit_value != nullptr) {
        RMT_CHECK(*implicit_value == MappingTransport::Tcp);
    }
    RMT_CHECK(frp_error(implicit_tcp) == nullptr);

    const auto explicit_tcp = parse_mapping_transport(std::string_view("tcp"));
    const MappingTransport* explicit_value = frp_value(explicit_tcp);
    RMT_CHECK(explicit_value != nullptr);
    if (explicit_value != nullptr) {
        RMT_CHECK(*explicit_value == MappingTransport::Tcp);
    }
    RMT_CHECK(frp_error(explicit_tcp) == nullptr);

    // Parsing is intentionally exact: no case folding, trimming, aliases, or
    // fallback to TCP for unsupported transports and routing modes.
    check_unsupported("");
    check_unsupported("TCP");
    check_unsupported("Tcp");
    check_unsupported(" tcp");
    check_unsupported("tcp ");
    check_unsupported("udp");
    check_unsupported("stcp");
    check_unsupported("kcp");
    check_unsupported("quic");
    check_unsupported("direct");
    check_unsupported("relay");
    check_unsupported("auto");
}

}  // namespace

int main() {
    run_result_tests();
    run_name_tests();
    run_capability_tests();
    run_transport_parse_tests();

    auto& context = rmt::test::ctx();
    std::printf("frp_types_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
