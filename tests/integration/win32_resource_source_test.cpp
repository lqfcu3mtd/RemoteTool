#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <type_traits>
#include <vector>

#include "rmt/frp/embedded_resource_source.h"
#include "rmt/frp/frp_resource_ids.h"
#include "rmt/frp/frp_result.h"
#include "rmt/platform/sha256.h"
#include "rmt/platform/win32_resource_source.h"
#include "rmt/test.h"

#ifndef RMT_EMBEDDED_RESOURCE_FIXTURE_PATH
#error "RMT_EMBEDDED_RESOURCE_FIXTURE_PATH must name the source fixture"
#endif

static_assert(rmt::frp::kFrpManifestResourceId == 50100U);
static_assert(rmt::frp::kFrpDefaultsResourceId == 50101U);
static_assert(rmt::frp::kFrpThirdPartyNoticesResourceId == 50102U);
static_assert(rmt::frp::kFrpcResourceId == 50110U);
static_assert(rmt::frp::kFrpsResourceId == 50111U);
static_assert(std::is_same_v<decltype(rmt::frp::EmbeddedResourceView::data),
                             const std::uint8_t*>);

namespace {

std::vector<std::uint8_t> read_fixture() {
    std::ifstream input(RMT_EMBEDDED_RESOURCE_FIXTURE_PATH,
                        std::ios::binary);
    RMT_CHECK_MSG(input.is_open(), "could not open embedded resource fixture");
    if (!input.is_open()) {
        return {};
    }

    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(input),
                                     std::istreambuf_iterator<char>());
}

void check_error(const rmt::frp::FrpResult<rmt::frp::EmbeddedResourceView>& result,
                 rmt::frp::FrpRuntimeErrorCode expected_code) {
    RMT_CHECK(rmt::frp::frp_value(result) == nullptr);
    const rmt::frp::FrpRuntimeError* error = rmt::frp::frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == expected_code);
        RMT_CHECK(!error->message.empty());
    }
}

void run_embedded_fixture_test() {
    const std::vector<std::uint8_t> expected = read_fixture();
    RMT_CHECK(!expected.empty());
    if (expected.empty()) {
        return;
    }

    rmt::platform::Win32ResourceSource source;
    const auto first_result =
        source.load(rmt::frp::kFrpManifestResourceId);
    const rmt::frp::EmbeddedResourceView* first =
        rmt::frp::frp_value(first_result);
    RMT_CHECK(first != nullptr);
    if (first == nullptr) {
        return;
    }

    RMT_CHECK(first->data != nullptr);
    RMT_CHECK(first->size == expected.size());
    if (first->data != nullptr && first->size == expected.size()) {
        RMT_CHECK(std::equal(expected.begin(), expected.end(), first->data));
    }

    const auto embedded_hash_result =
        rmt::platform::sha256_bytes(first->data, first->size);
    const rmt::platform::Sha256Digest* embedded_hash =
        rmt::frp::frp_value(embedded_hash_result);
    RMT_CHECK(embedded_hash != nullptr);

    const auto fixture_hash_result = rmt::platform::sha256_file(
        std::filesystem::path(RMT_EMBEDDED_RESOURCE_FIXTURE_PATH));
    const rmt::platform::Sha256Digest* fixture_hash =
        rmt::frp::frp_value(fixture_hash_result);
    RMT_CHECK(fixture_hash != nullptr);
    if (embedded_hash != nullptr && fixture_hash != nullptr) {
        RMT_CHECK(*embedded_hash == *fixture_hash);
    }

    const auto second_result =
        source.load(rmt::frp::kFrpManifestResourceId);
    const rmt::frp::EmbeddedResourceView* second =
        rmt::frp::frp_value(second_result);
    RMT_CHECK(second != nullptr);
    if (second != nullptr) {
        RMT_CHECK(second->data == first->data);
        RMT_CHECK(second->size == first->size);
    }
}

void run_rejection_tests() {
    rmt::platform::Win32ResourceSource source;

    check_error(source.load(0), rmt::frp::FrpRuntimeErrorCode::InvalidArgument);
    check_error(source.load(65536U),
                rmt::frp::FrpRuntimeErrorCode::InvalidArgument);

    // This ID is deliberately not present in the test executable. Failure must
    // remain ResourceMissing; the production source has no file-system path or
    // fallback from which it could obtain bytes.
    check_error(source.load(59999U),
                rmt::frp::FrpRuntimeErrorCode::ResourceMissing);
}

}  // namespace

int main() {
    run_embedded_fixture_test();
    run_rejection_tests();

    auto& context = rmt::test::ctx();
    std::printf("win32_resource_source_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
