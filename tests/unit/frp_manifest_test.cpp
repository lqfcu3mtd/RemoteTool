#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>

#include "rmt/frp/frp_manifest.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"

using namespace rmt::frp;

namespace {

constexpr std::string_view kVersion = "0.69.1";
constexpr std::string_view kCommit =
    "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb";
constexpr std::string_view kTarget = "windows-amd64";

constexpr std::string_view kFrpcHash =
    "2893368814d24746aa725bf303a31d5cd324c5e8c5417c0b218eb9b53ae58c94";
constexpr std::string_view kFrpsHash =
    "353248fcb683da9fa68cfc13c90536ed2715b7e0a4fc8fa3190bfdf3ab08872f";

constexpr std::string_view kRemoteMBundleHash =
    "a89f56dc9da0ab6b4450fb6564367fd24bf413a0ee69d49985be481344840586";
constexpr std::string_view kRemoteEBundleHash =
    "5c97c2625a1ad9c2b3e85a256070a06859ebd09ef2d9df6893e8f2791ff2366f";
constexpr std::string_view kRemoteSBundleHash =
    "d30cdd839801ea59afb6b2fc49751e820d1abf09d7b23aacb0ca0568eda818a8";
constexpr std::string_view kEmptyBundleHash =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

constexpr std::string_view kFrpcEntry = R"json({
      "kind": "frpc",
      "resource_id": 50110,
      "file_name": "frpc.exe",
      "size": 16403456,
      "sha256": "2893368814d24746aa725bf303a31d5cd324c5e8c5417c0b218eb9b53ae58c94"
    })json";

constexpr std::string_view kFrpsEntry = R"json({
      "kind": "frps",
      "resource_id": 50111,
      "file_name": "frps.exe",
      "size": 20413952,
      "sha256": "353248fcb683da9fa68cfc13c90536ed2715b7e0a4fc8fa3190bfdf3ab08872f"
    })json";

std::filesystem::path fixture_path() {
    const std::filesystem::path source_relative =
        std::filesystem::path(__FILE__).parent_path().parent_path() /
        "data" / "frp_manifest_valid.json";
    if (std::filesystem::exists(source_relative)) {
        return source_relative;
    }

    // CTest normally starts tests in the build directory. This fallback also
    // keeps a manually compiled test usable when __FILE__ was recorded as a
    // relative path.
    return std::filesystem::path("../tests/data/frp_manifest_valid.json");
}

std::string read_valid_manifest() {
    const std::filesystem::path path = fixture_path();
    std::ifstream input(path, std::ios::binary);
    RMT_CHECK_MSG(input.good(), path.string());
    if (!input) {
        return {};
    }

    std::ostringstream contents;
    contents << input.rdbuf();
    std::string text = contents.str();
    std::size_t position = 0;
    while ((position = text.find("\r\n", position)) != std::string::npos) {
        text.replace(position, 2, "\n");
        ++position;
    }
    return text;
}

std::string manifest_with_files(std::string_view files,
                                std::string_view bundle_hash) {
    std::string json = R"json({
  "schema_version": 1,
  "frp_version": "0.69.1",
  "upstream_commit": "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb",
  "target": "windows-amd64",
  "bundle_sha256": ")json";
    json.append(bundle_hash);
    json += R"json(",
  "files": [
)json";
    json.append(files);
    json += R"json(
  ]
})json";
    return json;
}

void replace_once(std::string& text, std::string_view from,
                  std::string_view to) {
    const std::size_t position = text.find(from);
    RMT_CHECK_MSG(position != std::string::npos, from);
    if (position == std::string::npos) {
        return;
    }
    text.replace(position, from.size(), to);
}

void expect_manifest_invalid(std::string_view json,
                             const RequiredBinarySet& required_binaries,
                             std::string_view diagnostic_fragment) {
    const auto result = parse_frp_manifest(json, required_binaries);
    RMT_CHECK(frp_value(result) == nullptr);

    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error == nullptr) {
        return;
    }
    RMT_CHECK(error->code == FrpRuntimeErrorCode::ManifestInvalid);
    RMT_CHECK(!error->message.empty());
    RMT_CHECK_MSG(error->message.find(diagnostic_fragment) != std::string::npos,
                  diagnostic_fragment);
}

void expect_manifest_rejected(std::string_view json,
                              const RequiredBinarySet& required_binaries) {
    const auto result = parse_frp_manifest(json, required_binaries);
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::JsonInvalid ||
                  error->code == FrpRuntimeErrorCode::ManifestInvalid);
        RMT_CHECK(!error->message.empty());
    }
}

void check_file(const FrpManifestFile& file, FrpBinaryKind kind,
                std::uint32_t resource_id, std::string_view file_name,
                std::uint64_t size, std::string_view sha256) {
    RMT_CHECK(file.kind == kind);
    RMT_CHECK(file.resource_id == resource_id);
    RMT_CHECK(file.file_name == std::string(file_name));
    RMT_CHECK(file.size == size);
    RMT_CHECK(rmt::platform::sha256_hex(file.sha256) == std::string(sha256));
}

bool contains_kind(const RequiredBinarySet& binaries, FrpBinaryKind kind) {
    for (const FrpBinaryKind binary : binaries) {
        if (binary == kind) {
            return true;
        }
    }
    return false;
}

void run_required_binary_set_tests() {
    const RequiredBinarySet remote_m = required_binary_set(ProductKind::RemoteM);
    RMT_CHECK(remote_m.size() == 2);
    RMT_CHECK(contains_kind(remote_m, FrpBinaryKind::Frpc));
    RMT_CHECK(contains_kind(remote_m, FrpBinaryKind::Frps));

    const RequiredBinarySet remote_s = required_binary_set(ProductKind::RemoteS);
    RMT_CHECK(remote_s.size() == 1);
    RMT_CHECK(!contains_kind(remote_s, FrpBinaryKind::Frpc));
    RMT_CHECK(contains_kind(remote_s, FrpBinaryKind::Frps));

    const RequiredBinarySet remote_e = required_binary_set(ProductKind::RemoteE);
    RMT_CHECK(remote_e.size() == 1);
    RMT_CHECK(contains_kind(remote_e, FrpBinaryKind::Frpc));
    RMT_CHECK(!contains_kind(remote_e, FrpBinaryKind::Frps));
}

void run_valid_remote_m_test(const std::string& valid_json) {
    const auto result = parse_frp_manifest(
        valid_json, required_binary_set(ProductKind::RemoteM));
    const FrpManifest* manifest = frp_value(result);
    RMT_CHECK(manifest != nullptr);
    RMT_CHECK(frp_error(result) == nullptr);
    if (manifest == nullptr) {
        return;
    }

    RMT_CHECK(manifest->schema_version == 1);
    RMT_CHECK(manifest->frp_version == std::string(kVersion));
    RMT_CHECK(manifest->upstream_commit == std::string(kCommit));
    RMT_CHECK(manifest->target == std::string(kTarget));
    RMT_CHECK(rmt::platform::sha256_hex(manifest->bundle_sha256) ==
              std::string(kRemoteMBundleHash));
    RMT_CHECK(manifest->files.size() == 2);
    const FrpManifestFile* frpc = manifest->find(FrpBinaryKind::Frpc);
    const FrpManifestFile* frps = manifest->find(FrpBinaryKind::Frps);
    RMT_CHECK(frpc != nullptr);
    RMT_CHECK(frps != nullptr);
    if (frpc != nullptr) {
        check_file(*frpc, FrpBinaryKind::Frpc, 50110, "frpc.exe", 16403456,
                   kFrpcHash);
    }
    if (frps != nullptr) {
        check_file(*frps, FrpBinaryKind::Frps, 50111, "frps.exe", 20413952,
                   kFrpsHash);
    }
    RMT_CHECK(manifest->runtime_directory_name() ==
              std::string(kVersion) + "_" + std::string(kRemoteMBundleHash));
}

void run_valid_role_specific_tests() {
    const std::string remote_e_json =
        manifest_with_files(kFrpcEntry, kRemoteEBundleHash);
    const auto remote_e = parse_frp_manifest(
        remote_e_json, required_binary_set(ProductKind::RemoteE));
    const FrpManifest* remote_e_manifest = frp_value(remote_e);
    RMT_CHECK(remote_e_manifest != nullptr);
    if (remote_e_manifest != nullptr) {
        RMT_CHECK(remote_e_manifest->files.size() == 1);
        RMT_CHECK(rmt::platform::sha256_hex(
                      remote_e_manifest->bundle_sha256) ==
                  std::string(kRemoteEBundleHash));
        RMT_CHECK(remote_e_manifest->runtime_directory_name() ==
                  std::string(kVersion) + "_" +
                      std::string(kRemoteEBundleHash));
    }

    const std::string remote_s_json =
        manifest_with_files(kFrpsEntry, kRemoteSBundleHash);
    const auto remote_s = parse_frp_manifest(
        remote_s_json, required_binary_set(ProductKind::RemoteS));
    const FrpManifest* remote_s_manifest = frp_value(remote_s);
    RMT_CHECK(remote_s_manifest != nullptr);
    if (remote_s_manifest != nullptr) {
        RMT_CHECK(remote_s_manifest->files.size() == 1);
        RMT_CHECK(rmt::platform::sha256_hex(
                      remote_s_manifest->bundle_sha256) ==
                  std::string(kRemoteSBundleHash));
        RMT_CHECK(remote_s_manifest->runtime_directory_name() ==
                  std::string(kVersion) + "_" +
                      std::string(kRemoteSBundleHash));
    }

    RMT_CHECK(kRemoteMBundleHash != kRemoteEBundleHash);
    RMT_CHECK(kRemoteMBundleHash != kRemoteSBundleHash);
    RMT_CHECK(kRemoteEBundleHash != kRemoteSBundleHash);
}

void run_schema_tests(const std::string& valid_json) {
    {
        std::string json = valid_json;
        replace_once(json, R"("schema_version": 1)",
                     R"("schema_version": 2)");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "schema_version");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("frp_version": "0.69.1")",
                     R"("frp_version": "0.69.2")");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "frp_version");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("upstream_commit": "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb")",
                     R"("upstream_commit": "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fb")");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "upstream_commit");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("upstream_commit": "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb")",
                     R"("upstream_commit": "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fba")");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "upstream_commit");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("target": "windows-amd64")",
                     R"("target": "linux-amd64")");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "target");
    }
    {
        std::string json = valid_json;
        replace_once(json, "{\n", "{\n  \"unexpected\": true,\n");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "unexpected");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("kind": "frpc",)",
                     R"("kind": "frpc", "unexpected": true,)");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "unexpected");
    }
}

void run_strict_shape_tests(const std::string& valid_json) {
    const RequiredBinarySet remote_m =
        required_binary_set(ProductKind::RemoteM);

    expect_manifest_rejected("{\"schema_version\":1", remote_m);

    {
        std::string json = valid_json;
        replace_once(json, R"("schema_version": 1,)",
                     R"("schema_version": 1, "schema_version": 1,)");
        expect_manifest_rejected(json, remote_m);
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("schema_version": 1)",
                     R"("schema_version": "1")");
        expect_manifest_invalid(json, remote_m, "schema_version");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"(  "target": "windows-amd64",
)", "");
        expect_manifest_invalid(json, remote_m, "target");
    }
    {
        std::string json = valid_json;
        const std::size_t files_begin = json.find(R"("files": [)");
        const std::size_t files_end = json.rfind("]\n}");
        RMT_CHECK(files_begin != std::string::npos);
        RMT_CHECK(files_end != std::string::npos);
        if (files_begin != std::string::npos &&
            files_end != std::string::npos && files_end >= files_begin) {
            json.replace(files_begin, files_end + 1 - files_begin,
                         R"("files": {})");
            expect_manifest_invalid(json, remote_m, "files");
        }
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("kind": "frpc")",
                     R"("kind": "unknown")");
        expect_manifest_invalid(json, remote_m, "kind");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"(      "file_name": "frpc.exe",
)", "");
        expect_manifest_invalid(json, remote_m, "file_name");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("resource_id": 50110,)",
                     R"("resource_id": 50110, "resource_id": 50110,)");
        expect_manifest_rejected(json, remote_m);
    }
}

void run_uniqueness_tests(const std::string& valid_json) {
    {
        std::string json = valid_json;
        replace_once(json, R"("kind": "frps")", R"("kind": "frpc")");
        replace_once(json, kRemoteMBundleHash,
                     "24657c8c42c64393cffb80b4d2b157d29b5ebd8234e763f17d495869f35613d6");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteE), "kind");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("resource_id": 50111)",
                     R"("resource_id": 50110)");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "resource_id");
    }
}

void run_hash_format_tests(const std::string& valid_json) {
    {
        std::string json = valid_json;
        replace_once(json, kRemoteMBundleHash,
                     "A89F56DC9DA0AB6B4450FB6564367FD24BF413A0EE69D49985BE481344840586");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "bundle_sha256");
    }
    {
        std::string json = valid_json;
        replace_once(json, kRemoteMBundleHash,
                     "a89f56dc9da0ab6b4450fb6564367fd24bf413a0ee69d49985be48134484058");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM),
            "bundle_sha256");
    }
    {
        std::string json = valid_json;
        replace_once(json, kFrpcHash,
                     "2893368814D24746AA725BF303A31D5CD324C5E8C5417C0B218EB9B53AE58C94");
        replace_once(json, kRemoteMBundleHash,
                     "dd3fc30cbf1dfcde3f4c0fb6733c8e4a92c51c3a850b456c9fb64d81751d11ce");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "sha256");
    }
    {
        std::string json = valid_json;
        replace_once(json, kFrpcHash,
                     "2893368814d24746aa725bf303a31d5cd324c5e8c5417c0b218eb9b53ae58c9");
        replace_once(json, kRemoteMBundleHash,
                     "6d3b4ef15dd71617848cd899cb46d8384f065b5dabb8ef8945efb11c9b206707");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "sha256");
    }
}

void run_size_and_file_name_tests(const std::string& valid_json) {
    {
        std::string json = valid_json;
        replace_once(json, R"("size": 16403456)", R"("size": 0)");
        replace_once(json, kRemoteMBundleHash,
                     "3831438670074f2d7c0062d7abf0468e323f5075084c779522ea49182d16f558");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "size");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("size": 16403456)", R"("size": -1)");
        replace_once(json, kRemoteMBundleHash,
                     "33d959152ea0d4aca4bc42c34cb3e3a5945f5f997589b4496dd2a057c8e1c0f4");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "size");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("resource_id": 50110)",
                     R"("resource_id": 0)");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "resource_id");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("resource_id": 50110)",
                     R"("resource_id": 65536)");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "resource_id");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("file_name": "frpc.exe")",
                     R"("file_name": "bin/frpc.exe")");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "file_name");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("file_name": "frpc.exe")",
                     R"("file_name": "other.exe")");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "file_name");
    }
    {
        std::string json = valid_json;
        replace_once(json, R"("file_name": "frpc.exe")",
                     R"("file_name": "bin\\frpc.exe")");
        expect_manifest_invalid(
            json, required_binary_set(ProductKind::RemoteM), "file_name");
    }
}

void run_role_set_tests(const std::string& valid_json) {
    const std::string empty_manifest =
        manifest_with_files({}, kEmptyBundleHash);
    const std::string remote_e_manifest =
        manifest_with_files(kFrpcEntry, kRemoteEBundleHash);
    const std::string remote_s_manifest =
        manifest_with_files(kFrpsEntry, kRemoteSBundleHash);

    // RemoteM must contain exactly frpc + frps.
    expect_manifest_invalid(
        remote_e_manifest, required_binary_set(ProductKind::RemoteM),
        "frps");
    expect_manifest_invalid(
        remote_s_manifest, required_binary_set(ProductKind::RemoteM),
        "frpc");

    // RemoteS must contain frps only; the full manifest mixes in frpc.
    expect_manifest_invalid(empty_manifest,
                            required_binary_set(ProductKind::RemoteS), "frps");
    expect_manifest_invalid(valid_json,
                            required_binary_set(ProductKind::RemoteS), "frpc");

    // RemoteE must contain frpc only; the full manifest mixes in frps.
    expect_manifest_invalid(empty_manifest,
                            required_binary_set(ProductKind::RemoteE), "frpc");
    expect_manifest_invalid(valid_json,
                            required_binary_set(ProductKind::RemoteE), "frps");
}

void run_per_role_bundle_mismatch_tests() {
    constexpr std::string_view wrong_hash =
        "0000000000000000000000000000000000000000000000000000000000000000";

    expect_manifest_invalid(
        manifest_with_files(std::string(kFrpcEntry) + ",\n" +
                                std::string(kFrpsEntry),
                            wrong_hash),
        required_binary_set(ProductKind::RemoteM), "bundle_sha256");
    expect_manifest_invalid(manifest_with_files(kFrpsEntry, wrong_hash),
                            required_binary_set(ProductKind::RemoteS),
                            "bundle_sha256");
    expect_manifest_invalid(manifest_with_files(kFrpcEntry, wrong_hash),
                            required_binary_set(ProductKind::RemoteE),
                            "bundle_sha256");
}

}  // namespace

int main() {
    run_required_binary_set_tests();
    const std::string valid_json = read_valid_manifest();
    if (!valid_json.empty()) {
        run_valid_remote_m_test(valid_json);
        run_schema_tests(valid_json);
        run_strict_shape_tests(valid_json);
        run_uniqueness_tests(valid_json);
        run_hash_format_tests(valid_json);
        run_size_and_file_name_tests(valid_json);
        run_role_set_tests(valid_json);
    }
    run_valid_role_specific_tests();
    run_per_role_bundle_mismatch_tests();

    auto& context = rmt::test::ctx();
    std::printf("frp_manifest_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
