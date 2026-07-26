#include "rmt/frp/product_state_store.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/config/json_writer.h"
#include "rmt/platform/dpapi_secret_store.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"

namespace {

namespace fs = std::filesystem;
using rmt::frp::FrpRuntimeError;
using rmt::frp::FrpRuntimeErrorCode;
using rmt::frp::FrpSuccess;
using rmt::frp::LoadedProductState;
using rmt::frp::ProductStateDescriptor;
using rmt::frp::ProductStateStore;
using rmt::frp::RuntimePaths;
using rmt::frp::StateOrigin;

fs::path make_test_directory(std::string_view label) {
    static std::atomic<unsigned long> counter{0};
    const fs::path path = fs::temp_directory_path() /
        (std::string(label) + "_" + std::to_string(::GetCurrentProcessId()) +
         "_" + std::to_string(counter.fetch_add(1)));
    std::error_code ignored;
    fs::remove_all(path, ignored);
    RMT_CHECK(fs::create_directories(path / "state"));
    return fs::absolute(path).lexically_normal();
}

RuntimePaths make_paths(const fs::path& root) {
    RuntimePaths paths;
    paths.product_root = root;
    paths.runtime_root = root / "runtime";
    paths.state_root = root / "state";
    paths.runtime_state_root = root / "runtime-state";
    paths.logs_root = root / "logs";
    return paths;
}

void write_file(const fs::path& path, std::string_view bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    RMT_CHECK_MSG(output.good(), path.string());
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.close();
    RMT_CHECK_MSG(output.good(), path.string());
}

std::string read_file(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    RMT_CHECK_MSG(input.good(), path.string());
    std::string result;
    char buffer[4096];
    while (input.read(buffer, sizeof(buffer)) || input.gcount() > 0) {
        result.append(buffer, static_cast<std::size_t>(input.gcount()));
    }
    return result;
}

int count_temp_files(const fs::path& directory) {
    int count = 0;
    std::error_code error;
    for (const fs::directory_entry& entry :
         fs::directory_iterator(directory, error)) {
        if (entry.path().filename().string().find(".tmp.") !=
            std::string::npos) {
            ++count;
        }
    }
    RMT_CHECK(!error);
    return count;
}

struct MountPointReparseData {
    DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
    WORD data_length = 0;
    WORD reserved = 0;
    WORD substitute_offset = 0;
    WORD substitute_length = 0;
    WORD print_offset = 0;
    WORD print_length = 0;
    WCHAR path_buffer[2048]{};
};

bool create_junction(const fs::path& junction, const fs::path& target) {
    if (!::CreateDirectoryW(junction.c_str(), nullptr)) {
        return false;
    }

    const std::wstring print_name = target.native();
    const std::wstring substitute_name = L"\\??\\" + print_name;
    const std::size_t required_characters = substitute_name.size() + 1U +
                                            print_name.size() + 1U;
    MountPointReparseData data;
    if (required_characters >
        sizeof(data.path_buffer) / sizeof(data.path_buffer[0])) {
        ::RemoveDirectoryW(junction.c_str());
        return false;
    }

    data.substitute_length =
        static_cast<WORD>(substitute_name.size() * sizeof(wchar_t));
    data.print_offset =
        static_cast<WORD>(data.substitute_length + sizeof(wchar_t));
    data.print_length =
        static_cast<WORD>(print_name.size() * sizeof(wchar_t));
    std::copy(substitute_name.begin(), substitute_name.end(),
              data.path_buffer);
    std::copy(print_name.begin(), print_name.end(),
              data.path_buffer + substitute_name.size() + 1U);
    const std::size_t path_bytes = required_characters * sizeof(wchar_t);
    data.data_length = static_cast<WORD>(4U * sizeof(WORD) + path_bytes);

    HANDLE handle = ::CreateFileW(
        junction.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        ::RemoveDirectoryW(junction.c_str());
        return false;
    }

    DWORD bytes_returned = 0;
    const DWORD input_bytes =
        static_cast<DWORD>(sizeof(DWORD) + 2U * sizeof(WORD) +
                           data.data_length);
    const BOOL success = ::DeviceIoControl(
        handle, FSCTL_SET_REPARSE_POINT, &data, input_bytes, nullptr, 0,
        &bytes_returned, nullptr);
    ::CloseHandle(handle);
    if (!success) {
        ::RemoveDirectoryW(junction.c_str());
        return false;
    }
    return true;
}

FrpRuntimeError validation_error(std::string message) {
    return {FrpRuntimeErrorCode::JsonInvalid, std::move(message), 0, 0};
}

ProductStateDescriptor make_descriptor(
    int& calls, std::vector<fs::path> legacy = {}) {
    ProductStateDescriptor descriptor;
    descriptor.file_name = "settings.json";
    descriptor.schema_version = 1;
    descriptor.embedded_default_json =
        "{\n  \"value\": \"embedded\", \"schema_version\": 1\n}";
    descriptor.legacy_candidates = std::move(legacy);
    descriptor.validate = [&calls](const rmt::config::JsonValue& value)
        -> rmt::frp::FrpResult<FrpSuccess> {
        ++calls;
        const rmt::config::JsonObject* object = value.try_as_object();
        if (object == nullptr || object->size() != 2) {
            return validation_error("unexpected state fields");
        }
        const rmt::config::JsonValue* state_value = value.find("value");
        if (state_value == nullptr || state_value->try_as_string() == nullptr ||
            state_value->try_as_string()->empty()) {
            return validation_error("value must be a non-empty string");
        }
        return FrpSuccess{};
    };
    return descriptor;
}

class RecordingWriter final : public rmt::platform::IAtomicFileWriter {
public:
    rmt::frp::FrpResult<FrpSuccess> write(
        const fs::path& path, std::string_view bytes) override {
        paths.push_back(path);
        payloads.emplace_back(bytes);
        return writer.write(path, bytes);
    }

    rmt::platform::WindowsAtomicFileWriter writer;
    std::vector<fs::path> paths;
    std::vector<std::string> payloads;
};

class FailSecondReplaceWriter final : public rmt::platform::IAtomicFileWriter {
public:
    rmt::frp::FrpResult<FrpSuccess> write(
        const fs::path& path, std::string_view bytes) override {
        paths.push_back(path);
        ++calls;
        if (calls == 2) {
            rmt::platform::WindowsAtomicFileWriter failing(
                [](rmt::platform::AtomicWriteFailurePoint point) {
                    return point ==
                        rmt::platform::AtomicWriteFailurePoint::Replace;
                });
            return failing.write(path, bytes);
        }
        return writer.write(path, bytes);
    }

    int calls = 0;
    rmt::platform::WindowsAtomicFileWriter writer;
    std::vector<fs::path> paths;
};

class ThrowingWriter final : public rmt::platform::IAtomicFileWriter {
public:
    rmt::frp::FrpResult<FrpSuccess> write(
        const fs::path&, std::string_view) override {
        throw std::runtime_error("writer-secret-must-not-leak");
    }
};

class PathOnlyWriter final : public rmt::platform::IAtomicFileWriter {
public:
    rmt::frp::FrpResult<FrpSuccess> write(
        const fs::path& path, std::string_view) override {
        paths.push_back(path);
        return FrpSuccess{};
    }
    std::vector<fs::path> paths;
};

class FakeSecretStore final : public rmt::security::SecretStore {
public:
    rmt::security::ProtectResult protect(const std::uint8_t*,
                                         std::size_t) override {
        ++protect_calls;
        if (protect_error) {
            return rmt::security::SecretError{"fake protect failure"};
        }
        return rmt::security::ProtectedSecret{{1, 2, 3}, protect_kind};
    }

    rmt::security::UnprotectResult unprotect(
        const rmt::security::ProtectedSecret& stored) override {
        ++unprotect_calls;
        last_unprotect_kind = stored.store_kind;
        if (unprotect_error) {
            return rmt::security::SecretError{"fake unprotect failure"};
        }
        return std::vector<std::uint8_t>{'o', 'k'};
    }

    std::string protect_kind = "dpapi";
    bool protect_error = false;
    bool unprotect_error = false;
    int protect_calls = 0;
    int unprotect_calls = 0;
    std::string last_unprotect_kind;
};

void run_default_and_save_tests() {
    const fs::path root = make_test_directory("rmt_product_state_default");
    const RuntimePaths paths = make_paths(root);
    int calls = 0;
    rmt::platform::WindowsAtomicFileWriter writer;
    ProductStateStore store(paths, make_descriptor(calls), writer);

    auto loaded_result = store.load();
    const LoadedProductState* loaded = rmt::frp::frp_value(loaded_result);
    RMT_CHECK(loaded != nullptr);
    if (loaded != nullptr) {
        RMT_CHECK(loaded->origin == StateOrigin::EmbeddedDefaults);
        RMT_CHECK(loaded->canonical_json ==
                  "{\"value\":\"embedded\",\"schema_version\":1}");
    }
    RMT_CHECK(calls == 1);
    RMT_CHECK(!fs::exists(paths.state_root / "settings.json"));

    const std::string save_json =
        "{ \"schema_version\": 1, \"value\": \"private\" }";
    auto save_result = store.save(save_json);
    RMT_CHECK(rmt::frp::frp_error(save_result) == nullptr);
    RMT_CHECK(calls == 2);
    RMT_CHECK(read_file(paths.state_root / "settings.json") ==
              "{\"schema_version\":1,\"value\":\"private\"}");

    loaded_result = store.load();
    loaded = rmt::frp::frp_value(loaded_result);
    RMT_CHECK(loaded != nullptr);
    if (loaded != nullptr) {
        RMT_CHECK(loaded->origin == StateOrigin::PrivateState);
    }

    fs::remove_all(root);
}

void run_rejected_save_and_corruption_tests() {
    const fs::path root = make_test_directory("rmt_product_state_reject");
    const RuntimePaths paths = make_paths(root);
    const fs::path state_path = paths.state_root / "settings.json";
    const std::string old_state =
        "{\"schema_version\":1,\"value\":\"old\"}";
    write_file(state_path, old_state);

    int calls = 0;
    rmt::platform::WindowsAtomicFileWriter writer;
    ProductStateStore store(paths, make_descriptor(calls), writer);

    auto result = store.save("{\"schema_version\":1");
    const FrpRuntimeError* error = rmt::frp::frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::JsonInvalid);
    }
    RMT_CHECK(calls == 0);
    RMT_CHECK(read_file(state_path) == old_state);

    result = store.save("{\"schema_version\":2,\"value\":\"new\"}");
    error = rmt::frp::frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::JsonInvalid);
    }
    RMT_CHECK(calls == 0);
    RMT_CHECK(read_file(state_path) == old_state);

    result = store.save(
        "{\"schema_version\":1,\"value\":\"new\",\"extra\":true}");
    RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
    RMT_CHECK(calls == 1);
    RMT_CHECK(read_file(state_path) == old_state);

    write_file(state_path, "not-json");
    auto load_result = store.load();
    error = rmt::frp::frp_error(load_result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::JsonInvalid);
    }
    RMT_CHECK(read_file(state_path) == "not-json");

    fs::remove_all(root);
}

std::string make_state_json_with_size(std::size_t total_size) {
    constexpr std::string_view prefix =
        "{\"schema_version\":1,\"value\":\"";
    constexpr std::string_view suffix = "\"}";
    RMT_CHECK(total_size >= prefix.size() + suffix.size() + 1U);
    std::string json(prefix);
    json.append(total_size - prefix.size() - suffix.size(), 'x');
    json.append(suffix);
    return json;
}

void run_bounded_read_edge_tests() {
    constexpr std::size_t maximum = 4U * 1024U * 1024U;
    const fs::path root =
        make_test_directory("rmt_product_state_read_bound");
    const RuntimePaths paths = make_paths(root);
    const fs::path state_path = paths.state_root / "settings.json";
    int calls = 0;
    rmt::platform::WindowsAtomicFileWriter writer;
    ProductStateStore store(paths, make_descriptor(calls), writer);

    const std::string at_limit = make_state_json_with_size(maximum);
    RMT_CHECK(at_limit.size() == maximum);
    write_file(state_path, at_limit);
    auto result = store.load();
    const LoadedProductState* loaded = rmt::frp::frp_value(result);
    RMT_CHECK(loaded != nullptr);
    if (loaded != nullptr) {
        RMT_CHECK(loaded->origin == StateOrigin::PrivateState);
        RMT_CHECK(loaded->canonical_json.size() == maximum);
        RMT_CHECK(loaded->canonical_json == at_limit);
    }
    RMT_CHECK(calls == 1);

    const std::string over_limit = make_state_json_with_size(maximum + 1U);
    RMT_CHECK(over_limit.size() == maximum + 1U);
    write_file(state_path, over_limit);
    result = store.load();
    const FrpRuntimeError* error = rmt::frp::frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::IoError);
        RMT_CHECK(error->message.find("read limit") != std::string::npos);
    }
    RMT_CHECK(calls == 1);
    fs::remove_all(root);
}

void run_throwing_injection_tests() {
    const fs::path root = make_test_directory("r5_throw");
    const RuntimePaths paths = make_paths(root);
    PathOnlyWriter passive_writer;
    ProductStateDescriptor throwing_descriptor;
    int unused = 0;
    throwing_descriptor = make_descriptor(unused);
    throwing_descriptor.validate = [](const rmt::config::JsonValue&)
        -> rmt::frp::FrpResult<FrpSuccess> {
        throw std::runtime_error("validator-secret-must-not-leak");
    };
    ProductStateStore validator_store(paths, throwing_descriptor,
                                      passive_writer);
    auto load_result = validator_store.load();
    const FrpRuntimeError* error = rmt::frp::frp_error(load_result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::InternalError);
        RMT_CHECK(error->message.find("secret-must-not-leak") ==
                  std::string::npos);
    }

    const std::string old_state =
        "{\"schema_version\":1,\"value\":\"old\"}";
    write_file(paths.state_root / "settings.json", old_state);
    int calls = 0;
    ThrowingWriter throwing_writer;
    ProductStateStore writer_store(paths, make_descriptor(calls),
                                   throwing_writer);
    auto save_result = writer_store.save(
        "{\"schema_version\":1,\"value\":\"new\"}");
    error = rmt::frp::frp_error(save_result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::InternalError);
        RMT_CHECK(error->message.find("secret-must-not-leak") ==
                  std::string::npos);
    }
    RMT_CHECK(read_file(paths.state_root / "settings.json") == old_state);
    fs::remove_all(root);
}

void run_long_legacy_backup_name_test(std::size_t name_length) {
    const fs::path root = make_test_directory("r5_long");
    const RuntimePaths paths = make_paths(root);
    std::string legacy_name(name_length - 5U, 'a');
    legacy_name += ".json";
    RMT_CHECK(legacy_name.size() == name_length);
    const fs::path legacy = root / legacy_name;
    write_file(legacy,
               "{\"schema_version\":1,\"value\":\"legacy\"}");
    int calls = 0;
    PathOnlyWriter writer;
    ProductStateStore store(paths, make_descriptor(calls, {legacy}), writer);
    auto result = store.load();
    RMT_CHECK(rmt::frp::frp_value(result) != nullptr);
    RMT_CHECK(writer.paths.size() == 2);
    if (writer.paths.size() == 2) {
        const std::string backup = writer.paths[0].filename().string();
        RMT_CHECK(backup.size() == 255);
        RMT_CHECK(backup.substr(0, 186) == legacy_name.substr(0, 186));
    }
    fs::remove_all(root);
}

void run_migration_tests() {
    const fs::path root = make_test_directory("rmt_product_state_migrate");
    const RuntimePaths paths = make_paths(root);
    const fs::path legacy = root / "legacy.json";
    const fs::path later = root / "later.json";
    const fs::path unlisted = root / "unlisted.json";
    const std::string legacy_bytes =
        "{\n \"value\":\"legacy\", \"schema_version\":1\n}\n";
    write_file(legacy, legacy_bytes);
    write_file(later,
               "{\"schema_version\":1,\"value\":\"later\"}");
    write_file(unlisted,
               "{\"schema_version\":1,\"value\":\"unlisted\"}");

    int calls = 0;
    RecordingWriter writer;
    ProductStateStore store(
        paths,
        make_descriptor(calls, {root / "missing.json", legacy, later}),
        writer);
    auto result = store.load();
    const LoadedProductState* loaded = rmt::frp::frp_value(result);
    RMT_CHECK(loaded != nullptr);
    if (loaded != nullptr) {
        RMT_CHECK(loaded->origin == StateOrigin::MigratedLegacy);
        RMT_CHECK(loaded->canonical_json ==
                  "{\"value\":\"legacy\",\"schema_version\":1}");
    }
    RMT_CHECK(read_file(legacy) == legacy_bytes);
    RMT_CHECK(read_file(later) ==
              "{\"schema_version\":1,\"value\":\"later\"}");
    RMT_CHECK(writer.paths.size() == 2);
    if (writer.paths.size() == 2) {
        RMT_CHECK(writer.paths[0].parent_path().filename() ==
                  "migration-backups");
        RMT_CHECK(writer.paths[1] == paths.state_root / "settings.json");
        RMT_CHECK(writer.payloads[0] == legacy_bytes);
    }

    auto digest_result = rmt::platform::sha256_bytes(legacy_bytes);
    const rmt::platform::Sha256Digest* digest =
        rmt::frp::frp_value(digest_result);
    RMT_CHECK(digest != nullptr);
    if (digest != nullptr) {
        const fs::path backup = paths.state_root / "migration-backups" /
            ("legacy.json." + rmt::platform::sha256_hex(*digest) + ".bak");
        RMT_CHECK(fs::exists(backup));
        RMT_CHECK(read_file(backup) == legacy_bytes);
    }
    RMT_CHECK(read_file(paths.state_root / "settings.json") ==
              "{\"value\":\"legacy\",\"schema_version\":1}");

    const std::string changed_legacy =
        "{\"schema_version\":1,\"value\":\"changed\"}";
    write_file(legacy, changed_legacy);
    result = store.load();
    loaded = rmt::frp::frp_value(result);
    RMT_CHECK(loaded != nullptr);
    if (loaded != nullptr) {
        RMT_CHECK(loaded->origin == StateOrigin::PrivateState);
        const std::string* state_value =
            loaded->value.find("value")->try_as_string();
        RMT_CHECK(state_value != nullptr && *state_value == "legacy");
    }
    RMT_CHECK(writer.paths.size() == 2);

    fs::remove_all(root);
}

void run_unlisted_legacy_test() {
    const fs::path root = make_test_directory("rmt_product_state_unlisted");
    const RuntimePaths paths = make_paths(root);
    write_file(root / "old.json",
               "{\"schema_version\":1,\"value\":\"old\"}");
    int calls = 0;
    rmt::platform::WindowsAtomicFileWriter writer;
    ProductStateStore store(paths, make_descriptor(calls), writer);
    auto result = store.load();
    const LoadedProductState* loaded = rmt::frp::frp_value(result);
    RMT_CHECK(loaded != nullptr);
    if (loaded != nullptr) {
        RMT_CHECK(loaded->origin == StateOrigin::EmbeddedDefaults);
    }
    RMT_CHECK(!fs::exists(paths.state_root / "settings.json"));
    fs::remove_all(root);
}

void run_atomic_failure_tests() {
    const std::vector<rmt::platform::AtomicWriteFailurePoint> points = {
        rmt::platform::AtomicWriteFailurePoint::CreateTemp,
        rmt::platform::AtomicWriteFailurePoint::Write,
        rmt::platform::AtomicWriteFailurePoint::Flush,
        rmt::platform::AtomicWriteFailurePoint::Replace,
    };

    for (const rmt::platform::AtomicWriteFailurePoint point : points) {
        const fs::path root = make_test_directory("rmt_product_state_atomic");
        const RuntimePaths paths = make_paths(root);
        const fs::path state_path = paths.state_root / "settings.json";
        const std::string old_state =
            "{\"schema_version\":1,\"value\":\"old\"}";
        write_file(state_path, old_state);

        rmt::platform::WindowsAtomicFileWriter writer(
            [point](rmt::platform::AtomicWriteFailurePoint current) {
                return current == point;
            });
        int calls = 0;
        ProductStateStore store(paths, make_descriptor(calls), writer);
        auto result = store.save(
            "{\"schema_version\":1,\"value\":\"new\"}");
        RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
        RMT_CHECK(read_file(state_path) == old_state);
        RMT_CHECK(count_temp_files(paths.state_root) == 0);
        fs::remove_all(root);
    }

    const fs::path root = make_test_directory("rmt_product_state_binary");
    const fs::path target = root / "state" / "binary.dat";
    const std::string binary("a\0b", 3);
    rmt::platform::WindowsAtomicFileWriter writer;
    auto binary_result = writer.write(target, binary);
    RMT_CHECK(rmt::frp::frp_error(binary_result) == nullptr);
    RMT_CHECK(read_file(target) == binary);

    auto relative_result = writer.write("relative.json", "bytes");
    const FrpRuntimeError* relative_error =
        rmt::frp::frp_error(relative_result);
    RMT_CHECK(relative_error != nullptr);
    if (relative_error != nullptr) {
        RMT_CHECK(relative_error->code == FrpRuntimeErrorCode::InvalidArgument);
    }
    fs::remove_all(root);
}

void run_migration_backup_failure_test() {
    const fs::path root =
        make_test_directory("rmt_product_state_backup_failure");
    const RuntimePaths paths = make_paths(root);
    const fs::path legacy = root / "legacy.json";
    const std::string source =
        "{\"schema_version\":1,\"value\":\"legacy\"}";
    write_file(legacy, source);

    rmt::platform::WindowsAtomicFileWriter writer(
        [](rmt::platform::AtomicWriteFailurePoint point) {
            return point == rmt::platform::AtomicWriteFailurePoint::Replace;
        });
    int calls = 0;
    ProductStateStore store(paths, make_descriptor(calls, {legacy}), writer);
    auto result = store.load();
    RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
    RMT_CHECK(!fs::exists(paths.state_root / "settings.json"));
    RMT_CHECK(read_file(legacy) == source);
    RMT_CHECK(count_temp_files(paths.state_root / "migration-backups") == 0);
    fs::remove_all(root);
}

void run_state_replace_after_backup_failure_test() {
    const fs::path root =
        make_test_directory("rmt_product_state_state_failure");
    const RuntimePaths paths = make_paths(root);
    const fs::path legacy = root / "legacy.json";
    const std::string source =
        "{\n\"schema_version\":1,\"value\":\"legacy\"\n}";
    write_file(legacy, source);

    FailSecondReplaceWriter writer;
    int calls = 0;
    ProductStateStore store(paths, make_descriptor(calls, {legacy}), writer);
    auto result = store.load();
    RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
    RMT_CHECK(writer.calls == 2);
    RMT_CHECK(!fs::exists(paths.state_root / "settings.json"));
    RMT_CHECK(read_file(legacy) == source);

    auto digest_result = rmt::platform::sha256_bytes(source);
    const rmt::platform::Sha256Digest* digest =
        rmt::frp::frp_value(digest_result);
    RMT_CHECK(digest != nullptr);
    if (digest != nullptr) {
        const fs::path backup = paths.state_root / "migration-backups" /
            ("legacy.json." + rmt::platform::sha256_hex(*digest) + ".bak");
        RMT_CHECK(fs::exists(backup));
        RMT_CHECK(read_file(backup) == source);
    }
    RMT_CHECK(count_temp_files(paths.state_root) == 0);

    result = store.load();
    const LoadedProductState* loaded = rmt::frp::frp_value(result);
    RMT_CHECK(loaded != nullptr);
    if (loaded != nullptr) {
        RMT_CHECK(loaded->origin == StateOrigin::MigratedLegacy);
        RMT_CHECK(loaded->canonical_json ==
                  "{\"schema_version\":1,\"value\":\"legacy\"}");
    }
    RMT_CHECK(writer.calls == 3);
    RMT_CHECK(writer.paths.size() == 3);
    if (writer.paths.size() == 3) {
        RMT_CHECK(writer.paths[0].parent_path().filename() ==
                  "migration-backups");
        RMT_CHECK(writer.paths[1] == paths.state_root / "settings.json");
        RMT_CHECK(writer.paths[2] == paths.state_root / "settings.json");
    }
    RMT_CHECK(read_file(paths.state_root / "settings.json") ==
              "{\"schema_version\":1,\"value\":\"legacy\"}");
    RMT_CHECK(read_file(legacy) == source);
    fs::remove_all(root);
}

void run_mismatched_existing_backup_test() {
    const fs::path root =
        make_test_directory("rmt_product_state_bad_backup");
    const RuntimePaths paths = make_paths(root);
    const fs::path legacy = root / "legacy.json";
    const std::string source =
        "{\"schema_version\":1,\"value\":\"legacy\"}";
    write_file(legacy, source);

    auto digest_result = rmt::platform::sha256_bytes(source);
    const rmt::platform::Sha256Digest* digest =
        rmt::frp::frp_value(digest_result);
    RMT_CHECK(digest != nullptr);
    const fs::path backup_directory =
        paths.state_root / "migration-backups";
    RMT_CHECK(fs::create_directory(backup_directory));
    if (digest != nullptr) {
        const fs::path backup = backup_directory /
            ("legacy.json." + rmt::platform::sha256_hex(*digest) + ".bak");
        write_file(backup, "mismatched bytes");
    }

    RecordingWriter writer;
    int calls = 0;
    ProductStateStore store(paths, make_descriptor(calls, {legacy}), writer);
    auto result = store.load();
    RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
    RMT_CHECK(writer.paths.empty());
    RMT_CHECK(!fs::exists(paths.state_root / "settings.json"));
    RMT_CHECK(read_file(legacy) == source);
    fs::remove_all(root);
}

void run_junction_rejection_tests() {
    {
        const fs::path root =
            make_test_directory("rmt_product_state_root_junction");
        const fs::path target = root / "junction-target";
        RMT_CHECK(fs::create_directory(target));
        RMT_CHECK(fs::remove(root / "state"));
        const bool junction_created = create_junction(root / "state", target);
        RMT_CHECK(junction_created);
        if (junction_created) {
            int calls = 0;
            rmt::platform::WindowsAtomicFileWriter writer;
            ProductStateStore store(make_paths(root), make_descriptor(calls),
                                    writer);
            auto result = store.load();
            RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
            RMT_CHECK(calls == 0);
            RMT_CHECK(fs::is_empty(target));
            RMT_CHECK(::RemoveDirectoryW((root / "state").c_str()) != FALSE);
        }
        fs::remove_all(root);
    }

    {
        const fs::path root =
            make_test_directory("rmt_product_state_file_junction");
        const RuntimePaths paths = make_paths(root);
        const fs::path target = root / "private-file-target";
        RMT_CHECK(fs::create_directory(target));
        write_file(target / "sentinel.txt", "private target unchanged");
        const fs::path private_path = paths.state_root / "settings.json";
        const bool junction_created = create_junction(private_path, target);
        RMT_CHECK(junction_created);
        if (junction_created) {
            int calls = 0;
            RecordingWriter writer;
            ProductStateStore store(paths, make_descriptor(calls), writer);
            auto result = store.load();
            RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
            RMT_CHECK(calls == 0);
            RMT_CHECK(writer.paths.empty());
            RMT_CHECK(read_file(target / "sentinel.txt") ==
                      "private target unchanged");
            RMT_CHECK(::RemoveDirectoryW(private_path.c_str()) != FALSE);
        }
        fs::remove_all(root);
    }

    {
        const fs::path root =
            make_test_directory("rmt_product_state_legacy_junction");
        const RuntimePaths paths = make_paths(root);
        const fs::path target = root / "legacy-file-target";
        RMT_CHECK(fs::create_directory(target));
        write_file(target / "sentinel.txt", "legacy target unchanged");
        const fs::path legacy = root / "legacy.json";
        const bool junction_created = create_junction(legacy, target);
        RMT_CHECK(junction_created);
        if (junction_created) {
            int calls = 0;
            RecordingWriter writer;
            ProductStateStore store(paths, make_descriptor(calls, {legacy}),
                                    writer);
            auto result = store.load();
            RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
            RMT_CHECK(calls == 0);
            RMT_CHECK(writer.paths.empty());
            RMT_CHECK(!fs::exists(paths.state_root / "settings.json"));
            RMT_CHECK(read_file(target / "sentinel.txt") ==
                      "legacy target unchanged");
            RMT_CHECK(::RemoveDirectoryW(legacy.c_str()) != FALSE);
        }
        fs::remove_all(root);
    }

    {
        const fs::path root =
            make_test_directory("rmt_product_state_backup_junction");
        const RuntimePaths paths = make_paths(root);
        const fs::path target = root / "junction-target";
        RMT_CHECK(fs::create_directory(target));
        const bool junction_created = create_junction(
            paths.state_root / "migration-backups", target);
        RMT_CHECK(junction_created);
        const fs::path legacy = root / "legacy.json";
        const std::string source =
            "{\"schema_version\":1,\"value\":\"legacy\"}";
        write_file(legacy, source);
        if (junction_created) {
            int calls = 0;
            RecordingWriter writer;
            ProductStateStore store(paths, make_descriptor(calls, {legacy}),
                                    writer);
            auto result = store.load();
            RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
            RMT_CHECK(writer.paths.empty());
            RMT_CHECK(!fs::exists(paths.state_root / "settings.json"));
            RMT_CHECK(fs::is_empty(target));
            RMT_CHECK(::RemoveDirectoryW(
                          (paths.state_root / "migration-backups").c_str()) !=
                      FALSE);
        }
        fs::remove_all(root);
    }
}

void run_dpapi_codec_test() {
    const std::string plaintext = "runtime-admin-password-123";
    rmt::platform::DpapiSecretStore dpapi;
    rmt::frp::StateSecretCodec codec(dpapi);

    auto protected_result = codec.protect_to_json(
        reinterpret_cast<const std::uint8_t*>(plaintext.data()),
        plaintext.size());
    const rmt::config::JsonValue* protected_json =
        rmt::frp::frp_value(protected_result);
    RMT_CHECK(protected_json != nullptr);
    if (protected_json == nullptr) {
        return;
    }
    const rmt::config::JsonObject* object = protected_json->try_as_object();
    RMT_CHECK(object != nullptr && object->size() == 2);
    const std::string serialized = rmt::config::write_json(*protected_json);
    RMT_CHECK(!serialized.empty());
    RMT_CHECK(serialized.find(plaintext) == std::string::npos);
    RMT_CHECK(serialized.find("\"kind\":\"dpapi\"") !=
              std::string::npos);
    RMT_CHECK(serialized.find("\"blob\":") != std::string::npos);

    const fs::path root = make_test_directory("rmt_product_state_dpapi");
    const fs::path protected_file = root / "state" / "secret.json";
    rmt::platform::WindowsAtomicFileWriter writer;
    auto write_result = writer.write(protected_file, serialized);
    RMT_CHECK(rmt::frp::frp_error(write_result) == nullptr);
    const std::string persisted = read_file(protected_file);
    RMT_CHECK(persisted == serialized);
    RMT_CHECK(persisted.find(plaintext) == std::string::npos);

    const auto parsed = rmt::config::parse_json(serialized);
    const rmt::config::JsonValue* parsed_value =
        rmt::config::try_get_json_value(parsed);
    RMT_CHECK(parsed_value != nullptr);
    if (parsed_value == nullptr) {
        return;
    }

    auto plaintext_result = codec.unprotect_from_json(*parsed_value);
    const std::vector<std::uint8_t>* decoded =
        rmt::frp::frp_value(plaintext_result);
    RMT_CHECK(decoded != nullptr);
    if (decoded != nullptr) {
        RMT_CHECK(std::string(decoded->begin(), decoded->end()) == plaintext);
    }
    fs::remove_all(root);
}

void run_dpapi_length_guard_test() {
    static_assert(sizeof(std::size_t) > sizeof(DWORD),
                  "the Windows x64 regression requires 64-bit size_t");
    std::uint8_t one_byte = 0x5a;
    const std::size_t too_large =
        static_cast<std::size_t>(std::numeric_limits<DWORD>::max()) + 1U;

    rmt::platform::DpapiSecretStore dpapi;
    const rmt::security::ProtectResult result =
        dpapi.protect(&one_byte, too_large);
    const rmt::security::SecretError* error =
        rmt::security::try_get_protect_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->reason.find("too large") != std::string::npos);
    }

    const rmt::security::ProtectResult null_result = dpapi.protect(nullptr, 1);
    error = rmt::security::try_get_protect_error(null_result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->reason.find("null input") != std::string::npos);
    }

    const rmt::security::ProtectResult empty_result =
        dpapi.protect(&one_byte, 0);
    error = rmt::security::try_get_protect_error(empty_result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->reason.find("empty input") != std::string::npos);
    }

    rmt::security::ProtectedSecret empty_blob;
    empty_blob.store_kind = "dpapi";
    const rmt::security::UnprotectResult empty_blob_result =
        dpapi.unprotect(empty_blob);
    const rmt::security::SecretError* unprotect_error =
        rmt::security::try_get_unprotect_error(empty_blob_result);
    RMT_CHECK(unprotect_error != nullptr);
    if (unprotect_error != nullptr) {
        RMT_CHECK(unprotect_error->reason.find("blob is empty") !=
                  std::string::npos);
    }
}

void run_codec_rejection_tests() {
    const std::uint8_t secret[] = {1, 2, 3};
    FakeSecretStore wrong_store;
    wrong_store.protect_kind = "devfile";
    rmt::frp::StateSecretCodec codec(wrong_store);
    auto protected_result = codec.protect_to_json(secret, sizeof(secret));
    RMT_CHECK(rmt::frp::frp_error(protected_result) != nullptr);
    RMT_CHECK(wrong_store.protect_calls == 1);
    RMT_CHECK(wrong_store.unprotect_calls == 0);

    const auto wrong_kind_parse = rmt::config::parse_json(
        "{\"kind\":\"devfile\",\"blob\":\"AQID\"}");
    const rmt::config::JsonValue* wrong_kind =
        rmt::config::try_get_json_value(wrong_kind_parse);
    RMT_CHECK(wrong_kind != nullptr);
    if (wrong_kind != nullptr) {
        auto result = codec.unprotect_from_json(*wrong_kind);
        RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
        RMT_CHECK(wrong_store.unprotect_calls == 0);
    }

    const auto extra_parse = rmt::config::parse_json(
        "{\"kind\":\"dpapi\",\"blob\":\"AQID\",\"extra\":true}");
    const rmt::config::JsonValue* extra =
        rmt::config::try_get_json_value(extra_parse);
    RMT_CHECK(extra != nullptr);
    if (extra != nullptr) {
        auto result = codec.unprotect_from_json(*extra);
        RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
        RMT_CHECK(wrong_store.unprotect_calls == 0);
    }

    const std::vector<std::string> malformed_objects = {
        "{\"kind\":\"dpapi\"}",
        "{\"kind\":1,\"blob\":\"AQID\"}",
        "{\"kind\":\"dpapi\",\"blob\":1}",
        "{\"kind\":\"dpapi\",\"blob\":\"A===\"}",
    };
    for (const std::string& json : malformed_objects) {
        const auto parsed = rmt::config::parse_json(json);
        const rmt::config::JsonValue* value =
            rmt::config::try_get_json_value(parsed);
        RMT_CHECK(value != nullptr);
        if (value != nullptr) {
            auto result = codec.unprotect_from_json(*value);
            RMT_CHECK(rmt::frp::frp_error(result) != nullptr);
            RMT_CHECK(wrong_store.unprotect_calls == 0);
        }
    }

    FakeSecretStore dpapi_store;
    dpapi_store.unprotect_error = true;
    rmt::frp::StateSecretCodec dpapi_codec(dpapi_store);
    const auto valid_parse = rmt::config::parse_json(
        "{\"kind\":\"dpapi\",\"blob\":\"AQID\"}");
    const rmt::config::JsonValue* valid =
        rmt::config::try_get_json_value(valid_parse);
    RMT_CHECK(valid != nullptr);
    if (valid != nullptr) {
        auto result = dpapi_codec.unprotect_from_json(*valid);
        const FrpRuntimeError* error = rmt::frp::frp_error(result);
        RMT_CHECK(error != nullptr);
        if (error != nullptr) {
            RMT_CHECK(error->message.find("fake unprotect failure") !=
                      std::string::npos);
        }
        RMT_CHECK(dpapi_store.unprotect_calls == 1);
        RMT_CHECK(dpapi_store.last_unprotect_kind == "dpapi");
    }
}

}  // namespace

int main() {
    run_default_and_save_tests();
    run_rejected_save_and_corruption_tests();
    run_bounded_read_edge_tests();
    run_throwing_injection_tests();
    run_long_legacy_backup_name_test(186);
    run_long_legacy_backup_name_test(187);
    run_migration_tests();
    run_unlisted_legacy_test();
    run_atomic_failure_tests();
    run_migration_backup_failure_test();
    run_state_replace_after_backup_failure_test();
    run_mismatched_existing_backup_test();
    run_junction_rejection_tests();
    run_dpapi_codec_test();
    run_dpapi_length_guard_test();
    run_codec_rejection_tests();

    auto& context = rmt::test::ctx();
    std::printf("product_state_store_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
