#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/frp/runtime_file_ops.h"
#include "rmt/platform/pe_image_inspector.h"
#include "rmt/platform/sha256.h"

namespace rmt::test_support {

enum class FakeRuntimeEventKind {
    EnsureDirectory,
    VerifyExisting,
    CreateTemp,
    WriteTemp,
    FlushTemp,
    ValidateTemp,
    AtomicReplace,
    EnumerateDirectories,
    CanonicalizeDirectory,
    RemoveDirectory,
};

struct FakeRuntimeEvent {
    FakeRuntimeEventKind kind;
    std::filesystem::path path;
};

enum class FakeRuntimeFailurePoint {
    None,
    EnsureDirectory,
    VerifyExisting,
    CreateTemp,
    WriteTemp,
    FlushTemp,
    ValidateTemp,
    AtomicReplace,
    EnumerateDirectories,
    CanonicalizeDirectory,
    RemoveDirectory,
};

// Thread-safe in-memory model of the restricted runtime filesystem API. It
// deliberately models staging as a real sibling entry so tests can assert the
// exact create/write/flush/validate/rename order and absence of leaked temps.
class FakeRuntimeFileOps final : public rmt::frp::IRuntimeFileOps {
public:
    using Bytes = std::vector<std::uint8_t>;

    [[nodiscard]] rmt::frp::FrpResult<std::filesystem::path>
    ensure_version_directory(const std::filesystem::path& runtime_root,
                             std::string_view directory_name) override {
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            if (consume_failure_locked(
                    FakeRuntimeFailurePoint::EnsureDirectory)) {
                return io_error("injected ensure-version failure");
            }
            const auto validated = direct_child(runtime_root, directory_name);
            const auto* path = rmt::frp::frp_value(validated);
            if (path == nullptr) {
                return *rmt::frp::frp_error(validated);
            }

            auto [iterator, inserted] = directories_.try_emplace(path_key(*path));
            Directory& directory = iterator->second;
            if (inserted) {
                directory.absolute_path = *path;
                directory.last_write_time =
                    std::filesystem::file_time_type::clock::now();
            }
            if (directory.reparse_point) {
                return io_error("version directory is a reparse point");
            }
            events_.push_back(
                {FakeRuntimeEventKind::EnsureDirectory, *path});
            return *path;
        } catch (...) {
            return internal_error("fake ensure-version exception");
        }
    }

    [[nodiscard]] rmt::frp::FrpResult<
        std::optional<std::filesystem::path>>
    verify_runtime_file(const std::filesystem::path& runtime_root,
                        std::string_view directory_name,
                        const rmt::frp::FrpManifestFile& entry) override {
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            if (consume_failure_locked(
                    FakeRuntimeFailurePoint::VerifyExisting)) {
                return io_error("injected existing-file verification failure");
            }
            const auto directory_result =
                find_safe_directory_locked(runtime_root, directory_name);
            Directory* const* directory =
                rmt::frp::frp_value(directory_result);
            if (directory == nullptr) {
                return *rmt::frp::frp_error(directory_result);
            }

            const std::filesystem::path final_path =
                (*directory)->absolute_path / entry.file_name;
            events_.push_back(
                {FakeRuntimeEventKind::VerifyExisting, final_path});
            const auto file = (*directory)->files.find(entry.file_name);
            if (file == (*directory)->files.end()) {
                return std::optional<std::filesystem::path>{};
            }
            const auto integrity = verify_bytes(file->second, entry);
            if (const auto* error = rmt::frp::frp_error(integrity)) {
                return *error;
            }
            return std::optional<std::filesystem::path>{final_path};
        } catch (...) {
            return internal_error("fake existing-file verification exception");
        }
    }

    [[nodiscard]] rmt::frp::FrpResult<std::filesystem::path>
    write_runtime_file_atomically(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name,
        const rmt::frp::FrpManifestFile& entry,
        rmt::frp::EmbeddedResourceView bytes) override {
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto directory_result =
                find_safe_directory_locked(runtime_root, directory_name);
            Directory* const* directory =
                rmt::frp::frp_value(directory_result);
            if (directory == nullptr) {
                return *rmt::frp::frp_error(directory_result);
            }
            if (bytes.data == nullptr && bytes.size != 0) {
                return invalid_argument("non-empty resource has null data");
            }

            if (consume_failure_locked(FakeRuntimeFailurePoint::CreateTemp)) {
                return io_error("injected temp-create failure");
            }
            const std::string temp_name =
                ".rmt.tmp." + std::to_string(++temp_sequence_);
            const std::filesystem::path temp_path =
                (*directory)->absolute_path / temp_name;
            (*directory)->files.emplace(temp_name, Bytes{});
            events_.push_back({FakeRuntimeEventKind::CreateTemp, temp_path});

            auto discard_temp = [&]() noexcept {
                (*directory)->files.erase(temp_name);
            };

            if (consume_failure_locked(FakeRuntimeFailurePoint::WriteTemp)) {
                discard_temp();
                return io_error("injected temp-write failure");
            }
            Bytes& staged = (*directory)->files[temp_name];
            if (bytes.size != 0) {
                staged.assign(bytes.data, bytes.data + bytes.size);
            }
            events_.push_back({FakeRuntimeEventKind::WriteTemp, temp_path});

            if (consume_failure_locked(FakeRuntimeFailurePoint::FlushTemp)) {
                discard_temp();
                return io_error("injected temp-flush failure");
            }
            events_.push_back({FakeRuntimeEventKind::FlushTemp, temp_path});

            if (consume_failure_locked(
                    FakeRuntimeFailurePoint::ValidateTemp)) {
                discard_temp();
                return io_error("injected staged-file validation failure");
            }
            const auto integrity = verify_bytes(staged, entry);
            if (const auto* error = rmt::frp::frp_error(integrity)) {
                discard_temp();
                return *error;
            }
            events_.push_back({FakeRuntimeEventKind::ValidateTemp, temp_path});

            if (consume_failure_locked(
                    FakeRuntimeFailurePoint::AtomicReplace)) {
                discard_temp();
                return io_error("injected atomic-replace failure");
            }
            (*directory)->files[entry.file_name] = std::move(staged);
            (*directory)->files.erase(temp_name);
            const std::filesystem::path final_path =
                (*directory)->absolute_path / entry.file_name;
            events_.push_back(
                {FakeRuntimeEventKind::AtomicReplace, final_path});
            ++successful_write_count_;
            return final_path;
        } catch (...) {
            return internal_error("fake atomic-write exception");
        }
    }

    [[nodiscard]] rmt::frp::FrpResult<
        std::vector<rmt::frp::RuntimeVersionDirectory>>
    enumerate_version_directories(
        const std::filesystem::path& runtime_root) override {
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            if (consume_failure_locked(
                    FakeRuntimeFailurePoint::EnumerateDirectories)) {
                return io_error("injected directory-enumeration failure");
            }
            const auto root = normalize_absolute(runtime_root);
            const auto* normalized_root = rmt::frp::frp_value(root);
            if (normalized_root == nullptr) {
                return *rmt::frp::frp_error(root);
            }

            std::vector<rmt::frp::RuntimeVersionDirectory> result;
            for (const auto& [unused_key, directory] : directories_) {
                (void)unused_key;
                if (directory.absolute_path.parent_path() != *normalized_root) {
                    continue;
                }
                result.push_back({
                    directory.absolute_path.filename().string(),
                    directory.enumerated_path_override.value_or(
                        directory.absolute_path),
                    directory.last_write_time,
                    directory.reparse_point,
                });
            }
            events_.push_back({FakeRuntimeEventKind::EnumerateDirectories,
                               *normalized_root});
            return result;
        } catch (...) {
            return internal_error("fake directory-enumeration exception");
        }
    }

    [[nodiscard]] rmt::frp::FrpResult<std::filesystem::path>
    canonicalize_direct_child_directory(
        const std::filesystem::path& runtime_root,
        const std::filesystem::path& candidate) override {
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            if (consume_failure_locked(
                    FakeRuntimeFailurePoint::CanonicalizeDirectory)) {
                return io_error("injected canonicalization failure");
            }
            const auto root = normalize_absolute(runtime_root);
            const auto* normalized_root = rmt::frp::frp_value(root);
            if (normalized_root == nullptr) {
                return *rmt::frp::frp_error(root);
            }
            const auto normalized_candidate = normalize_absolute(candidate);
            const auto* canonical = rmt::frp::frp_value(normalized_candidate);
            if (canonical == nullptr) {
                return *rmt::frp::frp_error(normalized_candidate);
            }
            if (canonical->parent_path() != *normalized_root) {
                return io_error("candidate escapes runtime root");
            }
            const auto iterator = directories_.find(path_key(*canonical));
            if (iterator == directories_.end()) {
                return io_error("candidate runtime directory is missing");
            }
            if (iterator->second.reparse_point) {
                return io_error("candidate runtime directory is a reparse point");
            }
            events_.push_back(
                {FakeRuntimeEventKind::CanonicalizeDirectory, *canonical});
            return *canonical;
        } catch (...) {
            return internal_error("fake canonicalization exception");
        }
    }

    [[nodiscard]] rmt::frp::FrpResult<rmt::frp::FrpSuccess>
    remove_version_directory(const std::filesystem::path& runtime_root,
                             std::string_view directory_name) override {
        try {
            std::lock_guard<std::mutex> lock(mutex_);
            if (consume_failure_locked(
                    FakeRuntimeFailurePoint::RemoveDirectory)) {
                return io_error("injected directory-delete failure");
            }
            const auto child = direct_child(runtime_root, directory_name);
            const auto* path = rmt::frp::frp_value(child);
            if (path == nullptr) {
                return *rmt::frp::frp_error(child);
            }
            const auto iterator = directories_.find(path_key(*path));
            if (iterator == directories_.end()) {
                return io_error("runtime directory selected for deletion is missing");
            }
            if (iterator->second.reparse_point) {
                return io_error("refusing to delete a reparse-point directory");
            }
            if (iterator->second.in_use) {
                return io_error("runtime directory is in use");
            }
            if (iterator->second.delete_failure) {
                return io_error("injected per-directory delete failure");
            }
            events_.push_back(
                {FakeRuntimeEventKind::RemoveDirectory, *path});
            removed_directories_.push_back(*path);
            directories_.erase(iterator);
            return rmt::frp::FrpSuccess{};
        } catch (...) {
            return internal_error("fake directory-delete exception");
        }
    }

    std::filesystem::path seed_version_directory(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name,
        std::filesystem::file_time_type last_write_time =
            std::filesystem::file_time_type::clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::filesystem::path path =
            (runtime_root / std::string(directory_name)).lexically_normal();
        Directory& directory = directories_[path_key(path)];
        directory.absolute_path = path;
        directory.last_write_time = last_write_time;
        return path;
    }

    void seed_file(const std::filesystem::path& runtime_root,
                   std::string_view directory_name,
                   std::string file_name, Bytes bytes) {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::filesystem::path directory_path =
            (runtime_root / std::string(directory_name)).lexically_normal();
        Directory& directory = directories_[path_key(directory_path)];
        directory.absolute_path = directory_path;
        if (directory.last_write_time == std::filesystem::file_time_type{}) {
            directory.last_write_time =
                std::filesystem::file_time_type::clock::now();
        }
        directory.files[std::move(file_name)] = std::move(bytes);
    }

    void tamper_file(const std::filesystem::path& runtime_root,
                     std::string_view directory_name,
                     std::string_view file_name) {
        std::lock_guard<std::mutex> lock(mutex_);
        Directory* directory = lookup_directory_locked(
            runtime_root, directory_name);
        if (directory == nullptr) {
            return;
        }
        auto file = directory->files.find(std::string(file_name));
        if (file == directory->files.end()) {
            return;
        }
        if (file->second.empty()) {
            file->second.push_back(0xffU);
        } else {
            file->second[0] ^= 0xffU;
        }
    }

    void set_reparse_point(const std::filesystem::path& runtime_root,
                           std::string_view directory_name, bool value = true) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (Directory* directory = lookup_directory_locked(
                runtime_root, directory_name)) {
            directory->reparse_point = value;
        }
    }

    void set_in_use(const std::filesystem::path& runtime_root,
                    std::string_view directory_name, bool value = true) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (Directory* directory = lookup_directory_locked(
                runtime_root, directory_name)) {
            directory->in_use = value;
        }
    }

    void set_delete_failure(const std::filesystem::path& runtime_root,
                            std::string_view directory_name,
                            bool value = true) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (Directory* directory = lookup_directory_locked(
                runtime_root, directory_name)) {
            directory->delete_failure = value;
        }
    }

    void set_enumerated_path_override(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name,
        std::filesystem::path enumerated_path) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (Directory* directory = lookup_directory_locked(
                runtime_root, directory_name)) {
            directory->enumerated_path_override =
                std::move(enumerated_path);
        }
    }

    void fail_next(FakeRuntimeFailurePoint point) {
        std::lock_guard<std::mutex> lock(mutex_);
        failure_point_ = point;
    }

    [[nodiscard]] std::vector<FakeRuntimeEvent> events() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return events_;
    }

    void clear_events() {
        std::lock_guard<std::mutex> lock(mutex_);
        events_.clear();
    }

    [[nodiscard]] std::size_t successful_write_count() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return successful_write_count_;
    }

    [[nodiscard]] bool has_file(const std::filesystem::path& runtime_root,
                                std::string_view directory_name,
                                std::string_view file_name) const {
        std::lock_guard<std::mutex> lock(mutex_);
        const Directory* directory = lookup_directory_locked(
            runtime_root, directory_name);
        return directory != nullptr &&
               directory->files.find(std::string(file_name)) !=
                   directory->files.end();
    }

    [[nodiscard]] Bytes file_bytes(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name,
        std::string_view file_name) const {
        std::lock_guard<std::mutex> lock(mutex_);
        const Directory* directory = lookup_directory_locked(
            runtime_root, directory_name);
        if (directory == nullptr) {
            return {};
        }
        const auto file = directory->files.find(std::string(file_name));
        return file == directory->files.end() ? Bytes{} : file->second;
    }

    [[nodiscard]] std::size_t file_count(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name) const {
        std::lock_guard<std::mutex> lock(mutex_);
        const Directory* directory = lookup_directory_locked(
            runtime_root, directory_name);
        return directory == nullptr ? 0U : directory->files.size();
    }

    [[nodiscard]] bool has_temporary_files() const {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [unused_key, directory] : directories_) {
            (void)unused_key;
            for (const auto& [file_name, unused_bytes] : directory.files) {
                (void)unused_bytes;
                if (file_name.rfind(".rmt.tmp.", 0) == 0) {
                    return true;
                }
            }
        }
        return false;
    }

    [[nodiscard]] bool directory_exists(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return lookup_directory_locked(runtime_root, directory_name) !=
               nullptr;
    }

    [[nodiscard]] std::vector<std::filesystem::path>
    removed_directories() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return removed_directories_;
    }

private:
    struct Directory {
        std::filesystem::path absolute_path;
        std::filesystem::file_time_type last_write_time{};
        bool reparse_point = false;
        bool in_use = false;
        bool delete_failure = false;
        std::optional<std::filesystem::path> enumerated_path_override;
        std::map<std::string, Bytes, std::less<>> files;
    };

    static rmt::frp::FrpRuntimeError io_error(std::string message) {
        return {rmt::frp::FrpRuntimeErrorCode::IoError, std::move(message),
                0, 0};
    }

    static rmt::frp::FrpRuntimeError invalid_argument(std::string message) {
        return {rmt::frp::FrpRuntimeErrorCode::InvalidArgument,
                std::move(message), 0, 0};
    }

    static rmt::frp::FrpRuntimeError internal_error(std::string message) {
        return {rmt::frp::FrpRuntimeErrorCode::InternalError,
                std::move(message), 0, 0};
    }

    static std::string path_key(const std::filesystem::path& path) {
        return path.lexically_normal().generic_string();
    }

    static rmt::frp::FrpResult<std::filesystem::path> normalize_absolute(
        const std::filesystem::path& path) {
        if (path.empty() || !path.is_absolute()) {
            return invalid_argument("runtime path must be absolute");
        }
        const std::filesystem::path normalized = path.lexically_normal();
        if (normalized != path) {
            return invalid_argument("runtime path contains traversal");
        }
        return normalized;
    }

    static bool safe_component(std::string_view value) {
        if (value.empty() || value == "." || value == "..") {
            return false;
        }
        return value.find('/') == std::string_view::npos &&
               value.find('\\') == std::string_view::npos;
    }

    static rmt::frp::FrpResult<std::filesystem::path> direct_child(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name) {
        const auto root = normalize_absolute(runtime_root);
        const auto* normalized_root = rmt::frp::frp_value(root);
        if (normalized_root == nullptr) {
            return *rmt::frp::frp_error(root);
        }
        if (!safe_component(directory_name)) {
            return invalid_argument("runtime directory name is not a basename");
        }
        const std::filesystem::path child =
            (*normalized_root / std::string(directory_name)).lexically_normal();
        if (child.parent_path() != *normalized_root) {
            return invalid_argument("runtime directory escapes its root");
        }
        return child;
    }

    static rmt::frp::FrpResult<rmt::frp::FrpSuccess> verify_bytes(
        const Bytes& bytes, const rmt::frp::FrpManifestFile& entry) {
        if (bytes.size() != entry.size) {
            return rmt::frp::FrpRuntimeError{
                rmt::frp::FrpRuntimeErrorCode::HashMismatch,
                "runtime file size mismatch", 0, 0};
        }
        const auto digest_result = rmt::platform::sha256_bytes(
            bytes.data(), bytes.size());
        const auto* digest = rmt::frp::frp_value(digest_result);
        if (digest == nullptr) {
            return *rmt::frp::frp_error(digest_result);
        }
        if (*digest != entry.sha256) {
            return rmt::frp::FrpRuntimeError{
                rmt::frp::FrpRuntimeErrorCode::HashMismatch,
                "runtime file SHA-256 mismatch", 0, 0};
        }
        const auto image_result = rmt::platform::PeImageInspector::inspect(
            bytes.data(), bytes.size());
        if (const auto* error = rmt::frp::frp_error(image_result)) {
            return *error;
        }
        return rmt::frp::FrpSuccess{};
    }

    rmt::frp::FrpResult<Directory*> find_safe_directory_locked(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name) {
        const auto child = direct_child(runtime_root, directory_name);
        const auto* path = rmt::frp::frp_value(child);
        if (path == nullptr) {
            return *rmt::frp::frp_error(child);
        }
        const auto iterator = directories_.find(path_key(*path));
        if (iterator == directories_.end()) {
            return io_error("runtime version directory is missing");
        }
        if (iterator->second.reparse_point) {
            return io_error("runtime version directory is a reparse point");
        }
        return &iterator->second;
    }

    Directory* lookup_directory_locked(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name) {
        const std::filesystem::path path =
            (runtime_root / std::string(directory_name)).lexically_normal();
        const auto iterator = directories_.find(path_key(path));
        return iterator == directories_.end() ? nullptr : &iterator->second;
    }

    const Directory* lookup_directory_locked(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name) const {
        const std::filesystem::path path =
            (runtime_root / std::string(directory_name)).lexically_normal();
        const auto iterator = directories_.find(path_key(path));
        return iterator == directories_.end() ? nullptr : &iterator->second;
    }

    bool consume_failure_locked(FakeRuntimeFailurePoint point) noexcept {
        if (failure_point_ != point) {
            return false;
        }
        failure_point_ = FakeRuntimeFailurePoint::None;
        return true;
    }

    mutable std::mutex mutex_;
    std::map<std::string, Directory, std::less<>> directories_;
    std::vector<FakeRuntimeEvent> events_;
    std::vector<std::filesystem::path> removed_directories_;
    FakeRuntimeFailurePoint failure_point_ = FakeRuntimeFailurePoint::None;
    std::size_t temp_sequence_ = 0;
    std::size_t successful_write_count_ = 0;
};

}  // namespace rmt::test_support
