#include "rmt/frp/runtime_file_ops.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/frp/frp_types.h"
#include "rmt/platform/pe_image_inspector.h"
#include "rmt/platform/sha256.h"

namespace rmt::frp {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t kRandomBytes = 16;
constexpr unsigned int kMaximumTempAttempts = 32;
constexpr std::size_t kWriteChunkBytes = 1024U * 1024U;

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle) {}
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, INVALID_HANDLE_VALUE);
        }
        return *this;
    }
    ~UniqueHandle() noexcept { reset(); }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept {
        return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr;
    }
    [[nodiscard]] HANDLE release() noexcept {
        return std::exchange(handle_, INVALID_HANDLE_VALUE);
    }

private:
    void reset() noexcept {
        if (valid()) {
            (void)::CloseHandle(handle_);
        }
        handle_ = INVALID_HANDLE_VALUE;
    }

    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class UniqueFindHandle {
public:
    explicit UniqueFindHandle(HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle) {}
    UniqueFindHandle(const UniqueFindHandle&) = delete;
    UniqueFindHandle& operator=(const UniqueFindHandle&) = delete;
    ~UniqueFindHandle() noexcept {
        if (handle_ != INVALID_HANDLE_VALUE) {
            (void)::FindClose(handle_);
        }
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class TempPathCleanup {
public:
    explicit TempPathCleanup(fs::path path) : path_(std::move(path)) {}
    TempPathCleanup(const TempPathCleanup&) = delete;
    TempPathCleanup& operator=(const TempPathCleanup&) = delete;
    ~TempPathCleanup() noexcept {
        if (active_ && !path_.empty()) {
            (void)::DeleteFileW(path_.c_str());
        }
    }
    void dismiss() noexcept { active_ = false; }

private:
    fs::path path_;
    bool active_ = true;
};

struct OpenedDirectory {
    UniqueHandle handle;
    fs::path final_path;
};

FrpRuntimeError invalid_argument(std::string message) {
    return {FrpRuntimeErrorCode::InvalidArgument, std::move(message),
            ERROR_INVALID_NAME, 0};
}

FrpRuntimeError io_error(std::string operation, const fs::path& path,
                         DWORD error) {
    return {FrpRuntimeErrorCode::IoError,
            std::move(operation) + " failed for '" + path.string() +
                "' with Win32 error " + std::to_string(error),
            static_cast<int>(error), 0};
}

FrpRuntimeError hash_error(std::string message) {
    return {FrpRuntimeErrorCode::HashMismatch, std::move(message), 0, 0};
}

FrpRuntimeError internal_error(const char* operation) {
    return {FrpRuntimeErrorCode::InternalError,
            std::string(operation) + " raised an unexpected exception", 0, 0};
}

fs::path normalize_path(fs::path path) {
    path = path.lexically_normal();
    while (path != path.root_path() && path.filename().empty()) {
        path = path.parent_path();
    }
    return path;
}

std::wstring strip_extended_prefix(std::wstring path) {
    constexpr std::wstring_view kExtendedUnc = L"\\\\?\\UNC\\";
    constexpr std::wstring_view kExtended = L"\\\\?\\";
    if (path.compare(0, kExtendedUnc.size(), kExtendedUnc) == 0) {
        path = L"\\\\" + path.substr(kExtendedUnc.size());
    } else if (path.compare(0, kExtended.size(), kExtended) == 0) {
        path.erase(0, kExtended.size());
    }
    return path;
}

bool equal_path(const fs::path& left, const fs::path& right) noexcept {
    const std::wstring& left_text = left.native();
    const std::wstring& right_text = right.native();
    if (left_text.size() >
            static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        right_text.size() >
            static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return false;
    }
    return ::CompareStringOrdinal(
               left_text.data(), static_cast<int>(left_text.size()),
               right_text.data(), static_cast<int>(right_text.size()), TRUE) ==
           CSTR_EQUAL;
}

bool safe_ascii_component(std::string_view value) noexcept {
    if (value.empty() || value.size() > 255 || value == "." || value == "..") {
        return false;
    }
    for (const char character : value) {
        const bool allowed =
            (character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') || character == '.' ||
            character == '_' || character == '-';
        if (!allowed) {
            return false;
        }
    }
    return true;
}

FrpResult<std::string> narrow_safe_component(const wchar_t* value) {
    if (value == nullptr) {
        return invalid_argument("runtime directory name is null");
    }
    std::string result;
    for (const wchar_t* cursor = value; *cursor != L'\0'; ++cursor) {
        if (*cursor > 0x7f) {
            return invalid_argument(
                "runtime directory name contains non-ASCII characters");
        }
        result.push_back(static_cast<char>(*cursor));
    }
    if (!safe_ascii_component(result)) {
        return invalid_argument("runtime directory name is not a safe basename");
    }
    return result;
}

FrpResult<fs::path> validate_absolute_path(const fs::path& supplied,
                                           const char* description) {
    if (supplied.empty() || !supplied.is_absolute()) {
        return invalid_argument(std::string(description) +
                                " must be an absolute path");
    }
    const fs::path normalized = normalize_path(supplied);
    if (!equal_path(normalized, supplied)) {
        return invalid_argument(std::string(description) +
                                " contains traversal or redundant components");
    }
    return normalized;
}

FrpResult<fs::path> final_path_for_handle(HANDLE handle,
                                          const fs::path& requested) {
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD length = ::GetFinalPathNameByHandleW(
        handle, buffer.data(), static_cast<DWORD>(buffer.size()),
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0) {
        return io_error("GetFinalPathNameByHandleW", requested,
                        ::GetLastError());
    }
    if (length >= buffer.size()) {
        return io_error("GetFinalPathNameByHandleW path validation", requested,
                        ERROR_BUFFER_OVERFLOW);
    }
    return normalize_path(fs::path(strip_extended_prefix(
        std::wstring(buffer.data(), static_cast<std::size_t>(length)))));
}

FrpResult<FrpSuccess> validate_directory_handle(HANDLE handle,
                                                const fs::path& path) {
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (!::GetFileInformationByHandleEx(handle, FileAttributeTagInfo,
                                        &attributes, sizeof(attributes))) {
        return io_error("GetFileInformationByHandleEx(directory)", path,
                        ::GetLastError());
    }
    if ((attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return io_error("directory type validation", path, ERROR_DIRECTORY);
    }
    if ((attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return io_error("directory reparse-point rejection", path,
                        ERROR_ACCESS_DENIED);
    }
    return FrpSuccess{};
}

FrpResult<OpenedDirectory> open_root(const fs::path& supplied_root) {
    auto normalized_result =
        validate_absolute_path(supplied_root, "runtime root");
    const auto* normalized = frp_value(normalized_result);
    if (normalized == nullptr) {
        return *frp_error(normalized_result);
    }
    HANDLE raw = ::CreateFileW(
        normalized->c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        return io_error("CreateFileW(runtime root)", *normalized,
                        ::GetLastError());
    }
    UniqueHandle handle(raw);
    auto validation = validate_directory_handle(handle.get(), *normalized);
    if (const auto* error = frp_error(validation)) {
        return *error;
    }
    auto final_result = final_path_for_handle(handle.get(), *normalized);
    const auto* final_path = frp_value(final_result);
    if (final_path == nullptr) {
        return *frp_error(final_result);
    }
    if (!equal_path(*final_path, *normalized)) {
        return io_error("runtime root final-path validation", *normalized,
                        ERROR_ACCESS_DENIED);
    }
    return OpenedDirectory{std::move(handle), *final_path};
}

FrpResult<OpenedDirectory> open_direct_child(
    const OpenedDirectory& root, std::string_view directory_name,
    bool delete_access = false) {
    if (!safe_ascii_component(directory_name)) {
        return invalid_argument(
            "runtime version directory name is not a safe basename");
    }
    const fs::path requested =
        normalize_path(root.final_path / std::string(directory_name));
    const DWORD desired = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES |
                          (delete_access ? DELETE : 0U);
    const DWORD sharing = FILE_SHARE_READ | FILE_SHARE_WRITE |
                          (delete_access ? FILE_SHARE_DELETE : 0U);
    HANDLE raw = ::CreateFileW(
        requested.c_str(), desired, sharing, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        return io_error("CreateFileW(runtime version directory)", requested,
                        ::GetLastError());
    }
    UniqueHandle handle(raw);
    auto validation = validate_directory_handle(handle.get(), requested);
    if (const auto* error = frp_error(validation)) {
        return *error;
    }
    auto final_result = final_path_for_handle(handle.get(), requested);
    const auto* final_path = frp_value(final_result);
    if (final_path == nullptr) {
        return *frp_error(final_result);
    }
    if (!equal_path(final_path->parent_path(), root.final_path) ||
        !equal_path(final_path->filename(), fs::path(directory_name))) {
        return io_error("runtime version directory containment validation",
                        requested, ERROR_ACCESS_DENIED);
    }
    return OpenedDirectory{std::move(handle), *final_path};
}

FrpResult<FrpSuccess> validate_manifest_entry(const FrpManifestFile& entry) {
    const std::string_view expected = binary_file_name(entry.kind);
    if (expected.empty() || entry.file_name != expected ||
        !safe_ascii_component(entry.file_name) || entry.size == 0) {
        return invalid_argument(
            "runtime manifest entry has an invalid kind, basename, or size");
    }
    return FrpSuccess{};
}

FrpResult<fs::path> verify_file_path(const OpenedDirectory& directory,
                                     const fs::path& requested,
                                     std::string_view expected_name,
                                     const FrpManifestFile& entry) {
    HANDLE raw = ::CreateFileW(
        requested.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT |
            FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        return io_error("CreateFileW(runtime file)", requested,
                        ::GetLastError());
    }
    UniqueHandle guard(raw);

    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (!::GetFileInformationByHandleEx(guard.get(), FileAttributeTagInfo,
                                        &attributes, sizeof(attributes))) {
        return io_error("GetFileInformationByHandleEx(runtime file)", requested,
                        ::GetLastError());
    }
    if ((attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return io_error("runtime file type validation", requested,
                        ERROR_ACCESS_DENIED);
    }
    auto final_result = final_path_for_handle(guard.get(), requested);
    const auto* final_path = frp_value(final_result);
    if (final_path == nullptr) {
        return *frp_error(final_result);
    }
    if (!equal_path(final_path->parent_path(), directory.final_path) ||
        !equal_path(final_path->filename(), fs::path(expected_name))) {
        return io_error("runtime file containment validation", requested,
                        ERROR_ACCESS_DENIED);
    }

    LARGE_INTEGER size{};
    if (!::GetFileSizeEx(guard.get(), &size)) {
        return io_error("GetFileSizeEx(runtime file)", requested,
                        ::GetLastError());
    }
    if (size.QuadPart < 0 ||
        static_cast<std::uint64_t>(size.QuadPart) != entry.size) {
        return hash_error("runtime file size mismatch");
    }
    auto digest_result = rmt::platform::sha256_file(*final_path);
    const auto* digest = frp_value(digest_result);
    if (digest == nullptr) {
        return *frp_error(digest_result);
    }
    if (*digest != entry.sha256) {
        return hash_error("runtime file SHA-256 mismatch");
    }
    auto image_result = rmt::platform::PeImageInspector::inspect(*final_path);
    if (const auto* error = frp_error(image_result)) {
        return *error;
    }
    return *final_path;
}

FrpResult<FrpSuccess> validate_embedded_bytes(EmbeddedResourceView bytes,
                                               const FrpManifestFile& entry) {
    if (bytes.data == nullptr && bytes.size != 0) {
        return invalid_argument(
            "embedded runtime bytes are null with a non-zero length");
    }
    if (static_cast<std::uint64_t>(bytes.size) != entry.size) {
        return hash_error("embedded runtime file size mismatch");
    }
    auto digest_result = rmt::platform::sha256_bytes(bytes.data, bytes.size);
    const auto* digest = frp_value(digest_result);
    if (digest == nullptr) {
        return *frp_error(digest_result);
    }
    if (*digest != entry.sha256) {
        return hash_error("embedded runtime file SHA-256 mismatch");
    }
    auto image_result =
        rmt::platform::PeImageInspector::inspect(bytes.data, bytes.size);
    if (const auto* error = frp_error(image_result)) {
        return *error;
    }
    return FrpSuccess{};
}

FrpResult<std::string> random_suffix() {
    std::array<std::uint8_t, kRandomBytes> random{};
    const NTSTATUS status = ::BCryptGenRandom(
        nullptr, random.data(), static_cast<ULONG>(random.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(status)) {
        return FrpRuntimeError{FrpRuntimeErrorCode::IoError,
                               "BCryptGenRandom failed for runtime temp file",
                               static_cast<int>(status), 0};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string result(random.size() * 2U, '\0');
    for (std::size_t index = 0; index < random.size(); ++index) {
        result[index * 2U] = kHex[(random[index] >> 4U) & 0x0fU];
        result[index * 2U + 1U] = kHex[random[index] & 0x0fU];
    }
    return result;
}

FrpResult<FrpSuccess> validate_replace_target(
    const OpenedDirectory& directory, const fs::path& final_path,
    std::string_view expected_name) {
    HANDLE raw = ::CreateFileW(
        final_path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const DWORD error = ::GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            return FrpSuccess{};
        }
        return io_error("CreateFileW(replace target)", final_path, error);
    }
    UniqueHandle handle(raw);
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (!::GetFileInformationByHandleEx(handle.get(), FileAttributeTagInfo,
                                        &attributes, sizeof(attributes))) {
        return io_error("GetFileInformationByHandleEx(replace target)",
                        final_path, ::GetLastError());
    }
    if ((attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return io_error("replace-target type validation", final_path,
                        ERROR_ACCESS_DENIED);
    }
    auto opened_path = final_path_for_handle(handle.get(), final_path);
    const auto* canonical = frp_value(opened_path);
    if (canonical == nullptr) {
        return *frp_error(opened_path);
    }
    if (!equal_path(canonical->parent_path(), directory.final_path) ||
        !equal_path(canonical->filename(), fs::path(expected_name))) {
        return io_error("replace-target containment validation", final_path,
                        ERROR_ACCESS_DENIED);
    }
    return FrpSuccess{};
}

fs::file_time_type convert_file_time(const FILETIME& value) {
    ULARGE_INTEGER ticks{};
    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    constexpr std::uint64_t kUnixEpochTicks = 116444736000000000ULL;
    const std::int64_t delta_ticks =
        ticks.QuadPart >= kUnixEpochTicks
            ? static_cast<std::int64_t>(ticks.QuadPart - kUnixEpochTicks)
            : -static_cast<std::int64_t>(kUnixEpochTicks - ticks.QuadPart);
    using HundredNanoseconds =
        std::chrono::duration<std::int64_t, std::ratio<1, 10000000>>;
    const auto system_value = std::chrono::system_clock::time_point(
        std::chrono::duration_cast<std::chrono::system_clock::duration>(
            HundredNanoseconds(delta_ticks)));
    return fs::file_time_type::clock::now() +
           std::chrono::duration_cast<fs::file_time_type::duration>(
               system_value - std::chrono::system_clock::now());
}

FrpResult<FrpSuccess> set_delete_disposition(HANDLE handle,
                                              const fs::path& path,
                                              bool deleting) {
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = deleting ? TRUE : FALSE;
    if (!::SetFileInformationByHandle(handle, FileDispositionInfo,
                                      &disposition, sizeof(disposition))) {
        return io_error("SetFileInformationByHandle(FileDispositionInfo)",
                        path, ::GetLastError());
    }
    return FrpSuccess{};
}

}  // namespace

FrpResult<fs::path> WindowsRuntimeFileOps::ensure_version_directory(
    const fs::path& runtime_root, std::string_view directory_name) {
    try {
        auto root_result = open_root(runtime_root);
        auto* root = frp_value(root_result);
        if (root == nullptr) {
            return *frp_error(root_result);
        }
        if (!safe_ascii_component(directory_name)) {
            return invalid_argument(
                "runtime version directory name is not a safe basename");
        }
        const fs::path child =
            normalize_path(root->final_path / std::string(directory_name));
        if (!::CreateDirectoryW(child.c_str(), nullptr)) {
            const DWORD error = ::GetLastError();
            if (error != ERROR_ALREADY_EXISTS) {
                return io_error("CreateDirectoryW(runtime version)", child,
                                error);
            }
        }
        auto child_result = open_direct_child(*root, directory_name);
        auto* opened = frp_value(child_result);
        if (opened == nullptr) {
            return *frp_error(child_result);
        }
        return opened->final_path;
    } catch (...) {
        return internal_error("WindowsRuntimeFileOps::ensure_version_directory");
    }
}

FrpResult<std::optional<fs::path>>
WindowsRuntimeFileOps::verify_runtime_file(
    const fs::path& runtime_root, std::string_view directory_name,
    const FrpManifestFile& entry) {
    try {
        auto entry_validation = validate_manifest_entry(entry);
        if (const auto* error = frp_error(entry_validation)) {
            return *error;
        }
        auto root_result = open_root(runtime_root);
        auto* root = frp_value(root_result);
        if (root == nullptr) {
            return *frp_error(root_result);
        }
        auto directory_result = open_direct_child(*root, directory_name);
        auto* directory = frp_value(directory_result);
        if (directory == nullptr) {
            return *frp_error(directory_result);
        }
        const fs::path requested = directory->final_path / entry.file_name;
        const DWORD attributes = ::GetFileAttributesW(requested.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
                return std::optional<fs::path>{};
            }
            return io_error("GetFileAttributesW(runtime file)", requested,
                            error);
        }
        auto verified = verify_file_path(*directory, requested,
                                         entry.file_name, entry);
        const auto* final_path = frp_value(verified);
        if (final_path == nullptr) {
            return *frp_error(verified);
        }
        return std::optional<fs::path>{*final_path};
    } catch (...) {
        return internal_error("WindowsRuntimeFileOps::verify_runtime_file");
    }
}

FrpResult<fs::path> WindowsRuntimeFileOps::write_runtime_file_atomically(
    const fs::path& runtime_root, std::string_view directory_name,
    const FrpManifestFile& entry, EmbeddedResourceView bytes) {
    try {
        auto entry_validation = validate_manifest_entry(entry);
        if (const auto* error = frp_error(entry_validation)) {
            return *error;
        }
        auto embedded_validation = validate_embedded_bytes(bytes, entry);
        if (const auto* error = frp_error(embedded_validation)) {
            return *error;
        }
        auto root_result = open_root(runtime_root);
        auto* root = frp_value(root_result);
        if (root == nullptr) {
            return *frp_error(root_result);
        }
        auto directory_result = open_direct_child(*root, directory_name);
        auto* directory = frp_value(directory_result);
        if (directory == nullptr) {
            return *frp_error(directory_result);
        }

        fs::path temp_path;
        UniqueHandle writer;
        for (unsigned int attempt = 0; attempt < kMaximumTempAttempts;
             ++attempt) {
            auto suffix_result = random_suffix();
            const auto* suffix = frp_value(suffix_result);
            if (suffix == nullptr) {
                return *frp_error(suffix_result);
            }
            temp_path = directory->final_path / (".rmt.tmp." + *suffix);
            HANDLE raw = ::CreateFileW(
                temp_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
            if (raw != INVALID_HANDLE_VALUE) {
                writer = UniqueHandle(raw);
                break;
            }
            const DWORD error = ::GetLastError();
            if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS) {
                return io_error("CreateFileW(runtime temp file)", temp_path,
                                error);
            }
        }
        if (!writer.valid()) {
            return io_error("CreateFileW(runtime temp file)",
                            directory->final_path, ERROR_FILE_EXISTS);
        }
        TempPathCleanup cleanup(temp_path);

        std::size_t offset = 0;
        while (offset < bytes.size) {
            const std::size_t chunk =
                std::min(kWriteChunkBytes, bytes.size - offset);
            DWORD written = 0;
            if (!::WriteFile(writer.get(), bytes.data + offset,
                             static_cast<DWORD>(chunk), &written, nullptr)) {
                return io_error("WriteFile(runtime temp file)", temp_path,
                                ::GetLastError());
            }
            if (written == 0) {
                return io_error("WriteFile(runtime temp file)", temp_path,
                                ERROR_WRITE_FAULT);
            }
            offset += written;
        }
        if (!::FlushFileBuffers(writer.get())) {
            return io_error("FlushFileBuffers(runtime temp file)", temp_path,
                            ::GetLastError());
        }
        HANDLE raw_writer = writer.release();
        if (!::CloseHandle(raw_writer)) {
            return io_error("CloseHandle(runtime temp file)", temp_path,
                            ::GetLastError());
        }

        const std::string temp_name = temp_path.filename().string();
        auto staged = verify_file_path(*directory, temp_path, temp_name, entry);
        if (frp_error(staged) != nullptr) {
            return *frp_error(staged);
        }
        const fs::path final_path = directory->final_path / entry.file_name;
        auto replace_validation = validate_replace_target(
            *directory, final_path, entry.file_name);
        if (const auto* error = frp_error(replace_validation)) {
            return *error;
        }
        if (!::MoveFileExW(temp_path.c_str(), final_path.c_str(),
                           MOVEFILE_REPLACE_EXISTING |
                               MOVEFILE_WRITE_THROUGH)) {
            return io_error("MoveFileExW(runtime file)", final_path,
                            ::GetLastError());
        }
        cleanup.dismiss();

        auto verified = verify_file_path(*directory, final_path,
                                         entry.file_name, entry);
        const auto* canonical = frp_value(verified);
        if (canonical == nullptr) {
            return *frp_error(verified);
        }
        return *canonical;
    } catch (...) {
        return internal_error(
            "WindowsRuntimeFileOps::write_runtime_file_atomically");
    }
}

FrpResult<std::vector<RuntimeVersionDirectory>>
WindowsRuntimeFileOps::enumerate_version_directories(
    const fs::path& runtime_root) {
    try {
        auto root_result = open_root(runtime_root);
        auto* root = frp_value(root_result);
        if (root == nullptr) {
            return *frp_error(root_result);
        }
        const fs::path pattern = root->final_path / "*";
        WIN32_FIND_DATAW data{};
        HANDLE raw_find = ::FindFirstFileExW(
            pattern.c_str(), FindExInfoBasic, &data, FindExSearchNameMatch,
            nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (raw_find == INVALID_HANDLE_VALUE) {
            return io_error("FindFirstFileExW(runtime root)", pattern,
                            ::GetLastError());
        }
        UniqueFindHandle find(raw_find);
        std::vector<RuntimeVersionDirectory> result;
        while (true) {
            if (std::wstring_view(data.cFileName) != L"." &&
                std::wstring_view(data.cFileName) != L".." &&
                (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                auto name_result = narrow_safe_component(data.cFileName);
                const auto* name = frp_value(name_result);
                if (name == nullptr) {
                    return *frp_error(name_result);
                }
                const bool reparse =
                    (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                fs::path absolute_path = root->final_path / *name;
                if (!reparse) {
                    auto child_result = open_direct_child(*root, *name);
                    auto* child = frp_value(child_result);
                    if (child == nullptr) {
                        return *frp_error(child_result);
                    }
                    absolute_path = child->final_path;
                }
                result.push_back(RuntimeVersionDirectory{
                    *name, absolute_path, convert_file_time(data.ftLastWriteTime),
                    reparse});
            }
            if (::FindNextFileW(raw_find, &data)) {
                continue;
            }
            const DWORD error = ::GetLastError();
            if (error != ERROR_NO_MORE_FILES) {
                return io_error("FindNextFileW(runtime root)", pattern, error);
            }
            break;
        }
        return result;
    } catch (...) {
        return internal_error(
            "WindowsRuntimeFileOps::enumerate_version_directories");
    }
}

FrpResult<fs::path>
WindowsRuntimeFileOps::canonicalize_direct_child_directory(
    const fs::path& runtime_root, const fs::path& candidate) {
    try {
        auto root_result = open_root(runtime_root);
        auto* root = frp_value(root_result);
        if (root == nullptr) {
            return *frp_error(root_result);
        }
        auto candidate_result =
            validate_absolute_path(candidate, "runtime directory candidate");
        const auto* normalized = frp_value(candidate_result);
        if (normalized == nullptr) {
            return *frp_error(candidate_result);
        }
        if (!equal_path(normalized->parent_path(), root->final_path)) {
            return invalid_argument(
                "runtime directory candidate is not a direct child");
        }
        auto name_result =
            narrow_safe_component(normalized->filename().c_str());
        const auto* name = frp_value(name_result);
        if (name == nullptr) {
            return *frp_error(name_result);
        }
        auto child_result = open_direct_child(*root, *name);
        auto* child = frp_value(child_result);
        if (child == nullptr) {
            return *frp_error(child_result);
        }
        if (!equal_path(child->final_path, *normalized)) {
            return io_error("runtime directory candidate final-path validation",
                            *normalized, ERROR_ACCESS_DENIED);
        }
        return child->final_path;
    } catch (...) {
        return internal_error(
            "WindowsRuntimeFileOps::canonicalize_direct_child_directory");
    }
}

FrpResult<FrpSuccess> WindowsRuntimeFileOps::remove_version_directory(
    const fs::path& runtime_root, std::string_view directory_name) {
    try {
        auto root_result = open_root(runtime_root);
        auto* root = frp_value(root_result);
        if (root == nullptr) {
            return *frp_error(root_result);
        }
        auto directory_result =
            open_direct_child(*root, directory_name, true);
        auto* directory = frp_value(directory_result);
        if (directory == nullptr) {
            return *frp_error(directory_result);
        }

        const fs::path pattern = directory->final_path / "*";
        WIN32_FIND_DATAW data{};
        HANDLE raw_find = ::FindFirstFileExW(
            pattern.c_str(), FindExInfoBasic, &data, FindExSearchNameMatch,
            nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (raw_find == INVALID_HANDLE_VALUE) {
            return io_error("FindFirstFileExW(runtime version)", pattern,
                            ::GetLastError());
        }
        UniqueFindHandle find(raw_find);
        std::vector<UniqueHandle> children;
        std::vector<fs::path> child_paths;
        while (true) {
            const std::wstring_view name(data.cFileName);
            if (name != L"." && name != L"..") {
                const fs::path child_path = directory->final_path / name;
                if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                    (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    return io_error("runtime deletion child validation",
                                    child_path, ERROR_ACCESS_DENIED);
                }
                HANDLE raw_child = ::CreateFileW(
                    child_path.c_str(), DELETE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr);
                if (raw_child == INVALID_HANDLE_VALUE) {
                    return io_error("CreateFileW(runtime deletion child)",
                                    child_path, ::GetLastError());
                }
                UniqueHandle child(raw_child);
                FILE_ATTRIBUTE_TAG_INFO attributes{};
                if (!::GetFileInformationByHandleEx(
                        child.get(), FileAttributeTagInfo, &attributes,
                        sizeof(attributes)) ||
                    (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                    (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) !=
                        0) {
                    const DWORD error = ::GetLastError() == ERROR_SUCCESS
                                            ? ERROR_ACCESS_DENIED
                                            : ::GetLastError();
                    return io_error("runtime deletion child handle validation",
                                    child_path, error);
                }
                auto final_result =
                    final_path_for_handle(child.get(), child_path);
                const auto* final_path = frp_value(final_result);
                if (final_path == nullptr) {
                    return *frp_error(final_result);
                }
                if (!equal_path(final_path->parent_path(),
                                directory->final_path) ||
                    !equal_path(final_path->filename(), child_path.filename())) {
                    return io_error("runtime deletion child containment",
                                    child_path, ERROR_ACCESS_DENIED);
                }
                child_paths.push_back(*final_path);
                children.push_back(std::move(child));
            }
            if (::FindNextFileW(raw_find, &data)) {
                continue;
            }
            const DWORD error = ::GetLastError();
            if (error != ERROR_NO_MORE_FILES) {
                return io_error("FindNextFileW(runtime version)", pattern,
                                error);
            }
            break;
        }

        std::size_t marked = 0;
        for (; marked < children.size(); ++marked) {
            auto deletion = set_delete_disposition(
                children[marked].get(), child_paths[marked], true);
            if (const auto* error = frp_error(deletion)) {
                for (std::size_t rollback = 0; rollback < marked; ++rollback) {
                    (void)set_delete_disposition(children[rollback].get(),
                                                 child_paths[rollback], false);
                }
                return *error;
            }
        }
        children.clear();

        auto final_directory =
            final_path_for_handle(directory->handle.get(), directory->final_path);
        const auto* final_path = frp_value(final_directory);
        if (final_path == nullptr) {
            return *frp_error(final_directory);
        }
        if (!equal_path(final_path->parent_path(), root->final_path) ||
            !equal_path(final_path->filename(), fs::path(directory_name))) {
            return io_error("runtime deletion directory containment",
                            directory->final_path, ERROR_ACCESS_DENIED);
        }
        auto delete_directory = set_delete_disposition(
            directory->handle.get(), directory->final_path, true);
        if (const auto* error = frp_error(delete_directory)) {
            return *error;
        }
        return FrpSuccess{};
    } catch (...) {
        return internal_error(
            "WindowsRuntimeFileOps::remove_version_directory");
    }
}

}  // namespace rmt::frp
