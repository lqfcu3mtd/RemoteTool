#include "rmt/platform/atomic_file_writer.h"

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
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace rmt::platform {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t kRandomSuffixBytes = 16;
constexpr unsigned int kMaximumTempAttempts = 32;
constexpr std::size_t kReadChunkBytes = 64U * 1024U;

rmt::frp::FrpRuntimeError invalid_target(const fs::path& path,
                                         std::string reason) {
    return {
        rmt::frp::FrpRuntimeErrorCode::InvalidArgument,
        "atomic file target '" + path.string() + "' " + std::move(reason),
        ERROR_INVALID_NAME,
        0,
    };
}

rmt::frp::FrpRuntimeError win32_error(const char* operation,
                                      const fs::path& path, DWORD error) {
    return {
        rmt::frp::FrpRuntimeErrorCode::IoError,
        std::string(operation) + " failed for '" + path.string() +
            "' with Win32 error " + std::to_string(error),
        static_cast<int>(error),
        0,
    };
}

bool equal_path_text(const fs::path& left, const fs::path& right) noexcept {
    const std::wstring& left_text = left.native();
    const std::wstring& right_text = right.native();
    if (left_text.size() > static_cast<std::size_t>(
                               std::numeric_limits<int>::max()) ||
        right_text.size() > static_cast<std::size_t>(
                                std::numeric_limits<int>::max())) {
        return false;
    }
    return ::CompareStringOrdinal(
               left_text.data(), static_cast<int>(left_text.size()),
               right_text.data(), static_cast<int>(right_text.size()), TRUE) ==
           CSTR_EQUAL;
}

fs::path normalize_path(fs::path path) {
    path = path.lexically_normal();
    while (path != path.root_path() && path.filename().empty()) {
        path = path.parent_path();
    }
    return path;
}

std::wstring strip_extended_path_prefix(std::wstring path) {
    constexpr std::wstring_view kExtendedUnc = L"\\\\?\\UNC\\";
    constexpr std::wstring_view kExtended = L"\\\\?\\";
    if (path.compare(0, kExtendedUnc.size(), kExtendedUnc) == 0) {
        path = L"\\\\" + path.substr(kExtendedUnc.size());
    } else if (path.compare(0, kExtended.size(), kExtended) == 0) {
        path.erase(0, kExtended.size());
    }
    return path;
}

bool equal_final_paths(const fs::path& left, const fs::path& right) {
    return equal_path_text(
        normalize_path(fs::path(strip_extended_path_prefix(left.native()))),
        normalize_path(fs::path(strip_extended_path_prefix(right.native()))));
}

class ReadFileHandle {
public:
    explicit ReadFileHandle(HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle) {}
    ReadFileHandle(const ReadFileHandle&) = delete;
    ReadFileHandle& operator=(const ReadFileHandle&) = delete;
    ~ReadFileHandle() noexcept {
        if (handle_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

rmt::frp::FrpResult<fs::path> final_path_for_handle(
    HANDLE handle, const fs::path& requested_path) {
    std::vector<wchar_t> path_buffer(32768, L'\0');
    const DWORD length = ::GetFinalPathNameByHandleW(
        handle, path_buffer.data(), static_cast<DWORD>(path_buffer.size()),
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0) {
        return win32_error("GetFinalPathNameByHandleW", requested_path,
                           ::GetLastError());
    }
    if (length >= path_buffer.size()) {
        return win32_error("GetFinalPathNameByHandleW path validation",
                           requested_path, ERROR_BUFFER_OVERFLOW);
    }
    return normalize_path(fs::path(
        strip_extended_path_prefix(std::wstring(path_buffer.data(), length))));
}

bool is_reserved_device_name(std::wstring name) {
    while (!name.empty() && (name.back() == L' ' || name.back() == L'.')) {
        name.pop_back();
    }
    const std::size_t dot = name.find(L'.');
    if (dot != std::wstring::npos) {
        name.resize(dot);
    }
    for (wchar_t& character : name) {
        if (character >= L'a' && character <= L'z') {
            character = static_cast<wchar_t>(character - L'a' + L'A');
        }
    }
    if (name == L"CON" || name == L"PRN" || name == L"AUX" ||
        name == L"NUL") {
        return true;
    }
    if (name.size() == 4 && name[3] >= L'1' && name[3] <= L'9') {
        const std::wstring prefix = name.substr(0, 3);
        return prefix == L"COM" || prefix == L"LPT";
    }
    return false;
}

bool is_valid_file_name(const fs::path& file_name) {
    const std::wstring value = file_name.native();
    if (value.empty() || value == L"." || value == L".." ||
        value.size() > 255 || value.back() == L' ' || value.back() == L'.' ||
        is_reserved_device_name(value)) {
        return false;
    }
    for (const wchar_t character : value) {
        if (character < 32 || character == L'<' || character == L'>' ||
            character == L':' || character == L'"' || character == L'/' ||
            character == L'\\' || character == L'|' || character == L'?' ||
            character == L'*') {
            return false;
        }
    }
    return true;
}

rmt::frp::FrpResult<rmt::frp::FrpSuccess> validate_target(
    const fs::path& supplied_path) {
    if (supplied_path.empty() || !supplied_path.is_absolute() ||
        supplied_path.has_relative_path() == false) {
        return invalid_target(supplied_path, "must be an absolute file path");
    }

    const fs::path target = normalize_path(supplied_path);
    if (!equal_path_text(target, supplied_path) ||
        !is_valid_file_name(target.filename())) {
        return invalid_target(supplied_path,
                              "contains traversal or an invalid file name");
    }

    const fs::path parent = target.parent_path();
    if (parent.empty() || !parent.is_absolute()) {
        return invalid_target(target, "has no absolute parent directory");
    }

    std::vector<wchar_t> volume_buffer(32768, L'\0');
    if (!::GetVolumePathNameW(parent.c_str(), volume_buffer.data(),
                              static_cast<DWORD>(volume_buffer.size()))) {
        return win32_error("GetVolumePathNameW", parent, ::GetLastError());
    }
    const fs::path volume_root =
        normalize_path(fs::path(volume_buffer.data()));
    if (volume_root.empty() || !volume_root.is_absolute()) {
        return invalid_target(target, "has an invalid volume root");
    }

    fs::path current = parent;
    while (true) {
        const DWORD attributes = ::GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            return win32_error("GetFileAttributesW", current,
                               ::GetLastError());
        }
        if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            return win32_error("parent directory validation", current,
                               ERROR_DIRECTORY);
        }
        if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return win32_error("reparse point rejection", current,
                               ERROR_ACCESS_DENIED);
        }
        if (equal_path_text(current, volume_root)) {
            break;
        }
        const fs::path next = normalize_path(current.parent_path());
        if (next.empty() || equal_path_text(next, current)) {
            return invalid_target(target,
                                  "does not resolve beneath its volume root");
        }
        current = next;
    }

    const DWORD target_attributes = ::GetFileAttributesW(target.c_str());
    if (target_attributes != INVALID_FILE_ATTRIBUTES) {
        if ((target_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            (target_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return win32_error("target validation", target,
                               ERROR_ACCESS_DENIED);
        }
    } else {
        const DWORD error = ::GetLastError();
        if (error != ERROR_FILE_NOT_FOUND) {
            return win32_error("GetFileAttributesW", target, error);
        }
    }

    return rmt::frp::FrpSuccess{};
}

std::string random_hex_suffix() {
    std::array<std::uint8_t, kRandomSuffixBytes> random{};
    const NTSTATUS status = ::BCryptGenRandom(
        nullptr, random.data(), static_cast<ULONG>(random.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(status)) {
        return {};
    }

    static constexpr char kHex[] = "0123456789abcdef";
    std::string result(random.size() * 2U, '\0');
    for (std::size_t i = 0; i < random.size(); ++i) {
        result[i * 2U] = kHex[(random[i] >> 4U) & 0x0fU];
        result[i * 2U + 1U] = kHex[random[i] & 0x0fU];
    }
    return result;
}

class TempFile {
public:
    TempFile() = default;
    TempFile(fs::path path, HANDLE handle)
        : path_(std::move(path)), handle_(handle) {}

    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    TempFile(TempFile&& other) noexcept
        : path_(std::move(other.path_)),
          handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)),
          committed_(std::exchange(other.committed_, true)) {}
    TempFile& operator=(TempFile&&) = delete;

    ~TempFile() noexcept {
        if (handle_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle_);
        }
        if (!committed_ && !path_.empty()) {
            ::DeleteFileW(path_.c_str());
        }
    }

    [[nodiscard]] HANDLE handle() const noexcept { return handle_; }
    [[nodiscard]] const fs::path& path() const noexcept { return path_; }

    [[nodiscard]] bool close() noexcept {
        if (handle_ == INVALID_HANDLE_VALUE) {
            return true;
        }
        const HANDLE handle =
            std::exchange(handle_, INVALID_HANDLE_VALUE);
        return ::CloseHandle(handle) != FALSE;
    }

    void commit() noexcept { committed_ = true; }

private:
    fs::path path_;
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    bool committed_ = false;
};

rmt::frp::FrpResult<TempFile> create_temp_file(const fs::path& target) {
    for (unsigned int attempt = 0; attempt < kMaximumTempAttempts; ++attempt) {
        const std::string suffix = random_hex_suffix();
        if (suffix.empty()) {
            return win32_error("BCryptGenRandom", target,
                               ERROR_GEN_FAILURE);
        }
        // Keep the temporary component short so a valid 255-character target
        // name remains writable. Its cryptographic suffix, CREATE_NEW, and
        // same-directory placement provide uniqueness without exposing the
        // target to a pre-remove window.
        const fs::path temp = target.parent_path() /
            (L".rmt.tmp." + fs::path(suffix).wstring());
        HANDLE handle = ::CreateFileW(
            temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH, nullptr);
        if (handle != INVALID_HANDLE_VALUE) {
            return TempFile(temp, handle);
        }
        const DWORD error = ::GetLastError();
        if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS) {
            return win32_error("CreateFileW(CREATE_NEW temp)", temp, error);
        }
    }
    return win32_error("CreateFileW(CREATE_NEW temp)", target,
                       ERROR_FILE_EXISTS);
}

}  // namespace

rmt::frp::FrpResult<rmt::frp::FrpSuccess> validate_no_reparse_points(
    const fs::path& supplied_path) {
    if (supplied_path.empty() || !supplied_path.is_absolute()) {
        return invalid_target(supplied_path, "must be absolute");
    }
    const fs::path path = normalize_path(supplied_path);
    if (!equal_path_text(path, supplied_path)) {
        return invalid_target(supplied_path, "contains path traversal");
    }

    fs::path current = path;
    while (true) {
        const DWORD attributes = ::GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = ::GetLastError();
            if (error != ERROR_FILE_NOT_FOUND &&
                error != ERROR_PATH_NOT_FOUND) {
                return win32_error("GetFileAttributesW", current, error);
            }
        } else if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return win32_error("reparse point rejection", current,
                               ERROR_ACCESS_DENIED);
        }

        const fs::path parent = normalize_path(current.parent_path());
        if (parent.empty() || equal_path_text(parent, current)) {
            break;
        }
        current = parent;
    }
    return rmt::frp::FrpSuccess{};
}

rmt::frp::FrpResult<std::optional<std::string>>
read_file_bounded_no_reparse(const fs::path& path, std::size_t max_bytes) {
    const auto path_validation = validate_no_reparse_points(path);
    if (const rmt::frp::FrpRuntimeError* error =
            rmt::frp::frp_error(path_validation)) {
        return *error;
    }

    HANDLE raw_file = ::CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS |
            FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (raw_file == INVALID_HANDLE_VALUE) {
        const DWORD error = ::GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            return std::optional<std::string>{};
        }
        return win32_error("CreateFileW(OPEN_REPARSE_POINT)", path, error);
    }
    ReadFileHandle file(raw_file);

    if (::GetFileType(file.get()) != FILE_TYPE_DISK) {
        return win32_error("file type validation", path,
                           ERROR_INVALID_HANDLE);
    }

    BY_HANDLE_FILE_INFORMATION file_info{};
    if (!::GetFileInformationByHandle(file.get(), &file_info)) {
        return win32_error("GetFileInformationByHandle", path,
                           ::GetLastError());
    }
    if ((file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (file_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return win32_error("file reparse/directory rejection", path,
                           ERROR_ACCESS_DENIED);
    }

    auto final_path_result = final_path_for_handle(file.get(), path);
    const fs::path* final_path = rmt::frp::frp_value(final_path_result);
    if (final_path == nullptr) {
        return *rmt::frp::frp_error(final_path_result);
    }
    if (!equal_final_paths(*final_path, normalize_path(path))) {
        return win32_error("file final-path validation", path,
                           ERROR_ACCESS_DENIED);
    }

    const unsigned long long initial_size =
        (static_cast<unsigned long long>(file_info.nFileSizeHigh) << 32U) |
        static_cast<unsigned long long>(file_info.nFileSizeLow);
    if (initial_size > max_bytes) {
        return rmt::frp::FrpRuntimeError{
            rmt::frp::FrpRuntimeErrorCode::IoError,
            "file exceeds the bounded read limit of " +
                std::to_string(max_bytes) + " bytes: '" + path.string() +
                "'",
            0,
            0,
        };
    }

    std::string contents;
    contents.reserve(static_cast<std::size_t>(initial_size));
    std::array<char, kReadChunkBytes> buffer{};
    while (true) {
        const std::size_t remaining = max_bytes - contents.size();
        const std::size_t request_size =
            remaining < buffer.size() ? remaining + 1U : buffer.size();
        DWORD bytes_read = 0;
        if (!::ReadFile(file.get(), buffer.data(),
                        static_cast<DWORD>(request_size), &bytes_read,
                        nullptr)) {
            return win32_error("ReadFile", path, ::GetLastError());
        }
        if (bytes_read == 0) {
            break;
        }
        if (bytes_read > remaining) {
            return rmt::frp::FrpRuntimeError{
                rmt::frp::FrpRuntimeErrorCode::IoError,
                "file exceeds the bounded read limit of " +
                    std::to_string(max_bytes) + " bytes: '" + path.string() +
                    "'",
                0,
                0,
            };
        }
        contents.append(buffer.data(), bytes_read);
    }
    if (contents.size() != initial_size) {
        return rmt::frp::FrpRuntimeError{
            rmt::frp::FrpRuntimeErrorCode::IoError,
            "file size changed while being read: '" + path.string() + "'",
            0,
            0,
        };
    }
    return std::optional<std::string>{std::move(contents)};
}

rmt::frp::FrpResult<rmt::frp::FrpSuccess> WindowsAtomicFileWriter::write(
    const fs::path& path, std::string_view bytes) {
    const auto validation = validate_target(path);
    if (const auto* error = rmt::frp::frp_error(validation)) {
        return *error;
    }

    if (should_fail(AtomicWriteFailurePoint::CreateTemp)) {
        return win32_error("CreateFileW(CREATE_NEW temp, injected)", path,
                           ERROR_WRITE_FAULT);
    }

    auto temp_result = create_temp_file(path);
    TempFile* temp = rmt::frp::frp_value(temp_result);
    if (temp == nullptr) {
        return *rmt::frp::frp_error(temp_result);
    }

    if (should_fail(AtomicWriteFailurePoint::Write)) {
        return win32_error("WriteFile(injected)", path, ERROR_WRITE_FAULT);
    }

    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const std::size_t chunk_size =
            std::min<std::size_t>(bytes.size() - offset,
                                  std::numeric_limits<DWORD>::max());
        DWORD written = 0;
        if (!::WriteFile(temp->handle(), bytes.data() + offset,
                         static_cast<DWORD>(chunk_size), &written, nullptr)) {
            return win32_error("WriteFile", temp->path(), ::GetLastError());
        }
        if (written == 0 || written > chunk_size) {
            return win32_error("WriteFile progress validation", temp->path(),
                               ERROR_WRITE_FAULT);
        }
        offset += written;
    }

    if (should_fail(AtomicWriteFailurePoint::Flush)) {
        return win32_error("FlushFileBuffers(injected)", path,
                           ERROR_WRITE_FAULT);
    }
    if (!::FlushFileBuffers(temp->handle())) {
        return win32_error("FlushFileBuffers", temp->path(),
                           ::GetLastError());
    }
    if (!temp->close()) {
        return win32_error("CloseHandle", temp->path(), ::GetLastError());
    }

    if (should_fail(AtomicWriteFailurePoint::Replace)) {
        return win32_error("MoveFileExW(injected)", path, ERROR_WRITE_FAULT);
    }
    if (!::MoveFileExW(temp->path().c_str(), path.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return win32_error("MoveFileExW(REPLACE_EXISTING|WRITE_THROUGH)", path,
                           ::GetLastError());
    }

    temp->commit();
    return rmt::frp::FrpSuccess{};
}

}  // namespace rmt::platform
