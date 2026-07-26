#include "rmt/frp/runtime_secret_material.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif

namespace rmt::frp {
namespace {

namespace fs = std::filesystem;

FrpRuntimeError invalid_argument(std::string message) {
    return {FrpRuntimeErrorCode::InvalidArgument, std::move(message), 0, 0};
}

FrpRuntimeError io_error(const char* operation, DWORD native_code) {
    return {
        FrpRuntimeErrorCode::IoError,
        std::string(operation) + " failed with Win32 error " +
            std::to_string(native_code),
        static_cast<int>(native_code),
        0,
    };
}

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept : handle_(handle) {}
    ~UniqueHandle() noexcept { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }
    [[nodiscard]] HANDLE release() noexcept {
        return std::exchange(handle_, nullptr);
    }
    void reset(HANDLE handle = nullptr) noexcept {
        if (valid()) {
            ::CloseHandle(handle_);
        }
        handle_ = handle;
    }

private:
    HANDLE handle_ = nullptr;
};

bool equal_path_text(const fs::path& left, const fs::path& right) noexcept {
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

bool equal_path_component(const fs::path& left,
                          const fs::path& right) noexcept {
    return equal_path_text(left, right);
}

fs::path normalize_path(fs::path path) {
    path = path.lexically_normal();
    while (path != path.root_path() && path.filename().empty()) {
        path = path.parent_path();
    }
    return path;
}

bool is_strictly_within(const fs::path& candidate,
                        const fs::path& parent) noexcept {
    auto candidate_it = candidate.begin();
    auto parent_it = parent.begin();
    while (parent_it != parent.end()) {
        if (candidate_it == candidate.end() ||
            !equal_path_component(*candidate_it, *parent_it)) {
            return false;
        }
        ++candidate_it;
        ++parent_it;
    }
    return candidate_it != candidate.end();
}

bool is_directly_within(const fs::path& candidate,
                        const fs::path& parent) noexcept {
    return is_strictly_within(candidate, parent) &&
           equal_path_text(normalize_path(candidate.parent_path()), parent);
}

bool is_safe_component(std::string_view value,
                       std::size_t maximum_length) noexcept {
    if (value.empty() || value.size() > maximum_length || value == "." ||
        value == "..") {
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

FrpResult<FrpSuccess> validate_directory_entry(const fs::path& path) {
    const DWORD attributes = ::GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return io_error("directory inspection", ::GetLastError());
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return io_error("directory validation", ERROR_DIRECTORY);
    }
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return io_error("reparse point rejection", ERROR_ACCESS_DENIED);
    }
    return FrpSuccess{};
}

FrpResult<fs::path> normalized_final_path(HANDLE handle) {
    std::vector<wchar_t> buffer(1024, L'\0');
    while (true) {
        const DWORD length = ::GetFinalPathNameByHandleW(
            handle, buffer.data(), static_cast<DWORD>(buffer.size()),
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (length == 0) {
            return io_error("final handle path query", ::GetLastError());
        }
        if (length < buffer.size()) {
            std::wstring text(buffer.data(), length);
            constexpr std::wstring_view kUncPrefix = L"\\\\?\\UNC\\";
            constexpr std::wstring_view kDosPrefix = L"\\\\?\\";
            if (text.compare(0, kUncPrefix.size(), kUncPrefix.data(),
                             kUncPrefix.size()) == 0) {
                text = L"\\\\" + text.substr(kUncPrefix.size());
            } else if (text.compare(0, kDosPrefix.size(), kDosPrefix.data(),
                                    kDosPrefix.size()) == 0) {
                text.erase(0, kDosPrefix.size());
            }

            fs::path result = normalize_path(fs::path(std::move(text)));
            if (result.empty() || !result.is_absolute()) {
                return io_error("final handle path validation",
                                ERROR_INVALID_NAME);
            }
            return result;
        }
        if (length == std::numeric_limits<DWORD>::max()) {
            return io_error("final handle path size validation",
                            ERROR_ARITHMETIC_OVERFLOW);
        }
        buffer.resize(static_cast<std::size_t>(length) + 1U);
    }
}

struct PinnedDirectory {
    UniqueHandle handle;
    fs::path final_path;
};

FrpResult<PinnedDirectory> pin_directory(const fs::path& path) {
    UniqueHandle handle(::CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!handle.valid()) {
        return io_error("directory pin", ::GetLastError());
    }

    BY_HANDLE_FILE_INFORMATION information{};
    if (!::GetFileInformationByHandle(handle.get(), &information)) {
        return io_error("pinned directory identity query", ::GetLastError());
    }
    if ((information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return io_error("pinned directory validation", ERROR_DIRECTORY);
    }
    if ((information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return io_error("pinned directory reparse point rejection",
                        ERROR_ACCESS_DENIED);
    }

    auto final_path_result = normalized_final_path(handle.get());
    fs::path* final_path = frp_value(final_path_result);
    if (final_path == nullptr) {
        return *frp_error(final_path_result);
    }
    return PinnedDirectory{std::move(handle), std::move(*final_path)};
}

struct PinnedDirectoryChain {
    std::vector<UniqueHandle> handles;
    fs::path root_final_path;
};

FrpResult<PinnedDirectoryChain> pin_directory_chain(const fs::path& root) {
    std::vector<wchar_t> volume_buffer(32768, L'\0');
    if (!::GetVolumePathNameW(root.c_str(), volume_buffer.data(),
                              static_cast<DWORD>(volume_buffer.size()))) {
        return io_error("volume root inspection", ::GetLastError());
    }

    const fs::path volume_root = normalize_path(fs::path(volume_buffer.data()));
    if (volume_root.empty() || !volume_root.is_absolute()) {
        return io_error("volume root validation", ERROR_INVALID_NAME);
    }

    std::vector<fs::path> components;
    fs::path current = root;
    while (true) {
        components.push_back(current);
        if (equal_path_text(current, volume_root)) {
            break;
        }
        const fs::path parent = normalize_path(current.parent_path());
        if (parent.empty() || equal_path_text(parent, current)) {
            return io_error("path ancestor validation", ERROR_INVALID_NAME);
        }
        current = parent;
    }

    PinnedDirectoryChain result;
    result.handles.reserve(components.size());
    fs::path previous_final;
    for (auto component = components.rbegin(); component != components.rend();
         ++component) {
        auto pinned_result = pin_directory(*component);
        PinnedDirectory* pinned = frp_value(pinned_result);
        if (pinned == nullptr) {
            return *frp_error(pinned_result);
        }
        if (!previous_final.empty() &&
            !is_directly_within(pinned->final_path, previous_final)) {
            return io_error("pinned directory chain containment",
                            ERROR_ACCESS_DENIED);
        }
        previous_final = pinned->final_path;
        result.handles.push_back(std::move(pinned->handle));
    }
    result.root_final_path = std::move(previous_final);
    return result;
}

std::size_t access_allowed_ace_size(PSID sid) noexcept {
    return offsetof(ACCESS_ALLOWED_ACE, SidStart) + ::GetLengthSid(sid);
}

struct PrivateSecurityDescriptor {
    std::vector<std::uint8_t> user_storage;
    std::vector<std::uint8_t> system_storage;
    std::vector<std::uint8_t> acl_storage;
    SECURITY_DESCRIPTOR descriptor{};
    PACL acl = nullptr;
};

FrpResult<PrivateSecurityDescriptor> make_private_security_descriptor(
    DWORD ace_flags) {
    HANDLE raw_token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
        return io_error("current user token query", ::GetLastError());
    }
    UniqueHandle token(raw_token);

    DWORD user_bytes = 0;
    if (::GetTokenInformation(token.get(), TokenUser, nullptr, 0,
                              &user_bytes)) {
        return io_error("current user SID size query", ERROR_INVALID_DATA);
    }
    DWORD error = ::GetLastError();
    if (error != ERROR_INSUFFICIENT_BUFFER || user_bytes == 0) {
        return io_error("current user SID size query", error);
    }

    PrivateSecurityDescriptor security;
    security.user_storage.resize(user_bytes);
    if (!::GetTokenInformation(token.get(), TokenUser,
                               security.user_storage.data(), user_bytes,
                               &user_bytes)) {
        return io_error("current user SID query", ::GetLastError());
    }
    auto* token_user =
        reinterpret_cast<TOKEN_USER*>(security.user_storage.data());
    PSID user_sid = token_user->User.Sid;
    if (!::IsValidSid(user_sid)) {
        return io_error("current user SID validation", ERROR_INVALID_SID);
    }

    DWORD system_bytes = SECURITY_MAX_SID_SIZE;
    security.system_storage.resize(system_bytes);
    PSID system_sid = security.system_storage.data();
    if (!::CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid,
                              &system_bytes)) {
        return io_error("SYSTEM SID creation", ::GetLastError());
    }

    const bool user_is_system = ::EqualSid(user_sid, system_sid) != FALSE;
    std::size_t acl_bytes = sizeof(ACL) + access_allowed_ace_size(user_sid);
    if (!user_is_system) {
        acl_bytes += access_allowed_ace_size(system_sid);
    }
    if (acl_bytes > std::numeric_limits<DWORD>::max()) {
        return io_error("private ACL size validation",
                        ERROR_ARITHMETIC_OVERFLOW);
    }

    security.acl_storage.resize(acl_bytes);
    security.acl = reinterpret_cast<PACL>(security.acl_storage.data());
    if (!::InitializeAcl(security.acl, static_cast<DWORD>(acl_bytes),
                         ACL_REVISION)) {
        return io_error("private ACL initialization", ::GetLastError());
    }
    if (!::AddAccessAllowedAceEx(security.acl, ACL_REVISION, ace_flags,
                                 FILE_ALL_ACCESS, user_sid)) {
        return io_error("current user ACL creation", ::GetLastError());
    }
    if (!user_is_system &&
        !::AddAccessAllowedAceEx(security.acl, ACL_REVISION, ace_flags,
                                 FILE_ALL_ACCESS, system_sid)) {
        return io_error("SYSTEM ACL creation", ::GetLastError());
    }

    if (!::InitializeSecurityDescriptor(&security.descriptor,
                                        SECURITY_DESCRIPTOR_REVISION)) {
        return io_error("security descriptor initialization",
                        ::GetLastError());
    }
    if (!::SetSecurityDescriptorDacl(&security.descriptor, TRUE, security.acl,
                                     FALSE)) {
        return io_error("private DACL assignment", ::GetLastError());
    }
    if (!::SetSecurityDescriptorControl(&security.descriptor,
                                        SE_DACL_PROTECTED,
                                        SE_DACL_PROTECTED)) {
        return io_error("private DACL protection", ::GetLastError());
    }
    return security;
}

FrpResult<FrpSuccess> create_or_protect_instance_directory(
    const fs::path& path) {
    constexpr DWORD kInheritance =
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    auto security_result = make_private_security_descriptor(kInheritance);
    PrivateSecurityDescriptor* security = frp_value(security_result);
    if (security == nullptr) {
        return *frp_error(security_result);
    }

    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &security->descriptor;
    attributes.bInheritHandle = FALSE;

    if (!::CreateDirectoryW(path.c_str(), &attributes)) {
        const DWORD error = ::GetLastError();
        if (error != ERROR_ALREADY_EXISTS) {
            return io_error("private instance directory creation", error);
        }
    }

    const auto validation = validate_directory_entry(path);
    if (const FrpRuntimeError* error = frp_error(validation)) {
        return *error;
    }

    std::wstring mutable_path = path.native();
    const DWORD security_error = ::SetNamedSecurityInfoW(
        mutable_path.data(), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, security->acl, nullptr);
    if (security_error != ERROR_SUCCESS) {
        return io_error("private instance directory ACL assignment",
                        security_error);
    }
    return FrpSuccess{};
}

DWORD set_handle_deletion_disposition(HANDLE handle) noexcept {
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    if (!::SetFileInformationByHandle(handle, FileDispositionInfo,
                                      &disposition, sizeof(disposition))) {
        return ::GetLastError();
    }
    return ERROR_SUCCESS;
}

void mark_handle_for_deletion(HANDLE handle) noexcept {
    (void)set_handle_deletion_disposition(handle);
}

using BeforeInstancePinHook = void (*)() noexcept;
std::atomic<BeforeInstancePinHook> g_before_instance_pin_hook{nullptr};

void run_before_instance_pin_hook() noexcept {
    BeforeInstancePinHook hook =
        g_before_instance_pin_hook.exchange(nullptr,
                                            std::memory_order_acq_rel);
    if (hook != nullptr) {
        hook();
    }
}

}  // namespace

namespace test_support {

void set_before_instance_pin_hook(void (*hook)() noexcept) noexcept {
    g_before_instance_pin_hook.store(hook, std::memory_order_release);
}

}  // namespace test_support

PrivateRuntimeSecretFile::PrivateRuntimeSecretFile(
    fs::path path, void* handle) noexcept
    : path_(std::move(path)), handle_(handle) {}

PrivateRuntimeSecretFile::PrivateRuntimeSecretFile(
    PrivateRuntimeSecretFile&& other) noexcept
    : path_(std::move(other.path_)),
      handle_(std::exchange(other.handle_, nullptr)) {}

PrivateRuntimeSecretFile& PrivateRuntimeSecretFile::operator=(
    PrivateRuntimeSecretFile&& other) noexcept {
    if (this != &other) {
        remove_best_effort();
        path_ = std::move(other.path_);
        handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
}

FrpResult<PrivateRuntimeSecretFile> PrivateRuntimeSecretFile::create(
    const RuntimePaths& paths, std::string_view instance_id,
    std::string_view file_name, const std::uint8_t* data,
    std::size_t length) {
    if (data == nullptr && length != 0) {
        return invalid_argument(
            "secret data is null for a non-empty request");
    }
    if (!is_safe_component(instance_id, 128)) {
        return invalid_argument(
            "instance_id must be one safe path component");
    }
    if (!is_safe_component(file_name, 255)) {
        return invalid_argument("file_name must be one safe path component");
    }

    const fs::path runtime_state_root =
        normalize_path(paths.runtime_state_root);
    if (runtime_state_root.empty() || !runtime_state_root.is_absolute()) {
        return invalid_argument(
            "runtime-state root must be an absolute path");
    }

    auto root_pins_result = pin_directory_chain(runtime_state_root);
    PinnedDirectoryChain* root_pins = frp_value(root_pins_result);
    if (root_pins == nullptr) {
        return *frp_error(root_pins_result);
    }

    fs::path instance_path = normalize_path(
        root_pins->root_final_path / fs::path(std::string(instance_id)));
    if (!instance_path.is_absolute() ||
        !is_directly_within(instance_path, root_pins->root_final_path)) {
        return invalid_argument("instance path escapes runtime-state root");
    }

    const auto instance_result =
        create_or_protect_instance_directory(instance_path);
    if (const FrpRuntimeError* error = frp_error(instance_result)) {
        return *error;
    }

    run_before_instance_pin_hook();

    auto instance_pin_result = pin_directory(instance_path);
    PinnedDirectory* instance_pin = frp_value(instance_pin_result);
    if (instance_pin == nullptr) {
        return *frp_error(instance_pin_result);
    }
    if (!is_directly_within(instance_pin->final_path,
                            root_pins->root_final_path)) {
        return io_error("instance directory handle containment",
                        ERROR_ACCESS_DENIED);
    }

    fs::path secret_path = normalize_path(
        instance_pin->final_path / fs::path(std::string(file_name)));
    if (!secret_path.is_absolute() ||
        !is_directly_within(secret_path, instance_pin->final_path) ||
        !is_strictly_within(secret_path, root_pins->root_final_path)) {
        return invalid_argument("secret file path escapes runtime-state root");
    }

    auto security_result = make_private_security_descriptor(0);
    PrivateSecurityDescriptor* security = frp_value(security_result);
    if (security == nullptr) {
        return *frp_error(security_result);
    }

    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &security->descriptor;
    attributes.bInheritHandle = FALSE;

    UniqueHandle file(::CreateFileW(
        secret_path.c_str(),
        GENERIC_WRITE | FILE_READ_ATTRIBUTES | READ_CONTROL | DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        &attributes, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file.valid()) {
        return io_error("private secret file creation", ::GetLastError());
    }

    BY_HANDLE_FILE_INFORMATION information{};
    if (!::GetFileInformationByHandle(file.get(), &information)) {
        const DWORD error = ::GetLastError();
        mark_handle_for_deletion(file.get());
        file.reset();
        return io_error("private secret file identity query", error);
    }
    if ((information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        mark_handle_for_deletion(file.get());
        file.reset();
        return io_error("private secret file reparse point rejection",
                        ERROR_ACCESS_DENIED);
    }

    auto file_final_result = normalized_final_path(file.get());
    fs::path* file_final = frp_value(file_final_result);
    if (file_final == nullptr) {
        mark_handle_for_deletion(file.get());
        file.reset();
        return *frp_error(file_final_result);
    }
    if (!equal_path_text(*file_final, secret_path) ||
        !is_directly_within(*file_final, instance_pin->final_path) ||
        !is_strictly_within(*file_final, root_pins->root_final_path)) {
        mark_handle_for_deletion(file.get());
        file.reset();
        return io_error("private secret file handle containment",
                        ERROR_ACCESS_DENIED);
    }

    std::size_t offset = 0;
    while (offset < length) {
        const std::size_t remaining = length - offset;
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(
            remaining, std::numeric_limits<DWORD>::max()));
        DWORD written = 0;
        if (!::WriteFile(file.get(), data + offset, chunk, &written, nullptr)) {
            const DWORD error = ::GetLastError();
            mark_handle_for_deletion(file.get());
            file.reset();
            return io_error("private secret file write", error);
        }
        if (written == 0 || written > chunk) {
            mark_handle_for_deletion(file.get());
            file.reset();
            return io_error("private secret file write", ERROR_WRITE_FAULT);
        }
        offset += written;
    }
    if (!::FlushFileBuffers(file.get())) {
        const DWORD error = ::GetLastError();
        mark_handle_for_deletion(file.get());
        file.reset();
        return io_error("private secret file flush", error);
    }

    UniqueHandle lifetime_handle(::ReOpenFile(
        file.get(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_FLAG_OPEN_REPARSE_POINT));
    if (!lifetime_handle.valid()) {
        const DWORD error = ::GetLastError();
        mark_handle_for_deletion(file.get());
        file.reset();
        return io_error("private secret lifetime handle creation", error);
    }

    file.reset();
    return PrivateRuntimeSecretFile(std::move(*file_final),
                                    lifetime_handle.release());
}

FrpResult<FrpSuccess> PrivateRuntimeSecretFile::remove() {
    HANDLE lifetime_handle = static_cast<HANDLE>(handle_);
    if (lifetime_handle == nullptr ||
        lifetime_handle == INVALID_HANDLE_VALUE) {
        path_.clear();
        return FrpSuccess{};
    }

    UniqueHandle delete_handle(::ReOpenFile(
        lifetime_handle, DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_FLAG_OPEN_REPARSE_POINT));
    if (!delete_handle.valid()) {
        return io_error("private secret removal handle creation",
                        ::GetLastError());
    }

    const DWORD disposition_error =
        set_handle_deletion_disposition(delete_handle.get());
    if (disposition_error != ERROR_SUCCESS) {
        return io_error("private secret deletion disposition",
                        disposition_error);
    }
    delete_handle.reset();

    if (!::CloseHandle(lifetime_handle)) {
        return io_error("private secret lifetime handle close",
                        ::GetLastError());
    }
    handle_ = nullptr;
    path_.clear();
    return FrpSuccess{};
}

void PrivateRuntimeSecretFile::remove_best_effort() noexcept {
    try {
        auto result = remove();
        if (frp_value(result) != nullptr) {
            return;
        }
    } catch (...) {
    }

    HANDLE lifetime_handle = static_cast<HANDLE>(handle_);
    handle_ = nullptr;
    if (lifetime_handle != nullptr &&
        lifetime_handle != INVALID_HANDLE_VALUE) {
        ::CloseHandle(lifetime_handle);
    }
    path_.clear();
}

PrivateRuntimeSecretFile::~PrivateRuntimeSecretFile() noexcept {
    remove_best_effort();
}

}  // namespace rmt::frp
