#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <winioctl.h>

#include "rmt/frp/frp_result.h"
#include "rmt/frp/runtime_layout.h"
#include "rmt/frp/runtime_secret_material.h"
#include "rmt/platform/secure_random.h"
#include "rmt/test.h"

namespace fs = std::filesystem;

using rmt::frp::FrpLocalAdminCredentials;
using rmt::frp::FrpResult;
using rmt::frp::FrpRuntimeError;
using rmt::frp::FrpRuntimeErrorCode;
using rmt::frp::FrpSuccess;
using rmt::frp::PrivateRuntimeSecretFile;
using rmt::frp::RuntimePaths;
using rmt::frp::frp_error;
using rmt::frp::frp_value;
using rmt::frp::generate_local_admin_credentials;
using rmt::platform::SecureRandom;
using rmt::platform::WindowsSecureRandom;

namespace rmt::frp::test_support {
void set_before_instance_pin_hook(void (*hook)() noexcept) noexcept;
}

static_assert(!std::is_copy_constructible_v<PrivateRuntimeSecretFile>);
static_assert(!std::is_copy_assignable_v<PrivateRuntimeSecretFile>);
static_assert(std::is_nothrow_move_constructible_v<PrivateRuntimeSecretFile>);
static_assert(std::is_nothrow_move_assignable_v<PrivateRuntimeSecretFile>);
static_assert(std::is_nothrow_destructible_v<PrivateRuntimeSecretFile>);

namespace {

constexpr std::string_view kSecret =
    "runtime-secret-material-must-never-appear-in-errors";

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept : handle_(handle) {}
    ~UniqueHandle() noexcept {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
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

class UniqueSecurityDescriptor {
public:
    explicit UniqueSecurityDescriptor(PSECURITY_DESCRIPTOR descriptor) noexcept
        : descriptor_(descriptor) {}
    ~UniqueSecurityDescriptor() noexcept {
        if (descriptor_ != nullptr) {
            ::LocalFree(descriptor_);
        }
    }

    UniqueSecurityDescriptor(const UniqueSecurityDescriptor&) = delete;
    UniqueSecurityDescriptor& operator=(const UniqueSecurityDescriptor&) =
        delete;

private:
    PSECURITY_DESCRIPTOR descriptor_ = nullptr;
};

class ScratchDirectory {
public:
    ScratchDirectory() {
        const auto ticks = std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count();
        path_ = fs::absolute(fs::temp_directory_path()) /
                ("rmt_runtime_secret_" +
                 std::to_string(::GetCurrentProcessId()) + "_" +
                 std::to_string(ticks));
        std::error_code error;
        fs::create_directories(path_, error);
        RMT_CHECK_MSG(!error, error.message());
    }

    ~ScratchDirectory() noexcept {
        std::error_code error;
        fs::remove_all(path_, error);
    }

    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;

    [[nodiscard]] fs::path child(std::string_view name) const {
        return path_ / std::string(name);
    }

private:
    fs::path path_;
};

class DeterministicRandom final : public SecureRandom {
public:
    explicit DeterministicRandom(std::size_t fail_on_call = 0)
        : fail_on_call_(fail_on_call) {}

    FrpResult<FrpSuccess> fill(std::uint8_t* data,
                              std::size_t length) override {
        ++calls;
        request_lengths.push_back(length);
        if (calls == fail_on_call_) {
            return FrpRuntimeError{FrpRuntimeErrorCode::IoError,
                                   std::string(kSecret), 1234, 0};
        }
        if (data == nullptr && length != 0) {
            return FrpRuntimeError{FrpRuntimeErrorCode::InvalidArgument,
                                   "null fake output", 0, 0};
        }
        for (std::size_t index = 0; index < length; ++index) {
            data[index] = static_cast<std::uint8_t>(
                (calls * 67U + index * 29U) & 0xffU);
        }
        return FrpSuccess{};
    }

    std::size_t calls = 0;
    std::vector<std::size_t> request_lengths;

private:
    std::size_t fail_on_call_ = 0;
};

class ThrowingRandom final : public SecureRandom {
public:
    explicit ThrowingRandom(std::size_t throw_on_call)
        : throw_on_call_(throw_on_call) {}

    FrpResult<FrpSuccess> fill(std::uint8_t* data,
                              std::size_t length) override {
        ++calls;
        if (calls == throw_on_call_) {
            throw std::runtime_error(std::string(kSecret));
        }
        for (std::size_t index = 0; index < length; ++index) {
            data[index] = static_cast<std::uint8_t>(index + calls);
        }
        return FrpSuccess{};
    }

    std::size_t calls = 0;

private:
    std::size_t throw_on_call_ = 0;
};

template <typename T>
const FrpRuntimeError* expect_error(const FrpResult<T>& result,
                                    FrpRuntimeErrorCode code) {
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == code);
        RMT_CHECK(!error->message.empty());
        RMT_CHECK(error->message.find(kSecret) == std::string::npos);
    }
    return error;
}

bool is_environment_safe(std::string_view value) {
    if (value.empty()) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](char character) {
        return (character >= 'A' && character <= 'Z') ||
               (character >= 'a' && character <= 'z') ||
               (character >= '0' && character <= '9') || character == '_' ||
               character == '-';
    });
}

std::vector<std::uint8_t> current_user_sid() {
    HANDLE raw_token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
        RMT_CHECK_MSG(false, "OpenProcessToken failed");
        return {};
    }
    UniqueHandle token(raw_token);

    DWORD required = 0;
    ::GetTokenInformation(token.get(), TokenUser, nullptr, 0, &required);
    if (required == 0 || ::GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        RMT_CHECK_MSG(false, "GetTokenInformation size query failed");
        return {};
    }
    std::vector<std::uint8_t> token_data(required);
    if (!::GetTokenInformation(token.get(), TokenUser, token_data.data(),
                               required, &required)) {
        RMT_CHECK_MSG(false, "GetTokenInformation failed");
        return {};
    }
    const auto* token_user =
        reinterpret_cast<const TOKEN_USER*>(token_data.data());
    const DWORD sid_length = ::GetLengthSid(token_user->User.Sid);
    std::vector<std::uint8_t> sid(sid_length);
    if (!::CopySid(sid_length, sid.data(), token_user->User.Sid)) {
        RMT_CHECK_MSG(false, "CopySid failed");
        return {};
    }
    return sid;
}

std::vector<std::uint8_t> system_sid() {
    std::vector<std::uint8_t> sid(SECURITY_MAX_SID_SIZE);
    DWORD size = static_cast<DWORD>(sid.size());
    if (!::CreateWellKnownSid(WinLocalSystemSid, nullptr, sid.data(), &size)) {
        RMT_CHECK_MSG(false, "CreateWellKnownSid failed");
        return {};
    }
    sid.resize(size);
    return sid;
}

void check_private_file_acl(const fs::path& path) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
    const DWORD result = ::GetNamedSecurityInfoW(
        const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
        &raw_descriptor);
    UniqueSecurityDescriptor descriptor(raw_descriptor);
    RMT_CHECK(result == ERROR_SUCCESS);
    RMT_CHECK(raw_descriptor != nullptr);
    RMT_CHECK(dacl != nullptr);
    if (result != ERROR_SUCCESS || raw_descriptor == nullptr || dacl == nullptr) {
        return;
    }

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    RMT_CHECK(::GetSecurityDescriptorControl(raw_descriptor, &control,
                                             &revision) != FALSE);
    RMT_CHECK((control & SE_DACL_PRESENT) != 0);
    RMT_CHECK((control & SE_DACL_PROTECTED) != 0);

    const std::vector<std::uint8_t> current = current_user_sid();
    const std::vector<std::uint8_t> system = system_sid();
    if (current.empty() || system.empty()) {
        return;
    }

    bool current_can_read = false;
    bool system_can_read = false;
    ACL_SIZE_INFORMATION information{};
    RMT_CHECK(::GetAclInformation(dacl, &information, sizeof(information),
                                  AclSizeInformation) != FALSE);
    for (DWORD index = 0; index < information.AceCount; ++index) {
        void* raw_ace = nullptr;
        RMT_CHECK(::GetAce(dacl, index, &raw_ace) != FALSE);
        if (raw_ace == nullptr) {
            continue;
        }
        const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            continue;
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
        PSID ace_sid = const_cast<DWORD*>(&ace->SidStart);
        const bool is_current = ::EqualSid(ace_sid, const_cast<std::uint8_t*>(
                                                        current.data())) != FALSE;
        const bool is_system = ::EqualSid(ace_sid, const_cast<std::uint8_t*>(
                                                       system.data())) != FALSE;
        RMT_CHECK(is_current || is_system);
        const bool grants_read =
            (ace->Mask & (FILE_GENERIC_READ | GENERIC_READ | GENERIC_ALL |
                          FILE_READ_DATA)) != 0;
        current_can_read = current_can_read || (is_current && grants_read);
        system_can_read = system_can_read || (is_system && grants_read);
        RMT_CHECK((header->AceFlags & INHERITED_ACE) == 0);
    }
    RMT_CHECK(current_can_read);
    RMT_CHECK(system_can_read);
}

std::vector<std::uint8_t> read_file(const fs::path& path) {
    UniqueHandle file(::CreateFileW(
        path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    RMT_CHECK(file.valid());
    if (!file.valid()) {
        return {};
    }

    LARGE_INTEGER size{};
    RMT_CHECK(::GetFileSizeEx(file.get(), &size) != FALSE);
    if (size.QuadPart < 0 ||
        static_cast<unsigned long long>(size.QuadPart) >
            std::numeric_limits<std::size_t>::max()) {
        RMT_CHECK_MSG(false, "unexpected file size");
        return {};
    }
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size.QuadPart));
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(
            bytes.size() - offset, std::numeric_limits<DWORD>::max()));
        DWORD read = 0;
        RMT_CHECK(::ReadFile(file.get(), bytes.data() + offset, chunk, &read,
                             nullptr) != FALSE);
        if (read == 0) {
            break;
        }
        offset += read;
    }
    bytes.resize(offset);
    return bytes;
}

std::vector<std::uint8_t> read_file_with_go_share_mode(
    const fs::path& path) {
    UniqueHandle file(::CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid()) {
        const DWORD error = ::GetLastError();
        RMT_CHECK_MSG(false,
                      "Go-compatible CreateFileW failed with Win32 error " +
                          std::to_string(error));
        return {};
    }

    LARGE_INTEGER size{};
    RMT_CHECK(::GetFileSizeEx(file.get(), &size) != FALSE);
    if (size.QuadPart < 0 ||
        static_cast<unsigned long long>(size.QuadPart) >
            std::numeric_limits<std::size_t>::max()) {
        RMT_CHECK_MSG(false, "unexpected Go-compatible file size");
        return {};
    }

    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size.QuadPart));
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(
            bytes.size() - offset, std::numeric_limits<DWORD>::max()));
        DWORD read = 0;
        if (!::ReadFile(file.get(), bytes.data() + offset, chunk, &read,
                        nullptr)) {
            RMT_CHECK_MSG(false,
                          "Go-compatible ReadFile failed with Win32 error " +
                              std::to_string(::GetLastError()));
            return {};
        }
        if (read == 0) {
            break;
        }
        offset += read;
    }
    bytes.resize(offset);
    return bytes;
}

bool try_create_directory_symlink(const fs::path& link,
                                  const fs::path& target) {
    constexpr DWORD kAllowUnprivilegedCreate = 0x2;
    if (::CreateSymbolicLinkW(
            link.c_str(), target.c_str(),
            SYMBOLIC_LINK_FLAG_DIRECTORY | kAllowUnprivilegedCreate)) {
        return true;
    }
    if (::GetLastError() == ERROR_INVALID_PARAMETER) {
        return ::CreateSymbolicLinkW(link.c_str(), target.c_str(),
                                     SYMBOLIC_LINK_FLAG_DIRECTORY) != FALSE;
    }
    return false;
}

struct MountPointReparseBuffer {
    ULONG reparse_tag;
    USHORT reparse_data_length;
    USHORT reserved;
    USHORT substitute_name_offset;
    USHORT substitute_name_length;
    USHORT print_name_offset;
    USHORT print_name_length;
    WCHAR path_buffer[1];
};

bool try_create_directory_junction(const fs::path& link,
                                   const fs::path& target) {
    if (!::CreateDirectoryW(link.c_str(), nullptr)) {
        return false;
    }
    UniqueHandle directory(::CreateFileW(
        link.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!directory.valid()) {
        std::error_code error;
        fs::remove(link, error);
        return false;
    }

    const std::wstring print_name = fs::absolute(target).native();
    const std::wstring substitute_name = L"\\??\\" + print_name;
    const std::size_t path_characters = substitute_name.size() + 1U +
                                        print_name.size() + 1U;
    const std::size_t fixed_bytes =
        offsetof(MountPointReparseBuffer, path_buffer);
    const std::size_t total_bytes =
        fixed_bytes + path_characters * sizeof(wchar_t);
    const std::size_t data_bytes =
        total_bytes -
        offsetof(MountPointReparseBuffer, substitute_name_offset);
    if (total_bytes > MAXIMUM_REPARSE_DATA_BUFFER_SIZE ||
        data_bytes > std::numeric_limits<USHORT>::max()) {
        return false;
    }

    std::vector<std::uint8_t> storage(total_bytes, 0);
    auto* reparse =
        reinterpret_cast<MountPointReparseBuffer*>(storage.data());
    reparse->reparse_tag = IO_REPARSE_TAG_MOUNT_POINT;
    reparse->reparse_data_length = static_cast<USHORT>(data_bytes);
    reparse->substitute_name_length = static_cast<USHORT>(
        substitute_name.size() * sizeof(wchar_t));
    reparse->print_name_offset = static_cast<USHORT>(
        (substitute_name.size() + 1U) * sizeof(wchar_t));
    reparse->print_name_length =
        static_cast<USHORT>(print_name.size() * sizeof(wchar_t));
    std::copy(substitute_name.begin(), substitute_name.end(),
              reparse->path_buffer);
    std::copy(print_name.begin(), print_name.end(),
              reparse->path_buffer + substitute_name.size() + 1U);

    DWORD returned = 0;
    const BOOL success = ::DeviceIoControl(
        directory.get(), FSCTL_SET_REPARSE_POINT, reparse,
        static_cast<DWORD>(total_bytes), nullptr, 0, &returned, nullptr);
    if (!success) {
        std::error_code error;
        fs::remove(link, error);
    }
    return success != FALSE;
}

bool create_directory_reparse(const fs::path& link,
                              const fs::path& target) {
    return try_create_directory_symlink(link, target) ||
           try_create_directory_junction(link, target);
}

struct ContainmentSwapState {
    fs::path root;
    fs::path moved_root;
    fs::path instance;
    fs::path moved_instance;
    fs::path outside_target;
    bool root_moved = false;
    bool root_move_rejected = false;
    DWORD root_move_error = ERROR_SUCCESS;
    bool instance_moved = false;
    bool reparse_created = false;
};

ContainmentSwapState* g_containment_swap = nullptr;

void perform_containment_swap() noexcept {
    ContainmentSwapState* state = g_containment_swap;
    if (state == nullptr) {
        return;
    }

    if (::MoveFileExW(state->root.c_str(), state->moved_root.c_str(),
                      MOVEFILE_WRITE_THROUGH)) {
        state->root_moved = true;
        return;
    } else {
        state->root_move_rejected = true;
        state->root_move_error = ::GetLastError();
    }

    state->instance_moved =
        ::MoveFileExW(state->instance.c_str(), state->moved_instance.c_str(),
                      MOVEFILE_WRITE_THROUGH) != FALSE;
    if (!state->instance_moved) {
        return;
    }

    try {
        state->reparse_created = create_directory_reparse(
            state->instance, state->outside_target);
    } catch (...) {
        state->reparse_created = false;
    }
}

RuntimePaths runtime_paths(const fs::path& root) {
    RuntimePaths paths;
    paths.runtime_state_root = root;
    return paths;
}

void run_containment_swap_test(const ScratchDirectory& scratch) {
    const fs::path root = scratch.child("swap-runtime-state");
    const fs::path outside_target = scratch.child("swap-outside-target");
    std::error_code error;
    fs::create_directories(root, error);
    RMT_CHECK_MSG(!error, error.message());
    fs::create_directories(outside_target, error);
    RMT_CHECK_MSG(!error, error.message());

    ContainmentSwapState state;
    state.root = root;
    state.moved_root = scratch.child("swap-runtime-state-moved");
    state.instance = root / "race-instance";
    state.moved_instance = root / "race-instance-original";
    state.outside_target = outside_target;
    g_containment_swap = &state;
    rmt::frp::test_support::set_before_instance_pin_hook(
        &perform_containment_swap);

    const std::vector<std::uint8_t> secret(kSecret.begin(), kSecret.end());
    const auto result = PrivateRuntimeSecretFile::create(
        runtime_paths(root), "race-instance", "race.secret", secret.data(),
        secret.size());
    rmt::frp::test_support::set_before_instance_pin_hook(nullptr);
    g_containment_swap = nullptr;

    expect_error(result, FrpRuntimeErrorCode::IoError);
    RMT_CHECK(state.root_moved || state.root_move_rejected);
    if (state.root_move_rejected) {
        RMT_CHECK(state.root_move_error == ERROR_SHARING_VIOLATION ||
                  state.root_move_error == ERROR_ACCESS_DENIED);
        RMT_CHECK(state.instance_moved);
        RMT_CHECK(state.reparse_created);
    }
    RMT_CHECK(fs::is_empty(outside_target));
    RMT_CHECK(!fs::exists(outside_target / "race.secret"));
    RMT_CHECK(!fs::exists(state.moved_instance / "race.secret"));
    RMT_CHECK(!fs::exists(state.moved_root / "race-instance" /
                          "race.secret"));

    if (state.reparse_created) {
        fs::remove(state.instance, error);
        RMT_CHECK_MSG(!error, error.message());
    }
    fs::remove_all(state.moved_instance, error);
    RMT_CHECK_MSG(!error, error.message());
    fs::remove_all(state.moved_root, error);
    RMT_CHECK_MSG(!error, error.message());
}

void run_random_tests() {
    DeterministicRandom random;
    const auto first_result = generate_local_admin_credentials(random);
    const auto second_result = generate_local_admin_credentials(random);
    const FrpLocalAdminCredentials* first = frp_value(first_result);
    const FrpLocalAdminCredentials* second = frp_value(second_result);
    RMT_CHECK(first != nullptr);
    RMT_CHECK(second != nullptr);
    RMT_CHECK(random.calls == 4);
    RMT_CHECK(random.request_lengths ==
              std::vector<std::size_t>({16, 32, 16, 32}));
    if (first != nullptr && second != nullptr) {
        RMT_CHECK(first->user.size() == 32);
        RMT_CHECK(first->password.size() == 64);
        RMT_CHECK(first->user != second->user);
        RMT_CHECK(first->password != second->password);
        RMT_CHECK(first->user.find(':') == std::string::npos);
        RMT_CHECK(first->password.find(':') == std::string::npos);
        RMT_CHECK(is_environment_safe(first->user));
        RMT_CHECK(is_environment_safe(first->password));
    }

    DeterministicRandom fail_user(1);
    expect_error(generate_local_admin_credentials(fail_user),
                 FrpRuntimeErrorCode::IoError);
    RMT_CHECK(fail_user.calls == 1);

    DeterministicRandom fail_password(2);
    expect_error(generate_local_admin_credentials(fail_password),
                 FrpRuntimeErrorCode::IoError);
    RMT_CHECK(fail_password.calls == 2);
    RMT_CHECK(fail_password.request_lengths ==
              std::vector<std::size_t>({16, 32}));

    WindowsSecureRandom windows_random;
    const auto empty_random_result = windows_random.fill(nullptr, 0);
    RMT_CHECK(frp_value(empty_random_result) != nullptr);
    expect_error(windows_random.fill(nullptr, 1),
                 FrpRuntimeErrorCode::InvalidArgument);
    std::array<std::uint8_t, 32> random_a{};
    std::array<std::uint8_t, 32> random_b{};
    const auto random_a_result =
        windows_random.fill(random_a.data(), random_a.size());
    const auto random_b_result =
        windows_random.fill(random_b.data(), random_b.size());
    RMT_CHECK(frp_value(random_a_result) != nullptr);
    RMT_CHECK(frp_value(random_b_result) != nullptr);
    RMT_CHECK(random_a != random_b);

    for (const std::size_t throw_on_call : {std::size_t{1}, std::size_t{2}}) {
        ThrowingRandom throwing_random(throw_on_call);
        try {
            const auto throwing_result =
                generate_local_admin_credentials(throwing_random);
            expect_error(throwing_result,
                         FrpRuntimeErrorCode::InternalError);
        } catch (...) {
            RMT_CHECK_MSG(false,
                          "generate_local_admin_credentials leaked exception");
        }
        RMT_CHECK(throwing_random.calls == throw_on_call);
    }
}

void run_private_file_tests(const ScratchDirectory& scratch) {
    const fs::path root = scratch.child("runtime-state");
    std::error_code error;
    fs::create_directories(root, error);
    RMT_CHECK_MSG(!error, error.message());
    const RuntimePaths paths = runtime_paths(root);
    const std::vector<std::uint8_t> secret(kSecret.begin(), kSecret.end());
    const fs::path expected = root / "direct-frps" / "token.secret";

    {
        auto result = PrivateRuntimeSecretFile::create(
            paths, "direct-frps", "token.secret", secret.data(),
            secret.size());
        PrivateRuntimeSecretFile* file = frp_value(result);
        const FrpRuntimeError* create_error = frp_error(result);
        RMT_CHECK_MSG(file != nullptr,
                      create_error == nullptr ? "missing create result"
                                              : create_error->message);
        if (file != nullptr) {
            RMT_CHECK(file->path().is_absolute());
            RMT_CHECK(file->path() == expected);
            RMT_CHECK(fs::exists(expected));
            RMT_CHECK(read_file_with_go_share_mode(expected) == secret);
            RMT_CHECK(read_file(expected) == secret);
            check_private_file_acl(expected);

            auto existing = PrivateRuntimeSecretFile::create(
                paths, "direct-frps", "token.secret", secret.data(),
                secret.size());
            expect_error(existing, FrpRuntimeErrorCode::IoError);
            RMT_CHECK(read_file(expected) == secret);

            PrivateRuntimeSecretFile moved(std::move(*file));
            RMT_CHECK(moved.path() == expected);
            RMT_CHECK(fs::exists(expected));
        }
    }
    RMT_CHECK(!fs::exists(expected));

    const fs::path empty_path = root / "empty-instance" / "empty.secret";
    {
        auto empty_result = PrivateRuntimeSecretFile::create(
            paths, "empty-instance", "empty.secret", nullptr, 0);
        const FrpRuntimeError* empty_error = frp_error(empty_result);
        RMT_CHECK_MSG(frp_value(empty_result) != nullptr,
                      empty_error == nullptr ? "missing empty create result"
                                             : empty_error->message);
        RMT_CHECK(fs::exists(empty_path));
        RMT_CHECK(read_file(empty_path).empty());
    }
    RMT_CHECK(!fs::exists(empty_path));

    const fs::path move_from_path =
        root / "move-instance" / "move-from.secret";
    const fs::path move_to_path =
        root / "move-instance" / "move-to.secret";
    {
        auto move_from_result = PrivateRuntimeSecretFile::create(
            paths, "move-instance", "move-from.secret", secret.data(),
            secret.size());
        auto move_to_result = PrivateRuntimeSecretFile::create(
            paths, "move-instance", "move-to.secret", secret.data(),
            secret.size());
        PrivateRuntimeSecretFile* move_from = frp_value(move_from_result);
        PrivateRuntimeSecretFile* move_to = frp_value(move_to_result);
        RMT_CHECK(move_from != nullptr);
        RMT_CHECK(move_to != nullptr);
        if (move_from != nullptr && move_to != nullptr) {
            *move_from = std::move(*move_to);
            RMT_CHECK(!fs::exists(move_from_path));
            RMT_CHECK(fs::exists(move_to_path));
            RMT_CHECK(move_from->path() == move_to_path);
        }
    }
    RMT_CHECK(!fs::exists(move_from_path));
    RMT_CHECK(!fs::exists(move_to_path));

    const fs::path removable_path =
        root / "remove-instance" / "remove.secret";
    {
        auto removable_result = PrivateRuntimeSecretFile::create(
            paths, "remove-instance", "remove.secret", secret.data(),
            secret.size());
        PrivateRuntimeSecretFile* removable = frp_value(removable_result);
        RMT_CHECK(removable != nullptr);
        if (removable != nullptr) {
            UniqueHandle live_reader(::CreateFileW(
                removable_path.c_str(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL, nullptr));
            RMT_CHECK(live_reader.valid());
            if (live_reader.valid()) {
                const auto blocked_remove = removable->remove();
                expect_error(blocked_remove, FrpRuntimeErrorCode::IoError);
                RMT_CHECK(removable->path() == removable_path);
                RMT_CHECK(fs::exists(removable_path));
                live_reader.reset();

                const auto successful_remove = removable->remove();
                RMT_CHECK(frp_value(successful_remove) != nullptr);
                RMT_CHECK(removable->path().empty());
                RMT_CHECK(!fs::exists(removable_path));
            }
        }
    }
    RMT_CHECK(!fs::exists(removable_path));

    const fs::path original_path =
        root / "identity-instance" / "identity.secret";
    const fs::path renamed_path =
        root / "identity-instance" / "owned-renamed.secret";
    const std::vector<std::uint8_t> replacement = {'r', 'e', 'p', 'l', 'a',
                                                   'c', 'e', 'm', 'e', 'n',
                                                   't'};
    {
        auto identity_result = PrivateRuntimeSecretFile::create(
            paths, "identity-instance", "identity.secret", secret.data(),
            secret.size());
        const FrpRuntimeError* identity_error = frp_error(identity_result);
        RMT_CHECK_MSG(frp_value(identity_result) != nullptr,
                      identity_error == nullptr
                          ? "missing identity create result"
                          : identity_error->message);
        RMT_CHECK(::MoveFileExW(original_path.c_str(), renamed_path.c_str(),
                                MOVEFILE_WRITE_THROUGH) != FALSE);

        UniqueHandle replacement_file(::CreateFileW(
            original_path.c_str(), GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        RMT_CHECK(replacement_file.valid());
        if (replacement_file.valid()) {
            DWORD written = 0;
            RMT_CHECK(::WriteFile(replacement_file.get(), replacement.data(),
                                  static_cast<DWORD>(replacement.size()),
                                  &written, nullptr) != FALSE);
            RMT_CHECK(written == replacement.size());
        }
    }
    RMT_CHECK(!fs::exists(renamed_path));
    RMT_CHECK(fs::exists(original_path));
    RMT_CHECK(read_file(original_path) == replacement);
}

void run_rejection_tests(const ScratchDirectory& scratch) {
    const std::vector<std::uint8_t> secret(kSecret.begin(), kSecret.end());
    const RuntimePaths relative = runtime_paths("relative-runtime-state");
    expect_error(PrivateRuntimeSecretFile::create(
                     relative, "instance", "secret", secret.data(),
                     secret.size()),
                 FrpRuntimeErrorCode::InvalidArgument);

    const fs::path root = scratch.child("rejection-runtime-state");
    std::error_code error;
    fs::create_directories(root, error);
    RMT_CHECK_MSG(!error, error.message());
    const RuntimePaths paths = runtime_paths(root);

    const std::array<std::string_view, 8> bad_components = {
        "", ".", "..", "../escape", "a/b", "a\\b", "has space", "a:b"};
    for (const std::string_view bad : bad_components) {
        expect_error(PrivateRuntimeSecretFile::create(
                         paths, bad, "token", secret.data(), secret.size()),
                     FrpRuntimeErrorCode::InvalidArgument);
        expect_error(PrivateRuntimeSecretFile::create(
                         paths, "instance", bad, secret.data(), secret.size()),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    expect_error(PrivateRuntimeSecretFile::create(
                     paths, std::string(129, 'a'), "token", secret.data(),
                     secret.size()),
                 FrpRuntimeErrorCode::InvalidArgument);
    expect_error(PrivateRuntimeSecretFile::create(
                     paths, "instance", std::string(256, 'a'), secret.data(),
                     secret.size()),
                 FrpRuntimeErrorCode::InvalidArgument);
    expect_error(PrivateRuntimeSecretFile::create(
                     paths, "instance", "token", nullptr, 1),
                 FrpRuntimeErrorCode::InvalidArgument);
    RMT_CHECK(!fs::exists(root / "escape"));

    const fs::path target = scratch.child("reparse-target");
    const fs::path link = scratch.child("reparse-runtime-state");
    fs::create_directories(target, error);
    RMT_CHECK_MSG(!error, error.message());
    const bool linked = create_directory_reparse(link, target);
    RMT_CHECK_MSG(linked, "could not create directory reparse point");
    if (linked) {
        expect_error(PrivateRuntimeSecretFile::create(
                         runtime_paths(link), "instance", "token",
                         secret.data(), secret.size()),
                     FrpRuntimeErrorCode::IoError);
        RMT_CHECK(fs::is_empty(target));
        fs::remove(link, error);
        RMT_CHECK_MSG(!error, error.message());
    }

    const fs::path instance_target = scratch.child("instance-reparse-target");
    const fs::path instance_link = root / "instance-link";
    fs::create_directories(instance_target, error);
    RMT_CHECK_MSG(!error, error.message());
    const bool instance_linked =
        create_directory_reparse(instance_link, instance_target);
    RMT_CHECK_MSG(instance_linked,
                  "could not create instance directory reparse point");
    if (instance_linked) {
        expect_error(PrivateRuntimeSecretFile::create(
                         paths, "instance-link", "token", secret.data(),
                         secret.size()),
                     FrpRuntimeErrorCode::IoError);
        RMT_CHECK(fs::is_empty(instance_target));
        fs::remove(instance_link, error);
        RMT_CHECK_MSG(!error, error.message());
    }
}

}  // namespace

int main() {
    ScratchDirectory scratch;
    run_random_tests();
    run_private_file_tests(scratch);
    run_rejection_tests(scratch);
    run_containment_swap_test(scratch);

    auto& context = rmt::test::ctx();
    std::printf("runtime_secret_material_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
