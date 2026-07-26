#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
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

#include "rmt/frp/frp_manifest.h"
#include "rmt/frp/frp_result.h"
#include "rmt/frp/frp_types.h"
#include "rmt/frp/runtime_layout.h"
#include "rmt/platform/local_app_data.h"
#include "rmt/test.h"

namespace fs = std::filesystem;

using rmt::frp::FrpManifest;
using rmt::frp::FrpResult;
using rmt::frp::FrpRuntimeError;
using rmt::frp::FrpRuntimeErrorCode;
using rmt::frp::FrpSuccess;
using rmt::frp::ProductKind;
using rmt::frp::RuntimeLayoutProvider;
using rmt::frp::RuntimePaths;
using rmt::frp::frp_error;
using rmt::frp::frp_value;
using rmt::frp::parse_frp_manifest;
using rmt::frp::required_binary_set;

namespace {

constexpr std::string_view kBundleHash =
    "5c97c2625a1ad9c2b3e85a256070a06859ebd09ef2d9df6893e8f2791ff2366f";
constexpr std::string_view kVersionDirectory =
    "0.69.1_5c97c2625a1ad9c2b3e85a256070a06859ebd09ef2d9df6893e8f2791ff2366f";

constexpr std::string_view kRemoteEManifest = R"json({
  "schema_version": 1,
  "frp_version": "0.69.1",
  "upstream_commit": "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb",
  "target": "windows-amd64",
  "bundle_sha256": "5c97c2625a1ad9c2b3e85a256070a06859ebd09ef2d9df6893e8f2791ff2366f",
  "files": [
    {
      "kind": "frpc",
      "resource_id": 50110,
      "file_name": "frpc.exe",
      "size": 16403456,
      "sha256": "2893368814d24746aa725bf303a31d5cd324c5e8c5417c0b218eb9b53ae58c94"
    }
  ]
})json";

class ScratchDirectory {
public:
    ScratchDirectory() {
        const auto ticks = std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count();
        path_ = fs::absolute(fs::temp_directory_path()) /
                ("rmt_runtime_layout_" +
                 std::to_string(::GetCurrentProcessId()) + "_" +
                 std::to_string(ticks));

        std::error_code ec;
        fs::create_directories(path_, ec);
        RMT_CHECK_MSG(!ec, ec.message());
    }

    ~ScratchDirectory() {
        if (!is_safely_inside_temp(path_)) {
            return;
        }
        std::error_code ec;
        fs::remove_all(path_, ec);
    }

    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;

    [[nodiscard]] fs::path child(const std::string& name) const {
        return path_ / name;
    }

private:
    static bool is_safely_inside_temp(const fs::path& path) {
        std::error_code ec;
        const fs::path temp = fs::weakly_canonical(
            fs::absolute(fs::temp_directory_path()), ec);
        if (ec) {
            return false;
        }
        const fs::path candidate = fs::weakly_canonical(path, ec);
        if (ec || candidate == temp) {
            return false;
        }
        const fs::path relative = candidate.lexically_relative(temp);
        return !relative.empty() && *relative.begin() != "..";
    }

    fs::path path_;
};

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE value = nullptr) noexcept : value_(value) {}
    ~UniqueHandle() {
        if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(value_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    [[nodiscard]] HANDLE get() const noexcept { return value_; }

private:
    HANDLE value_ = nullptr;
};

class UniqueSecurityDescriptor {
public:
    explicit UniqueSecurityDescriptor(PSECURITY_DESCRIPTOR value) noexcept
        : value_(value) {}
    ~UniqueSecurityDescriptor() {
        if (value_ != nullptr) {
            ::LocalFree(value_);
        }
    }

    UniqueSecurityDescriptor(const UniqueSecurityDescriptor&) = delete;
    UniqueSecurityDescriptor& operator=(const UniqueSecurityDescriptor&) =
        delete;

private:
    PSECURITY_DESCRIPTOR value_ = nullptr;
};

std::wstring lowercase_path(const fs::path& path) {
    std::error_code ec;
    fs::path normalized = fs::weakly_canonical(fs::absolute(path), ec);
    if (ec) {
        normalized = fs::absolute(path).lexically_normal();
    }
    std::wstring text = normalized.native();
    std::transform(text.begin(), text.end(), text.begin(),
                   [](wchar_t value) {
                       return static_cast<wchar_t>(std::towlower(value));
                   });
    return text;
}

bool same_path(const fs::path& left, const fs::path& right) {
    return lowercase_path(left) == lowercase_path(right);
}

bool contained_by(const fs::path& child, const fs::path& parent) {
    std::error_code ec;
    fs::path normalized_child =
        fs::weakly_canonical(fs::absolute(child), ec);
    if (ec) {
        normalized_child = fs::absolute(child).lexically_normal();
        ec.clear();
    }
    fs::path normalized_parent =
        fs::weakly_canonical(fs::absolute(parent), ec);
    if (ec) {
        normalized_parent = fs::absolute(parent).lexically_normal();
    }

    auto child_it = normalized_child.begin();
    auto parent_it = normalized_parent.begin();
    for (; parent_it != normalized_parent.end(); ++parent_it, ++child_it) {
        if (child_it == normalized_child.end() ||
            lowercase_path(*child_it) != lowercase_path(*parent_it)) {
            return false;
        }
    }
    return child_it != normalized_child.end();
}

template <typename T>
const FrpRuntimeError* expect_error(const FrpResult<T>& result,
                                    FrpRuntimeErrorCode expected_code) {
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == expected_code);
        RMT_CHECK(!error->message.empty());
    }
    return error;
}

fs::path executable_directory() {
    std::vector<wchar_t> buffer(1024);
    while (true) {
        const DWORD length = ::GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            RMT_CHECK_MSG(false, "GetModuleFileNameW failed");
            return {};
        }
        if (length < buffer.size() - 1U) {
            return fs::path(std::wstring(buffer.data(), length)).parent_path();
        }
        buffer.resize(buffer.size() * 2U);
    }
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
        RMT_CHECK_MSG(false, "GetTokenInformation(TokenUser) failed");
        return {};
    }

    const auto* user = reinterpret_cast<const TOKEN_USER*>(token_data.data());
    const DWORD sid_length = ::GetLengthSid(user->User.Sid);
    std::vector<std::uint8_t> sid(sid_length);
    if (!::CopySid(sid_length, sid.data(), user->User.Sid)) {
        RMT_CHECK_MSG(false, "CopySid failed");
        return {};
    }
    return sid;
}

std::vector<std::uint8_t> well_known_sid(WELL_KNOWN_SID_TYPE type) {
    std::vector<std::uint8_t> sid(SECURITY_MAX_SID_SIZE);
    DWORD size = static_cast<DWORD>(sid.size());
    if (!::CreateWellKnownSid(type, nullptr, sid.data(), &size)) {
        RMT_CHECK_MSG(false, "CreateWellKnownSid failed");
        return {};
    }
    sid.resize(size);
    return sid;
}

DWORD effective_rights(PACL dacl, PSID sid) {
    TRUSTEE_W trustee{};
    ::BuildTrusteeWithSidW(&trustee, sid);
    ACCESS_MASK rights = 0;
    const DWORD result =
        ::GetEffectiveRightsFromAclW(dacl, &trustee, &rights);
    RMT_CHECK(result == ERROR_SUCCESS);
    return result == ERROR_SUCCESS ? rights : 0;
}

bool grants_read(DWORD mask) {
    constexpr DWORD kReadBits = FILE_READ_DATA | FILE_READ_EA |
                                FILE_READ_ATTRIBUTES | READ_CONTROL;
    return (mask & (GENERIC_READ | GENERIC_ALL | kReadBits)) != 0;
}

bool grants_write(DWORD mask) {
    constexpr DWORD kWriteBits = FILE_WRITE_DATA | FILE_APPEND_DATA |
                                 FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                                 WRITE_DAC | WRITE_OWNER;
    return (mask & (GENERIC_WRITE | GENERIC_ALL | kWriteBits)) != 0;
}

bool has_allow_read_ace(PACL dacl, PSID sid) {
    ACL_SIZE_INFORMATION information{};
    if (!::GetAclInformation(dacl, &information, sizeof(information),
                             AclSizeInformation)) {
        RMT_CHECK_MSG(false, "GetAclInformation failed");
        return true;
    }

    for (DWORD index = 0; index < information.AceCount; ++index) {
        void* raw_ace = nullptr;
        if (!::GetAce(dacl, index, &raw_ace)) {
            RMT_CHECK_MSG(false, "GetAce failed");
            return true;
        }
        const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            continue;
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
        PSID ace_sid = const_cast<DWORD*>(&ace->SidStart);
        if (::EqualSid(ace_sid, sid) && grants_read(ace->Mask)) {
            return true;
        }
    }
    return false;
}

struct AllowAceFacts {
    DWORD mask = 0;
    DWORD count = 0;
    bool all_inheritable = true;
};

AllowAceFacts allow_ace_facts(PACL dacl, PSID sid) {
    AllowAceFacts facts;
    ACL_SIZE_INFORMATION information{};
    if (!::GetAclInformation(dacl, &information, sizeof(information),
                             AclSizeInformation)) {
        RMT_CHECK_MSG(false, "GetAclInformation failed");
        facts.all_inheritable = false;
        return facts;
    }

    for (DWORD index = 0; index < information.AceCount; ++index) {
        void* raw_ace = nullptr;
        if (!::GetAce(dacl, index, &raw_ace)) {
            RMT_CHECK_MSG(false, "GetAce failed");
            facts.all_inheritable = false;
            return facts;
        }
        const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            continue;
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
        PSID ace_sid = const_cast<DWORD*>(&ace->SidStart);
        if (!::EqualSid(ace_sid, sid)) {
            continue;
        }

        ++facts.count;
        facts.mask |= ace->Mask;
        constexpr BYTE kRequiredInheritance =
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        if ((header->AceFlags & kRequiredInheritance) !=
            kRequiredInheritance) {
            facts.all_inheritable = false;
        }
    }
    return facts;
}

void check_no_unexpected_allow_principal(PACL dacl, PSID current,
                                         PSID system) {
    ACL_SIZE_INFORMATION information{};
    if (!::GetAclInformation(dacl, &information, sizeof(information),
                             AclSizeInformation)) {
        RMT_CHECK_MSG(false, "GetAclInformation failed");
        return;
    }

    for (DWORD index = 0; index < information.AceCount; ++index) {
        void* raw_ace = nullptr;
        if (!::GetAce(dacl, index, &raw_ace)) {
            RMT_CHECK_MSG(false, "GetAce failed");
            return;
        }
        const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            continue;
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
        PSID ace_sid = const_cast<DWORD*>(&ace->SidStart);
        RMT_CHECK(::EqualSid(ace_sid, current) ||
                  ::EqualSid(ace_sid, system));
    }
}

void check_private_directory_acl(const fs::path& path) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
    const DWORD result = ::GetNamedSecurityInfoW(
        const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
        &raw_descriptor);
    UniqueSecurityDescriptor descriptor(raw_descriptor);
    RMT_CHECK(result == ERROR_SUCCESS);
    if (result != ERROR_SUCCESS || raw_descriptor == nullptr) {
        return;
    }

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    RMT_CHECK(::GetSecurityDescriptorControl(raw_descriptor, &control,
                                             &revision) != FALSE);
    RMT_CHECK((control & SE_DACL_PRESENT) != 0);
    RMT_CHECK((control & SE_DACL_PROTECTED) != 0);
    RMT_CHECK(dacl != nullptr);
    if (dacl == nullptr) {
        return;
    }

    std::vector<std::uint8_t> current = current_user_sid();
    std::vector<std::uint8_t> system = well_known_sid(WinLocalSystemSid);
    std::vector<std::uint8_t> everyone = well_known_sid(WinWorldSid);
    std::vector<std::uint8_t> users = well_known_sid(WinBuiltinUsersSid);
    std::vector<std::uint8_t> authenticated =
        well_known_sid(WinAuthenticatedUserSid);
    std::vector<std::uint8_t> guests =
        well_known_sid(WinBuiltinGuestsSid);
    std::vector<std::uint8_t> administrators =
        well_known_sid(WinBuiltinAdministratorsSid);
    if (current.empty() || system.empty() || everyone.empty() || users.empty() ||
        authenticated.empty() || guests.empty() || administrators.empty()) {
        return;
    }

    const AllowAceFacts current_aces =
        allow_ace_facts(dacl, current.data());
    const AllowAceFacts system_aces =
        allow_ace_facts(dacl, system.data());
    RMT_CHECK(current_aces.count >= 1);
    RMT_CHECK(current_aces.all_inheritable);
    RMT_CHECK(grants_read(current_aces.mask));
    RMT_CHECK(grants_write(current_aces.mask));
    RMT_CHECK(system_aces.count >= 1);
    RMT_CHECK(system_aces.all_inheritable);
    RMT_CHECK(grants_read(system_aces.mask));
    RMT_CHECK(grants_write(system_aces.mask));
    check_no_unexpected_allow_principal(dacl, current.data(), system.data());

    const DWORD current_rights = effective_rights(dacl, current.data());
    const DWORD system_rights = effective_rights(dacl, system.data());
    RMT_CHECK(grants_read(current_rights));
    RMT_CHECK(grants_write(current_rights));
    RMT_CHECK(grants_read(system_rights));
    RMT_CHECK(grants_write(system_rights));

    RMT_CHECK(!has_allow_read_ace(dacl, everyone.data()));
    RMT_CHECK(!has_allow_read_ace(dacl, users.data()));
    RMT_CHECK(!has_allow_read_ace(dacl, authenticated.data()));
    RMT_CHECK(!has_allow_read_ace(dacl, guests.data()));
    RMT_CHECK(!has_allow_read_ace(dacl, administrators.data()));
    RMT_CHECK(!grants_read(effective_rights(dacl, everyone.data())));
    RMT_CHECK(!grants_read(effective_rights(dacl, users.data())));
    RMT_CHECK(!grants_read(effective_rights(dacl, authenticated.data())));
    RMT_CHECK(!grants_read(effective_rights(dacl, guests.data())));
    RMT_CHECK(!grants_read(effective_rights(dacl, administrators.data())));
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
    if (directory.get() == INVALID_HANDLE_VALUE) {
        std::error_code ec;
        fs::remove(link, ec);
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
    const std::size_t reparse_data_bytes = total_bytes -
                                           offsetof(MountPointReparseBuffer,
                                                    substitute_name_offset);
    if (total_bytes > MAXIMUM_REPARSE_DATA_BUFFER_SIZE ||
        reparse_data_bytes > std::numeric_limits<USHORT>::max()) {
        std::error_code ec;
        fs::remove(link, ec);
        return false;
    }

    std::vector<std::uint8_t> storage(total_bytes, 0);
    auto* reparse =
        reinterpret_cast<MountPointReparseBuffer*>(storage.data());
    reparse->reparse_tag = IO_REPARSE_TAG_MOUNT_POINT;
    reparse->reparse_data_length =
        static_cast<USHORT>(reparse_data_bytes);
    reparse->substitute_name_offset = 0;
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

    DWORD bytes_returned = 0;
    const BOOL success = ::DeviceIoControl(
        directory.get(), FSCTL_SET_REPARSE_POINT, reparse,
        static_cast<DWORD>(total_bytes), nullptr, 0, &bytes_returned, nullptr);
    if (!success) {
        std::error_code ec;
        fs::remove(link, ec);
    }
    return success != FALSE;
}

bool create_directory_reparse(const fs::path& link,
                              const fs::path& target) {
    return try_create_directory_symlink(link, target) ||
           try_create_directory_junction(link, target);
}

const FrpManifest* parsed_manifest(
    FrpResult<FrpManifest>& manifest_result) {
    manifest_result = parse_frp_manifest(
        kRemoteEManifest, required_binary_set(ProductKind::RemoteE));
    const FrpManifest* manifest = frp_value(manifest_result);
    RMT_CHECK(manifest != nullptr);
    if (manifest == nullptr) {
        const FrpRuntimeError* error = frp_error(manifest_result);
        RMT_CHECK_MSG(false, error == nullptr ? "manifest parse failed"
                                              : error->message);
    }
    return manifest;
}

void check_expected_paths(const RuntimePaths& paths, const fs::path& root,
                          std::string_view product_name) {
    const fs::path expected_product = root / std::string(product_name);
    RMT_CHECK(paths.product_root.is_absolute());
    RMT_CHECK(paths.runtime_root.is_absolute());
    RMT_CHECK(paths.state_root.is_absolute());
    RMT_CHECK(paths.runtime_state_root.is_absolute());
    RMT_CHECK(paths.logs_root.is_absolute());

    RMT_CHECK(same_path(paths.product_root, expected_product));
    RMT_CHECK(same_path(paths.runtime_root, expected_product / "runtime"));
    RMT_CHECK(same_path(paths.state_root, expected_product / "state"));
    RMT_CHECK(same_path(paths.runtime_state_root,
                        expected_product / "runtime-state"));
    RMT_CHECK(same_path(paths.logs_root, expected_product / "logs"));

    RMT_CHECK(contained_by(paths.product_root, root));
    RMT_CHECK(contained_by(paths.runtime_root, paths.product_root));
    RMT_CHECK(contained_by(paths.state_root, paths.product_root));
    RMT_CHECK(contained_by(paths.runtime_state_root, paths.product_root));
    RMT_CHECK(contained_by(paths.logs_root, paths.product_root));
}

void run_override_layout_tests(const ScratchDirectory& scratch,
                               const FrpManifest& manifest) {
    const fs::path override_root = scratch.child("layout-localappdata");
    std::error_code ec;
    fs::create_directories(override_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());

    struct ProductCase {
        ProductKind product;
        const char* name;
    };
    const std::array<ProductCase, 3> products = {{
        {ProductKind::RemoteM, "RemoteM"},
        {ProductKind::RemoteS, "RemoteS"},
        {ProductKind::RemoteE, "RemoteE"},
    }};

    for (const ProductCase& item : products) {
        auto layout_result = RuntimeLayoutProvider::create(
            item.product, std::optional<fs::path>(override_root));
        RuntimeLayoutProvider* layout = frp_value(layout_result);
        RMT_CHECK(layout != nullptr);
        if (layout == nullptr) {
            continue;
        }

        const RuntimePaths& paths = layout->paths();
        check_expected_paths(paths, override_root, item.name);

        const auto version_result = layout->runtime_version_dir(manifest);
        const fs::path* version_dir = frp_value(version_result);
        RMT_CHECK(version_dir != nullptr);
        if (version_dir != nullptr) {
            RMT_CHECK(same_path(
                *version_dir,
                paths.runtime_root / std::string(kVersionDirectory)));
            RMT_CHECK(contained_by(*version_dir, paths.runtime_root));
        }

        // This is only a syntactically valid planned instance identifier. The
        // test does not exercise or claim implementation of Direct routing.
        const auto instance_result = layout->instance_state_dir("direct-frps");
        const fs::path* instance_dir = frp_value(instance_result);
        RMT_CHECK(instance_dir != nullptr);
        if (instance_dir != nullptr) {
            RMT_CHECK(same_path(*instance_dir,
                                paths.runtime_state_root / "direct-frps"));
            RMT_CHECK(contained_by(*instance_dir,
                                   paths.runtime_state_root));
        }

        const std::string maximum_id(128, 'a');
        const auto maximum_result = layout->instance_state_dir(maximum_id);
        RMT_CHECK(frp_value(maximum_result) != nullptr);

        const auto first_ensure = layout->ensure_directories();
        RMT_CHECK(frp_value(first_ensure) != nullptr);
        const auto second_ensure = layout->ensure_directories();
        RMT_CHECK(frp_value(second_ensure) != nullptr);

        RMT_CHECK(fs::is_directory(paths.product_root));
        RMT_CHECK(fs::is_directory(paths.runtime_root));
        RMT_CHECK(fs::is_directory(paths.state_root));
        RMT_CHECK(fs::is_directory(paths.runtime_state_root));
        RMT_CHECK(fs::is_directory(paths.logs_root));

        check_private_directory_acl(paths.state_root);
        check_private_directory_acl(paths.runtime_state_root);
    }
}

void run_invalid_input_tests(const ScratchDirectory& scratch) {
    const fs::path override_root = scratch.child("invalid-localappdata");
    std::error_code ec;
    fs::create_directories(override_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());

    expect_error(RuntimeLayoutProvider::create(
                     ProductKind::RemoteM,
                     std::optional<fs::path>(fs::path("relative-root"))),
                 FrpRuntimeErrorCode::InvalidArgument);
    expect_error(RuntimeLayoutProvider::create(
                     ProductKind::RemoteM,
                     std::optional<fs::path>(fs::path())),
                 FrpRuntimeErrorCode::InvalidArgument);
    expect_error(RuntimeLayoutProvider::create(
                     static_cast<ProductKind>(0),
                     std::optional<fs::path>(override_root)),
                 FrpRuntimeErrorCode::InvalidArgument);

    auto layout_result = RuntimeLayoutProvider::create(
        ProductKind::RemoteM, std::optional<fs::path>(override_root));
    RuntimeLayoutProvider* layout = frp_value(layout_result);
    RMT_CHECK(layout != nullptr);
    if (layout == nullptr) {
        return;
    }

    const std::array<std::string, 11> invalid_ids = {
        "", ".", "..", "/", "\\", ":", "a/b", "a\\b", "a:b",
        "has space", "\xE5\xAE\x9E\xE4\xBE\x8B",
    };
    for (const std::string& invalid : invalid_ids) {
        expect_error(layout->instance_state_dir(invalid),
                     FrpRuntimeErrorCode::InvalidArgument);
    }
    expect_error(layout->instance_state_dir(std::string(129, 'a')),
                 FrpRuntimeErrorCode::InvalidArgument);
}

void run_blocked_path_test(const ScratchDirectory& scratch) {
    const fs::path override_root = scratch.child("blocked-localappdata");
    std::error_code ec;
    fs::create_directories(override_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());

    auto layout_result = RuntimeLayoutProvider::create(
        ProductKind::RemoteM, std::optional<fs::path>(override_root));
    RuntimeLayoutProvider* layout = frp_value(layout_result);
    RMT_CHECK(layout != nullptr);
    if (layout == nullptr) {
        return;
    }

    fs::create_directories(layout->paths().product_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());
    {
        std::ofstream blocker(layout->paths().state_root,
                              std::ios::binary | std::ios::trunc);
        blocker << "not a directory";
        RMT_CHECK(static_cast<bool>(blocker));
    }

    expect_error(layout->ensure_directories(), FrpRuntimeErrorCode::IoError);
}

void expect_reparse_layout_rejected(const fs::path& override_root,
                                    const fs::path& escaped_product,
                                    const fs::path& directory_that_stays_empty) {
    RMT_CHECK(!fs::exists(escaped_product));
    auto layout_result = RuntimeLayoutProvider::create(
        ProductKind::RemoteM, std::optional<fs::path>(override_root));
    RuntimeLayoutProvider* layout = frp_value(layout_result);
    if (layout == nullptr) {
        expect_error(layout_result, FrpRuntimeErrorCode::IoError);
    } else {
        expect_error(layout->ensure_directories(),
                     FrpRuntimeErrorCode::IoError);
    }
    RMT_CHECK(!fs::exists(escaped_product));
    RMT_CHECK(fs::is_empty(directory_that_stays_empty));
}

void run_base_reparse_point_test(const ScratchDirectory& scratch) {
    const fs::path override_link = scratch.child("base-reparse-link");
    const fs::path target = scratch.child("base-reparse-target");
    std::error_code ec;
    fs::create_directories(target, ec);
    RMT_CHECK_MSG(!ec, ec.message());
    const bool linked = create_directory_reparse(override_link, target);
    RMT_CHECK_MSG(linked,
                  "could not create a directory symlink or junction");
    if (!linked) {
        return;
    }

    expect_reparse_layout_rejected(override_link, target / "RemoteM", target);
    fs::remove(override_link, ec);
    RMT_CHECK_MSG(!ec, ec.message());
}

void run_intermediate_reparse_point_test(const ScratchDirectory& scratch) {
    const fs::path ancestor_link = scratch.child("ancestor-reparse-link");
    const fs::path target_ancestor =
        scratch.child("ancestor-reparse-target");
    const fs::path target_override = target_ancestor / "localappdata";
    std::error_code ec;
    fs::create_directories(target_override, ec);
    RMT_CHECK_MSG(!ec, ec.message());
    const bool linked = create_directory_reparse(ancestor_link,
                                                 target_ancestor);
    RMT_CHECK_MSG(linked,
                  "could not create a directory symlink or junction");
    if (!linked) {
        return;
    }

    // The final override component is an ordinary directory. Only one of its
    // ancestors is a reparse point, exercising the complete component walk.
    expect_reparse_layout_rejected(
        ancestor_link / "localappdata", target_override / "RemoteM",
        target_override);
    fs::remove(ancestor_link, ec);
    RMT_CHECK_MSG(!ec, ec.message());
}

void run_reparse_swap_after_create_test(const ScratchDirectory& scratch) {
    const fs::path override_root = scratch.child("reparse-localappdata");
    const fs::path outside_target = scratch.child("reparse-target");
    std::error_code ec;
    fs::create_directories(override_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());
    fs::create_directories(outside_target, ec);
    RMT_CHECK_MSG(!ec, ec.message());

    auto layout_result = RuntimeLayoutProvider::create(
        ProductKind::RemoteM, std::optional<fs::path>(override_root));
    RuntimeLayoutProvider* layout = frp_value(layout_result);
    RMT_CHECK(layout != nullptr);
    if (layout == nullptr) {
        return;
    }

    // Replace the validated, still-empty override root after provider creation
    // so ensure_directories() itself must perform the ancestor reparse check.
    fs::remove(override_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());
    const bool linked = create_directory_reparse(override_root,
                                                 outside_target);
    RMT_CHECK_MSG(linked,
                  "could not create a directory symlink or junction");
    if (!linked) {
        return;
    }

    const fs::path escaped_product = outside_target / "RemoteM";
    RMT_CHECK(!fs::exists(escaped_product));
    expect_error(layout->ensure_directories(), FrpRuntimeErrorCode::IoError);
    RMT_CHECK(!fs::exists(escaped_product));
    RMT_CHECK(fs::is_empty(outside_target));

    fs::remove(override_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());
}

void run_production_known_folder_test() {
    const auto known_result = rmt::platform::local_app_data_directory();
    const fs::path* known_root = frp_value(known_result);
    RMT_CHECK(known_root != nullptr);
    if (known_root == nullptr) {
        return;
    }

    const fs::path expected_product_root = *known_root / "RemoteM";
    std::error_code ec;
    const bool existed_before = fs::exists(expected_product_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());

    auto layout_result = RuntimeLayoutProvider::create(ProductKind::RemoteM);
    RuntimeLayoutProvider* layout = frp_value(layout_result);
    RMT_CHECK(layout != nullptr);
    if (layout == nullptr) {
        return;
    }

    const RuntimePaths& paths = layout->paths();
    RMT_CHECK(same_path(paths.product_root, expected_product_root));
    RMT_CHECK(!same_path(paths.product_root.parent_path(), fs::current_path()));
    RMT_CHECK(!same_path(paths.product_root.parent_path(),
                         executable_directory()));
    RMT_CHECK(!same_path(paths.product_root.parent_path(),
                         fs::temp_directory_path()));

    const bool exists_after = fs::exists(expected_product_root, ec);
    RMT_CHECK_MSG(!ec, ec.message());
    RMT_CHECK(existed_before == exists_after);
}

}  // namespace

int main() {
    ScratchDirectory scratch;

    FrpResult<FrpManifest> manifest_result = FrpRuntimeError{};
    const FrpManifest* manifest = parsed_manifest(manifest_result);
    if (manifest != nullptr) {
        RMT_CHECK(manifest->runtime_directory_name() ==
                  std::string("0.69.1_") + std::string(kBundleHash));
        run_override_layout_tests(scratch, *manifest);
    }
    run_invalid_input_tests(scratch);
    run_blocked_path_test(scratch);
    run_base_reparse_point_test(scratch);
    run_intermediate_reparse_point_test(scratch);
    run_reparse_swap_after_create_test(scratch);
    run_production_known_folder_test();

    auto& context = rmt::test::ctx();
    std::printf("runtime_layout_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
