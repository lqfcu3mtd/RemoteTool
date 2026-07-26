#include "rmt/frp/runtime_layout.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "rmt/platform/local_app_data.h"

#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif

namespace rmt::frp {
namespace {

namespace fs = std::filesystem;

constexpr DWORD kDirectoryInheritance =
    CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;

FrpRuntimeError invalid_argument(std::string message) {
    return {FrpRuntimeErrorCode::InvalidArgument, std::move(message), 0, 0};
}

FrpRuntimeError io_error(std::string operation, DWORD native_code) {
    return {
        FrpRuntimeErrorCode::IoError,
        std::move(operation) + " failed with Win32 error " +
            std::to_string(native_code),
        static_cast<int>(native_code),
        0,
    };
}

FrpRuntimeError filesystem_error(std::string operation,
                                 const std::error_code& error) {
    return {
        FrpRuntimeErrorCode::IoError,
        std::move(operation) + " failed: " + error.message(),
        error.value(),
        0,
    };
}

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept : handle_(handle) {}

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}
    UniqueHandle& operator=(UniqueHandle&&) = delete;

    ~UniqueHandle() noexcept {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE handle_ = nullptr;
};

bool equal_path_component(const fs::path& left,
                          const fs::path& right) noexcept {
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
        const DWORD error = ::GetLastError();
        return io_error("GetFileAttributesW", error);
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return io_error("directory validation", ERROR_DIRECTORY);
    }
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return io_error("reparse point rejection", ERROR_ACCESS_DENIED);
    }
    return FrpSuccess{};
}

FrpResult<FrpSuccess> validate_base_directory_exists(const fs::path& path) {
    const DWORD attributes = ::GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = ::GetLastError();
        return io_error("GetFileAttributesW(Local AppData root)", error);
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return io_error("Local AppData root validation", ERROR_DIRECTORY);
    }
    return FrpSuccess{};
}

FrpResult<FrpSuccess> validate_existing_base_path(const fs::path& base_root) {
    // GetVolumePathNameW gives us the real filesystem boundary for both drive
    // paths and UNC shares. Walking back to that boundary lets us inspect every
    // component without treating an intermediate junction as trustworthy.
    std::vector<wchar_t> volume_buffer(32768, L'\0');
    if (!::GetVolumePathNameW(base_root.c_str(), volume_buffer.data(),
                              static_cast<DWORD>(volume_buffer.size()))) {
        const DWORD error = ::GetLastError();
        return io_error("GetVolumePathNameW(Local AppData root)", error);
    }

    const fs::path volume_root =
        normalize_path(fs::path(volume_buffer.data()));
    if (volume_root.empty() || !volume_root.is_absolute()) {
        return io_error("Local AppData volume root validation",
                        ERROR_INVALID_NAME);
    }

    std::vector<fs::path> components;
    fs::path current = base_root;
    while (true) {
        components.push_back(current);
        if (equal_path_text(current, volume_root)) {
            break;
        }
        const fs::path parent = normalize_path(current.parent_path());
        if (parent.empty() || equal_path_text(parent, current)) {
            return io_error("Local AppData ancestor validation",
                            ERROR_INVALID_NAME);
        }
        current = parent;
    }

    for (auto component = components.rbegin(); component != components.rend();
         ++component) {
        const auto entry_result = validate_directory_entry(*component);
        if (const FrpRuntimeError* error = frp_error(entry_result)) {
            return *error;
        }
    }
    return FrpSuccess{};
}

FrpResult<FrpSuccess> create_single_directory(const fs::path& path) {
    if (!::CreateDirectoryW(path.c_str(), nullptr)) {
        const DWORD error = ::GetLastError();
        if (error != ERROR_ALREADY_EXISTS) {
            return io_error("CreateDirectoryW", error);
        }
    }
    return validate_directory_entry(path);
}

FrpResult<fs::path> canonical_directory(const fs::path& path) {
    const auto entry_result = validate_directory_entry(path);
    if (const FrpRuntimeError* error = frp_error(entry_result)) {
        return *error;
    }

    std::error_code error;
    fs::path canonical = fs::canonical(path, error);
    if (error) {
        return filesystem_error("canonical", error);
    }
    canonical = normalize_path(std::move(canonical));
    if (!canonical.is_absolute()) {
        return io_error("canonical path validation", ERROR_INVALID_NAME);
    }
    return canonical;
}

std::size_t access_allowed_ace_size(PSID sid) noexcept {
    return offsetof(ACCESS_ALLOWED_ACE, SidStart) + ::GetLengthSid(sid);
}

FrpResult<FrpSuccess> create_or_protect_private_directory(
    const fs::path& path) {
    HANDLE raw_token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
        const DWORD error = ::GetLastError();
        return io_error("OpenProcessToken", error);
    }
    UniqueHandle token(raw_token);

    DWORD token_user_bytes = 0;
    if (::GetTokenInformation(token.get(), TokenUser, nullptr, 0,
                              &token_user_bytes)) {
        return io_error("GetTokenInformation(TokenUser) size",
                        ERROR_INVALID_DATA);
    }
    DWORD error = ::GetLastError();
    if (error != ERROR_INSUFFICIENT_BUFFER || token_user_bytes == 0) {
        return io_error("GetTokenInformation(TokenUser) size", error);
    }

    std::vector<std::uint8_t> token_user_storage(token_user_bytes);
    if (!::GetTokenInformation(token.get(), TokenUser,
                               token_user_storage.data(), token_user_bytes,
                               &token_user_bytes)) {
        error = ::GetLastError();
        return io_error("GetTokenInformation(TokenUser)", error);
    }
    const auto* token_user =
        reinterpret_cast<const TOKEN_USER*>(token_user_storage.data());
    PSID user_sid = token_user->User.Sid;
    if (!::IsValidSid(user_sid)) {
        return io_error("current user SID validation", ERROR_INVALID_SID);
    }

    DWORD system_sid_bytes = SECURITY_MAX_SID_SIZE;
    std::vector<std::uint8_t> system_sid_storage(system_sid_bytes);
    PSID system_sid = system_sid_storage.data();
    if (!::CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid,
                              &system_sid_bytes)) {
        error = ::GetLastError();
        return io_error("CreateWellKnownSid(WinLocalSystemSid)", error);
    }

    const bool user_is_system = ::EqualSid(user_sid, system_sid) != FALSE;
    std::size_t acl_bytes = sizeof(ACL) + access_allowed_ace_size(user_sid);
    if (!user_is_system) {
        acl_bytes += access_allowed_ace_size(system_sid);
    }
    if (acl_bytes > std::numeric_limits<DWORD>::max()) {
        return io_error("ACL size validation", ERROR_ARITHMETIC_OVERFLOW);
    }

    std::vector<std::uint8_t> acl_storage(acl_bytes);
    auto* acl = reinterpret_cast<ACL*>(acl_storage.data());
    if (!::InitializeAcl(acl, static_cast<DWORD>(acl_bytes), ACL_REVISION)) {
        error = ::GetLastError();
        return io_error("InitializeAcl", error);
    }
    if (!::AddAccessAllowedAceEx(acl, ACL_REVISION, kDirectoryInheritance,
                                 FILE_ALL_ACCESS, user_sid)) {
        error = ::GetLastError();
        return io_error("AddAccessAllowedAceEx(current user)", error);
    }
    if (!user_is_system &&
        !::AddAccessAllowedAceEx(acl, ACL_REVISION, kDirectoryInheritance,
                                 FILE_ALL_ACCESS, system_sid)) {
        error = ::GetLastError();
        return io_error("AddAccessAllowedAceEx(SYSTEM)", error);
    }

    SECURITY_DESCRIPTOR descriptor{};
    if (!::InitializeSecurityDescriptor(&descriptor,
                                        SECURITY_DESCRIPTOR_REVISION)) {
        error = ::GetLastError();
        return io_error("InitializeSecurityDescriptor", error);
    }
    if (!::SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE)) {
        error = ::GetLastError();
        return io_error("SetSecurityDescriptorDacl", error);
    }
    if (!::SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED,
                                        SE_DACL_PROTECTED)) {
        error = ::GetLastError();
        return io_error("SetSecurityDescriptorControl", error);
    }

    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    attributes.bInheritHandle = FALSE;

    if (!::CreateDirectoryW(path.c_str(), &attributes)) {
        error = ::GetLastError();
        if (error != ERROR_ALREADY_EXISTS) {
            return io_error("CreateDirectoryW(private directory)", error);
        }
    }

    const auto entry_result = validate_directory_entry(path);
    if (const FrpRuntimeError* entry_error = frp_error(entry_result)) {
        return *entry_error;
    }

    std::wstring mutable_path = path.native();
    const DWORD security_error = ::SetNamedSecurityInfoW(
        mutable_path.data(), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
    if (security_error != ERROR_SUCCESS) {
        return io_error("SetNamedSecurityInfoW(private directory)",
                        security_error);
    }

    return FrpSuccess{};
}

FrpResult<FrpSuccess> validate_contained_directory(
    const fs::path& path, const fs::path& canonical_parent,
    fs::path& canonical_output) {
    auto canonical_result = canonical_directory(path);
    fs::path* canonical = frp_value(canonical_result);
    if (canonical == nullptr) {
        return *frp_error(canonical_result);
    }
    if (!is_strictly_within(*canonical, canonical_parent)) {
        return io_error("canonical containment validation",
                        ERROR_ACCESS_DENIED);
    }
    canonical_output = std::move(*canonical);
    return FrpSuccess{};
}

}  // namespace

FrpResult<RuntimeLayoutProvider> RuntimeLayoutProvider::create(
    ProductKind product, std::optional<fs::path> root_override) {
    const std::string_view product_component = product_name(product);
    if (product_component.empty()) {
        return invalid_argument("unknown product kind");
    }

    fs::path base_root;
    if (root_override.has_value()) {
        base_root = std::move(*root_override);
    } else {
        auto root_result = platform::local_app_data_directory();
        const fs::path* root = frp_value(root_result);
        if (root == nullptr) {
            return *frp_error(root_result);
        }
        base_root = *root;
    }

    if (base_root.empty() || !base_root.is_absolute()) {
        return invalid_argument("Local AppData root must be an absolute path");
    }
    base_root = normalize_path(std::move(base_root));

    // Provider construction is read-only. Reparse points are rejected by the
    // complete ancestor walk at the start of ensure_directories(), before its
    // first filesystem mutation.
    const auto base_validation = validate_base_directory_exists(base_root);
    if (const FrpRuntimeError* error = frp_error(base_validation)) {
        return *error;
    }

    RuntimePaths paths;
    paths.product_root =
        (base_root / std::string(product_component)).lexically_normal();
    paths.runtime_root = (paths.product_root / "runtime").lexically_normal();
    paths.state_root = (paths.product_root / "state").lexically_normal();
    paths.runtime_state_root =
        (paths.product_root / "runtime-state").lexically_normal();
    paths.logs_root = (paths.product_root / "logs").lexically_normal();

    if (!paths.product_root.is_absolute() ||
        !is_strictly_within(paths.product_root, base_root) ||
        !is_strictly_within(paths.runtime_root, paths.product_root) ||
        !is_strictly_within(paths.state_root, paths.product_root) ||
        !is_strictly_within(paths.runtime_state_root, paths.product_root) ||
        !is_strictly_within(paths.logs_root, paths.product_root)) {
        return invalid_argument("runtime layout escapes Local AppData root");
    }

    return RuntimeLayoutProvider(std::move(base_root), std::move(paths));
}

FrpResult<fs::path> RuntimeLayoutProvider::runtime_version_dir(
    const FrpManifest& manifest) const {
    const std::string directory_name = manifest.runtime_directory_name();
    if (!is_safe_component(directory_name, 255)) {
        return invalid_argument(
            "runtime directory name must be a safe path component");
    }

    fs::path result = (paths_.runtime_root / directory_name).lexically_normal();
    if (!result.is_absolute() ||
        !is_strictly_within(result, paths_.runtime_root)) {
        return invalid_argument("runtime version directory escapes runtime root");
    }
    return result;
}

FrpResult<fs::path> RuntimeLayoutProvider::instance_state_dir(
    std::string_view instance_id) const {
    if (!is_safe_component(instance_id, 128)) {
        return invalid_argument(
            "instance_id must match [A-Za-z0-9._-]{1,128} and not be . or ..");
    }

    fs::path result =
        (paths_.runtime_state_root / std::string(instance_id)).lexically_normal();
    if (!result.is_absolute() ||
        !is_strictly_within(result, paths_.runtime_state_root)) {
        return invalid_argument("instance state directory escapes runtime-state root");
    }
    return result;
}

FrpResult<FrpSuccess> RuntimeLayoutProvider::ensure_directories() {
    // This complete, read-only ancestor walk is deliberately the first
    // operation. No target-side directory can be created through an unchecked
    // override, symlink, junction, or mounted-folder reparse point.
    auto base_result = validate_existing_base_path(base_root_);
    if (const FrpRuntimeError* error = frp_error(base_result)) {
        return *error;
    }
    auto product_result = create_single_directory(paths_.product_root);
    if (const FrpRuntimeError* error = frp_error(product_result)) {
        return *error;
    }

    auto canonical_base_result = canonical_directory(base_root_);
    fs::path* canonical_base = frp_value(canonical_base_result);
    if (canonical_base == nullptr) {
        return *frp_error(canonical_base_result);
    }

    auto canonical_product_result = canonical_directory(paths_.product_root);
    fs::path* canonical_product = frp_value(canonical_product_result);
    if (canonical_product == nullptr) {
        return *frp_error(canonical_product_result);
    }
    if (!is_strictly_within(*canonical_product, *canonical_base)) {
        return io_error("product root canonical containment validation",
                        ERROR_ACCESS_DENIED);
    }

    RuntimePaths canonical_paths;
    canonical_paths.product_root = *canonical_product;

    auto runtime_result = create_single_directory(paths_.runtime_root);
    if (const FrpRuntimeError* error = frp_error(runtime_result)) {
        return *error;
    }
    auto validation_result = validate_contained_directory(
        paths_.runtime_root, *canonical_product, canonical_paths.runtime_root);
    if (const FrpRuntimeError* error = frp_error(validation_result)) {
        return *error;
    }

    auto state_result = create_or_protect_private_directory(paths_.state_root);
    if (const FrpRuntimeError* error = frp_error(state_result)) {
        return *error;
    }
    validation_result = validate_contained_directory(
        paths_.state_root, *canonical_product, canonical_paths.state_root);
    if (const FrpRuntimeError* error = frp_error(validation_result)) {
        return *error;
    }

    auto runtime_state_result =
        create_or_protect_private_directory(paths_.runtime_state_root);
    if (const FrpRuntimeError* error = frp_error(runtime_state_result)) {
        return *error;
    }
    validation_result = validate_contained_directory(
        paths_.runtime_state_root, *canonical_product,
        canonical_paths.runtime_state_root);
    if (const FrpRuntimeError* error = frp_error(validation_result)) {
        return *error;
    }

    auto logs_result = create_single_directory(paths_.logs_root);
    if (const FrpRuntimeError* error = frp_error(logs_result)) {
        return *error;
    }
    validation_result = validate_contained_directory(
        paths_.logs_root, *canonical_product, canonical_paths.logs_root);
    if (const FrpRuntimeError* error = frp_error(validation_result)) {
        return *error;
    }

    base_root_ = std::move(*canonical_base);
    paths_ = std::move(canonical_paths);
    return FrpSuccess{};
}

}  // namespace rmt::frp
