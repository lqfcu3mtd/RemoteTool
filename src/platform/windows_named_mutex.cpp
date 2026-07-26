#include "rmt/platform/named_mutex.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/platform/sha256.h"

namespace rmt::platform {
namespace {

using rmt::frp::FrpResult;
using rmt::frp::FrpRuntimeError;
using rmt::frp::FrpRuntimeErrorCode;
using rmt::frp::FrpSuccess;

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept : handle_(handle) {}
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    ~UniqueHandle() noexcept {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] HANDLE release() noexcept {
        return std::exchange(handle_, nullptr);
    }

private:
    HANDLE handle_ = nullptr;
};

class LocalAllocation {
public:
    explicit LocalAllocation(void* value = nullptr) noexcept : value_(value) {}
    LocalAllocation(const LocalAllocation&) = delete;
    LocalAllocation& operator=(const LocalAllocation&) = delete;
    ~LocalAllocation() noexcept {
        if (value_ != nullptr) {
            ::LocalFree(value_);
        }
    }

private:
    void* value_ = nullptr;
};

FrpRuntimeError invalid_argument(std::string message) {
    return {FrpRuntimeErrorCode::InvalidArgument, std::move(message),
            ERROR_INVALID_PARAMETER, 0};
}

FrpRuntimeError io_error(std::string operation, DWORD error) {
    return {FrpRuntimeErrorCode::IoError,
            std::move(operation) + " failed with Win32 error " +
                std::to_string(error),
            static_cast<int>(error), 0};
}

FrpRuntimeError internal_error(const char* operation) {
    return {FrpRuntimeErrorCode::InternalError,
            std::string(operation) + " raised an unexpected exception", 0, 0};
}

std::size_t allowed_ace_size(PSID sid) noexcept {
    return offsetof(ACCESS_ALLOWED_ACE, SidStart) + ::GetLengthSid(sid);
}

FrpResult<FrpSuccess> validate_mutex_dacl(HANDLE mutex, PSID user_sid,
                                          PSID system_sid) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
    const DWORD status = ::GetSecurityInfo(
        mutex, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
        &dacl, nullptr, &raw_descriptor);
    if (status != ERROR_SUCCESS) {
        return io_error("GetSecurityInfo(named mutex)", status);
    }
    LocalAllocation descriptor(raw_descriptor);

    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = FALSE;
    PACL descriptor_dacl = nullptr;
    if (!::GetSecurityDescriptorDacl(raw_descriptor, &dacl_present,
                                     &descriptor_dacl, &dacl_defaulted)) {
        return io_error("GetSecurityDescriptorDacl(named mutex)",
                        ::GetLastError());
    }
    if (!dacl_present || descriptor_dacl == nullptr || dacl == nullptr) {
        return io_error("named mutex DACL validation", ERROR_INVALID_ACL);
    }

    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!::GetSecurityDescriptorControl(raw_descriptor, &control, &revision)) {
        return io_error("GetSecurityDescriptorControl(named mutex)",
                        ::GetLastError());
    }
    if ((control & SE_DACL_PROTECTED) == 0) {
        return io_error("named mutex protected DACL validation",
                        ERROR_INVALID_ACL);
    }

    ACL_SIZE_INFORMATION information{};
    if (!::GetAclInformation(dacl, &information, sizeof(information),
                             AclSizeInformation)) {
        return io_error("GetAclInformation(named mutex)", ::GetLastError());
    }

    const bool same_sid = ::EqualSid(user_sid, system_sid) != FALSE;
    const DWORD expected_count = same_sid ? 1U : 2U;
    if (information.AceCount != expected_count) {
        return io_error("named mutex DACL ACE-count validation",
                        ERROR_INVALID_ACL);
    }

    bool saw_user = false;
    bool saw_system = false;
    for (DWORD index = 0; index < information.AceCount; ++index) {
        void* raw_ace = nullptr;
        if (!::GetAce(dacl, index, &raw_ace)) {
            return io_error("GetAce(named mutex)", ::GetLastError());
        }
        const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
            header->AceFlags != 0) {
            return io_error("named mutex DACL ACE validation",
                            ERROR_INVALID_ACL);
        }
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
        if ((ace->Mask & MUTEX_ALL_ACCESS) != MUTEX_ALL_ACCESS) {
            return io_error("named mutex DACL access-mask validation",
                            ERROR_ACCESS_DENIED);
        }
        PSID ace_sid = const_cast<DWORD*>(&ace->SidStart);
        if (!::IsValidSid(ace_sid)) {
            return io_error("named mutex DACL SID validation",
                            ERROR_INVALID_SID);
        }
        if (::EqualSid(ace_sid, user_sid)) {
            if (saw_user) {
                return io_error("named mutex duplicate user ACE validation",
                                ERROR_INVALID_ACL);
            }
            saw_user = true;
            if (same_sid) {
                saw_system = true;
            }
        } else if (::EqualSid(ace_sid, system_sid)) {
            if (saw_system) {
                return io_error("named mutex duplicate SYSTEM ACE validation",
                                ERROR_INVALID_ACL);
            }
            saw_system = true;
        } else {
            return io_error("named mutex unexpected DACL principal",
                            ERROR_ACCESS_DENIED);
        }
    }
    if (!saw_user || !saw_system) {
        return io_error("named mutex required DACL principal validation",
                        ERROR_ACCESS_DENIED);
    }
    return FrpSuccess{};
}

void release_mutex_lease(void* state) noexcept {
    HANDLE mutex = static_cast<HANDLE>(state);
    if (mutex != nullptr && mutex != INVALID_HANDLE_VALUE) {
        (void)::ReleaseMutex(mutex);
        (void)::CloseHandle(mutex);
    }
}

}  // namespace

FrpResult<NamedMutexLease> WindowsNamedMutex::acquire(
    rmt::frp::ProductKind product, std::chrono::milliseconds timeout) {
    try {
        const std::string_view product_text = rmt::frp::product_name(product);
        if (product_text.empty()) {
            return invalid_argument("named mutex received an unknown product");
        }
        if (timeout.count() < 0 ||
            static_cast<unsigned long long>(timeout.count()) >=
                static_cast<unsigned long long>(INFINITE)) {
            return invalid_argument("named mutex timeout is out of range");
        }

        HANDLE raw_token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY,
                                &raw_token)) {
            return io_error("OpenProcessToken(named mutex)", ::GetLastError());
        }
        UniqueHandle token(raw_token);

        DWORD token_bytes = 0;
        if (::GetTokenInformation(token.get(), TokenUser, nullptr, 0,
                                  &token_bytes)) {
            return io_error("GetTokenInformation(TokenUser) size",
                            ERROR_INVALID_DATA);
        }
        DWORD error = ::GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER || token_bytes == 0) {
            return io_error("GetTokenInformation(TokenUser) size", error);
        }
        std::vector<std::uint8_t> token_storage(token_bytes);
        if (!::GetTokenInformation(token.get(), TokenUser,
                                   token_storage.data(), token_bytes,
                                   &token_bytes)) {
            return io_error("GetTokenInformation(TokenUser)",
                            ::GetLastError());
        }
        const auto* token_user =
            reinterpret_cast<const TOKEN_USER*>(token_storage.data());
        PSID user_sid = token_user->User.Sid;
        if (!::IsValidSid(user_sid)) {
            return io_error("current user SID validation", ERROR_INVALID_SID);
        }

        std::array<std::uint8_t, SECURITY_MAX_SID_SIZE> system_storage{};
        DWORD system_bytes = static_cast<DWORD>(system_storage.size());
        PSID system_sid = system_storage.data();
        if (!::CreateWellKnownSid(WinLocalSystemSid, nullptr, system_sid,
                                  &system_bytes)) {
            return io_error("CreateWellKnownSid(WinLocalSystemSid)",
                            ::GetLastError());
        }

        const DWORD user_sid_bytes = ::GetLengthSid(user_sid);
        auto digest_result = sha256_bytes(
            static_cast<const std::uint8_t*>(user_sid), user_sid_bytes);
        const auto* digest = rmt::frp::frp_value(digest_result);
        if (digest == nullptr) {
            return *rmt::frp::frp_error(digest_result);
        }
        const std::string sid_hash = sha256_hex(*digest);
        const std::wstring product_wide(product_text.begin(),
                                        product_text.end());
        const std::wstring hash_wide(sid_hash.begin(), sid_hash.end());
        const std::wstring mutex_name = L"Global\\" + product_wide +
                                        L".FRP.Runtime." + hash_wide;

        const bool same_sid = ::EqualSid(user_sid, system_sid) != FALSE;
        std::size_t acl_bytes = sizeof(ACL) + allowed_ace_size(user_sid);
        if (!same_sid) {
            acl_bytes += allowed_ace_size(system_sid);
        }
        if (acl_bytes > std::numeric_limits<DWORD>::max()) {
            return io_error("named mutex ACL size validation",
                            ERROR_ARITHMETIC_OVERFLOW);
        }
        std::vector<std::uint8_t> acl_storage(acl_bytes);
        auto* acl = reinterpret_cast<ACL*>(acl_storage.data());
        if (!::InitializeAcl(acl, static_cast<DWORD>(acl_bytes),
                             ACL_REVISION)) {
            return io_error("InitializeAcl(named mutex)", ::GetLastError());
        }
        if (!::AddAccessAllowedAceEx(acl, ACL_REVISION, 0, MUTEX_ALL_ACCESS,
                                     user_sid)) {
            return io_error("AddAccessAllowedAceEx(current user mutex)",
                            ::GetLastError());
        }
        if (!same_sid &&
            !::AddAccessAllowedAceEx(acl, ACL_REVISION, 0, MUTEX_ALL_ACCESS,
                                     system_sid)) {
            return io_error("AddAccessAllowedAceEx(SYSTEM mutex)",
                            ::GetLastError());
        }

        SECURITY_DESCRIPTOR descriptor{};
        if (!::InitializeSecurityDescriptor(&descriptor,
                                            SECURITY_DESCRIPTOR_REVISION) ||
            !::SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
            !::SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED,
                                            SE_DACL_PROTECTED)) {
            return io_error("named mutex security descriptor construction",
                            ::GetLastError());
        }
        SECURITY_ATTRIBUTES attributes{};
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = &descriptor;
        attributes.bInheritHandle = FALSE;

        HANDLE raw_mutex =
            ::CreateMutexW(&attributes, FALSE, mutex_name.c_str());
        if (raw_mutex == nullptr) {
            return io_error("CreateMutexW", ::GetLastError());
        }
        UniqueHandle mutex(raw_mutex);

        auto dacl_result = validate_mutex_dacl(mutex.get(), user_sid,
                                               system_sid);
        if (const auto* dacl_error = rmt::frp::frp_error(dacl_result)) {
            return *dacl_error;
        }

        const DWORD wait_result = ::WaitForSingleObject(
            mutex.get(), static_cast<DWORD>(timeout.count()));
        if (wait_result == WAIT_TIMEOUT) {
            return io_error("WaitForSingleObject(named mutex)", ERROR_TIMEOUT);
        }
        if (wait_result == WAIT_FAILED) {
            return io_error("WaitForSingleObject(named mutex)",
                            ::GetLastError());
        }
        if (wait_result != WAIT_OBJECT_0 && wait_result != WAIT_ABANDONED) {
            return io_error("WaitForSingleObject(named mutex)",
                            ERROR_INVALID_FUNCTION);
        }

        return NamedMutexLease(mutex.release(), release_mutex_lease,
                               wait_result == WAIT_ABANDONED);
    } catch (...) {
        return internal_error("WindowsNamedMutex::acquire");
    }
}

}  // namespace rmt::platform
