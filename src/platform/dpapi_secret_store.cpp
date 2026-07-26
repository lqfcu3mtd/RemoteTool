#ifdef _WIN32
#include "rmt/platform/dpapi_secret_store.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace rmt::platform {
namespace {

// Additional entropy (optional). Empty = no extra entropy.
// If we add entropy later it must be stored alongside the blob.
DATA_BLOB kEntropy = {0, nullptr};

class LocalBlob {
public:
    explicit LocalBlob(bool erase_before_free) noexcept
        : erase_before_free_(erase_before_free) {}
    LocalBlob(const LocalBlob&) = delete;
    LocalBlob& operator=(const LocalBlob&) = delete;
    ~LocalBlob() noexcept {
        if (blob_.pbData != nullptr) {
            if (erase_before_free_ && blob_.cbData != 0) {
                ::SecureZeroMemory(blob_.pbData, blob_.cbData);
            }
            ::LocalFree(blob_.pbData);
        }
    }

    [[nodiscard]] DATA_BLOB* out() noexcept { return &blob_; }
    [[nodiscard]] const DATA_BLOB& get() const noexcept { return blob_; }

private:
    DATA_BLOB blob_{0, nullptr};
    bool erase_before_free_ = false;
};

class LocalDescription {
public:
    LocalDescription() = default;
    LocalDescription(const LocalDescription&) = delete;
    LocalDescription& operator=(const LocalDescription&) = delete;
    ~LocalDescription() noexcept {
        if (value_ != nullptr) {
            ::LocalFree(value_);
        }
    }

    [[nodiscard]] LPWSTR* out() noexcept { return &value_; }

private:
    LPWSTR value_ = nullptr;
};

rmt::security::SecretError dpapi_failure(const char* operation,
                                         DWORD error) {
    return rmt::security::SecretError{
        std::string("DPAPI ") + operation + " failed: " +
        std::to_string(error)};
}

}  // namespace

rmt::security::ProtectResult DpapiSecretStore::protect(
    const std::uint8_t* data, std::size_t len) {
    try {
        if (data == nullptr && len != 0) {
            return rmt::security::SecretError{
                "DPAPI protect: null input with non-zero length"};
        }
        if (len == 0) {
            return rmt::security::SecretError{"DPAPI protect: empty input"};
        }
        if (len > static_cast<std::size_t>(
                      std::numeric_limits<DWORD>::max())) {
            return rmt::security::SecretError{
                "DPAPI protect: input is too large"};
        }

        DATA_BLOB in_blob;
        in_blob.pbData =
            const_cast<BYTE*>(reinterpret_cast<const BYTE*>(data));
        in_blob.cbData = static_cast<DWORD>(len);

        LocalBlob protected_blob(false);
        if (!::CryptProtectData(&in_blob, nullptr, &kEntropy, nullptr, nullptr,
                                CRYPTPROTECT_UI_FORBIDDEN,
                                protected_blob.out())) {
            const DWORD error = ::GetLastError();
            return dpapi_failure("CryptProtectData", error);
        }
        if (protected_blob.get().pbData == nullptr ||
            protected_blob.get().cbData == 0) {
            return rmt::security::SecretError{
                "DPAPI protect: invalid protected output"};
        }

        rmt::security::ProtectedSecret secret;
        secret.store_kind = "dpapi";
        secret.blob.assign(
            protected_blob.get().pbData,
            protected_blob.get().pbData + protected_blob.get().cbData);
        return secret;
    } catch (const std::bad_alloc&) {
        return rmt::security::SecretError{
            "DPAPI protect: memory allocation failed"};
    } catch (...) {
        return rmt::security::SecretError{
            "DPAPI protect: unexpected internal failure"};
    }
}

rmt::security::UnprotectResult DpapiSecretStore::unprotect(
    const rmt::security::ProtectedSecret& stored) {
    try {
        if (stored.store_kind != "dpapi") {
            return rmt::security::SecretError{
                "store_kind mismatch: expected 'dpapi', got '" +
                stored.store_kind + "'"};
        }
        if (stored.blob.empty()) {
            return rmt::security::SecretError{
                "DPAPI unprotect: protected blob is empty"};
        }
        if (stored.blob.size() > static_cast<std::size_t>(
                                     std::numeric_limits<DWORD>::max())) {
            return rmt::security::SecretError{
                "DPAPI unprotect: protected blob is too large"};
        }

        DATA_BLOB in_blob;
        in_blob.pbData = const_cast<BYTE*>(
            reinterpret_cast<const BYTE*>(stored.blob.data()));
        in_blob.cbData = static_cast<DWORD>(stored.blob.size());

        LocalBlob plaintext_blob(true);
        LocalDescription description;
        if (!::CryptUnprotectData(
                &in_blob, description.out(), &kEntropy, nullptr, nullptr,
                CRYPTPROTECT_UI_FORBIDDEN, plaintext_blob.out())) {
            const DWORD error = ::GetLastError();
            return dpapi_failure("CryptUnprotectData", error);
        }
        if (plaintext_blob.get().cbData != 0 &&
            plaintext_blob.get().pbData == nullptr) {
            return rmt::security::SecretError{
                "DPAPI unprotect: invalid plaintext output"};
        }

        std::vector<std::uint8_t> plaintext;
        if (plaintext_blob.get().cbData != 0) {
            plaintext.assign(
                plaintext_blob.get().pbData,
                plaintext_blob.get().pbData + plaintext_blob.get().cbData);
        }
        return plaintext;
    } catch (const std::bad_alloc&) {
        return rmt::security::SecretError{
            "DPAPI unprotect: memory allocation failed"};
    } catch (...) {
        return rmt::security::SecretError{
            "DPAPI unprotect: unexpected internal failure"};
    }
}

}  // namespace rmt::platform
#endif  // _WIN32
