#include "rmt/security/windows_tls_identity.h"

#include <array>
#include <cwchar>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <bcrypt.h>
#include <ncrypt.h>

namespace rmt::security {
namespace {

constexpr std::size_t kKeyNameRandomSize = 16;
constexpr std::uint64_t kFileTimeTicksPerSecond = 10000000ULL;
constexpr std::uint64_t kClockSkewSeconds = 5ULL * 60ULL;
constexpr std::uint64_t kCertificateLifetimeSeconds = 24ULL * 60ULL * 60ULL;

WindowsTlsIdentityError make_error(WindowsTlsIdentityErrorCode code,
                                   std::string_view message,
                                   std::uint32_t native_code = 0) noexcept {
    return {code, message, native_code};
}

std::uint32_t native_status(SECURITY_STATUS status) noexcept {
    return static_cast<std::uint32_t>(status);
}

class ProviderHandle {
public:
    ProviderHandle() = default;
    ProviderHandle(const ProviderHandle&) = delete;
    ProviderHandle& operator=(const ProviderHandle&) = delete;
    ~ProviderHandle() {
        if (value != 0) {
            NCryptFreeObject(value);
        }
    }

    NCRYPT_PROV_HANDLE value = 0;
};

class KeyHandle {
public:
    KeyHandle() = default;
    KeyHandle(const KeyHandle&) = delete;
    KeyHandle& operator=(const KeyHandle&) = delete;
    ~KeyHandle() {
        reset();
    }

    void reset(NCRYPT_KEY_HANDLE replacement = 0) noexcept {
        if (value_ != 0) {
            const SECURITY_STATUS status = NCryptDeleteKey(value_, 0);
            if (status != ERROR_SUCCESS) {
                NCryptFreeObject(value_);
            }
        }
        value_ = replacement;
    }

    [[nodiscard]] NCRYPT_KEY_HANDLE get() const noexcept {
        return value_;
    }

    [[nodiscard]] NCRYPT_KEY_HANDLE release() noexcept {
        const NCRYPT_KEY_HANDLE result = value_;
        value_ = 0;
        return result;
    }

private:
    NCRYPT_KEY_HANDLE value_ = 0;
};

class TemporaryKeyHandle {
public:
    TemporaryKeyHandle() = default;
    TemporaryKeyHandle(const TemporaryKeyHandle&) = delete;
    TemporaryKeyHandle& operator=(const TemporaryKeyHandle&) = delete;
    ~TemporaryKeyHandle() {
        if (value != 0) {
            const SECURITY_STATUS status = NCryptDeleteKey(value, 0);
            if (status != ERROR_SUCCESS) {
                NCryptFreeObject(value);
            }
        }
    }

    void close_without_delete() noexcept {
        if (value != 0) {
            NCryptFreeObject(value);
            value = 0;
        }
    }

    NCRYPT_KEY_HANDLE value = 0;
};

class CertificateHandle {
public:
    CertificateHandle() = default;
    CertificateHandle(const CertificateHandle&) = delete;
    CertificateHandle& operator=(const CertificateHandle&) = delete;
    ~CertificateHandle() {
        if (value_ != nullptr) {
            CertFreeCertificateContext(value_);
        }
    }

    void reset(PCCERT_CONTEXT replacement) noexcept {
        if (value_ != nullptr) {
            CertFreeCertificateContext(value_);
        }
        value_ = replacement;
    }

    [[nodiscard]] PCCERT_CONTEXT get() const noexcept {
        return value_;
    }

    [[nodiscard]] PCCERT_CONTEXT release() noexcept {
        const PCCERT_CONTEXT result = value_;
        value_ = nullptr;
        return result;
    }

private:
    PCCERT_CONTEXT value_ = nullptr;
};

class BCryptAlgorithmHandle {
public:
    BCryptAlgorithmHandle() = default;
    BCryptAlgorithmHandle(const BCryptAlgorithmHandle&) = delete;
    BCryptAlgorithmHandle& operator=(const BCryptAlgorithmHandle&) = delete;
    ~BCryptAlgorithmHandle() {
        if (value != nullptr) {
            BCryptCloseAlgorithmProvider(value, 0);
        }
    }

    BCRYPT_ALG_HANDLE value = nullptr;
};

class BCryptHashHandle {
public:
    BCryptHashHandle() = default;
    BCryptHashHandle(const BCryptHashHandle&) = delete;
    BCryptHashHandle& operator=(const BCryptHashHandle&) = delete;
    ~BCryptHashHandle() {
        if (value != nullptr) {
            BCryptDestroyHash(value);
        }
    }

    BCRYPT_HASH_HANDLE value = nullptr;
};

bool encode_object(LPCSTR type, const void* value,
                   std::vector<std::uint8_t>& encoded,
                   DWORD& native_error) {
    DWORD encoded_size = 0;
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, type, value, 0, nullptr,
                            nullptr, &encoded_size) == FALSE) {
        native_error = GetLastError();
        return false;
    }

    encoded.resize(encoded_size);
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, type, value, 0, nullptr,
                            encoded.data(), &encoded_size) == FALSE) {
        native_error = GetLastError();
        return false;
    }
    encoded.resize(encoded_size);
    return true;
}

bool make_certificate_validity(SYSTEMTIME& start_time,
                               SYSTEMTIME& end_time) noexcept {
    SYSTEMTIME now{};
    FILETIME now_file_time{};
    GetSystemTime(&now);
    if (SystemTimeToFileTime(&now, &now_file_time) == FALSE) {
        return false;
    }

    ULARGE_INTEGER ticks{};
    ticks.LowPart = now_file_time.dwLowDateTime;
    ticks.HighPart = now_file_time.dwHighDateTime;

    const std::uint64_t skew_ticks =
        kClockSkewSeconds * kFileTimeTicksPerSecond;
    const std::uint64_t start_ticks = ticks.QuadPart - skew_ticks;
    const std::uint64_t end_ticks =
        ticks.QuadPart + kCertificateLifetimeSeconds * kFileTimeTicksPerSecond;

    ULARGE_INTEGER converted{};
    converted.QuadPart = start_ticks;
    FILETIME start_file_time{converted.LowPart, converted.HighPart};
    converted.QuadPart = end_ticks;
    FILETIME end_file_time{converted.LowPart, converted.HighPart};

    return FileTimeToSystemTime(&start_file_time, &start_time) != FALSE &&
           FileTimeToSystemTime(&end_file_time, &end_time) != FALSE;
}

std::wstring make_key_name(
    const std::array<std::uint8_t, kKeyNameRandomSize>& random) {
    constexpr wchar_t kPrefix[] = L"RemoteTool.EphemeralTls.";
    constexpr wchar_t kHex[] = L"0123456789abcdef";

    std::wstring name(kPrefix);
    name.reserve(name.size() + random.size() * 2U);
    for (const std::uint8_t value : random) {
        name.push_back(kHex[value >> 4U]);
        name.push_back(kHex[value & 0x0fU]);
    }
    return name;
}

std::optional<WindowsTlsIdentityError> generate_key_name(
    std::wstring& key_name) {
    std::array<std::uint8_t, kKeyNameRandomSize> random{};
    const NTSTATUS status = BCryptGenRandom(
        nullptr, random.data(), static_cast<ULONG>(random.size()),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0) {
        return make_error(
            WindowsTlsIdentityErrorCode::RandomGenerationFailed,
            "Windows TLS identity random generation failed",
            static_cast<std::uint32_t>(status));
    }
    key_name = make_key_name(random);
    return std::nullopt;
}

std::optional<WindowsTlsIdentityError> create_persisted_key(
    NCRYPT_PROV_HANDLE provider, KeyHandle& key, std::wstring& key_name) {
    constexpr std::size_t kMaxNameAttempts = 4;
    SECURITY_STATUS status = NTE_EXISTS;
    TemporaryKeyHandle created_key;

    for (std::size_t attempt = 0; attempt < kMaxNameAttempts; ++attempt) {
        const auto random_error = generate_key_name(key_name);
        if (random_error.has_value()) {
            return random_error;
        }

        status = NCryptCreatePersistedKey(
            provider, &created_key.value, NCRYPT_ECDSA_P256_ALGORITHM,
            key_name.c_str(), 0, 0);
        if (status == ERROR_SUCCESS) {
            break;
        }
        created_key.value = 0;
        if (status != NTE_EXISTS) {
            return make_error(WindowsTlsIdentityErrorCode::KeyCreationFailed,
                              "Windows TLS identity key creation failed",
                              native_status(status));
        }
    }
    if (status != ERROR_SUCCESS) {
        return make_error(WindowsTlsIdentityErrorCode::KeyCreationFailed,
                          "Windows TLS identity key name collision",
                          native_status(status));
    }

    DWORD export_policy = 0;
    status = NCryptSetProperty(
        created_key.value, NCRYPT_EXPORT_POLICY_PROPERTY,
        reinterpret_cast<PBYTE>(&export_policy), sizeof(export_policy),
        NCRYPT_PERSIST_FLAG);
    if (status != ERROR_SUCCESS) {
        return make_error(WindowsTlsIdentityErrorCode::KeyPolicyFailed,
                          "Windows TLS identity export policy failed",
                          native_status(status));
    }

    DWORD key_usage = NCRYPT_ALLOW_SIGNING_FLAG;
    status = NCryptSetProperty(
        created_key.value, NCRYPT_KEY_USAGE_PROPERTY,
        reinterpret_cast<PBYTE>(&key_usage), sizeof(key_usage),
        NCRYPT_PERSIST_FLAG);
    if (status != ERROR_SUCCESS) {
        return make_error(WindowsTlsIdentityErrorCode::KeyPolicyFailed,
                          "Windows TLS identity key usage policy failed",
                          native_status(status));
    }

    status = NCryptFinalizeKey(created_key.value, 0);
    if (status != ERROR_SUCCESS) {
        return make_error(WindowsTlsIdentityErrorCode::KeyFinalizeFailed,
                          "Windows TLS identity key finalization failed",
                          native_status(status));
    }

    NCRYPT_KEY_HANDLE reopened = 0;
    status = NCryptOpenKey(provider, &reopened, key_name.c_str(), 0,
                           NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS) {
        return make_error(WindowsTlsIdentityErrorCode::KeyOpenFailed,
                          "Windows TLS identity key reopen failed",
                          native_status(status));
    }
    key.reset(reopened);

    created_key.close_without_delete();
    return std::nullopt;
}

std::optional<WindowsTlsIdentityError> encode_subject_name(
    std::vector<std::uint8_t>& subject_name) {
    constexpr wchar_t kSubject[] = L"CN=RemoteTool Ephemeral TLS";
    DWORD subject_size = 0;
    if (CertStrToNameW(X509_ASN_ENCODING, kSubject, CERT_X500_NAME_STR,
                       nullptr, nullptr, &subject_size, nullptr) == FALSE) {
        return make_error(
            WindowsTlsIdentityErrorCode::SubjectEncodingFailed,
            "Windows TLS identity subject sizing failed", GetLastError());
    }

    subject_name.resize(subject_size);
    if (CertStrToNameW(X509_ASN_ENCODING, kSubject, CERT_X500_NAME_STR,
                       nullptr, subject_name.data(), &subject_size,
                       nullptr) == FALSE) {
        return make_error(
            WindowsTlsIdentityErrorCode::SubjectEncodingFailed,
            "Windows TLS identity subject encoding failed", GetLastError());
    }
    subject_name.resize(subject_size);
    return std::nullopt;
}

std::optional<WindowsTlsIdentityError> create_certificate(
    NCRYPT_KEY_HANDLE key, const std::wstring& key_name,
    CertificateHandle& certificate) {
    std::vector<std::uint8_t> subject_bytes;
    auto error = encode_subject_name(subject_bytes);
    if (error.has_value()) {
        return error;
    }

    CERT_NAME_BLOB subject{};
    subject.cbData = static_cast<DWORD>(subject_bytes.size());
    subject.pbData = subject_bytes.data();

    BYTE key_usage_byte = CERT_DIGITAL_SIGNATURE_KEY_USAGE;
    CRYPT_BIT_BLOB key_usage{};
    key_usage.cbData = 1;
    key_usage.pbData = &key_usage_byte;
    key_usage.cUnusedBits = 7;

    LPSTR enhanced_usage_oids[] = {
        const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH),
        const_cast<LPSTR>(szOID_PKIX_KP_CLIENT_AUTH),
    };
    CERT_ENHKEY_USAGE enhanced_usage{};
    enhanced_usage.cUsageIdentifier = 2;
    enhanced_usage.rgpszUsageIdentifier = enhanced_usage_oids;

    CERT_BASIC_CONSTRAINTS2_INFO basic_constraints{};
    basic_constraints.fCA = FALSE;
    basic_constraints.fPathLenConstraint = FALSE;

    DWORD native_error = 0;
    std::vector<std::uint8_t> encoded_key_usage;
    std::vector<std::uint8_t> encoded_enhanced_usage;
    std::vector<std::uint8_t> encoded_basic_constraints;
    if (!encode_object(X509_KEY_USAGE, &key_usage, encoded_key_usage,
                       native_error) ||
        !encode_object(X509_ENHANCED_KEY_USAGE, &enhanced_usage,
                       encoded_enhanced_usage, native_error) ||
        !encode_object(X509_BASIC_CONSTRAINTS2, &basic_constraints,
                       encoded_basic_constraints, native_error)) {
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateCreationFailed,
            "Windows TLS identity extension encoding failed", native_error);
    }

    std::array<CERT_EXTENSION, 3> extensions{};
    extensions[0].pszObjId = const_cast<LPSTR>(szOID_KEY_USAGE);
    extensions[0].fCritical = TRUE;
    extensions[0].Value.cbData =
        static_cast<DWORD>(encoded_key_usage.size());
    extensions[0].Value.pbData = encoded_key_usage.data();
    extensions[1].pszObjId = const_cast<LPSTR>(szOID_ENHANCED_KEY_USAGE);
    extensions[1].fCritical = FALSE;
    extensions[1].Value.cbData =
        static_cast<DWORD>(encoded_enhanced_usage.size());
    extensions[1].Value.pbData = encoded_enhanced_usage.data();
    extensions[2].pszObjId = const_cast<LPSTR>(szOID_BASIC_CONSTRAINTS2);
    extensions[2].fCritical = TRUE;
    extensions[2].Value.cbData =
        static_cast<DWORD>(encoded_basic_constraints.size());
    extensions[2].Value.pbData = encoded_basic_constraints.data();

    CERT_EXTENSIONS certificate_extensions{};
    certificate_extensions.cExtension =
        static_cast<DWORD>(extensions.size());
    certificate_extensions.rgExtension = extensions.data();

    CRYPT_KEY_PROV_INFO key_provider_info{};
    key_provider_info.pwszContainerName =
        const_cast<LPWSTR>(key_name.c_str());
    key_provider_info.pwszProvName = const_cast<LPWSTR>(MS_KEY_STORAGE_PROVIDER);
    key_provider_info.dwProvType = 0;
    key_provider_info.dwFlags = 0;
    // For a CNG KSP, provider metadata uses legacy key spec 0. The special
    // CERT_NCRYPT_KEY_SPEC value is returned by private-key acquisition; it
    // is not a valid NCryptOpenKey dwLegacyKeySpec input for Schannel.
    key_provider_info.dwKeySpec = 0;

    CRYPT_ALGORITHM_IDENTIFIER signature_algorithm{};
    signature_algorithm.pszObjId = const_cast<LPSTR>(szOID_ECDSA_SHA256);

    SYSTEMTIME start_time{};
    SYSTEMTIME end_time{};
    if (!make_certificate_validity(start_time, end_time)) {
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateCreationFailed,
            "Windows TLS identity validity calculation failed", GetLastError());
    }

    certificate.reset(CertCreateSelfSignCertificate(
        static_cast<HCRYPTPROV_OR_NCRYPT_KEY_HANDLE>(key), &subject, 0,
        &key_provider_info, &signature_algorithm, &start_time, &end_time,
        &certificate_extensions));
    if (certificate.get() == nullptr) {
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateCreationFailed,
            "Windows TLS identity certificate creation failed", GetLastError());
    }
    return std::nullopt;
}

std::optional<WindowsTlsIdentityError> validate_certificate_association(
    PCCERT_CONTEXT certificate) {
    DWORD property_size = 0;
    if (CertGetCertificateContextProperty(
            certificate, CERT_KEY_PROV_INFO_PROP_ID, nullptr,
            &property_size) == FALSE ||
        property_size < sizeof(CRYPT_KEY_PROV_INFO)) {
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateAssociationFailed,
            "Windows TLS identity certificate has no key provider",
            GetLastError());
    }

    std::vector<std::uint8_t> property(property_size);
    if (CertGetCertificateContextProperty(
            certificate, CERT_KEY_PROV_INFO_PROP_ID, property.data(),
            &property_size) == FALSE) {
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateAssociationFailed,
            "Windows TLS identity key provider lookup failed", GetLastError());
    }
    const auto* key_info =
        reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(property.data());
    if (key_info->pwszContainerName == nullptr ||
        key_info->pwszProvName == nullptr || key_info->dwProvType != 0 ||
        key_info->dwKeySpec != 0 ||
        std::wcscmp(key_info->pwszProvName, MS_KEY_STORAGE_PROVIDER) != 0) {
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateAssociationFailed,
            "Windows TLS identity key provider metadata is invalid");
    }

    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE acquired_key = 0;
    DWORD key_spec = 0;
    BOOL caller_must_free = FALSE;
    if (CryptAcquireCertificatePrivateKey(
            certificate,
            CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG |
                CRYPT_ACQUIRE_COMPARE_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
            nullptr, &acquired_key, &key_spec, &caller_must_free) == FALSE) {
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateAssociationFailed,
            "Windows TLS identity private key acquisition failed",
            GetLastError());
    }

    const auto release_acquired = [&]() noexcept {
        if (caller_must_free != FALSE && acquired_key != 0) {
            NCryptFreeObject(static_cast<NCRYPT_HANDLE>(acquired_key));
        }
    };

    if (key_spec != CERT_NCRYPT_KEY_SPEC) {
        release_acquired();
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateAssociationFailed,
            "Windows TLS identity private key type is invalid");
    }

    std::array<wchar_t, 64> algorithm{};
    DWORD algorithm_size = 0;
    const SECURITY_STATUS status = NCryptGetProperty(
        static_cast<NCRYPT_KEY_HANDLE>(acquired_key),
        NCRYPT_ALGORITHM_PROPERTY,
        reinterpret_cast<PBYTE>(algorithm.data()),
        static_cast<DWORD>(algorithm.size() * sizeof(wchar_t)),
        &algorithm_size, 0);
    release_acquired();
    if (status != ERROR_SUCCESS ||
        std::wcscmp(algorithm.data(), NCRYPT_ECDSA_P256_ALGORITHM) != 0) {
        return make_error(
            WindowsTlsIdentityErrorCode::CertificateAssociationFailed,
            "Windows TLS identity private key algorithm is invalid",
            native_status(status));
    }
    return std::nullopt;
}

std::optional<WindowsTlsIdentityError> hash_spki(PCCERT_CONTEXT certificate,
                                                 TlsSpkiPin& pin) {
    DWORD encoded_size = 0;
    if (CryptEncodeObjectEx(
            X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
            &certificate->pCertInfo->SubjectPublicKeyInfo, 0, nullptr, nullptr,
            &encoded_size) == FALSE) {
        return make_error(
            WindowsTlsIdentityErrorCode::PublicKeyEncodingFailed,
            "Windows TLS identity SPKI sizing failed", GetLastError());
    }
    if (encoded_size == 0) {
        return make_error(
            WindowsTlsIdentityErrorCode::PublicKeyEncodingFailed,
            "Windows TLS identity SPKI size is invalid");
    }

    std::vector<std::uint8_t> encoded(encoded_size);
    if (CryptEncodeObjectEx(
            X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
            &certificate->pCertInfo->SubjectPublicKeyInfo, 0, nullptr,
            encoded.data(), &encoded_size) == FALSE) {
        return make_error(
            WindowsTlsIdentityErrorCode::PublicKeyEncodingFailed,
            "Windows TLS identity SPKI encoding failed", GetLastError());
    }

    BCryptAlgorithmHandle algorithm;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status != 0) {
        return make_error(WindowsTlsIdentityErrorCode::HashFailed,
                          "Windows TLS identity SHA-256 open failed",
                          static_cast<std::uint32_t>(status));
    }

    DWORD object_size = 0;
    DWORD result_size = 0;
    status = BCryptGetProperty(
        algorithm.value, BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&object_size), sizeof(object_size),
        &result_size, 0);
    if (status != 0 || result_size != sizeof(object_size)) {
        return make_error(WindowsTlsIdentityErrorCode::HashFailed,
                          "Windows TLS identity SHA-256 sizing failed",
                          static_cast<std::uint32_t>(status));
    }

    DWORD hash_size = 0;
    status = BCryptGetProperty(
        algorithm.value, BCRYPT_HASH_LENGTH,
        reinterpret_cast<PUCHAR>(&hash_size), sizeof(hash_size), &result_size,
        0);
    if (status != 0 || result_size != sizeof(hash_size) ||
        hash_size != pin.size()) {
        return make_error(WindowsTlsIdentityErrorCode::HashFailed,
                          "Windows TLS identity SHA-256 length is invalid",
                          static_cast<std::uint32_t>(status));
    }

    std::vector<std::uint8_t> hash_object(object_size);
    BCryptHashHandle hash;
    status = BCryptCreateHash(algorithm.value, &hash.value,
                              hash_object.data(), object_size, nullptr, 0, 0);
    if (status != 0) {
        return make_error(WindowsTlsIdentityErrorCode::HashFailed,
                          "Windows TLS identity SHA-256 creation failed",
                          static_cast<std::uint32_t>(status));
    }

    status = BCryptHashData(hash.value, encoded.data(), encoded_size, 0);
    if (status == 0) {
        status = BCryptFinishHash(hash.value, pin.data(),
                                  static_cast<ULONG>(pin.size()), 0);
    }
    if (status != 0) {
        return make_error(WindowsTlsIdentityErrorCode::HashFailed,
                          "Windows TLS identity SHA-256 operation failed",
                          static_cast<std::uint32_t>(status));
    }
    return std::nullopt;
}

}  // namespace

struct WindowsTlsIdentity::Impl {
    PCCERT_CONTEXT certificate = nullptr;
    NCRYPT_KEY_HANDLE key = 0;

    ~Impl() {
        if (certificate != nullptr) {
            CertFreeCertificateContext(certificate);
        }
        if (key != 0) {
            const SECURITY_STATUS status = NCryptDeleteKey(key, 0);
            if (status != ERROR_SUCCESS) {
                NCryptFreeObject(key);
            }
        }
    }
};

WindowsTlsIdentity::WindowsTlsIdentity(std::unique_ptr<Impl> impl,
                                       TlsSpkiPin pin) noexcept
    : impl_(std::move(impl)), pin_(pin) {}

WindowsTlsIdentity::WindowsTlsIdentity(WindowsTlsIdentity&& other) noexcept =
    default;

WindowsTlsIdentity& WindowsTlsIdentity::operator=(
    WindowsTlsIdentity&& other) noexcept = default;

WindowsTlsIdentity::~WindowsTlsIdentity() = default;

WindowsTlsIdentity::CreateResult WindowsTlsIdentity::create() noexcept {
    try {
        ProviderHandle provider;
        SECURITY_STATUS status = NCryptOpenStorageProvider(
            &provider.value, MS_KEY_STORAGE_PROVIDER, 0);
        if (status != ERROR_SUCCESS) {
            return make_error(
                WindowsTlsIdentityErrorCode::ProviderOpenFailed,
                "Windows TLS identity provider open failed",
                native_status(status));
        }

        KeyHandle key;
        std::wstring key_name;
        auto error = create_persisted_key(provider.value, key, key_name);
        if (error.has_value()) {
            return *error;
        }

        CertificateHandle certificate;
        error = create_certificate(key.get(), key_name, certificate);
        if (error.has_value()) {
            return *error;
        }

        error = validate_certificate_association(certificate.get());
        if (error.has_value()) {
            return *error;
        }

        TlsSpkiPin pin{};
        error = hash_spki(certificate.get(), pin);
        if (error.has_value()) {
            return *error;
        }

        auto impl = std::make_unique<Impl>();
        impl->certificate = certificate.release();
        impl->key = key.release();
        return WindowsTlsIdentity(std::move(impl), pin);
    } catch (const std::bad_alloc&) {
        return make_error(WindowsTlsIdentityErrorCode::InternalError,
                          "Windows TLS identity allocation failed");
    } catch (...) {
        return make_error(WindowsTlsIdentityErrorCode::InternalError,
                          "Windows TLS identity creation failed");
    }
}

PCCERT_CONTEXT WindowsTlsIdentity::certificate() const noexcept {
    return impl_ != nullptr ? impl_->certificate : nullptr;
}

const TlsSpkiPin& WindowsTlsIdentity::spki_pin() const noexcept {
    return pin_;
}

WindowsTlsIdentity* windows_tls_identity_value(
    WindowsTlsIdentity::CreateResult& result) noexcept {
    return std::get_if<WindowsTlsIdentity>(&result);
}

const WindowsTlsIdentity* windows_tls_identity_value(
    const WindowsTlsIdentity::CreateResult& result) noexcept {
    return std::get_if<WindowsTlsIdentity>(&result);
}

WindowsTlsIdentityError* windows_tls_identity_error(
    WindowsTlsIdentity::CreateResult& result) noexcept {
    return std::get_if<WindowsTlsIdentityError>(&result);
}

const WindowsTlsIdentityError* windows_tls_identity_error(
    const WindowsTlsIdentity::CreateResult& result) noexcept {
    return std::get_if<WindowsTlsIdentityError>(&result);
}

bool constant_time_equal_spki_pin(const std::uint8_t* lhs,
                                  std::size_t lhs_size,
                                  const std::uint8_t* rhs,
                                  std::size_t rhs_size) noexcept {
    if (lhs_size != kTlsSpkiPinSize || rhs_size != kTlsSpkiPinSize ||
        lhs == nullptr || rhs == nullptr) {
        return false;
    }

    volatile std::uint32_t difference = 0;
    for (std::size_t index = 0; index < kTlsSpkiPinSize; ++index) {
        difference |= static_cast<std::uint32_t>(lhs[index] ^ rhs[index]);
    }
    return difference == 0;
}

bool constant_time_equal_spki_pin(const TlsSpkiPin& lhs,
                                  const TlsSpkiPin& rhs) noexcept {
    return constant_time_equal_spki_pin(lhs.data(), lhs.size(), rhs.data(),
                                        rhs.size());
}

}  // namespace rmt::security
