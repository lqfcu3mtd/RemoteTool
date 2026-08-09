#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <type_traits>
#include <utility>
#include <vector>

#include "rmt/security/windows_tls_identity.h"

#include <bcrypt.h>
#include <ncrypt.h>
#include <schannel.h>
#include <security.h>

#include "rmt/test.h"

namespace {

using rmt::security::TlsSpkiPin;
using rmt::security::WindowsTlsIdentity;
using rmt::security::WindowsTlsIdentityErrorCode;
using rmt::security::constant_time_equal_spki_pin;
using rmt::security::windows_tls_identity_error;
using rmt::security::windows_tls_identity_value;

static_assert(rmt::security::kTlsSpkiPinSize == 32);
static_assert(std::tuple_size<TlsSpkiPin>::value == 32);
static_assert(!std::is_copy_constructible_v<WindowsTlsIdentity>);
static_assert(!std::is_copy_assignable_v<WindowsTlsIdentity>);
static_assert(std::is_nothrow_move_constructible_v<WindowsTlsIdentity>);
static_assert(std::is_nothrow_move_assignable_v<WindowsTlsIdentity>);
static_assert(static_cast<int>(
                  WindowsTlsIdentityErrorCode::ProviderOpenFailed) == 1);
static_assert(static_cast<int>(WindowsTlsIdentityErrorCode::InternalError) ==
              12);

class AcquiredPrivateKey {
public:
    AcquiredPrivateKey() = default;
    AcquiredPrivateKey(const AcquiredPrivateKey&) = delete;
    AcquiredPrivateKey& operator=(const AcquiredPrivateKey&) = delete;
    ~AcquiredPrivateKey() {
        if (caller_must_free != FALSE && value != 0) {
            NCryptFreeObject(static_cast<NCRYPT_HANDLE>(value));
        }
    }

    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE value = 0;
    DWORD key_spec = 0;
    BOOL caller_must_free = FALSE;
};

class SchannelCredential {
public:
    SchannelCredential() = default;
    SchannelCredential(const SchannelCredential&) = delete;
    SchannelCredential& operator=(const SchannelCredential&) = delete;
    ~SchannelCredential() {
        if (valid) {
            FreeCredentialsHandle(&value);
        }
    }

    CredHandle value{};
    bool valid = false;
};

bool acquire_private_key(PCCERT_CONTEXT certificate,
                         AcquiredPrivateKey& key) {
    return CryptAcquireCertificatePrivateKey(
               certificate,
               CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG |
                   CRYPT_ACQUIRE_COMPARE_KEY_FLAG |
                   CRYPT_ACQUIRE_SILENT_FLAG,
               nullptr, &key.value, &key.key_spec, &key.caller_must_free) !=
           FALSE;
}

bool calculate_spki_pin(PCCERT_CONTEXT certificate, TlsSpkiPin& pin) {
    DWORD encoded_size = 0;
    if (CryptEncodeObjectEx(
            X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
            &certificate->pCertInfo->SubjectPublicKeyInfo, 0, nullptr, nullptr,
            &encoded_size) == FALSE) {
        return false;
    }
    std::vector<std::uint8_t> encoded(encoded_size);
    if (CryptEncodeObjectEx(
            X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
            &certificate->pCertInfo->SubjectPublicKeyInfo, 0, nullptr,
            encoded.data(), &encoded_size) == FALSE) {
        return false;
    }

    DWORD pin_size = static_cast<DWORD>(pin.size());
    return CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr,
                                 encoded.data(), encoded_size, pin.data(),
                                 &pin_size) != FALSE &&
           pin_size == pin.size();
}

bool decode_extension(LPCSTR type, const CRYPT_DATA_BLOB& encoded,
                      std::vector<std::uint8_t>& decoded) {
    DWORD decoded_size = 0;
    if (CryptDecodeObjectEx(X509_ASN_ENCODING, type, encoded.pbData,
                            encoded.cbData, 0, nullptr, nullptr,
                            &decoded_size) == FALSE) {
        return false;
    }
    decoded.resize(decoded_size);
    return CryptDecodeObjectEx(X509_ASN_ENCODING, type, encoded.pbData,
                               encoded.cbData, 0, nullptr, decoded.data(),
                               &decoded_size) != FALSE;
}

void check_private_key(PCCERT_CONTEXT certificate) {
    DWORD property_size = 0;
    RMT_CHECK(CertGetCertificateContextProperty(
                  certificate, CERT_KEY_PROV_INFO_PROP_ID, nullptr,
                  &property_size) != FALSE);
    RMT_CHECK(property_size >= sizeof(CRYPT_KEY_PROV_INFO));

    std::vector<std::uint8_t> property(property_size);
    RMT_CHECK(CertGetCertificateContextProperty(
                  certificate, CERT_KEY_PROV_INFO_PROP_ID, property.data(),
                  &property_size) != FALSE);
    if (property_size >= sizeof(CRYPT_KEY_PROV_INFO)) {
        const auto* key_info =
            reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(property.data());
        RMT_CHECK(key_info->pwszContainerName != nullptr);
        RMT_CHECK(key_info->pwszProvName != nullptr);
        RMT_CHECK(key_info->dwProvType == 0);
        RMT_CHECK(key_info->dwFlags == 0);
        RMT_CHECK(key_info->dwKeySpec == 0);
        if (key_info->pwszProvName != nullptr) {
            RMT_CHECK(std::wcscmp(key_info->pwszProvName,
                                  MS_KEY_STORAGE_PROVIDER) == 0);
        }
    }

    AcquiredPrivateKey key;
    RMT_CHECK(acquire_private_key(certificate, key));
    RMT_CHECK(key.key_spec == CERT_NCRYPT_KEY_SPEC);
    if (key.value == 0 || key.key_spec != CERT_NCRYPT_KEY_SPEC) {
        return;
    }

    std::array<wchar_t, 64> algorithm{};
    DWORD algorithm_size = 0;
    RMT_CHECK(NCryptGetProperty(
                  static_cast<NCRYPT_KEY_HANDLE>(key.value),
                  NCRYPT_ALGORITHM_PROPERTY,
                  reinterpret_cast<PBYTE>(algorithm.data()),
                  static_cast<DWORD>(algorithm.size() * sizeof(wchar_t)),
                  &algorithm_size, 0) == ERROR_SUCCESS);
    RMT_CHECK(std::wcscmp(algorithm.data(), NCRYPT_ECDSA_P256_ALGORITHM) == 0);

    DWORD export_policy = ~DWORD{0};
    DWORD export_policy_size = 0;
    RMT_CHECK(NCryptGetProperty(
                  static_cast<NCRYPT_KEY_HANDLE>(key.value),
                  NCRYPT_EXPORT_POLICY_PROPERTY,
                  reinterpret_cast<PBYTE>(&export_policy),
                  sizeof(export_policy), &export_policy_size, 0) ==
              ERROR_SUCCESS);
    RMT_CHECK(export_policy_size == sizeof(export_policy));
    RMT_CHECK((export_policy &
               (NCRYPT_ALLOW_EXPORT_FLAG |
                NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG |
                NCRYPT_ALLOW_ARCHIVING_FLAG |
                NCRYPT_ALLOW_PLAINTEXT_ARCHIVING_FLAG)) == 0);

    DWORD key_usage = 0;
    DWORD key_usage_size = 0;
    RMT_CHECK(NCryptGetProperty(
                  static_cast<NCRYPT_KEY_HANDLE>(key.value),
                  NCRYPT_KEY_USAGE_PROPERTY,
                  reinterpret_cast<PBYTE>(&key_usage), sizeof(key_usage),
                  &key_usage_size, 0) == ERROR_SUCCESS);
    RMT_CHECK(key_usage_size == sizeof(key_usage));
    RMT_CHECK(key_usage == NCRYPT_ALLOW_SIGNING_FLAG);

    DWORD private_blob_size = 0;
    SECURITY_STATUS export_status = NCryptExportKey(
        static_cast<NCRYPT_KEY_HANDLE>(key.value), 0,
        BCRYPT_ECCPRIVATE_BLOB, nullptr, nullptr, 0, &private_blob_size, 0);
    if (export_status == ERROR_SUCCESS) {
        std::vector<std::uint8_t> private_blob(private_blob_size);
        export_status = NCryptExportKey(
            static_cast<NCRYPT_KEY_HANDLE>(key.value), 0,
            BCRYPT_ECCPRIVATE_BLOB, nullptr, private_blob.data(),
            private_blob_size, &private_blob_size, 0);
    }
    RMT_CHECK(export_status != ERROR_SUCCESS);
}

void check_certificate(PCCERT_CONTEXT certificate) {
    RMT_CHECK(certificate != nullptr);
    if (certificate == nullptr || certificate->pCertInfo == nullptr) {
        return;
    }

    RMT_CHECK(certificate->dwCertEncodingType == X509_ASN_ENCODING);
    RMT_CHECK(certificate->pCertInfo->SignatureAlgorithm.pszObjId != nullptr);
    if (certificate->pCertInfo->SignatureAlgorithm.pszObjId != nullptr) {
        RMT_CHECK(std::strcmp(
                      certificate->pCertInfo->SignatureAlgorithm.pszObjId,
                      szOID_ECDSA_SHA256) == 0);
    }
    RMT_CHECK(certificate->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId !=
              nullptr);
    if (certificate->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId !=
        nullptr) {
        RMT_CHECK(std::strcmp(
                      certificate->pCertInfo->SubjectPublicKeyInfo.Algorithm
                          .pszObjId,
                      szOID_ECC_PUBLIC_KEY) == 0);
    }
    RMT_CHECK(CertGetPublicKeyLength(
                  X509_ASN_ENCODING,
                  &certificate->pCertInfo->SubjectPublicKeyInfo) == 256);
    RMT_CHECK(CertCompareCertificateName(
                  X509_ASN_ENCODING, &certificate->pCertInfo->Subject,
                  &certificate->pCertInfo->Issuer) != FALSE);

    ULARGE_INTEGER not_before{};
    not_before.LowPart = certificate->pCertInfo->NotBefore.dwLowDateTime;
    not_before.HighPart = certificate->pCertInfo->NotBefore.dwHighDateTime;
    ULARGE_INTEGER not_after{};
    not_after.LowPart = certificate->pCertInfo->NotAfter.dwLowDateTime;
    not_after.HighPart = certificate->pCertInfo->NotAfter.dwHighDateTime;
    constexpr std::uint64_t kMaxLifetimeTicks =
        25ULL * 60ULL * 60ULL * 10000000ULL;
    RMT_CHECK(not_after.QuadPart > not_before.QuadPart);
    RMT_CHECK(not_after.QuadPart - not_before.QuadPart <= kMaxLifetimeTicks);

    const PCERT_EXTENSION key_usage = CertFindExtension(
        szOID_KEY_USAGE, certificate->pCertInfo->cExtension,
        certificate->pCertInfo->rgExtension);
    const PCERT_EXTENSION enhanced_usage = CertFindExtension(
        szOID_ENHANCED_KEY_USAGE, certificate->pCertInfo->cExtension,
        certificate->pCertInfo->rgExtension);
    RMT_CHECK(key_usage != nullptr);
    RMT_CHECK(enhanced_usage != nullptr);
    if (key_usage != nullptr) {
        std::vector<std::uint8_t> decoded;
        RMT_CHECK(decode_extension(X509_KEY_USAGE, key_usage->Value,
                                   decoded));
        if (decoded.size() >= sizeof(CRYPT_BIT_BLOB)) {
            const auto* decoded_usage =
                reinterpret_cast<const CRYPT_BIT_BLOB*>(decoded.data());
            RMT_CHECK(decoded_usage->cbData == 1);
            RMT_CHECK(decoded_usage->pbData != nullptr);
            RMT_CHECK(decoded_usage->cUnusedBits == 7);
            if (decoded_usage->cbData == 1 &&
                decoded_usage->pbData != nullptr) {
                RMT_CHECK(decoded_usage->pbData[0] ==
                          CERT_DIGITAL_SIGNATURE_KEY_USAGE);
            }
        }
    }
    if (enhanced_usage != nullptr) {
        std::vector<std::uint8_t> decoded;
        RMT_CHECK(decode_extension(X509_ENHANCED_KEY_USAGE,
                                   enhanced_usage->Value, decoded));
        if (decoded.size() >= sizeof(CERT_ENHKEY_USAGE)) {
            const auto* decoded_usage =
                reinterpret_cast<const CERT_ENHKEY_USAGE*>(decoded.data());
            bool has_server_auth = false;
            bool has_client_auth = false;
            RMT_CHECK(decoded_usage->cUsageIdentifier == 2);
            for (DWORD index = 0; index < decoded_usage->cUsageIdentifier;
                 ++index) {
                const char* oid = decoded_usage->rgpszUsageIdentifier[index];
                has_server_auth =
                    has_server_auth ||
                    std::strcmp(oid, szOID_PKIX_KP_SERVER_AUTH) == 0;
                has_client_auth =
                    has_client_auth ||
                    std::strcmp(oid, szOID_PKIX_KP_CLIENT_AUTH) == 0;
            }
            RMT_CHECK(has_server_auth);
            RMT_CHECK(has_client_auth);
        }
    }
    check_private_key(certificate);
}

SECURITY_STATUS acquire_schannel_credential(PCCERT_CONTEXT certificate,
                                             ULONG credential_use) {
    SCHANNEL_CRED credential_options{};
    credential_options.dwVersion = SCHANNEL_CRED_VERSION;
    credential_options.cCreds = 1;
    credential_options.paCred = &certificate;
    credential_options.grbitEnabledProtocols =
        credential_use == SECPKG_CRED_OUTBOUND ? SP_PROT_TLS1_2_CLIENT
                                               : SP_PROT_TLS1_2_SERVER;
    credential_options.dwMinimumCipherStrength = 128;
    credential_options.dwMaximumCipherStrength = 256;
    credential_options.dwFlags =
        credential_use == SECPKG_CRED_OUTBOUND
            ? SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS |
                  SCH_USE_STRONG_CRYPTO
            : SCH_CRED_NO_SYSTEM_MAPPER | SCH_CRED_DISABLE_RECONNECTS |
                  SCH_USE_STRONG_CRYPTO;

    SchannelCredential credential;
    TimeStamp expiry{};
    const SECURITY_STATUS status = AcquireCredentialsHandleW(
        nullptr, const_cast<wchar_t*>(UNISP_NAME_W), credential_use, nullptr,
        &credential_options, nullptr, nullptr, &credential.value, &expiry);
    credential.valid = status == SEC_E_OK;
    return status;
}

void run_pin_comparison_tests() {
    TlsSpkiPin first{};
    for (std::size_t index = 0; index < first.size(); ++index) {
        first[index] = static_cast<std::uint8_t>(index);
    }
    TlsSpkiPin same = first;
    TlsSpkiPin different_first = first;
    TlsSpkiPin different_last = first;
    different_first.front() ^= 0x80U;
    different_last.back() ^= 0x01U;

    RMT_CHECK(constant_time_equal_spki_pin(first, same));
    RMT_CHECK(!constant_time_equal_spki_pin(first, different_first));
    RMT_CHECK(!constant_time_equal_spki_pin(first, different_last));
    RMT_CHECK(!constant_time_equal_spki_pin(
        first.data(), first.size() - 1U, same.data(), same.size()));
    RMT_CHECK(!constant_time_equal_spki_pin(
        first.data(), first.size(), same.data(), same.size() - 1U));
    RMT_CHECK(!constant_time_equal_spki_pin(
        nullptr, first.size(), same.data(), same.size()));
    RMT_CHECK(!constant_time_equal_spki_pin(
        first.data(), first.size(), nullptr, same.size()));
}

void print_creation_error(const WindowsTlsIdentity::CreateResult& result) {
    const auto* error = windows_tls_identity_error(result);
    if (error != nullptr) {
        std::fprintf(stderr, "identity creation failed: code=%d native=%u %.*s\n",
                     static_cast<int>(error->code), error->native_code,
                     static_cast<int>(error->message.size()),
                     error->message.data());
    }
}

void run_identity_tests() {
    auto first_result = WindowsTlsIdentity::create();
    auto second_result = WindowsTlsIdentity::create();
    print_creation_error(first_result);
    print_creation_error(second_result);

    WindowsTlsIdentity* first = windows_tls_identity_value(first_result);
    WindowsTlsIdentity* second = windows_tls_identity_value(second_result);
    RMT_CHECK(first != nullptr);
    RMT_CHECK(second != nullptr);
    if (first == nullptr || second == nullptr) {
        return;
    }

    check_certificate(first->certificate());
    check_certificate(second->certificate());
    const SECURITY_STATUS outbound_status = acquire_schannel_credential(
        first->certificate(), SECPKG_CRED_OUTBOUND);
    const SECURITY_STATUS inbound_status = acquire_schannel_credential(
        first->certificate(), SECPKG_CRED_INBOUND);
    RMT_CHECK(outbound_status == SEC_E_OK);
    RMT_CHECK(inbound_status == SEC_E_OK);
    RMT_CHECK(first->spki_pin().size() == rmt::security::kTlsSpkiPinSize);
    RMT_CHECK(first->spki_pin() == first->spki_pin());
    const TlsSpkiPin stable_pin = first->spki_pin();
    RMT_CHECK(stable_pin == first->spki_pin());
    TlsSpkiPin independently_hashed_pin{};
    RMT_CHECK(calculate_spki_pin(first->certificate(),
                                independently_hashed_pin));
    RMT_CHECK(independently_hashed_pin == first->spki_pin());
    RMT_CHECK(!constant_time_equal_spki_pin(first->spki_pin(),
                                            second->spki_pin()));
}

void run_raii_test() {
    PCCERT_CONTEXT retained_certificate = nullptr;
    {
        auto result = WindowsTlsIdentity::create();
        print_creation_error(result);
        WindowsTlsIdentity* identity = windows_tls_identity_value(result);
        RMT_CHECK(identity != nullptr);
        if (identity == nullptr) {
            return;
        }
        retained_certificate =
            CertDuplicateCertificateContext(identity->certificate());
        RMT_CHECK(retained_certificate != nullptr);
    }

    if (retained_certificate == nullptr) {
        return;
    }
    AcquiredPrivateKey key_after_destruction;
    RMT_CHECK(!acquire_private_key(retained_certificate,
                                   key_after_destruction));
    CertFreeCertificateContext(retained_certificate);
}

}  // namespace

int main() {
    run_pin_comparison_tests();
    run_identity_tests();
    run_raii_test();

    auto& context = rmt::test::ctx();
    std::printf("windows_tls_identity_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
