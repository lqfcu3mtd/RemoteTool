#include "rmt/security/secure_channel.h"

#ifndef SECURITY_WIN32
#define SECURITY_WIN32 1
#endif

#include <security.h>
#include <schannel.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <deque>
#include <limits>
#include <mutex>
#include <utility>

#include <asio.hpp>

#include "rmt/platform/sha256.h"
#include "rmt/security/pairing_transcript.h"

namespace rmt::security {
namespace {

constexpr ULONG kCipherInfoAttribute = 0x64;
constexpr DWORD kCipherInfoVersion = 1;
constexpr ULONG kKeyingMaterialInfoAttribute = 0x6a;
constexpr ULONG kKeyingMaterialAttribute = 0x6b;
constexpr DWORD kTlsEcdheEcdsaAes128GcmSha256 = 0xc02b;
constexpr DWORD kTlsEcdheEcdsaAes256GcmSha384 = 0xc02c;
constexpr DWORD kTls12WireVersion = 0x0303;
constexpr std::size_t kSocketReadBufferSize = 16U * 1024U;
constexpr std::size_t kMaximumConfiguredBuffer = 16U * 1024U * 1024U;
constexpr std::size_t kPairingExporterSize = 32;
constexpr char kPairingExporterLabel[] =
    "EXPORTER-RemoteTool-pairing-v1";

// These layouts and attribute numbers are part of the Server 2016 Schannel
// API. Local compatibility structs keep the implementation buildable with
// MinGW SDK headers that do not yet name the newer types.
struct CipherInfoCompat {
    DWORD version;
    DWORD protocol;
    DWORD cipher_suite;
    DWORD base_cipher_suite;
    WCHAR cipher_suite_name[64];
    WCHAR cipher_name[64];
    DWORD cipher_length;
    DWORD cipher_block_length;
    WCHAR hash_name[64];
    DWORD hash_length;
    WCHAR exchange_name[64];
    DWORD minimum_exchange_length;
    DWORD maximum_exchange_length;
    WCHAR certificate_name[64];
    DWORD key_type;
};

struct KeyingMaterialInfoCompat {
    WORD label_size;
    char* label;
    WORD context_size;
    BYTE* context;
    DWORD keying_material_size;
};

struct KeyingMaterialCompat {
    DWORD keying_material_size;
    BYTE* keying_material;
};

[[nodiscard]] SecureChannelError make_error(
    SecureChannelErrorCode code, const char* message,
    std::uint32_t native_code = 0) {
    return {code, message, native_code};
}

[[nodiscard]] SecureChannelError ok_error() {
    return {};
}

[[nodiscard]] std::uint32_t status_code(SECURITY_STATUS status) noexcept {
    return static_cast<std::uint32_t>(status);
}

[[nodiscard]] bool all_zero(const TlsSpkiPin& pin) noexcept {
    std::uint8_t combined = 0;
    for (std::uint8_t value : pin) {
        combined = static_cast<std::uint8_t>(combined | value);
    }
    return combined == 0;
}

[[nodiscard]] bool all_zero_range(const std::vector<std::uint8_t>& value,
                                  std::size_t offset,
                                  std::size_t size) noexcept {
    std::uint8_t combined = 0;
    for (std::size_t index = 0; index < size; ++index) {
        combined = static_cast<std::uint8_t>(
            combined | value[offset + index]);
    }
    return combined == 0;
}

[[nodiscard]] bool valid_pairing_context(
    const std::vector<std::uint8_t>& context) noexcept {
    static constexpr std::array<std::uint8_t, 12> kHeader = {
        'R', 'M', 'T', '-', 'P', 'A', 'I', 'R', 0, 0, 0, 1};
    if (context.size() != kPairingContextSize ||
        !std::equal(kHeader.begin(), kHeader.end(), context.begin()) ||
        context[28] != static_cast<std::uint8_t>('M') ||
        context[93] != static_cast<std::uint8_t>('E')) {
        return false;
    }
    return !all_zero_range(context, 12, 16) &&
           !all_zero_range(context, 29, 32) &&
           !all_zero_range(context, 61, 32) &&
           !all_zero_range(context, 94, 32) &&
           !all_zero_range(context, 126, 32);
}

void secure_clear(std::vector<std::uint8_t>& bytes) noexcept {
    if (!bytes.empty()) {
        ::SecureZeroMemory(bytes.data(), bytes.size());
        bytes.clear();
    }
}

[[nodiscard]] bool is_valid_security_handle(const SecHandle& handle) noexcept {
    return handle.dwLower != static_cast<ULONG_PTR>(-1) &&
           handle.dwUpper != static_cast<ULONG_PTR>(-1);
}

}  // namespace

struct SecureChannel::Impl : public std::enable_shared_from_this<Impl> {
    struct ReadRequest {
        std::size_t maximum_bytes = 0;
        ReadHandler handler;
    };

    struct WriteRequest {
        std::vector<std::uint8_t> plaintext;
        std::size_t offset = 0;
        WriteHandler handler;
    };

    Impl(asio::ip::tcp::socket socket, SecureChannelOptions options)
        : socket_(std::move(socket)),
          strand_(asio::make_strand(socket_.get_executor())),
          handshake_timer_(strand_),
          close_timer_(strand_),
          options_(std::move(options)) {
        SecInvalidateHandle(&credential_);
        SecInvalidateHandle(&context_);
    }

    ~Impl() {
        close_socket();
        release_security_handles();
        secure_clear(plaintext_buffer_);
        for (auto& request : write_queue_) {
            secure_clear(request.plaintext);
        }
    }

    void destroy() {
        auto self = shared_from_this();
        asio::post(strand_, [self]() {
            const auto state = self->state_.load();
            if (state != SecureChannelState::Closed &&
                state != SecureChannelState::Failed) {
                self->fail(make_error(SecureChannelErrorCode::Cancelled,
                                      "secure channel owner destroyed"));
            }
        });
    }

    void start_handshake(CompletionHandler handler) {
        auto self = shared_from_this();
        asio::post(strand_, [self, handler = std::move(handler)]() mutable {
            if (!handler) {
                return;
            }
            if (self->state_.load() != SecureChannelState::Created) {
                handler(make_error(SecureChannelErrorCode::InvalidState,
                                   "handshake requires Created state"));
                return;
            }

            self->handshake_handler_ = std::move(handler);
            const auto validation = self->validate_options();
            if (validation) {
                self->fail(validation);
                return;
            }
            self->state_.store(SecureChannelState::Handshaking);

            const auto credential_error = self->acquire_credentials();
            if (credential_error) {
                self->fail(credential_error);
                return;
            }

            self->handshake_timer_.expires_after(
                self->options_.handshake_timeout);
            self->handshake_timer_.async_wait(asio::bind_executor(
                self->strand_, [self](const std::error_code& error) {
                    if (!error && self->state_.load() ==
                                      SecureChannelState::Handshaking) {
                        self->fail(make_error(
                            SecureChannelErrorCode::HandshakeTimeout,
                            "TLS handshake timed out"));
                    }
                }));

            if (self->options_.role == SecureChannelRole::Client) {
                self->process_handshake_step(false);
            } else {
                self->read_handshake_bytes();
            }
        });
    }

    void derive_pairing_code(std::vector<std::uint8_t> exporter_context,
                             PairingCodeHandler handler) {
        auto self = shared_from_this();
        asio::post(
            strand_,
            [self, exporter_context = std::move(exporter_context),
             handler = std::move(handler)]() mutable {
                if (!handler) {
                    return;
                }
                if (self->state_.load() !=
                        SecureChannelState::PairingPending ||
                    self->options_.peer_authentication !=
                        SecureChannelPeerAuthentication::Pairing) {
                    handler(make_error(
                                SecureChannelErrorCode::InvalidState,
                                "pairing exporter requires PairingPending state"),
                            {});
                    return;
                }
                if (!valid_pairing_context(exporter_context)) {
                    handler(make_error(
                                SecureChannelErrorCode::InvalidArgument,
                                "pairing exporter context is not canonical"),
                            {});
                    return;
                }
                TlsSpkiPin context_m_pin{};
                TlsSpkiPin context_e_pin{};
                std::copy_n(exporter_context.begin() + 29,
                            context_m_pin.size(), context_m_pin.begin());
                std::copy_n(exporter_context.begin() + 94,
                            context_e_pin.size(), context_e_pin.begin());
                const TlsSpkiPin local_pin =
                    self->options_.local_identity->spki_pin();
                const TlsSpkiPin& expected_m_pin =
                    self->options_.role == SecureChannelRole::Client
                        ? local_pin
                        : *self->remote_pin_;
                const TlsSpkiPin& expected_e_pin =
                    self->options_.role == SecureChannelRole::Server
                        ? local_pin
                        : *self->remote_pin_;
                const bool m_pin_matches = constant_time_equal_spki_pin(
                    context_m_pin, expected_m_pin);
                const bool e_pin_matches = constant_time_equal_spki_pin(
                    context_e_pin, expected_e_pin);
                if (!m_pin_matches || !e_pin_matches) {
                    handler(make_error(
                                SecureChannelErrorCode::InvalidArgument,
                                "pairing context does not match TLS identities"),
                            {});
                    return;
                }

                KeyingMaterialInfoCompat info{};
                info.label_size =
                    static_cast<WORD>(sizeof(kPairingExporterLabel));
                info.label = const_cast<char*>(kPairingExporterLabel);
                info.context_size =
                    static_cast<WORD>(exporter_context.size());
                info.context = exporter_context.data();
                info.keying_material_size =
                    static_cast<DWORD>(kPairingExporterSize);

                SECURITY_STATUS status = ::SetContextAttributesW(
                    &self->context_, kKeyingMaterialInfoAttribute, &info,
                    static_cast<ULONG>(sizeof(info)));
                if (status != SEC_E_OK) {
                    const auto error = make_error(
                        SecureChannelErrorCode::Exporter,
                        "failed to configure TLS exporter",
                        status_code(status));
                    self->fail(error);
                    handler(error, {});
                    return;
                }

                KeyingMaterialCompat material{};
                status = ::QueryContextAttributesW(
                    &self->context_, kKeyingMaterialAttribute, &material);
                if (status != SEC_E_OK || material.keying_material == nullptr ||
                    material.keying_material_size != kPairingExporterSize) {
                    if (material.keying_material != nullptr) {
                        ::SecureZeroMemory(material.keying_material,
                                           material.keying_material_size);
                        ::FreeContextBuffer(material.keying_material);
                    }
                    const auto error = make_error(
                        SecureChannelErrorCode::Exporter,
                        "TLS exporter failed", status_code(status));
                    self->fail(error);
                    handler(error, {});
                    return;
                }

                std::uint64_t numeric_value = 0;
                for (std::size_t index = 0; index < sizeof(numeric_value);
                     ++index) {
                    numeric_value =
                        (numeric_value << 8U) |
                        material.keying_material[index];
                }
                ::SecureZeroMemory(material.keying_material,
                                   material.keying_material_size);
                ::FreeContextBuffer(material.keying_material);

                char code[7]{};
                const auto comparison_value = static_cast<unsigned long long>(
                    numeric_value % 1000000ULL);
                std::snprintf(code, sizeof(code), "%06llu", comparison_value);
                self->pairing_code_derived_ = true;
                handler(ok_error(), std::string(code));
            });
    }

    void wait_pairing_input(CompletionHandler handler) {
        auto self = shared_from_this();
        asio::post(strand_, [self, handler = std::move(handler)]() mutable {
            if (!handler) return;
            if (self->state_.load() != SecureChannelState::PairingPending ||
                !self->pairing_code_derived_ || self->pairing_probe_started_) {
                handler(make_error(SecureChannelErrorCode::InvalidState,
                                   "pairing input can only be observed once during comparison"));
                return;
            }
            self->pairing_probe_started_ = true;
            self->socket_.async_wait(asio::ip::tcp::socket::wait_read,
                asio::bind_executor(self->strand_,
                    [self, handler = std::move(handler)](std::error_code error) mutable {
                        if (self->state_.load() != SecureChannelState::PairingPending) {
                            handler(make_error(SecureChannelErrorCode::Cancelled,
                                               "pairing comparison ended"));
                            return;
                        }
                        const auto bytes = error ? 0U : self->socket_.available(error);
                        if (error || bytes == 0) {
                            const auto reason = make_error(SecureChannelErrorCode::PeerClosed,
                                                           "peer left during comparison");
                            self->fail(reason);
                            handler(reason);
                            return;
                        }
                        handler(ok_error());
                    }));
        });
    }

    void confirm_pairing(bool codes_match, CompletionHandler handler) {
        auto self = shared_from_this();
        asio::post(strand_, [self, codes_match,
                             handler = std::move(handler)]() mutable {
            if (self->state_.load() !=
                    SecureChannelState::PairingPending ||
                self->options_.peer_authentication !=
                    SecureChannelPeerAuthentication::Pairing) {
                if (handler) {
                    handler(make_error(
                        SecureChannelErrorCode::InvalidState,
                        "pairing confirmation requires PairingPending state"));
                }
                return;
            }
            if (!codes_match) {
                const auto error = make_error(
                    SecureChannelErrorCode::PairingRejected,
                    "local pairing comparison was rejected");
                self->fail(error);
                if (handler) {
                    handler(error);
                }
                return;
            }
            if (!self->pairing_code_derived_) {
                const auto error = make_error(
                    SecureChannelErrorCode::PairingRejected,
                    "pairing code must be derived before confirmation");
                self->fail(error);
                if (handler) {
                    handler(error);
                }
                return;
            }
            self->state_.store(SecureChannelState::Open);
            if (handler) {
                handler(ok_error());
            }
            self->pump_reads();
            self->pump_writes();
        });
    }

    [[nodiscard]] SecureChannelError validate_options() const {
        if (!options_.local_identity ||
            options_.local_identity->certificate() == nullptr) {
            return make_error(SecureChannelErrorCode::InvalidArgument,
                              "local TLS identity is required");
        }
        if (options_.handshake_timeout.count() <= 0 ||
            options_.close_timeout.count() <= 0 ||
            options_.max_handshake_ciphertext < kSocketReadBufferSize ||
            options_.max_pending_ciphertext < kSocketReadBufferSize ||
            options_.max_plaintext_buffer == 0 ||
            options_.max_write_queue_bytes == 0 ||
            options_.max_write_size == 0 || options_.max_pending_reads == 0) {
            return make_error(SecureChannelErrorCode::InvalidArgument,
                              "secure channel limits are invalid");
        }
        if (options_.max_handshake_ciphertext > kMaximumConfiguredBuffer ||
            options_.max_pending_ciphertext > kMaximumConfiguredBuffer ||
            options_.max_plaintext_buffer > kMaximumConfiguredBuffer ||
            options_.max_write_queue_bytes > kMaximumConfiguredBuffer ||
            options_.max_write_size > kMaximumConfiguredBuffer) {
            return make_error(SecureChannelErrorCode::InvalidArgument,
                              "secure channel limits exceed hard maximum");
        }
        if (options_.peer_authentication ==
            SecureChannelPeerAuthentication::Paired) {
            if (!options_.expected_remote_spki_pin ||
                all_zero(*options_.expected_remote_spki_pin)) {
                return make_error(SecureChannelErrorCode::InvalidArgument,
                                  "paired mode requires a non-zero SPKI pin");
            }
        } else if (options_.expected_remote_spki_pin.has_value()) {
            return make_error(
                SecureChannelErrorCode::InvalidArgument,
                "pairing mode must be explicitly unpinned");
        }
        return ok_error();
    }

    [[nodiscard]] SecureChannelError acquire_credentials() {
        SCHANNEL_CRED schannel_credential{};
        schannel_credential.dwVersion = SCHANNEL_CRED_VERSION;
        PCCERT_CONTEXT certificate = options_.local_identity->certificate();
        schannel_credential.cCreds = 1;
        schannel_credential.paCred = &certificate;
        schannel_credential.grbitEnabledProtocols =
            options_.role == SecureChannelRole::Client
                ? SP_PROT_TLS1_2_CLIENT
                : SP_PROT_TLS1_2_SERVER;
        schannel_credential.dwMinimumCipherStrength = 128;
        schannel_credential.dwMaximumCipherStrength = 256;
        if (options_.role == SecureChannelRole::Client) {
            schannel_credential.dwFlags =
                SCH_CRED_MANUAL_CRED_VALIDATION |
                SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
        } else {
            schannel_credential.dwFlags = SCH_CRED_NO_SYSTEM_MAPPER |
                                          SCH_CRED_DISABLE_RECONNECTS |
                                          SCH_USE_STRONG_CRYPTO;
        }

        TimeStamp expiry{};
        const SECURITY_STATUS status = ::AcquireCredentialsHandleW(
            nullptr, const_cast<wchar_t*>(UNISP_NAME_W),
            options_.role == SecureChannelRole::Client
                ? SECPKG_CRED_OUTBOUND
                : SECPKG_CRED_INBOUND,
            nullptr, &schannel_credential, nullptr, nullptr, &credential_,
            &expiry);
        if (status != SEC_E_OK) {
            return make_error(SecureChannelErrorCode::PeerCertificate,
                              "failed to acquire Schannel credentials",
                              status_code(status));
        }
        credential_valid_ = true;
        return ok_error();
    }

    void read_handshake_bytes() {
        if (socket_read_active_ ||
            state_.load() != SecureChannelState::Handshaking) {
            return;
        }
        socket_read_active_ = true;
        auto self = shared_from_this();
        socket_.async_read_some(
            asio::buffer(socket_read_buffer_), asio::bind_executor(
                strand_, [self](const std::error_code& error,
                                std::size_t bytes_read) {
                    self->socket_read_active_ = false;
                    if (self->state_.load() !=
                        SecureChannelState::Handshaking) {
                        return;
                    }
                    if (error || bytes_read == 0) {
                        self->fail(make_error(
                            SecureChannelErrorCode::IoError,
                            "TLS handshake socket read failed",
                            static_cast<std::uint32_t>(error.value())));
                        return;
                    }
                    if (self->handshake_ciphertext_.size() >
                            self->options_.max_handshake_ciphertext ||
                        bytes_read >
                            self->options_.max_handshake_ciphertext -
                                self->handshake_ciphertext_.size()) {
                        self->fail(make_error(
                            SecureChannelErrorCode::BufferLimit,
                            "TLS handshake ciphertext limit exceeded"));
                        return;
                    }
                    self->handshake_ciphertext_.insert(
                        self->handshake_ciphertext_.end(),
                        self->socket_read_buffer_.begin(),
                        self->socket_read_buffer_.begin() + bytes_read);
                    self->process_handshake_step(true);
                }));
    }

    void process_handshake_step(bool has_input) {
        if (state_.load() != SecureChannelState::Handshaking) {
            return;
        }

        SecBuffer input_buffers[2]{};
        SecBufferDesc input_descriptor{};
        SecBufferDesc* input = nullptr;
        if (has_input) {
            if (handshake_ciphertext_.empty()) {
                read_handshake_bytes();
                return;
            }
            input_buffers[0].BufferType = SECBUFFER_TOKEN;
            input_buffers[0].pvBuffer = handshake_ciphertext_.data();
            input_buffers[0].cbBuffer =
                static_cast<unsigned long>(handshake_ciphertext_.size());
            input_buffers[1].BufferType = SECBUFFER_EMPTY;
            input_descriptor.ulVersion = SECBUFFER_VERSION;
            input_descriptor.cBuffers = 2;
            input_descriptor.pBuffers = input_buffers;
            input = &input_descriptor;
        }

        SecBuffer output_buffers[2]{};
        output_buffers[0].BufferType = SECBUFFER_TOKEN;
        output_buffers[1].BufferType = SECBUFFER_ALERT;
        SecBufferDesc output_descriptor{};
        output_descriptor.ulVersion = SECBUFFER_VERSION;
        output_descriptor.cBuffers = 2;
        output_descriptor.pBuffers = output_buffers;

        ULONG context_attributes = 0;
        SECURITY_STATUS status = SEC_E_INTERNAL_ERROR;
        if (options_.role == SecureChannelRole::Client) {
            constexpr ULONG kClientRequirements =
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONFIDENTIALITY |
                ISC_REQ_EXTENDED_ERROR | ISC_REQ_INTEGRITY |
                ISC_REQ_MANUAL_CRED_VALIDATION | ISC_REQ_REPLAY_DETECT |
                ISC_REQ_SEQUENCE_DETECT | ISC_REQ_STREAM |
                ISC_REQ_USE_SUPPLIED_CREDS;
            status = ::InitializeSecurityContextW(
                &credential_, context_valid_ ? &context_ : nullptr,
                const_cast<wchar_t*>(L"RemoteTool"), kClientRequirements, 0,
                SECURITY_NATIVE_DREP, input, 0, &context_,
                &output_descriptor, &context_attributes, nullptr);
        } else {
            constexpr ULONG kServerRequirements =
                ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONFIDENTIALITY |
                ASC_REQ_EXTENDED_ERROR | ASC_REQ_INTEGRITY |
                ASC_REQ_MUTUAL_AUTH | ASC_REQ_REPLAY_DETECT |
                ASC_REQ_SEQUENCE_DETECT | ASC_REQ_STREAM;
            status = ::AcceptSecurityContext(
                &credential_, context_valid_ ? &context_ : nullptr, input,
                kServerRequirements, SECURITY_NATIVE_DREP, &context_,
                &output_descriptor, &context_attributes, nullptr);
        }
        if (is_valid_security_handle(context_)) {
            context_valid_ = true;
        }

        if (status == SEC_I_COMPLETE_NEEDED ||
            status == SEC_I_COMPLETE_AND_CONTINUE) {
            const SECURITY_STATUS complete_status =
                ::CompleteAuthToken(&context_, &output_descriptor);
            if (complete_status != SEC_E_OK) {
                free_output_buffers(output_buffers);
                fail(make_error(SecureChannelErrorCode::TlsProtocol,
                                "TLS CompleteAuthToken failed",
                                status_code(complete_status)));
                return;
            }
            status = status == SEC_I_COMPLETE_NEEDED
                         ? SEC_E_OK
                         : SEC_I_CONTINUE_NEEDED;
        }

        if (status == SEC_E_INCOMPLETE_MESSAGE) {
            free_output_buffers(output_buffers);
            read_handshake_bytes();
            return;
        }

        if (has_input) {
            std::size_t extra_bytes = 0;
            if (input_buffers[1].BufferType == SECBUFFER_EXTRA) {
                extra_bytes = input_buffers[1].cbBuffer;
            }
            if (extra_bytes > handshake_ciphertext_.size()) {
                free_output_buffers(output_buffers);
                fail(make_error(SecureChannelErrorCode::TlsProtocol,
                                "Schannel returned invalid extra data"));
                return;
            }
            if (extra_bytes == 0) {
                handshake_ciphertext_.clear();
            } else {
                handshake_ciphertext_.erase(
                    handshake_ciphertext_.begin(),
                    handshake_ciphertext_.end() - extra_bytes);
            }
        }

        std::vector<std::uint8_t> output_token;
        if (output_buffers[0].pvBuffer != nullptr &&
            output_buffers[0].cbBuffer != 0) {
            const auto* begin = static_cast<const std::uint8_t*>(
                output_buffers[0].pvBuffer);
            output_token.assign(begin, begin + output_buffers[0].cbBuffer);
        }
        free_output_buffers(output_buffers);

        if (status == SEC_I_RENEGOTIATE) {
            fail(make_error(SecureChannelErrorCode::TlsProtocol,
                            "TLS renegotiation is forbidden",
                            status_code(status)));
            return;
        }
        if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED) {
            fail(make_error(SecureChannelErrorCode::TlsProtocol,
                            "Schannel handshake failed",
                            status_code(status)));
            return;
        }

        if (!output_token.empty()) {
            auto token = std::make_shared<std::vector<std::uint8_t>>(
                std::move(output_token));
            auto self = shared_from_this();
            asio::async_write(
                socket_, asio::buffer(*token), asio::bind_executor(
                    strand_, [self, token, status](
                                 const std::error_code& error,
                                 std::size_t /*bytes_written*/) {
                        if (self->state_.load() !=
                            SecureChannelState::Handshaking) {
                            return;
                        }
                        if (error) {
                            self->fail(make_error(
                                SecureChannelErrorCode::IoError,
                                "TLS handshake socket write failed",
                                static_cast<std::uint32_t>(error.value())));
                            return;
                        }
                        self->after_handshake_step(status);
                    }));
            return;
        }
        after_handshake_step(status);
    }

    static void free_output_buffers(SecBuffer (&buffers)[2]) noexcept {
        for (auto& buffer : buffers) {
            if (buffer.pvBuffer != nullptr) {
                ::FreeContextBuffer(buffer.pvBuffer);
                buffer.pvBuffer = nullptr;
            }
        }
    }

    void after_handshake_step(SECURITY_STATUS status) {
        if (status == SEC_E_OK) {
            finish_handshake();
            return;
        }
        if (!handshake_ciphertext_.empty()) {
            process_handshake_step(true);
        } else {
            read_handshake_bytes();
        }
    }

    void finish_handshake() {
        std::error_code ignored;
        handshake_timer_.cancel(ignored);

        CipherInfoCompat cipher_info{};
        cipher_info.version = kCipherInfoVersion;
        SECURITY_STATUS status = ::QueryContextAttributesW(
            &context_, kCipherInfoAttribute, &cipher_info);
        if (status != SEC_E_OK) {
            fail(make_error(SecureChannelErrorCode::UnsupportedCipher,
                            "failed to query negotiated TLS cipher",
                            status_code(status)));
            return;
        }
        SecPkgContext_ConnectionInfo connection_info{};
        status = ::QueryContextAttributesW(
            &context_, SECPKG_ATTR_CONNECTION_INFO, &connection_info);
        if (status != SEC_E_OK) {
            fail(make_error(SecureChannelErrorCode::UnsupportedCipher,
                            "failed to query negotiated TLS connection",
                            status_code(status)));
            return;
        }
        const DWORD required_protocol =
            options_.role == SecureChannelRole::Client
                ? SP_PROT_TLS1_2_CLIENT
                : SP_PROT_TLS1_2_SERVER;
        if (cipher_info.protocol != kTls12WireVersion ||
            connection_info.dwProtocol != required_protocol) {
            char message[192]{};
            std::snprintf(
                message, sizeof(message),
                "negotiated TLS protocol mismatch (cipher version=%lu, "
                "cipher protocol=%lu, connection protocol=%lu, suite=%lu)",
                static_cast<unsigned long>(cipher_info.version),
                static_cast<unsigned long>(cipher_info.protocol),
                static_cast<unsigned long>(connection_info.dwProtocol),
                static_cast<unsigned long>(cipher_info.cipher_suite));
            fail({SecureChannelErrorCode::TlsProtocol, message, 0});
            return;
        }
        if (cipher_info.cipher_suite != kTlsEcdheEcdsaAes128GcmSha256 &&
            cipher_info.cipher_suite != kTlsEcdheEcdsaAes256GcmSha384) {
            fail(make_error(SecureChannelErrorCode::UnsupportedCipher,
                            "negotiated TLS cipher suite is not permitted"));
            return;
        }

        status = ::QueryContextAttributesW(&context_,
                                            SECPKG_ATTR_STREAM_SIZES,
                                            &stream_sizes_);
        if (status != SEC_E_OK || stream_sizes_.cbMaximumMessage == 0) {
            fail(make_error(SecureChannelErrorCode::TlsProtocol,
                            "failed to query TLS stream sizes",
                            status_code(status)));
            return;
        }

        TlsSpkiPin remote_pin{};
        const auto pin_error = query_remote_pin(remote_pin);
        if (pin_error) {
            fail(pin_error);
            return;
        }
        if (options_.peer_authentication ==
                SecureChannelPeerAuthentication::Paired &&
            !constant_time_equal_spki_pin(
                remote_pin, *options_.expected_remote_spki_pin)) {
            fail(make_error(SecureChannelErrorCode::PinMismatch,
                            "remote TLS SPKI pin does not match"));
            return;
        }

        {
            std::lock_guard<std::mutex> lock(pin_mutex_);
            remote_pin_ = remote_pin;
        }
        if (handshake_ciphertext_.size() >
            options_.max_pending_ciphertext) {
            fail(make_error(
                SecureChannelErrorCode::BufferLimit,
                "post-handshake TLS ciphertext limit exceeded"));
            return;
        }
        if (!handshake_ciphertext_.empty()) {
            encrypted_buffer_ = std::move(handshake_ciphertext_);
        }
        state_.store(options_.peer_authentication ==
                             SecureChannelPeerAuthentication::Pairing
                         ? SecureChannelState::PairingPending
                         : SecureChannelState::Open);
        if (handshake_handler_) {
            auto handler = std::move(handshake_handler_);
            handler(ok_error());
        }
    }

    [[nodiscard]] SecureChannelError query_remote_pin(
        TlsSpkiPin& output) const {
        PCCERT_CONTEXT remote_certificate = nullptr;
        const SECURITY_STATUS status = ::QueryContextAttributesW(
            const_cast<PCtxtHandle>(&context_),
            SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote_certificate);
        if (status != SEC_E_OK || remote_certificate == nullptr ||
            remote_certificate->pCertInfo == nullptr) {
            return make_error(SecureChannelErrorCode::PeerCertificate,
                              "remote TLS certificate is missing",
                              status_code(status));
        }

        const CERT_PUBLIC_KEY_INFO& public_key =
            remote_certificate->pCertInfo->SubjectPublicKeyInfo;
        static constexpr std::uint8_t kP256Parameters[] = {
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
        const bool is_p256 =
            public_key.Algorithm.pszObjId != nullptr &&
            std::strcmp(public_key.Algorithm.pszObjId,
                        szOID_ECC_PUBLIC_KEY) == 0 &&
            public_key.Algorithm.Parameters.cbData ==
                sizeof(kP256Parameters) &&
            public_key.Algorithm.Parameters.pbData != nullptr &&
            std::memcmp(public_key.Algorithm.Parameters.pbData,
                        kP256Parameters, sizeof(kP256Parameters)) == 0 &&
            ::CertGetPublicKeyLength(
                X509_ASN_ENCODING,
                const_cast<PCERT_PUBLIC_KEY_INFO>(&public_key)) == 256;
        if (!is_p256) {
            ::CertFreeCertificateContext(remote_certificate);
            return make_error(SecureChannelErrorCode::PeerCertificate,
                              "remote TLS key is not ECDSA P-256");
        }

        BYTE* encoded = nullptr;
        DWORD encoded_size = 0;
        if (!::CryptEncodeObjectEx(
                X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, &public_key,
                CRYPT_ENCODE_ALLOC_FLAG, nullptr, &encoded, &encoded_size)) {
            const DWORD error = ::GetLastError();
            ::CertFreeCertificateContext(remote_certificate);
            return make_error(SecureChannelErrorCode::PeerCertificate,
                              "failed to encode remote TLS SPKI", error);
        }
        ::CertFreeCertificateContext(remote_certificate);

        auto hash_result = rmt::platform::sha256_bytes(
            encoded, static_cast<std::size_t>(encoded_size));
        ::LocalFree(encoded);
        const auto* digest = rmt::frp::frp_value(hash_result);
        if (digest == nullptr) {
            const auto* error = rmt::frp::frp_error(hash_result);
            return make_error(
                SecureChannelErrorCode::PeerCertificate,
                "failed to hash remote TLS SPKI",
                error == nullptr
                    ? 0
                    : static_cast<std::uint32_t>(error->native_code));
        }
        std::copy(digest->begin(), digest->end(), output.begin());
        if (all_zero(output)) {
            return make_error(SecureChannelErrorCode::PeerCertificate,
                              "remote TLS SPKI pin is invalid");
        }
        return ok_error();
    }

    void fail(SecureChannelError error) {
        const auto old_state = state_.load();
        if (old_state == SecureChannelState::Closed ||
            old_state == SecureChannelState::Failed) {
            return;
        }
        state_.store(SecureChannelState::Failed);
        std::error_code ignored;
        handshake_timer_.cancel(ignored);
        close_timer_.cancel(ignored);
        close_socket();
        release_security_handles();

        if (handshake_handler_) {
            auto handler = std::move(handshake_handler_);
            handler(error);
        }
        while (!read_queue_.empty()) {
            auto handler = std::move(read_queue_.front().handler);
            read_queue_.pop_front();
            if (handler) {
                handler(error, {});
            }
        }
        while (!write_queue_.empty()) {
            auto request = std::move(write_queue_.front());
            write_queue_.pop_front();
            const std::size_t completed = request.offset;
            secure_clear(request.plaintext);
            if (request.handler) {
                request.handler(error, completed);
            }
        }
        pending_write_bytes_ = 0;
        while (!close_handlers_.empty()) {
            auto handler = std::move(close_handlers_.front());
            close_handlers_.pop_front();
            if (handler) {
                handler(error);
            }
        }
        while (!shutdown_send_handlers_.empty()) {
            auto handler = std::move(shutdown_send_handlers_.front());
            shutdown_send_handlers_.pop_front();
            if (handler) {
                handler(error);
            }
        }
        secure_clear(plaintext_buffer_);
    }

    void close_socket() noexcept {
        std::error_code ignored;
        socket_.cancel(ignored);
        socket_.shutdown(asio::ip::tcp::socket::shutdown_both, ignored);
        socket_.close(ignored);
    }

    void release_security_handles() noexcept {
        if (context_valid_) {
            ::DeleteSecurityContext(&context_);
            SecInvalidateHandle(&context_);
            context_valid_ = false;
        }
        if (credential_valid_) {
            ::FreeCredentialsHandle(&credential_);
            SecInvalidateHandle(&credential_);
            credential_valid_ = false;
        }
    }

    // Implemented below with the encrypted data path and close_notify path.
    void enqueue_read(std::size_t maximum_bytes, ReadHandler handler);
    void enqueue_write(std::vector<std::uint8_t> plaintext,
                       WriteHandler handler);
    void begin_shutdown_send(CompletionHandler handler);
    void begin_close(CompletionHandler handler);
    void cancel_channel();
    void pump_reads();
    void pump_writes();
    void read_encrypted_bytes();
    void decrypt_available();
    void start_close_timer();
    void send_close_notify();
    void finish_send_shutdown();
    void observe_peer_close_notify();
    void finish_closed();
    void complete_pending_for_close();

    [[nodiscard]] bool can_read_application_data() const noexcept {
        const auto state = state_.load();
        return !peer_close_notify_received_ &&
               (state == SecureChannelState::Open ||
                state == SecureChannelState::ShuttingDownSend ||
                state == SecureChannelState::SendClosed);
    }

    [[nodiscard]] bool can_write_application_data() const noexcept {
        const auto state = state_.load();
        return !send_shutdown_requested_ &&
               (state == SecureChannelState::Open ||
                state == SecureChannelState::ReceiveClosed);
    }

    asio::ip::tcp::socket socket_;
    asio::strand<asio::any_io_executor> strand_;
    asio::steady_timer handshake_timer_;
    asio::steady_timer close_timer_;
    SecureChannelOptions options_;
    std::atomic<SecureChannelState> state_{SecureChannelState::Created};

    CredHandle credential_{};
    CtxtHandle context_{};
    bool credential_valid_ = false;
    bool context_valid_ = false;
    SecPkgContext_StreamSizes stream_sizes_{};

    CompletionHandler handshake_handler_;
    std::vector<std::uint8_t> handshake_ciphertext_;
    std::array<std::uint8_t, kSocketReadBufferSize> socket_read_buffer_{};
    bool socket_read_active_ = false;

    mutable std::mutex pin_mutex_;
    std::optional<TlsSpkiPin> remote_pin_;
    bool pairing_code_derived_ = false;
    bool pairing_probe_started_ = false;

    std::deque<ReadRequest> read_queue_;
    std::vector<std::uint8_t> encrypted_buffer_;
    std::vector<std::uint8_t> plaintext_buffer_;

    std::deque<WriteRequest> write_queue_;
    std::size_t pending_write_bytes_ = 0;
    bool write_active_ = false;
    std::vector<std::uint8_t> write_record_;
    std::size_t active_plaintext_chunk_ = 0;

    std::deque<CompletionHandler> close_handlers_;
    std::deque<CompletionHandler> shutdown_send_handlers_;
    bool close_timer_started_ = false;
    bool close_notify_started_ = false;
    bool send_shutdown_requested_ = false;
    bool local_close_notify_sent_ = false;
    bool peer_close_notify_received_ = false;
    bool full_close_requested_ = false;
};

void SecureChannel::Impl::enqueue_read(std::size_t maximum_bytes,
                                       ReadHandler handler) {
    auto self = shared_from_this();
    asio::post(strand_, [self, maximum_bytes,
                         handler = std::move(handler)]() mutable {
        if (!handler) {
            return;
        }
        if (self->peer_close_notify_received_) {
            handler(make_error(SecureChannelErrorCode::PeerClosed,
                               "TLS peer closed its send side"),
                    {});
            return;
        }
        if (!self->can_read_application_data()) {
            handler(make_error(SecureChannelErrorCode::InvalidState,
                               "read requires an open TLS receive side"),
                    {});
            return;
        }
        if (maximum_bytes == 0 ||
            maximum_bytes > self->options_.max_plaintext_buffer) {
            handler(make_error(SecureChannelErrorCode::InvalidArgument,
                               "read size is outside channel limits"),
                    {});
            return;
        }
        if (self->read_queue_.size() >=
            self->options_.max_pending_reads) {
            handler(make_error(SecureChannelErrorCode::BufferLimit,
                               "pending read limit exceeded"),
                    {});
            return;
        }
        self->read_queue_.push_back(
            ReadRequest{maximum_bytes, std::move(handler)});
        self->pump_reads();
    });
}

void SecureChannel::Impl::pump_reads() {
    if (!can_read_application_data()) {
        return;
    }
    while (!read_queue_.empty() && !plaintext_buffer_.empty()) {
        ReadRequest request = std::move(read_queue_.front());
        read_queue_.pop_front();
        const std::size_t output_size =
            std::min(request.maximum_bytes, plaintext_buffer_.size());
        std::vector<std::uint8_t> output(
            plaintext_buffer_.begin(),
            plaintext_buffer_.begin() + output_size);
        ::SecureZeroMemory(plaintext_buffer_.data(), output_size);
        plaintext_buffer_.erase(plaintext_buffer_.begin(),
                                plaintext_buffer_.begin() + output_size);
        request.handler(ok_error(), std::move(output));
        if (!can_read_application_data()) {
            return;
        }
    }
    if (read_queue_.empty()) {
        return;
    }
    if (!encrypted_buffer_.empty()) {
        decrypt_available();
    } else {
        read_encrypted_bytes();
    }
}

void SecureChannel::Impl::read_encrypted_bytes() {
    if (socket_read_active_ || !can_read_application_data() ||
        read_queue_.empty()) {
        return;
    }
    socket_read_active_ = true;
    auto self = shared_from_this();
    socket_.async_read_some(
        asio::buffer(socket_read_buffer_), asio::bind_executor(
            strand_, [self](const std::error_code& error,
                            std::size_t bytes_read) {
                self->socket_read_active_ = false;
                if (!self->can_read_application_data()) {
                    return;
                }
                if (error || bytes_read == 0) {
                    self->fail(make_error(
                        SecureChannelErrorCode::IoError,
                        "TLS peer closed without close_notify",
                        static_cast<std::uint32_t>(error.value())));
                    return;
                }
                if (self->encrypted_buffer_.size() >
                        self->options_.max_pending_ciphertext ||
                    bytes_read > self->options_.max_pending_ciphertext -
                                     self->encrypted_buffer_.size()) {
                    self->fail(make_error(
                        SecureChannelErrorCode::BufferLimit,
                        "pending TLS ciphertext limit exceeded"));
                    return;
                }
                self->encrypted_buffer_.insert(
                    self->encrypted_buffer_.end(),
                    self->socket_read_buffer_.begin(),
                    self->socket_read_buffer_.begin() + bytes_read);
                self->decrypt_available();
            }));
}

void SecureChannel::Impl::decrypt_available() {
    while (can_read_application_data() && !read_queue_.empty() &&
           !encrypted_buffer_.empty()) {
        SecBuffer buffers[4]{};
        buffers[0].BufferType = SECBUFFER_DATA;
        buffers[0].pvBuffer = encrypted_buffer_.data();
        buffers[0].cbBuffer =
            static_cast<unsigned long>(encrypted_buffer_.size());
        for (std::size_t index = 1; index < 4; ++index) {
            buffers[index].BufferType = SECBUFFER_EMPTY;
        }
        SecBufferDesc descriptor{};
        descriptor.ulVersion = SECBUFFER_VERSION;
        descriptor.cBuffers = 4;
        descriptor.pBuffers = buffers;

        const SECURITY_STATUS status =
            ::DecryptMessage(&context_, &descriptor, 0, nullptr);
        if (status == SEC_E_INCOMPLETE_MESSAGE) {
            read_encrypted_bytes();
            return;
        }
        if (status == SEC_I_RENEGOTIATE) {
            fail(make_error(SecureChannelErrorCode::TlsProtocol,
                            "TLS renegotiation is forbidden",
                            status_code(status)));
            return;
        }
        if (status == SEC_I_CONTEXT_EXPIRED) {
            for (const auto& buffer : buffers) {
                if (buffer.BufferType == SECBUFFER_EXTRA &&
                    buffer.cbBuffer != 0) {
                    fail(make_error(
                        SecureChannelErrorCode::TlsProtocol,
                        "TLS ciphertext followed close_notify",
                        status_code(status)));
                    return;
                }
            }
            observe_peer_close_notify();
            return;
        }
        if (status != SEC_E_OK) {
            fail(make_error(SecureChannelErrorCode::TlsProtocol,
                            "TLS record decryption failed",
                            status_code(status)));
            return;
        }

        const std::uint8_t* decrypted = nullptr;
        std::size_t decrypted_size = 0;
        std::size_t extra_size = 0;
        for (const auto& buffer : buffers) {
            if (buffer.BufferType == SECBUFFER_DATA) {
                decrypted = static_cast<const std::uint8_t*>(buffer.pvBuffer);
                decrypted_size = buffer.cbBuffer;
            } else if (buffer.BufferType == SECBUFFER_EXTRA) {
                extra_size = buffer.cbBuffer;
            }
        }
        if (extra_size > encrypted_buffer_.size()) {
            fail(make_error(SecureChannelErrorCode::TlsProtocol,
                            "Schannel returned invalid TLS extra data"));
            return;
        }
        if (plaintext_buffer_.size() > options_.max_plaintext_buffer ||
            decrypted_size > options_.max_plaintext_buffer -
                                 plaintext_buffer_.size()) {
            fail(make_error(SecureChannelErrorCode::BufferLimit,
                            "decrypted plaintext limit exceeded"));
            return;
        }

        std::vector<std::uint8_t> plaintext;
        if (decrypted != nullptr && decrypted_size != 0) {
            plaintext.assign(decrypted, decrypted + decrypted_size);
            ::SecureZeroMemory(const_cast<std::uint8_t*>(decrypted),
                               decrypted_size);
        }
        if (extra_size == 0) {
            encrypted_buffer_.clear();
        } else {
            encrypted_buffer_.erase(encrypted_buffer_.begin(),
                                    encrypted_buffer_.end() - extra_size);
        }
        plaintext_buffer_.insert(plaintext_buffer_.end(), plaintext.begin(),
                                 plaintext.end());
        secure_clear(plaintext);

        while (!read_queue_.empty() && !plaintext_buffer_.empty()) {
            ReadRequest request = std::move(read_queue_.front());
            read_queue_.pop_front();
            const std::size_t output_size =
                std::min(request.maximum_bytes, plaintext_buffer_.size());
            std::vector<std::uint8_t> output(
                plaintext_buffer_.begin(),
                plaintext_buffer_.begin() + output_size);
            ::SecureZeroMemory(plaintext_buffer_.data(), output_size);
            plaintext_buffer_.erase(plaintext_buffer_.begin(),
                                    plaintext_buffer_.begin() + output_size);
            request.handler(ok_error(), std::move(output));
            if (!can_read_application_data()) {
                return;
            }
        }
    }
    if (can_read_application_data() && !read_queue_.empty()) {
        read_encrypted_bytes();
    }
}

void SecureChannel::Impl::enqueue_write(
    std::vector<std::uint8_t> plaintext, WriteHandler handler) {
    auto self = shared_from_this();
    asio::post(strand_, [self, plaintext = std::move(plaintext),
                         handler = std::move(handler)]() mutable {
        if (!handler) {
            secure_clear(plaintext);
            return;
        }
        if (!self->can_write_application_data()) {
            secure_clear(plaintext);
            handler(make_error(SecureChannelErrorCode::InvalidState,
                               "TLS send side is not open"),
                    0);
            return;
        }
        if (plaintext.size() > self->options_.max_write_size) {
            secure_clear(plaintext);
            handler(make_error(SecureChannelErrorCode::BufferLimit,
                               "TLS write exceeds per-operation limit"),
                    0);
            return;
        }
        if (self->pending_write_bytes_ >
                self->options_.max_write_queue_bytes ||
            plaintext.size() > self->options_.max_write_queue_bytes -
                                   self->pending_write_bytes_) {
            secure_clear(plaintext);
            handler(make_error(SecureChannelErrorCode::BufferLimit,
                               "TLS write queue limit exceeded"),
                    0);
            return;
        }
        if (plaintext.empty()) {
            handler(ok_error(), 0);
            return;
        }
        self->pending_write_bytes_ += plaintext.size();
        self->write_queue_.push_back(
            WriteRequest{std::move(plaintext), 0, std::move(handler)});
        self->pump_writes();
    });
}

void SecureChannel::Impl::pump_writes() {
    if (write_active_) {
        return;
    }
    const auto state = state_.load();
    const bool may_drain_for_send_shutdown =
        send_shutdown_requested_ && !full_close_requested_ &&
        state == SecureChannelState::ShuttingDownSend;
    if (!can_write_application_data() && !may_drain_for_send_shutdown) {
        if (state == SecureChannelState::Closing) {
            complete_pending_for_close();
            send_close_notify();
        }
        return;
    }
    if (write_queue_.empty()) {
        if (may_drain_for_send_shutdown) {
            send_close_notify();
        }
        return;
    }

    WriteRequest& request = write_queue_.front();
    const std::size_t remaining = request.plaintext.size() - request.offset;
    active_plaintext_chunk_ = std::min<std::size_t>(
        remaining, stream_sizes_.cbMaximumMessage);
    const std::size_t working_size = stream_sizes_.cbHeader +
                                     active_plaintext_chunk_ +
                                     stream_sizes_.cbTrailer;
    std::vector<std::uint8_t> working(working_size);
    std::copy(request.plaintext.begin() + request.offset,
              request.plaintext.begin() + request.offset +
                  active_plaintext_chunk_,
              working.begin() + stream_sizes_.cbHeader);

    SecBuffer buffers[4]{};
    buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
    buffers[0].pvBuffer = working.data();
    buffers[0].cbBuffer = stream_sizes_.cbHeader;
    buffers[1].BufferType = SECBUFFER_DATA;
    buffers[1].pvBuffer = working.data() + stream_sizes_.cbHeader;
    buffers[1].cbBuffer = static_cast<unsigned long>(active_plaintext_chunk_);
    buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
    buffers[2].pvBuffer = working.data() + stream_sizes_.cbHeader +
                          active_plaintext_chunk_;
    buffers[2].cbBuffer = stream_sizes_.cbTrailer;
    buffers[3].BufferType = SECBUFFER_EMPTY;
    SecBufferDesc descriptor{};
    descriptor.ulVersion = SECBUFFER_VERSION;
    descriptor.cBuffers = 4;
    descriptor.pBuffers = buffers;

    const SECURITY_STATUS status =
        ::EncryptMessage(&context_, 0, &descriptor, 0);
    if (status != SEC_E_OK) {
        secure_clear(working);
        fail(make_error(SecureChannelErrorCode::TlsProtocol,
                        "TLS record encryption failed",
                        status_code(status)));
        return;
    }

    write_record_.clear();
    write_record_.reserve(static_cast<std::size_t>(buffers[0].cbBuffer) +
                          buffers[1].cbBuffer + buffers[2].cbBuffer);
    for (std::size_t index = 0; index < 3; ++index) {
        const auto* begin =
            static_cast<const std::uint8_t*>(buffers[index].pvBuffer);
        write_record_.insert(write_record_.end(), begin,
                             begin + buffers[index].cbBuffer);
    }
    secure_clear(working);
    write_active_ = true;
    auto self = shared_from_this();
    asio::async_write(
        socket_, asio::buffer(write_record_), asio::bind_executor(
            strand_, [self](const std::error_code& error,
                            std::size_t /*bytes_written*/) {
                self->write_active_ = false;
                self->write_record_.clear();
                if (error) {
                    if (self->state_.load() ==
                        SecureChannelState::Closing) {
                        self->fail(make_error(
                            SecureChannelErrorCode::IoError,
                            "TLS close interrupted an active write",
                            static_cast<std::uint32_t>(error.value())));
                    } else {
                        self->fail(make_error(
                            SecureChannelErrorCode::IoError,
                            "TLS record socket write failed",
                            static_cast<std::uint32_t>(error.value())));
                    }
                    return;
                }
                if (self->write_queue_.empty()) {
                    self->fail(make_error(
                        SecureChannelErrorCode::InternalError,
                        "TLS write queue lost active operation"));
                    return;
                }
                WriteRequest& request = self->write_queue_.front();
                request.offset += self->active_plaintext_chunk_;
                if (self->state_.load() == SecureChannelState::Closing) {
                    self->complete_pending_for_close();
                    self->send_close_notify();
                    return;
                }
                if (request.offset == request.plaintext.size()) {
                    WriteRequest completed =
                        std::move(self->write_queue_.front());
                    self->write_queue_.pop_front();
                    self->pending_write_bytes_ -= completed.plaintext.size();
                    const std::size_t completed_size =
                        completed.plaintext.size();
                    secure_clear(completed.plaintext);
                    completed.handler(ok_error(), completed_size);
                }
                if (self->send_shutdown_requested_ &&
                    self->write_queue_.empty()) {
                    self->send_close_notify();
                    return;
                }
                self->pump_writes();
            }));
}

void SecureChannel::Impl::begin_shutdown_send(CompletionHandler handler) {
    auto self = shared_from_this();
    asio::post(strand_, [self, handler = std::move(handler)]() mutable {
        const auto state = self->state_.load();
        if (state == SecureChannelState::Closed) {
            if (handler) {
                handler(ok_error());
            }
            return;
        }
        if (state == SecureChannelState::Failed ||
            state == SecureChannelState::Created ||
            state == SecureChannelState::Handshaking ||
            state == SecureChannelState::PairingPending ||
            state == SecureChannelState::Closing) {
            if (handler) {
                handler(make_error(
                    SecureChannelErrorCode::InvalidState,
                    "send shutdown requires an authenticated channel"));
            }
            return;
        }
        if (self->local_close_notify_sent_) {
            if (handler) {
                handler(ok_error());
            }
            return;
        }
        if (handler) {
            self->shutdown_send_handlers_.push_back(std::move(handler));
        }
        if (self->send_shutdown_requested_) {
            return;
        }

        self->send_shutdown_requested_ = true;
        self->state_.store(SecureChannelState::ShuttingDownSend);
        self->start_close_timer();
        if (!self->write_active_ && self->write_queue_.empty()) {
            self->send_close_notify();
            return;
        }
        self->pump_writes();
    });
}

void SecureChannel::Impl::begin_close(CompletionHandler handler) {
    auto self = shared_from_this();
    asio::post(strand_, [self, handler = std::move(handler)]() mutable {
        const auto state = self->state_.load();
        if (state == SecureChannelState::Closed) {
            if (handler) {
                handler(ok_error());
            }
            return;
        }
        if (state == SecureChannelState::Failed) {
            if (handler) {
                handler(make_error(SecureChannelErrorCode::InvalidState,
                                   "failed channel cannot close normally"));
            }
            return;
        }
        if (handler) {
            self->close_handlers_.push_back(std::move(handler));
        }
        if (state == SecureChannelState::Closing) {
            return;
        }

        self->full_close_requested_ = true;
        self->send_shutdown_requested_ = true;
        self->state_.store(SecureChannelState::Closing);
        self->start_close_timer();
        std::error_code ignored;
        self->handshake_timer_.cancel(ignored);
        if (self->handshake_handler_) {
            auto handshake_handler = std::move(self->handshake_handler_);
            handshake_handler(make_error(SecureChannelErrorCode::Cancelled,
                                         "handshake closed locally"));
        }
        self->complete_pending_for_close();
        if (self->write_active_) {
            return;
        }
        if (self->local_close_notify_sent_) {
            self->finish_closed();
            return;
        }
        if (!self->context_valid_ || state == SecureChannelState::Created ||
            state == SecureChannelState::Handshaking) {
            self->finish_closed();
            return;
        }
        self->send_close_notify();
    });
}

void SecureChannel::Impl::complete_pending_for_close() {
    const auto closed_error = make_error(
        SecureChannelErrorCode::PeerClosed, "secure channel is closing");
    while (!read_queue_.empty()) {
        auto handler = std::move(read_queue_.front().handler);
        read_queue_.pop_front();
        if (handler) {
            handler(closed_error, {});
        }
    }
    if (!write_active_) {
        while (!write_queue_.empty()) {
            WriteRequest request = std::move(write_queue_.front());
            write_queue_.pop_front();
            const std::size_t completed = request.offset;
            secure_clear(request.plaintext);
            if (request.handler) {
                request.handler(closed_error, completed);
            }
        }
        pending_write_bytes_ = 0;
    }
    secure_clear(plaintext_buffer_);
}

void SecureChannel::Impl::start_close_timer() {
    if (close_timer_started_) {
        return;
    }
    close_timer_started_ = true;
    close_timer_.expires_after(options_.close_timeout);
    auto self = shared_from_this();
    close_timer_.async_wait(asio::bind_executor(
        strand_, [self](const std::error_code& error) {
            const auto state = self->state_.load();
            if (!error && state != SecureChannelState::Closed &&
                state != SecureChannelState::Failed) {
                self->fail(make_error(SecureChannelErrorCode::IoError,
                                      "TLS close timed out"));
            }
        }));
}

void SecureChannel::Impl::send_close_notify() {
    const auto state = state_.load();
    if (close_notify_started_ || write_active_ ||
        (!full_close_requested_ && !send_shutdown_requested_) ||
        (state != SecureChannelState::Closing &&
         state != SecureChannelState::ShuttingDownSend)) {
        return;
    }
    close_notify_started_ = true;

    DWORD shutdown = SCHANNEL_SHUTDOWN;
    SecBuffer control_buffer{};
    control_buffer.BufferType = SECBUFFER_TOKEN;
    control_buffer.pvBuffer = &shutdown;
    control_buffer.cbBuffer = sizeof(shutdown);
    SecBufferDesc control_descriptor{};
    control_descriptor.ulVersion = SECBUFFER_VERSION;
    control_descriptor.cBuffers = 1;
    control_descriptor.pBuffers = &control_buffer;
    SECURITY_STATUS status =
        ::ApplyControlToken(&context_, &control_descriptor);
    if (status != SEC_E_OK) {
        fail(make_error(SecureChannelErrorCode::TlsProtocol,
                        "failed to apply TLS shutdown token",
                        status_code(status)));
        return;
    }

    SecBuffer output_buffer{};
    output_buffer.BufferType = SECBUFFER_TOKEN;
    SecBufferDesc output_descriptor{};
    output_descriptor.ulVersion = SECBUFFER_VERSION;
    output_descriptor.cBuffers = 1;
    output_descriptor.pBuffers = &output_buffer;
    ULONG attributes = 0;
    if (options_.role == SecureChannelRole::Client) {
        status = ::InitializeSecurityContextW(
            &credential_, &context_, const_cast<wchar_t*>(L"RemoteTool"),
            ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONFIDENTIALITY |
                ISC_REQ_INTEGRITY | ISC_REQ_STREAM,
            0, SECURITY_NATIVE_DREP, nullptr, 0, &context_,
            &output_descriptor, &attributes, nullptr);
    } else {
        status = ::AcceptSecurityContext(
            &credential_, &context_, nullptr,
            ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONFIDENTIALITY |
                ASC_REQ_INTEGRITY | ASC_REQ_STREAM,
            SECURITY_NATIVE_DREP, &context_, &output_descriptor, &attributes,
            nullptr);
    }
    if (status != SEC_E_OK && status != SEC_I_CONTEXT_EXPIRED) {
        if (output_buffer.pvBuffer != nullptr) {
            ::FreeContextBuffer(output_buffer.pvBuffer);
        }
        fail(make_error(SecureChannelErrorCode::TlsProtocol,
                        "failed to generate TLS close_notify",
                        status_code(status)));
        return;
    }

    std::vector<std::uint8_t> close_token;
    if (output_buffer.pvBuffer != nullptr && output_buffer.cbBuffer != 0) {
        const auto* begin =
            static_cast<const std::uint8_t*>(output_buffer.pvBuffer);
        close_token.assign(begin, begin + output_buffer.cbBuffer);
    }
    if (output_buffer.pvBuffer != nullptr) {
        ::FreeContextBuffer(output_buffer.pvBuffer);
    }
    if (close_token.empty()) {
        finish_send_shutdown();
        return;
    }

    start_close_timer();
    auto self = shared_from_this();
    auto token = std::make_shared<std::vector<std::uint8_t>>(
        std::move(close_token));
    asio::async_write(
        socket_, asio::buffer(*token), asio::bind_executor(
            strand_, [self, token](const std::error_code& error,
                                   std::size_t /*bytes_written*/) {
                const auto state = self->state_.load();
                if (state != SecureChannelState::Closing &&
                    state != SecureChannelState::ShuttingDownSend) {
                    return;
                }
                if (error) {
                    self->fail(make_error(
                        SecureChannelErrorCode::IoError,
                        "TLS close_notify socket write failed",
                        static_cast<std::uint32_t>(error.value())));
                    return;
                }
                self->finish_send_shutdown();
            }));
}

void SecureChannel::Impl::finish_send_shutdown() {
    if (local_close_notify_sent_) {
        return;
    }
    local_close_notify_sent_ = true;
    if (!full_close_requested_) {
        std::error_code shutdown_error;
        socket_.shutdown(asio::ip::tcp::socket::shutdown_send,
                         shutdown_error);
        if (shutdown_error && shutdown_error != asio::error::not_connected) {
            fail(make_error(
                SecureChannelErrorCode::IoError,
                "TLS send-side socket shutdown failed",
                static_cast<std::uint32_t>(shutdown_error.value())));
            return;
        }
    }

    while (!shutdown_send_handlers_.empty()) {
        auto handler = std::move(shutdown_send_handlers_.front());
        shutdown_send_handlers_.pop_front();
        if (handler) {
            handler(ok_error());
        }
    }
    if (full_close_requested_ || peer_close_notify_received_) {
        finish_closed();
        return;
    }
    state_.store(SecureChannelState::SendClosed);
    pump_reads();
}

void SecureChannel::Impl::observe_peer_close_notify() {
    if (peer_close_notify_received_) {
        return;
    }
    peer_close_notify_received_ = true;
    encrypted_buffer_.clear();
    start_close_timer();
    if (local_close_notify_sent_ || full_close_requested_) {
        state_.store(SecureChannelState::Closing);
    } else if (send_shutdown_requested_) {
        state_.store(SecureChannelState::ShuttingDownSend);
    } else {
        state_.store(SecureChannelState::ReceiveClosed);
    }
    const auto peer_closed = make_error(
        SecureChannelErrorCode::PeerClosed,
        "TLS peer closed its send side");
    while (!read_queue_.empty()) {
        auto handler = std::move(read_queue_.front().handler);
        read_queue_.pop_front();
        if (handler) {
            handler(peer_closed, {});
        }
    }
    if (local_close_notify_sent_) {
        finish_closed();
        return;
    }
    if (full_close_requested_ || send_shutdown_requested_) {
        if (!write_active_ && write_queue_.empty()) {
            send_close_notify();
        }
        return;
    }
}

void SecureChannel::Impl::finish_closed() {
    if (state_.load() == SecureChannelState::Closed) {
        return;
    }
    state_.store(SecureChannelState::Closed);
    std::error_code ignored;
    handshake_timer_.cancel(ignored);
    close_timer_.cancel(ignored);
    close_socket();
    release_security_handles();
    while (!close_handlers_.empty()) {
        auto handler = std::move(close_handlers_.front());
        close_handlers_.pop_front();
        if (handler) {
            handler(ok_error());
        }
    }
}

void SecureChannel::Impl::cancel_channel() {
    auto self = shared_from_this();
    asio::post(strand_, [self]() {
        if (self->state_.load() == SecureChannelState::Closed ||
            self->state_.load() == SecureChannelState::Failed) {
            return;
        }
        self->fail(make_error(SecureChannelErrorCode::Cancelled,
                              "secure channel cancelled"));
    });
}

SecureChannel::SecureChannel(std::shared_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

SecureChannel::~SecureChannel() {
    if (impl_) {
        impl_->destroy();
    }
}

std::shared_ptr<SecureChannel> SecureChannel::create(
    asio::ip::tcp::socket socket, SecureChannelOptions options) {
    return std::shared_ptr<SecureChannel>(new SecureChannel(
        std::make_shared<Impl>(std::move(socket), std::move(options))));
}

void SecureChannel::async_handshake(CompletionHandler handler) {
    impl_->start_handshake(std::move(handler));
}

void SecureChannel::async_derive_pairing_code(
    std::vector<std::uint8_t> context, PairingCodeHandler handler) {
    impl_->derive_pairing_code(std::move(context), std::move(handler));
}

void SecureChannel::async_wait_pairing_input(CompletionHandler handler) {
    impl_->wait_pairing_input(std::move(handler));
}

void SecureChannel::async_confirm_pairing(bool codes_match,
                                          CompletionHandler handler) {
    impl_->confirm_pairing(codes_match, std::move(handler));
}

void SecureChannel::async_read_some(std::size_t maximum_bytes,
                                    ReadHandler handler) {
    impl_->enqueue_read(maximum_bytes, std::move(handler));
}

void SecureChannel::async_write(std::vector<std::uint8_t> plaintext,
                                WriteHandler handler) {
    impl_->enqueue_write(std::move(plaintext), std::move(handler));
}

void SecureChannel::async_shutdown_send(CompletionHandler handler) {
    impl_->begin_shutdown_send(std::move(handler));
}

void SecureChannel::async_close(CompletionHandler handler) {
    impl_->begin_close(std::move(handler));
}

void SecureChannel::cancel() {
    impl_->cancel_channel();
}

SecureChannelState SecureChannel::state() const noexcept {
    return impl_->state_.load();
}

std::optional<TlsSpkiPin> SecureChannel::remote_spki_pin() const {
    std::lock_guard<std::mutex> lock(impl_->pin_mutex_);
    return impl_->remote_pin_;
}

}  // namespace rmt::security
