#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <asio/ip/tcp.hpp>

#include "rmt/security/windows_tls_identity.h"

namespace rmt::security {

enum class SecureChannelRole { Client, Server };

enum class SecureChannelPeerAuthentication { Paired, Pairing };

enum class SecureChannelState {
    Created,
    Handshaking,
    PairingPending,
    Open,
    ShuttingDownSend,
    SendClosed,
    ReceiveClosed,
    Closing,
    Closed,
    Failed,
};

enum class SecureChannelErrorCode : int {
    Ok = 0,
    InvalidArgument = 1,
    InvalidState = 2,
    HandshakeTimeout = 3,
    Cancelled = 4,
    IoError = 5,
    BufferLimit = 6,
    TlsProtocol = 7,
    UnsupportedCipher = 8,
    PeerCertificate = 9,
    PinMismatch = 10,
    Exporter = 11,
    PairingRejected = 12,
    PeerClosed = 13,
    InternalError = 14,
};

struct SecureChannelError {
    SecureChannelErrorCode code = SecureChannelErrorCode::Ok;
    std::string message;
    std::uint32_t native_code = 0;

    [[nodiscard]] explicit operator bool() const noexcept {
        return code != SecureChannelErrorCode::Ok;
    }
};

struct SecureChannelOptions {
    SecureChannelRole role = SecureChannelRole::Client;
    SecureChannelPeerAuthentication peer_authentication =
        SecureChannelPeerAuthentication::Paired;
    std::shared_ptr<WindowsTlsIdentity> local_identity;
    std::optional<TlsSpkiPin> expected_remote_spki_pin;
    std::chrono::milliseconds handshake_timeout{10000};
    std::chrono::milliseconds close_timeout{2000};
    std::size_t max_handshake_ciphertext = 256U * 1024U;
    std::size_t max_pending_ciphertext = 256U * 1024U;
    std::size_t max_plaintext_buffer = 64U * 1024U;
    std::size_t max_write_queue_bytes = 1024U * 1024U;
    std::size_t max_write_size = 1024U * 1024U;
    std::size_t max_pending_reads = 16;
};

class SecureChannel {
public:
    using CompletionHandler = std::function<void(SecureChannelError)>;
    using PairingCodeHandler =
        std::function<void(SecureChannelError, std::string)>;
    using ReadHandler = std::function<void(
        SecureChannelError, std::vector<std::uint8_t>)>;
    using WriteHandler =
        std::function<void(SecureChannelError, std::size_t)>;

    [[nodiscard]] static std::shared_ptr<SecureChannel> create(
        asio::ip::tcp::socket socket, SecureChannelOptions options);

    SecureChannel(const SecureChannel&) = delete;
    SecureChannel& operator=(const SecureChannel&) = delete;
    ~SecureChannel();

    void async_handshake(CompletionHandler handler);

    // The context must be the canonical 158-byte value produced by
    // build_pairing_transcript(). It is supplied to the RFC 5705 exporter,
    // never sent over this channel and never logged.
    void async_derive_pairing_code(std::vector<std::uint8_t> context,
                                   PairingCodeHandler handler);
    // One-shot readiness probe during the manual comparison. Reports an
    // error on early disconnect, without reading or authorizing peer data.
    // Success means ciphertext is pending, never that pairing succeeded.
    void async_wait_pairing_input(CompletionHandler handler);
    void async_confirm_pairing(bool codes_match, CompletionHandler handler);

    // Read and write callbacks are always serialized on the channel strand.
    // Payload ownership is transferred to the channel so caller buffers do
    // not need to outlive initiation.
    void async_read_some(std::size_t maximum_bytes, ReadHandler handler);
    void async_write(std::vector<std::uint8_t> plaintext,
                     WriteHandler handler);

    // Sends TLS close_notify after all already accepted writes complete, then
    // shuts down the TCP send side while preserving reads until the peer also
    // closes or close_timeout expires. New writes are rejected immediately.
    void async_shutdown_send(CompletionHandler handler);

    // Completion means close_notify was handed to TCP and the local socket was
    // closed. It does not wait for an acknowledgement from the peer.
    void async_close(CompletionHandler handler);
    void cancel();

    [[nodiscard]] SecureChannelState state() const noexcept;
    [[nodiscard]] std::optional<TlsSpkiPin> remote_spki_pin() const;

private:
    struct Impl;

    explicit SecureChannel(std::shared_ptr<Impl> impl) noexcept;

    std::shared_ptr<Impl> impl_;
};

}  // namespace rmt::security
