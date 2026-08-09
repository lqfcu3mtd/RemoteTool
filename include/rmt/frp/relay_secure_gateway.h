#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>

#include "rmt/security/windows_tls_identity.h"

namespace rmt::frp {

using RelayMappingId = std::array<std::uint8_t, 16>;

enum class RelaySecureGatewayRole { RemoteM, RemoteE };

enum class RelaySecureGatewayErrorCode : int {
    Ok = 0,
    InvalidArgument = 1,
    InvalidState = 2,
    BindFailed = 3,
    ConnectFailed = 4,
    AuthenticationFailed = 5,
    MappingRejected = 6,
    StaleGeneration = 7,
    ConnectionLimit = 8,
    TargetUnavailable = 9,
    ProtocolError = 10,
    BufferLimit = 11,
    Timeout = 12,
    Cancelled = 13,
    IoError = 14,
    PeerClosed = 15,
    InternalError = 16,
};

struct RelaySecureGatewayError {
    RelaySecureGatewayErrorCode code = RelaySecureGatewayErrorCode::Ok;
    std::string message;
    std::uint32_t native_code = 0;

    [[nodiscard]] explicit operator bool() const noexcept {
        return code != RelaySecureGatewayErrorCode::Ok;
    }
};

struct RelaySecureGatewayOptions {
    RelaySecureGatewayRole role = RelaySecureGatewayRole::RemoteM;

    // The gateway itself always binds 127.0.0.1. Zero requests a dynamic
    // loopback port.
    std::uint16_t listen_port = 0;

    // RemoteM: the loopback frpc visitor endpoint.
    // RemoteE: the pre-authorized static numeric IPv4 target endpoint.
    // No target endpoint is accepted from the wire.
    asio::ip::tcp::endpoint next_hop;

    // Callers must provision a cryptographically random, opaque mapping id.
    // All-zero ids and generation zero are rejected.
    RelayMappingId mapping_id{};
    std::uint64_t generation = 0;

    std::shared_ptr<security::WindowsTlsIdentity> local_identity;
    std::optional<security::TlsSpkiPin> expected_remote_spki_pin;

    std::size_t max_connections = 128;
    // Per-operation relay buffer. This is not a wire frame size: after the
    // mapping-open exchange SecureChannel plaintext remains a transparent
    // byte stream.
    std::size_t relay_chunk_size = 16U * 1024U;
    std::chrono::milliseconds open_timeout{10000};
    std::chrono::milliseconds close_timeout{5000};

    // Invoked once when a connection terminates. It reports only an opaque
    // local session number and a stable, secret-free reason.
    std::function<void(std::uint64_t, RelaySecureGatewayError)>
        session_closed_handler;
};

class RelaySecureGateway {
public:
    using CompletionHandler =
        std::function<void(RelaySecureGatewayError)>;
    using StartHandler =
        std::function<void(RelaySecureGatewayError, std::uint16_t)>;

    [[nodiscard]] static std::shared_ptr<RelaySecureGateway> create(
        asio::io_context& io, RelaySecureGatewayOptions options);

    RelaySecureGateway(const RelaySecureGateway&) = delete;
    RelaySecureGateway& operator=(const RelaySecureGateway&) = delete;
    ~RelaySecureGateway();

    void async_start(StartHandler handler);
    void async_stop(CompletionHandler handler);
    void cancel();

    [[nodiscard]] bool running() const noexcept;
    [[nodiscard]] std::uint16_t local_port() const noexcept;
    [[nodiscard]] std::size_t active_connections() const noexcept;

private:
    struct Impl;

    explicit RelaySecureGateway(std::shared_ptr<Impl> impl) noexcept;

    std::shared_ptr<Impl> impl_;
};

}  // namespace rmt::frp
