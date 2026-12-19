#include "rmt/frp/relay_secure_gateway.h"

#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <asio.hpp>

#include "rmt/platform/exclusive_listener.h"
#include "rmt/security/secure_channel.h"

namespace rmt::frp {
namespace {

using security::SecureChannel;
using security::SecureChannelError;
using security::SecureChannelErrorCode;
using security::SecureChannelOptions;
using security::SecureChannelPeerAuthentication;
using security::SecureChannelRole;
using tcp = asio::ip::tcp;

constexpr std::array<std::uint8_t, 8> kOpenMagic{
    'R', 'M', 'T', 'M', 'A', 'P', '2', 0};
constexpr std::array<std::uint8_t, 8> kAckMagic{
    'R', 'M', 'T', 'A', 'C', 'K', '2', 0};
constexpr std::uint8_t kWireVersion = 1;
constexpr std::uint8_t kOpenType = 1;
constexpr std::uint8_t kAckType = 2;
constexpr std::uint32_t kOpenPayloadSize = 24;
constexpr std::uint32_t kAckPayloadSize = 4;
constexpr std::size_t kCommonHeaderSize = 16;
constexpr std::size_t kOpenMessageSize =
    kCommonHeaderSize + kOpenPayloadSize;
constexpr std::size_t kAckMessageSize =
    kCommonHeaderSize + kAckPayloadSize;
constexpr std::size_t kMaximumRelayChunk = 256U * 1024U;
constexpr std::size_t kMaximumConnections = 128;
constexpr std::size_t kPendingAuthenticationAllowance = 8;
constexpr std::size_t kMaximumAggregateRelayBufferBytes =
    128U * 1024U * 1024U;
constexpr std::size_t kHandshakeCiphertextBudget = 64U * 1024U;
constexpr std::size_t kPendingCiphertextBudget = 64U * 1024U;
constexpr std::size_t kMinimumChannelQueueBudget = 64U * 1024U;
constexpr std::size_t kPerSessionFixedBudget = 32U * 1024U;

RelaySecureGatewayError make_error(RelaySecureGatewayErrorCode code,
                                   std::string message,
                                   std::uint32_t native_code = 0) {
    return {code, std::move(message), native_code};
}

RelaySecureGatewayError ok_error() { return {}; }

bool is_all_zero(const RelayMappingId& value) noexcept {
    std::uint8_t combined = 0;
    for (const auto byte : value) {
        combined = static_cast<std::uint8_t>(combined | byte);
    }
    return combined == 0;
}

bool is_all_zero(const security::TlsSpkiPin& value) noexcept {
    std::uint8_t combined = 0;
    for (const auto byte : value) {
        combined = static_cast<std::uint8_t>(combined | byte);
    }
    return combined == 0;
}

bool is_valid_target(const tcp::endpoint& endpoint) noexcept {
    if (!endpoint.address().is_v4() || endpoint.port() == 0) {
        return false;
    }
    const auto address = endpoint.address().to_v4();
    return !address.is_unspecified() && !address.is_multicast() &&
           address.to_uint() != 0xffffffffU;
}

std::size_t channel_queue_budget(std::size_t relay_chunk_size) noexcept {
    return std::max(kMinimumChannelQueueBudget, relay_chunk_size * 2U);
}

bool fits_managed_buffer_budget(std::size_t max_connections,
                                std::size_t relay_chunk_size) noexcept {
    const std::size_t queue = channel_queue_budget(relay_chunk_size);
    // Authenticated sessions may simultaneously retain the handshake and
    // pending-ciphertext capacities, plaintext/write queues, the gateway
    // relay buffer, a secure-to-local payload, and one active TLS record.
    const std::size_t authenticated =
        kHandshakeCiphertextBudget + kPendingCiphertextBudget + queue * 2U +
        relay_chunk_size * 3U + kPerSessionFixedBudget;
    // The accept allowance has no authorized relay buffer yet, but it still
    // owns a SecureChannel and its bounded queues while authentication runs.
    const std::size_t pending = kHandshakeCiphertextBudget +
                                kPendingCiphertextBudget + queue * 2U +
                                kPerSessionFixedBudget;
    if (kPendingAuthenticationAllowance >
        kMaximumAggregateRelayBufferBytes / pending) {
        return false;
    }
    const std::size_t pending_total =
        kPendingAuthenticationAllowance * pending;
    const std::size_t remaining =
        kMaximumAggregateRelayBufferBytes - pending_total;
    return max_connections <= remaining / authenticated;
}

RelaySecureGatewayError validate_options(
    const RelaySecureGatewayOptions& options) {
    if (!options.local_identity ||
        !options.expected_remote_spki_pin.has_value() ||
        is_all_zero(*options.expected_remote_spki_pin)) {
        return make_error(RelaySecureGatewayErrorCode::InvalidArgument,
                          "paired TLS identity and remote pin are required");
    }
    if (is_all_zero(options.mapping_id) || options.generation == 0) {
        return make_error(RelaySecureGatewayErrorCode::InvalidArgument,
                          "mapping id and generation must be non-zero");
    }
    if (options.max_connections == 0 ||
        options.max_connections > kMaximumConnections) {
        return make_error(RelaySecureGatewayErrorCode::InvalidArgument,
                          "connection limit is outside the supported range");
    }
    if (options.relay_chunk_size == 0 ||
        options.relay_chunk_size > kMaximumRelayChunk) {
        return make_error(RelaySecureGatewayErrorCode::InvalidArgument,
                          "relay chunk size is outside the supported range");
    }
    if (!fits_managed_buffer_budget(options.max_connections,
                                    options.relay_chunk_size)) {
        return make_error(
            RelaySecureGatewayErrorCode::InvalidArgument,
            "aggregate relay buffer budget exceeds the supported limit");
    }
    if (options.open_timeout.count() <= 0 ||
        options.close_timeout.count() <= 0) {
        return make_error(RelaySecureGatewayErrorCode::InvalidArgument,
                          "gateway timeouts must be positive");
    }
    if (options.role == RelaySecureGatewayRole::RemoteM) {
        if (!options.next_hop.address().is_v4() ||
            options.next_hop.address().to_v4() !=
                asio::ip::address_v4::loopback() ||
            options.next_hop.port() == 0) {
            return make_error(
                RelaySecureGatewayErrorCode::InvalidArgument,
                "RemoteM visitor endpoint must be 127.0.0.1 with a port");
        }
    } else if (!is_valid_target(options.next_hop)) {
        return make_error(
            RelaySecureGatewayErrorCode::InvalidArgument,
            "RemoteE target must be a static numeric unicast IPv4 endpoint");
    }
    return {};
}

void encode_u16(std::vector<std::uint8_t>& bytes, std::size_t offset,
                std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value >> 8U);
    bytes[offset + 1] = static_cast<std::uint8_t>(value);
}

void encode_u32(std::vector<std::uint8_t>& bytes, std::size_t offset,
                std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value >> 24U);
    bytes[offset + 1] = static_cast<std::uint8_t>(value >> 16U);
    bytes[offset + 2] = static_cast<std::uint8_t>(value >> 8U);
    bytes[offset + 3] = static_cast<std::uint8_t>(value);
}

void encode_u64(std::vector<std::uint8_t>& bytes, std::size_t offset,
                std::uint64_t value) {
    for (std::size_t index = 0; index < 8; ++index) {
        bytes[offset + index] = static_cast<std::uint8_t>(
            value >> ((7U - index) * 8U));
    }
}

std::uint16_t decode_u16(const std::vector<std::uint8_t>& bytes,
                         std::size_t offset) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8U) |
        static_cast<std::uint16_t>(bytes[offset + 1]));
}

std::uint32_t decode_u32(const std::vector<std::uint8_t>& bytes,
                         std::size_t offset) {
    return (static_cast<std::uint32_t>(bytes[offset]) << 24U) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 8U) |
           static_cast<std::uint32_t>(bytes[offset + 3]);
}

std::uint64_t decode_u64(const std::vector<std::uint8_t>& bytes,
                         std::size_t offset) {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < 8; ++index) {
        value = (value << 8U) | bytes[offset + index];
    }
    return value;
}

void encode_common_header(std::vector<std::uint8_t>& bytes,
                          const std::array<std::uint8_t, 8>& magic,
                          std::uint8_t type, std::uint32_t payload_size) {
    std::copy(magic.begin(), magic.end(), bytes.begin());
    bytes[8] = kWireVersion;
    bytes[9] = type;
    encode_u16(bytes, 10, 0);
    encode_u32(bytes, 12, payload_size);
}

bool valid_common_header(const std::vector<std::uint8_t>& bytes,
                         const std::array<std::uint8_t, 8>& magic,
                         std::uint8_t type, std::uint32_t payload_size) {
    return bytes.size() == kCommonHeaderSize + payload_size &&
           std::equal(magic.begin(), magic.end(), bytes.begin()) &&
           bytes[8] == kWireVersion && bytes[9] == type &&
           decode_u16(bytes, 10) == 0 &&
           decode_u32(bytes, 12) == payload_size;
}

std::vector<std::uint8_t> make_open_message(
    const RelayMappingId& mapping_id, std::uint64_t generation) {
    std::vector<std::uint8_t> bytes(kOpenMessageSize, 0);
    encode_common_header(bytes, kOpenMagic, kOpenType, kOpenPayloadSize);
    std::copy(mapping_id.begin(), mapping_id.end(),
              bytes.begin() + kCommonHeaderSize);
    encode_u64(bytes, kCommonHeaderSize + mapping_id.size(), generation);
    return bytes;
}

std::vector<std::uint8_t> make_ack_message(
    RelaySecureGatewayErrorCode status) {
    std::vector<std::uint8_t> bytes(kAckMessageSize, 0);
    encode_common_header(bytes, kAckMagic, kAckType, kAckPayloadSize);
    encode_u32(bytes, kCommonHeaderSize,
               static_cast<std::uint32_t>(status));
    return bytes;
}

RelaySecureGatewayError map_secure_error(const SecureChannelError& error) {
    switch (error.code) {
        case SecureChannelErrorCode::Ok:
            return {};
        case SecureChannelErrorCode::InvalidArgument:
        case SecureChannelErrorCode::InvalidState:
            return make_error(RelaySecureGatewayErrorCode::InvalidState,
                              "secure channel rejected gateway state: " +
                                  error.message,
                              error.native_code);
        case SecureChannelErrorCode::HandshakeTimeout:
            return make_error(RelaySecureGatewayErrorCode::Timeout,
                              "secure channel handshake timed out",
                              error.native_code);
        case SecureChannelErrorCode::Cancelled:
            return make_error(RelaySecureGatewayErrorCode::Cancelled,
                              "secure channel was cancelled",
                              error.native_code);
        case SecureChannelErrorCode::BufferLimit:
            return make_error(RelaySecureGatewayErrorCode::BufferLimit,
                              "secure channel buffer limit was reached",
                              error.native_code);
        case SecureChannelErrorCode::PeerCertificate:
        case SecureChannelErrorCode::PinMismatch:
        case SecureChannelErrorCode::PairingRejected:
            return make_error(
                RelaySecureGatewayErrorCode::AuthenticationFailed,
                "secure channel peer authentication failed",
                error.native_code);
        case SecureChannelErrorCode::TlsProtocol:
        case SecureChannelErrorCode::UnsupportedCipher:
        case SecureChannelErrorCode::Exporter:
            return make_error(RelaySecureGatewayErrorCode::ProtocolError,
                              "secure channel protocol failed",
                              error.native_code);
        case SecureChannelErrorCode::PeerClosed:
            return make_error(RelaySecureGatewayErrorCode::PeerClosed,
                              "secure channel peer closed",
                              error.native_code);
        case SecureChannelErrorCode::IoError:
            return make_error(RelaySecureGatewayErrorCode::IoError,
                              "secure channel I/O failed: " + error.message,
                              error.native_code);
        case SecureChannelErrorCode::InternalError:
            return make_error(RelaySecureGatewayErrorCode::InternalError,
                              "secure channel internal failure",
                              error.native_code);
    }
    return make_error(RelaySecureGatewayErrorCode::InternalError,
                      "unknown secure channel failure", error.native_code);
}

RelaySecureGatewayError ack_status_error(std::uint32_t status) {
    const auto code = static_cast<RelaySecureGatewayErrorCode>(status);
    switch (code) {
        case RelaySecureGatewayErrorCode::Ok:
            return {};
        case RelaySecureGatewayErrorCode::MappingRejected:
            return make_error(code, "mapping id was rejected");
        case RelaySecureGatewayErrorCode::StaleGeneration:
            return make_error(code, "mapping generation was rejected");
        case RelaySecureGatewayErrorCode::ConnectionLimit:
            return make_error(code, "mapping connection limit was reached");
        case RelaySecureGatewayErrorCode::TargetUnavailable:
            return make_error(code, "authorized target is unavailable");
        case RelaySecureGatewayErrorCode::ProtocolError:
            return make_error(code, "mapping-open protocol was rejected");
        default:
            return make_error(RelaySecureGatewayErrorCode::ProtocolError,
                              "mapping ACK contains an unknown status");
    }
}

}  // namespace

struct RelaySecureGateway::Impl
    : public std::enable_shared_from_this<RelaySecureGateway::Impl> {
    struct Session;

    enum class State { Created, Running, Stopping, Stopped };

    Impl(asio::io_context& io, RelaySecureGatewayOptions options)
        : io_(io),
          strand_(asio::make_strand(io)),
          acceptor_(io),
          accept_retry_timer_(io),
          options_(std::move(options)),
          validation_error_(validate_options(options_)) {}

    void async_start(StartHandler handler);
    void async_stop(CompletionHandler handler);
    void cancel();

    void do_accept();
    void authorize(std::uint64_t session_id,
                   const RelayMappingId& mapping_id,
                   std::uint64_t generation,
                   std::function<void(RelaySecureGatewayError)> handler);
    void authorize_remote_m(
        std::uint64_t session_id,
        std::function<void(RelaySecureGatewayError)> handler);
    void session_finished(std::uint64_t session_id,
                          RelaySecureGatewayError error);
    void finish_stop_if_ready();

    asio::io_context& io_;
    asio::strand<asio::io_context::executor_type> strand_;
    tcp::acceptor acceptor_;
    asio::steady_timer accept_retry_timer_;
    RelaySecureGatewayOptions options_;
    RelaySecureGatewayError validation_error_;
    State state_ = State::Created;
    std::uint64_t next_session_id_ = 1;
    std::unordered_map<std::uint64_t, std::shared_ptr<Session>> sessions_;
    std::unordered_set<std::uint64_t> authorized_sessions_;
    std::vector<CompletionHandler> stop_handlers_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint16_t> local_port_{0};
    std::atomic<std::size_t> active_connections_{0};
};

struct RelaySecureGateway::Impl::Session
    : public std::enable_shared_from_this<
          RelaySecureGateway::Impl::Session> {
    using ExactReadHandler = std::function<void(
        RelaySecureGatewayError, std::vector<std::uint8_t>)>;

    Session(std::shared_ptr<Impl> gateway, std::uint64_t id,
            tcp::socket accepted)
        : gateway_(gateway),
          io_(gateway->io_),
          strand_(asio::make_strand(gateway->io_)),
          open_timer_(gateway->io_),
          close_timer_(gateway->io_),
          options_(gateway->options_),
          id_(id) {
        if (options_.role == RelaySecureGatewayRole::RemoteM) {
            local_socket_ =
                std::make_unique<tcp::socket>(std::move(accepted));
            transport_socket_ = std::make_unique<tcp::socket>(io_);
        } else {
            transport_socket_ =
                std::make_unique<tcp::socket>(std::move(accepted));
            local_socket_ = std::make_unique<tcp::socket>(io_);
        }
    }

    void start() {
        auto self = shared_from_this();
        asio::post(strand_, [self] { self->do_start(); });
    }

    void cancel() {
        auto self = shared_from_this();
        asio::post(strand_, [self] {
            self->finish(make_error(
                RelaySecureGatewayErrorCode::Cancelled,
                "gateway connection was cancelled"));
        });
    }

    void do_start() {
        if (finished_) {
            return;
        }
        arm_open_timer();
        if (options_.role == RelaySecureGatewayRole::RemoteM) {
            auto self = shared_from_this();
            transport_socket_->async_connect(
                options_.next_hop,
                asio::bind_executor(
                    strand_,
                    [self](const std::error_code& error) {
                        if (self->finished_) {
                            return;
                        }
                        if (error) {
                            self->finish(make_error(
                                RelaySecureGatewayErrorCode::ConnectFailed,
                                "loopback visitor connection failed",
                                static_cast<std::uint32_t>(error.value())));
                            return;
                        }
                        self->begin_secure_channel();
                    }));
            return;
        }
        begin_secure_channel();
    }

    void arm_open_timer() {
        open_timer_.expires_after(options_.open_timeout);
        auto self = shared_from_this();
        open_timer_.async_wait(asio::bind_executor(
            strand_, [self](const std::error_code& error) {
                if (!error && !self->finished_ && !self->relay_open_) {
                    self->finish(make_error(
                        RelaySecureGatewayErrorCode::Timeout,
                        "gateway open operation timed out"));
                }
            }));
    }

    void begin_secure_channel() {
        SecureChannelOptions channel_options;
        channel_options.role =
            options_.role == RelaySecureGatewayRole::RemoteM
                ? SecureChannelRole::Client
                : SecureChannelRole::Server;
        channel_options.peer_authentication =
            SecureChannelPeerAuthentication::Paired;
        channel_options.local_identity = options_.local_identity;
        channel_options.expected_remote_spki_pin =
            options_.expected_remote_spki_pin;
        channel_options.handshake_timeout = options_.open_timeout;
        channel_options.close_timeout = options_.close_timeout;
        channel_options.max_handshake_ciphertext =
            kHandshakeCiphertextBudget;
        channel_options.max_pending_ciphertext = kPendingCiphertextBudget;
        channel_options.max_plaintext_buffer =
            channel_queue_budget(options_.relay_chunk_size);
        channel_options.max_write_queue_bytes =
            channel_queue_budget(options_.relay_chunk_size);
        channel_options.max_write_size =
            std::max<std::size_t>(kOpenMessageSize,
                                  options_.relay_chunk_size);
        channel_ = SecureChannel::create(std::move(*transport_socket_),
                                         std::move(channel_options));
        transport_socket_.reset();
        auto self = shared_from_this();
        channel_->async_handshake([self](SecureChannelError error) {
            asio::post(self->strand_,
                       [self, error = std::move(error)]() mutable {
                           self->secure_handshake_completed(
                               std::move(error));
                       });
        });
    }

    void secure_handshake_completed(SecureChannelError error) {
        if (finished_) {
            return;
        }
        if (error) {
            finish(map_secure_error(error));
            return;
        }
        if (options_.role == RelaySecureGatewayRole::RemoteM) {
            reserve_remote_m_slot();
        } else {
            read_open_message();
        }
    }

    void reserve_remote_m_slot() {
        auto gateway = gateway_.lock();
        if (!gateway) {
            finish(make_error(RelaySecureGatewayErrorCode::Cancelled,
                              "gateway owner was destroyed"));
            return;
        }
        auto self = shared_from_this();
        gateway->authorize_remote_m(
            id_, [self](RelaySecureGatewayError limit_error) {
                asio::post(
                    self->strand_,
                    [self, limit_error = std::move(limit_error)]() mutable {
                        if (self->finished_) {
                            return;
                        }
                        if (limit_error) {
                            self->finish(std::move(limit_error));
                            return;
                        }
                        self->write_open_message();
                    });
            });
    }

    void write_open_message() {
        auto bytes = make_open_message(options_.mapping_id,
                                       options_.generation);
        const auto expected_size = bytes.size();
        auto self = shared_from_this();
        channel_->async_write(
            std::move(bytes),
            [self, expected_size](SecureChannelError error,
                                  std::size_t written) {
                asio::post(
                    self->strand_,
                    [self, error = std::move(error), written,
                     expected_size]() mutable {
                        if (self->finished_) {
                            return;
                        }
                        if (error || written != expected_size) {
                            self->finish(error
                                             ? map_secure_error(error)
                                             : make_error(
                                                   RelaySecureGatewayErrorCode::
                                                       IoError,
                                                   "mapping-open write was short"));
                            return;
                        }
                        self->read_ack_message();
                    });
            });
    }

    void read_open_message() {
        auto self = shared_from_this();
        async_read_exact(
            kOpenMessageSize,
            [self](RelaySecureGatewayError error,
                   std::vector<std::uint8_t> bytes) {
                if (self->finished_) {
                    return;
                }
                if (error) {
                    self->finish(std::move(error));
                    return;
                }
                if (!valid_common_header(bytes, kOpenMagic, kOpenType,
                                         kOpenPayloadSize)) {
                    self->reject_open(make_error(
                        RelaySecureGatewayErrorCode::ProtocolError,
                        "mapping-open header is invalid"));
                    return;
                }
                RelayMappingId mapping_id{};
                std::copy_n(bytes.begin() + kCommonHeaderSize,
                            mapping_id.size(), mapping_id.begin());
                const auto generation = decode_u64(
                    bytes, kCommonHeaderSize + mapping_id.size());
                auto gateway = self->gateway_.lock();
                if (!gateway) {
                    self->finish(make_error(
                        RelaySecureGatewayErrorCode::Cancelled,
                        "gateway owner was destroyed"));
                    return;
                }
                gateway->authorize(
                    self->id_, mapping_id, generation,
                    [self](RelaySecureGatewayError auth_error) {
                        asio::post(
                            self->strand_,
                            [self, auth_error = std::move(auth_error)]() mutable {
                                if (self->finished_) {
                                    return;
                                }
                                if (auth_error) {
                                    self->reject_open(
                                        std::move(auth_error));
                                    return;
                                }
                                self->connect_authorized_target();
                            });
                    });
            });
    }

    void connect_authorized_target() {
        auto self = shared_from_this();
        local_socket_->async_connect(
            options_.next_hop,
            asio::bind_executor(
                strand_, [self](const std::error_code& error) {
                    if (self->finished_) {
                        return;
                    }
                    if (error) {
                        self->reject_open(make_error(
                            RelaySecureGatewayErrorCode::TargetUnavailable,
                            "authorized target connection failed",
                            static_cast<std::uint32_t>(error.value())));
                        return;
                    }
                    self->write_ack(ok_error());
                }));
    }

    void reject_open(RelaySecureGatewayError error) {
        write_ack(std::move(error));
    }

    void write_ack(RelaySecureGatewayError result) {
        const auto status = result.code;
        auto bytes = make_ack_message(status);
        const auto expected_size = bytes.size();
        auto self = shared_from_this();
        channel_->async_write(
            std::move(bytes),
            [self, result = std::move(result), expected_size](
                SecureChannelError error, std::size_t written) mutable {
                asio::post(
                    self->strand_,
                    [self, result = std::move(result),
                     error = std::move(error), written,
                     expected_size]() mutable {
                        if (self->finished_) {
                            return;
                        }
                        if (error || written != expected_size) {
                            self->finish(error
                                             ? map_secure_error(error)
                                             : make_error(
                                                   RelaySecureGatewayErrorCode::
                                                       IoError,
                                                   "mapping ACK write was short"));
                            return;
                        }
                        if (result) {
                            self->close_after_rejection(std::move(result));
                            return;
                        }
                        self->start_relay();
                    });
            });
    }

    void close_after_rejection(RelaySecureGatewayError result) {
        arm_close_timer();
        auto self = shared_from_this();
        channel_->async_close(
            [self, result = std::move(result)](SecureChannelError) mutable {
                asio::post(self->strand_,
                           [self, result = std::move(result)]() mutable {
                               self->finish(std::move(result));
                           });
            });
    }

    void read_ack_message() {
        auto self = shared_from_this();
        async_read_exact(
            kAckMessageSize,
            [self](RelaySecureGatewayError error,
                   std::vector<std::uint8_t> bytes) {
                if (self->finished_) {
                    return;
                }
                if (error) {
                    self->finish(std::move(error));
                    return;
                }
                if (!valid_common_header(bytes, kAckMagic, kAckType,
                                         kAckPayloadSize)) {
                    self->finish(make_error(
                        RelaySecureGatewayErrorCode::ProtocolError,
                        "mapping ACK header is invalid"));
                    return;
                }
                auto status = ack_status_error(
                    decode_u32(bytes, kCommonHeaderSize));
                if (status) {
                    self->finish(std::move(status));
                    return;
                }
                self->start_relay();
            });
    }

    void async_read_exact(std::size_t size, ExactReadHandler handler) {
        if (finished_ || exact_read_handler_) {
            handler(make_error(RelaySecureGatewayErrorCode::InvalidState,
                               "overlapping secure reads are forbidden"),
                    {});
            return;
        }
        exact_read_target_ = size;
        exact_read_bytes_.clear();
        exact_read_bytes_.reserve(size);
        exact_read_handler_ = std::move(handler);
        continue_exact_read();
    }

    void continue_exact_read() {
        const auto remaining = exact_read_target_ - exact_read_bytes_.size();
        auto self = shared_from_this();
        channel_->async_read_some(
            remaining,
            [self](SecureChannelError error,
                   std::vector<std::uint8_t> bytes) {
                asio::post(
                    self->strand_,
                    [self, error = std::move(error),
                     bytes = std::move(bytes)]() mutable {
                        self->exact_read_completed(std::move(error),
                                                   std::move(bytes));
                    });
            });
    }

    void exact_read_completed(SecureChannelError error,
                              std::vector<std::uint8_t> bytes) {
        if (finished_ || !exact_read_handler_) {
            return;
        }
        if (error) {
            auto handler = std::move(exact_read_handler_);
            exact_read_handler_ = {};
            handler(map_secure_error(error), {});
            return;
        }
        if (bytes.empty() ||
            bytes.size() > exact_read_target_ - exact_read_bytes_.size()) {
            auto handler = std::move(exact_read_handler_);
            exact_read_handler_ = {};
            handler(make_error(
                        RelaySecureGatewayErrorCode::ProtocolError,
                        "secure read violated exact-length contract"),
                    {});
            return;
        }
        exact_read_bytes_.insert(exact_read_bytes_.end(), bytes.begin(),
                                 bytes.end());
        if (exact_read_bytes_.size() != exact_read_target_) {
            continue_exact_read();
            return;
        }
        auto handler = std::move(exact_read_handler_);
        auto result = std::move(exact_read_bytes_);
        exact_read_handler_ = {};
        exact_read_target_ = 0;
        handler({}, std::move(result));
    }

    void start_relay() {
        if (finished_ || relay_open_) {
            return;
        }
        try {
            relay_buffer_.resize(options_.relay_chunk_size);
        } catch (const std::bad_alloc&) {
            finish(make_error(
                RelaySecureGatewayErrorCode::BufferLimit,
                "relay buffer allocation failed"));
            return;
        }
        relay_open_ = true;
        std::error_code ignored;
        open_timer_.cancel(ignored);
        read_local();
        read_secure();
    }

    void read_local() {
        if (finished_ || local_read_eof_ || !local_socket_ ||
            !local_socket_->is_open()) {
            return;
        }
        auto self = shared_from_this();
        local_socket_->async_read_some(
            asio::buffer(relay_buffer_),
            asio::bind_executor(
                strand_, [self](const std::error_code& error,
                                std::size_t size) {
                    self->local_read_completed(error, size);
                }));
    }

    void local_read_completed(const std::error_code& error,
                              std::size_t size) {
        if (finished_) {
            return;
        }
        if (error == asio::error::operation_aborted) {
            return;
        }
        if (error == asio::error::eof || (!error && size == 0)) {
            local_read_eof_ = true;
            arm_close_timer();
            begin_secure_send_shutdown();
            return;
        }
        if (error) {
            finish(make_error(RelaySecureGatewayErrorCode::IoError,
                              "local relay read failed",
                              static_cast<std::uint32_t>(error.value())));
            return;
        }
        std::vector<std::uint8_t> bytes(relay_buffer_.begin(),
                                        relay_buffer_.begin() + size);
        auto self = shared_from_this();
        channel_->async_write(
            std::move(bytes),
            [self, size](SecureChannelError write_error,
                         std::size_t written) {
                asio::post(
                    self->strand_,
                    [self, write_error = std::move(write_error), written,
                     size]() mutable {
                        if (self->finished_) {
                            return;
                        }
                        if (write_error || written != size) {
                            self->finish(
                                write_error
                                    ? map_secure_error(write_error)
                                    : make_error(
                                          RelaySecureGatewayErrorCode::IoError,
                                          "secure relay write was short"));
                            return;
                        }
                        self->read_local();
                    });
            });
    }

    void read_secure() {
        if (finished_ || secure_read_eof_) {
            return;
        }
        auto self = shared_from_this();
        channel_->async_read_some(
            options_.relay_chunk_size,
            [self](SecureChannelError error,
                   std::vector<std::uint8_t> bytes) {
                asio::post(
                    self->strand_,
                    [self, error = std::move(error),
                     bytes = std::move(bytes)]() mutable {
                        self->secure_read_completed(std::move(error),
                                                    std::move(bytes));
                    });
            });
    }

    void secure_read_completed(SecureChannelError error,
                               std::vector<std::uint8_t> bytes) {
        if (finished_) {
            return;
        }
        if (error.code == SecureChannelErrorCode::PeerClosed) {
            secure_read_eof_ = true;
            arm_close_timer();
            if (local_socket_ && local_socket_->is_open()) {
                std::error_code ignored;
                local_socket_->shutdown(tcp::socket::shutdown_send, ignored);
            }
            maybe_finish_relay();
            return;
        }
        if (error) {
            finish(map_secure_error(error));
            return;
        }
        if (bytes.empty() || bytes.size() > options_.relay_chunk_size) {
            finish(make_error(RelaySecureGatewayErrorCode::ProtocolError,
                              "secure relay read returned an invalid size"));
            return;
        }
        auto payload =
            std::make_shared<std::vector<std::uint8_t>>(std::move(bytes));
        auto self = shared_from_this();
        asio::async_write(
            *local_socket_, asio::buffer(*payload),
            asio::bind_executor(
                strand_,
                [self, payload](const std::error_code& write_error,
                                std::size_t written) {
                    if (self->finished_) {
                        return;
                    }
                    if (write_error || written != payload->size()) {
                        self->finish(make_error(
                            RelaySecureGatewayErrorCode::IoError,
                            "local relay write failed",
                            static_cast<std::uint32_t>(
                                write_error.value())));
                        return;
                    }
                    self->read_secure();
                }));
    }

    void arm_close_timer() {
        if (close_timer_armed_ || finished_) {
            return;
        }
        close_timer_armed_ = true;
        close_timer_.expires_after(options_.close_timeout);
        auto self = shared_from_this();
        close_timer_.async_wait(asio::bind_executor(
            strand_, [self](const std::error_code& error) {
                if (!error && !self->finished_) {
                    self->finish(make_error(
                        RelaySecureGatewayErrorCode::Timeout,
                        "gateway close drain timed out"));
                }
            }));
    }

    void begin_secure_send_shutdown() {
        if (finished_ || send_shutdown_started_) {
            return;
        }
        send_shutdown_started_ = true;
        auto self = shared_from_this();
        channel_->async_shutdown_send([self](SecureChannelError error) {
            asio::post(self->strand_,
                       [self, error = std::move(error)]() mutable {
                           if (self->finished_) {
                               return;
                           }
                           if (error) {
                               self->finish(map_secure_error(error));
                               return;
                           }
                           self->send_shutdown_completed_ = true;
                           self->maybe_finish_relay();
                       });
        });
    }

    void maybe_finish_relay() {
        if (finished_ || !relay_open_) {
            return;
        }
        if (local_read_eof_ && secure_read_eof_ &&
            send_shutdown_completed_) {
            finish({});
        }
    }

    void finish(RelaySecureGatewayError error) {
        if (finished_) {
            return;
        }
        finished_ = true;
        std::error_code ignored;
        open_timer_.cancel(ignored);
        close_timer_.cancel(ignored);
        if (transport_socket_) {
            transport_socket_->cancel(ignored);
            transport_socket_->close(ignored);
        }
        if (local_socket_) {
            local_socket_->cancel(ignored);
            local_socket_->shutdown(tcp::socket::shutdown_both, ignored);
            local_socket_->close(ignored);
        }
        if (channel_) {
            channel_->cancel();
        }
        exact_read_handler_ = {};
        auto gateway = gateway_.lock();
        if (gateway) {
            gateway->session_finished(id_, std::move(error));
        }
    }

    std::weak_ptr<Impl> gateway_;
    asio::io_context& io_;
    asio::strand<asio::io_context::executor_type> strand_;
    asio::steady_timer open_timer_;
    asio::steady_timer close_timer_;
    RelaySecureGatewayOptions options_;
    std::uint64_t id_ = 0;
    std::unique_ptr<tcp::socket> local_socket_;
    std::unique_ptr<tcp::socket> transport_socket_;
    std::shared_ptr<SecureChannel> channel_;
    std::vector<std::uint8_t> relay_buffer_;
    std::vector<std::uint8_t> exact_read_bytes_;
    std::size_t exact_read_target_ = 0;
    ExactReadHandler exact_read_handler_;
    bool relay_open_ = false;
    bool local_read_eof_ = false;
    bool secure_read_eof_ = false;
    bool send_shutdown_started_ = false;
    bool send_shutdown_completed_ = false;
    bool close_timer_armed_ = false;
    bool finished_ = false;
};

void RelaySecureGateway::Impl::async_start(StartHandler handler) {
    if (!handler) {
        handler = [](RelaySecureGatewayError, std::uint16_t) {};
    }
    auto self = shared_from_this();
    asio::post(strand_, [self, handler = std::move(handler)]() mutable {
        if (self->state_ != State::Created) {
            handler(make_error(RelaySecureGatewayErrorCode::InvalidState,
                               "gateway can only be started once"),
                    0);
            return;
        }
        if (self->validation_error_) {
            self->state_ = State::Stopped;
            handler(self->validation_error_, 0);
            return;
        }
        std::error_code error;
        self->acceptor_.open(tcp::v4(), error);
        // A busy user port must fail, never share a live Windows listener.
        if (!error) error = platform::require_exclusive_listener(self->acceptor_);
        if (!error) {
            self->acceptor_.bind(
                tcp::endpoint(asio::ip::address_v4::loopback(),
                              self->options_.listen_port),
                error);
        }
        if (!error) {
            self->acceptor_.listen(asio::socket_base::max_listen_connections,
                                   error);
        }
        if (error) {
            self->state_ = State::Stopped;
            std::error_code ignored;
            self->acceptor_.close(ignored);
            handler(make_error(RelaySecureGatewayErrorCode::BindFailed,
                               "loopback gateway bind failed",
                               static_cast<std::uint32_t>(error.value())),
                    0);
            return;
        }
        const auto port = self->acceptor_.local_endpoint(error).port();
        if (error || port == 0) {
            self->state_ = State::Stopped;
            std::error_code ignored;
            self->acceptor_.close(ignored);
            handler(make_error(RelaySecureGatewayErrorCode::BindFailed,
                               "loopback gateway port lookup failed",
                               static_cast<std::uint32_t>(error.value())),
                    0);
            return;
        }
        self->state_ = State::Running;
        self->running_.store(true, std::memory_order_release);
        self->local_port_.store(port, std::memory_order_release);
        handler({}, port);
        self->do_accept();
    });
}

void RelaySecureGateway::Impl::async_stop(CompletionHandler handler) {
    if (!handler) {
        handler = [](RelaySecureGatewayError) {};
    }
    auto self = shared_from_this();
    asio::post(strand_, [self, handler = std::move(handler)]() mutable {
        if (self->state_ == State::Stopped) {
            handler({});
            return;
        }
        if (self->state_ == State::Created) {
            self->state_ = State::Stopped;
            handler({});
            return;
        }
        self->stop_handlers_.push_back(std::move(handler));
        if (self->state_ == State::Stopping) {
            return;
        }
        self->state_ = State::Stopping;
        self->running_.store(false, std::memory_order_release);
        self->local_port_.store(0, std::memory_order_release);
        std::error_code ignored;
        self->accept_retry_timer_.cancel(ignored);
        self->acceptor_.cancel(ignored);
        self->acceptor_.close(ignored);
        std::vector<std::shared_ptr<Session>> sessions;
        sessions.reserve(self->sessions_.size());
        for (const auto& entry : self->sessions_) {
            sessions.push_back(entry.second);
        }
        for (const auto& session : sessions) {
            session->cancel();
        }
        self->finish_stop_if_ready();
    });
}

void RelaySecureGateway::Impl::cancel() {
    async_stop([](RelaySecureGatewayError) {});
}

void RelaySecureGateway::Impl::do_accept() {
    if (state_ != State::Running) {
        return;
    }
    auto socket = std::make_shared<tcp::socket>(io_);
    auto self = shared_from_this();
    acceptor_.async_accept(
        *socket,
        asio::bind_executor(
            strand_, [self, socket](const std::error_code& error) mutable {
                if (self->state_ != State::Running) {
                    return;
                }
                if (!error) {
                    const auto hard_limit =
                        self->options_.max_connections +
                        kPendingAuthenticationAllowance;
                    const auto session_id = self->next_session_id_++;
                    if (self->sessions_.size() >= hard_limit) {
                        std::error_code ignored;
                        socket->close(ignored);
                        if (self->options_.session_closed_handler) {
                            self->options_.session_closed_handler(
                                session_id,
                                make_error(
                                    RelaySecureGatewayErrorCode::
                                        ConnectionLimit,
                                    "gateway connection limit was reached"));
                        }
                    } else {
                        auto session = std::make_shared<Session>(
                            self, session_id, std::move(*socket));
                        self->sessions_.emplace(session_id, session);
                        self->active_connections_.store(
                            self->sessions_.size(),
                            std::memory_order_release);
                        session->start();
                    }
                } else if (error != asio::error::operation_aborted) {
                    // Persistent descriptor/resource failures may complete
                    // immediately. Retry through a timer so they cannot form
                    // a busy accept loop.
                    self->accept_retry_timer_.expires_after(
                        std::chrono::milliseconds(100));
                    self->accept_retry_timer_.async_wait(
                        asio::bind_executor(
                            self->strand_,
                            [self](const std::error_code& timer_error) {
                                if (!timer_error) {
                                    self->do_accept();
                                }
                            }));
                    return;
                }
                self->do_accept();
            }));
}

void RelaySecureGateway::Impl::authorize_remote_m(
    std::uint64_t session_id,
    std::function<void(RelaySecureGatewayError)> handler) {
    auto self = shared_from_this();
    asio::post(strand_, [self, session_id,
                         handler = std::move(handler)]() mutable {
        if (self->state_ != State::Running ||
            self->sessions_.find(session_id) == self->sessions_.end()) {
            handler(make_error(RelaySecureGatewayErrorCode::Cancelled,
                               "gateway stopped before local authorization"));
            return;
        }
        if (self->authorized_sessions_.size() >=
            self->options_.max_connections) {
            handler(make_error(
                RelaySecureGatewayErrorCode::ConnectionLimit,
                "RemoteM connection limit was reached"));
            return;
        }
        self->authorized_sessions_.insert(session_id);
        handler({});
    });
}

void RelaySecureGateway::Impl::authorize(
    std::uint64_t session_id, const RelayMappingId& mapping_id,
    std::uint64_t generation,
    std::function<void(RelaySecureGatewayError)> handler) {
    auto self = shared_from_this();
    asio::post(
        strand_,
        [self, session_id, mapping_id, generation,
         handler = std::move(handler)]() mutable {
            if (self->state_ != State::Running ||
                self->sessions_.find(session_id) == self->sessions_.end()) {
                handler(make_error(RelaySecureGatewayErrorCode::Cancelled,
                                   "gateway stopped during authorization"));
                return;
            }
            if (mapping_id != self->options_.mapping_id) {
                handler(make_error(
                    RelaySecureGatewayErrorCode::MappingRejected,
                    "mapping id was rejected"));
                return;
            }
            if (generation != self->options_.generation) {
                handler(make_error(
                    RelaySecureGatewayErrorCode::StaleGeneration,
                    "mapping generation was rejected"));
                return;
            }
            if (self->authorized_sessions_.size() >=
                self->options_.max_connections) {
                handler(make_error(
                    RelaySecureGatewayErrorCode::ConnectionLimit,
                    "mapping connection limit was reached"));
                return;
            }
            self->authorized_sessions_.insert(session_id);
            handler({});
        });
}

void RelaySecureGateway::Impl::session_finished(
    std::uint64_t session_id, RelaySecureGatewayError error) {
    auto self = shared_from_this();
    asio::post(strand_, [self, session_id, error = std::move(error)]() mutable {
        const auto found = self->sessions_.find(session_id);
        if (found == self->sessions_.end()) {
            return;
        }
        self->authorized_sessions_.erase(session_id);
        self->sessions_.erase(found);
        self->active_connections_.store(self->sessions_.size(),
                                        std::memory_order_release);
        if (self->options_.session_closed_handler) {
            self->options_.session_closed_handler(session_id,
                                                  std::move(error));
        }
        self->finish_stop_if_ready();
    });
}

void RelaySecureGateway::Impl::finish_stop_if_ready() {
    if (state_ != State::Stopping || !sessions_.empty()) {
        return;
    }
    state_ = State::Stopped;
    authorized_sessions_.clear();
    active_connections_.store(0, std::memory_order_release);
    auto handlers = std::move(stop_handlers_);
    stop_handlers_.clear();
    for (auto& handler : handlers) {
        handler({});
    }
}

std::shared_ptr<RelaySecureGateway> RelaySecureGateway::create(
    asio::io_context& io, RelaySecureGatewayOptions options) {
    return std::shared_ptr<RelaySecureGateway>(
        new RelaySecureGateway(
            std::make_shared<Impl>(io, std::move(options))));
}

RelaySecureGateway::RelaySecureGateway(std::shared_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

RelaySecureGateway::~RelaySecureGateway() {
    if (impl_) {
        impl_->cancel();
    }
}

void RelaySecureGateway::async_start(StartHandler handler) {
    impl_->async_start(std::move(handler));
}

void RelaySecureGateway::async_stop(CompletionHandler handler) {
    impl_->async_stop(std::move(handler));
}

void RelaySecureGateway::cancel() { impl_->cancel(); }

bool RelaySecureGateway::running() const noexcept {
    return impl_->running_.load(std::memory_order_acquire);
}

std::uint16_t RelaySecureGateway::local_port() const noexcept {
    return impl_->local_port_.load(std::memory_order_acquire);
}

std::size_t RelaySecureGateway::active_connections() const noexcept {
    return impl_->active_connections_.load(std::memory_order_acquire);
}

}  // namespace rmt::frp
