#include "rmt/tunnel/connection.h"

#include <deque>
#include <utility>
#include <vector>

#include "rmt/common/log.h"

namespace rmt::tunnel {

struct TunnelConnection::Impl : public std::enable_shared_from_this<Impl> {
    struct WriteEntry {
        std::vector<std::uint8_t> data;
        std::function<void(rmt::ErrorCode)> callback;
    };

    explicit Impl(asio::io_context& io)
        : socket(io), read_buf(8192) {
        logger.set_level(rmt::common::LogLevel::Info);
    }

    Impl(asio::io_context&, asio::ip::tcp::socket&& accepted_socket)
        : socket(std::move(accepted_socket)), read_buf(8192) {
        logger.set_level(rmt::common::LogLevel::Info);

        asio::error_code ec;
        auto endpoint = socket.remote_endpoint(ec);
        if (!ec) {
            remote_address = endpoint.address().to_string() + ":"
                           + std::to_string(endpoint.port());
            state = TunnelState::Connected;
            logger.info("TunnelConnection accepted from " + remote_address);
        } else {
            logger.error("TunnelConnection accept: invalid socket ("
                         + ec.message() + ")");
        }
    }

    ~Impl() {
        close_socket();
    }

    void connect(const std::string& host, std::uint16_t port,
                 std::function<void(rmt::ErrorCode)> on_connected) {
        if (state != TunnelState::Disconnected) {
            logger.warn("TunnelConnection::connect called in wrong state");
            if (on_connected) on_connected(rmt::ErrorCode::InternalError);
            return;
        }

        state = TunnelState::Connecting;
        remote_address = host + ":" + std::to_string(port);

        asio::error_code ec;
        auto address = asio::ip::make_address(host, ec);
        if (ec) {
            logger.error("TunnelConnection connect: invalid address " + host);
            handle_error(rmt::ErrorCode::InternalError);
            if (on_connected) on_connected(rmt::ErrorCode::InternalError);
            return;
        }

        auto self = shared_from_this();
        socket.async_connect(asio::ip::tcp::endpoint(address, port),
            [self, callback = std::move(on_connected)](const asio::error_code& result) mutable {
                if (self->abandoned) return;
                if (result) {
                    self->logger.error("TunnelConnection connect failed: " + result.message());
                    self->handle_error(rmt::ErrorCode::InternalError);
                    if (callback) callback(rmt::ErrorCode::InternalError);
                    return;
                }
                if (self->tls) {
                    if (!self->tls->handshake(self->socket.native_handle())) {
                        self->logger.error("TLS handshake failed: " + self->tls->last_error());
                        self->handle_error(rmt::ErrorCode::InternalError);
                        if (callback) callback(rmt::ErrorCode::InternalError);
                        return;
                    }
                    self->logger.info("TLS handshake ok for " + self->remote_address);
                }
                self->state = TunnelState::Connected;
                self->logger.info("TunnelConnection connected to " + self->remote_address);
                if (callback) callback(rmt::ErrorCode::Ok);
                if (!self->abandoned && self->state == TunnelState::Connected) {
                    self->do_read();
                }
            });
    }

    void close() {
        if (state == TunnelState::Closed || state == TunnelState::Disconnected) return;
        logger.info("TunnelConnection closing " + remote_address);
        handle_error(rmt::ErrorCode::Normal);
    }

    void shutdown() {
        if (abandoned) return;
        abandoned = true;
        state = TunnelState::Closed;
        on_frame = nullptr;
        on_closed = nullptr;

        if (active_write) {
            active_write->callback = nullptr;
            active_write.reset();
        }
        control_queue.clear();
        data_queue.clear();
        writing = false;
        close_socket();
    }

    void send_frame(const rmt::protocol::Frame& frame,
                    std::function<void(rmt::ErrorCode)> on_sent) {
        if (state != TunnelState::Connected) {
            logger.warn("TunnelConnection send_frame on non-connected socket");
            if (on_sent) on_sent(rmt::ErrorCode::InternalError);
            return;
        }

        auto entry = std::make_shared<WriteEntry>();
        entry->data = rmt::protocol::encode_frame(frame);
        entry->callback = std::move(on_sent);

        const bool is_connection_control =
            frame.header.type == rmt::protocol::MsgHello
            || frame.header.type == rmt::protocol::MsgHelloAck
            || frame.header.type == rmt::protocol::MsgHeartbeat
            || frame.header.type == rmt::protocol::MsgHeartbeatAck
            || frame.header.type == rmt::protocol::MsgPairProvision
            || frame.header.type == rmt::protocol::MsgPairProvisionAck
            || frame.header.type == rmt::protocol::MsgProtocolError;
        auto& queue = is_connection_control ? control_queue : data_queue;
        queue.push_back(std::move(entry));

        if (!writing) do_write();
    }

    void begin_receive() {
        if (state != TunnelState::Connected) {
            logger.warn("TunnelConnection::begin_receive called in wrong state");
            return;
        }
        if (!reading) do_read();
    }

    void do_read() {
        if (abandoned || state != TunnelState::Connected || reading) return;
        reading = true;
        auto self = shared_from_this();
        socket.async_read_some(asio::buffer(read_buf),
            [self](const asio::error_code& ec, std::size_t length) {
                self->reading = false;
                if (self->abandoned) return;
                if (ec) {
                    if (ec != asio::error::operation_aborted) {
                        self->logger.error("TunnelConnection read error: " + ec.message());
                        self->handle_error(ec == asio::error::eof
                            ? rmt::ErrorCode::LocalPeerClosed
                            : rmt::ErrorCode::InternalError);
                    }
                    return;
                }

                auto result = self->decoder.consume(self->read_buf.data(), length);
                if (result.status == rmt::protocol::DecodeStatus::Disconnect
                    || result.status == rmt::protocol::DecodeStatus::ProtocolError) {
                    self->logger.error("TunnelConnection frame decode error");
                    self->handle_error(result.error);
                    return;
                }

                for (auto& frame : result.frames) {
                    if (!self->on_frame || self->state != TunnelState::Connected) break;
                    auto callback = self->on_frame;
                    callback(frame);
                }

                if (!self->abandoned && self->state == TunnelState::Connected) {
                    self->do_read();
                }
            });
    }

    void do_write() {
        if (abandoned || state != TunnelState::Connected || writing) return;

        auto& queue = !control_queue.empty() ? control_queue : data_queue;
        if (queue.empty()) return;

        auto entry = std::move(queue.front());
        queue.pop_front();
        active_write = entry;
        writing = true;

        auto self = shared_from_this();
        asio::async_write(socket, asio::buffer(entry->data),
            [self, entry](const asio::error_code& ec, std::size_t) {
                if (self->active_write == entry) self->active_write.reset();
                self->writing = false;
                if (self->abandoned) return;

                auto callback = std::move(entry->callback);
                if (ec) {
                    if (ec != asio::error::operation_aborted) {
                        self->logger.error("TunnelConnection write error: " + ec.message());
                    }
                    if (callback) callback(rmt::ErrorCode::InternalError);
                    self->handle_error(rmt::ErrorCode::InternalError);
                    return;
                }

                if (callback) callback(rmt::ErrorCode::Ok);
                if (!self->abandoned && self->state == TunnelState::Connected) {
                    self->do_write();
                }
            });
    }

    void handle_error(rmt::ErrorCode error) {
        if (state == TunnelState::Closed || state == TunnelState::Disconnected) return;

        const auto previous_state = state;
        state = TunnelState::Closed;
        decoder.reset();
        close_socket();

        if (active_write) {
            auto callback = std::move(active_write->callback);
            active_write.reset();
            if (callback) callback(error);
        }
        auto drain = [error](std::deque<std::shared_ptr<WriteEntry>>& queue) {
            while (!queue.empty()) {
                auto entry = std::move(queue.front());
                queue.pop_front();
                auto callback = std::move(entry->callback);
                if (callback) callback(error);
            }
        };
        drain(control_queue);
        drain(data_queue);
        writing = false;

        if (previous_state != TunnelState::Closed
            && previous_state != TunnelState::Disconnected && on_closed) {
            auto callback = std::move(on_closed);
            on_closed = nullptr;
            callback(error);
        }
    }

    void close_socket() {
        asio::error_code ignored;
        socket.cancel(ignored);
        socket.shutdown(asio::ip::tcp::socket::shutdown_both, ignored);
        socket.close(ignored);
    }

    asio::ip::tcp::socket socket;
    rmt::protocol::FrameDecoder decoder;
    TunnelState state = TunnelState::Disconnected;
    std::string remote_address;
    std::function<void(const rmt::protocol::Frame&)> on_frame;
    std::function<void(rmt::ErrorCode)> on_closed;
    std::deque<std::shared_ptr<WriteEntry>> control_queue;
    std::deque<std::shared_ptr<WriteEntry>> data_queue;
    std::shared_ptr<WriteEntry> active_write;
    bool writing = false;
    bool reading = false;
    bool abandoned = false;
    std::vector<std::uint8_t> read_buf;
    std::unique_ptr<rmt::security::TlsPskContext> tls;
    rmt::common::Logger logger;
};

TunnelConnection::TunnelConnection(asio::io_context& io)
    : impl_(std::make_shared<Impl>(io)) {}

TunnelConnection::TunnelConnection(asio::io_context& io,
                                   asio::ip::tcp::socket&& socket)
    : impl_(std::make_shared<Impl>(io, std::move(socket))) {}

TunnelConnection::~TunnelConnection() {
    auto impl = std::move(impl_);
    if (impl) impl->shutdown();
}

void TunnelConnection::connect(const std::string& host, std::uint16_t port,
                               std::function<void(rmt::ErrorCode)> on_connected) {
    auto impl = impl_;
    impl->connect(host, port, std::move(on_connected));
}

void TunnelConnection::close() {
    auto impl = impl_;
    impl->close();
}

void TunnelConnection::send_frame(const rmt::protocol::Frame& frame,
                                  std::function<void(rmt::ErrorCode)> on_sent) {
    auto impl = impl_;
    impl->send_frame(frame, std::move(on_sent));
}

void TunnelConnection::set_on_frame(
    std::function<void(const rmt::protocol::Frame&)> callback) {
    impl_->on_frame = std::move(callback);
}

void TunnelConnection::set_on_closed(std::function<void(rmt::ErrorCode)> callback) {
    impl_->on_closed = std::move(callback);
}

void TunnelConnection::begin_receive() {
    auto impl = impl_;
    impl->begin_receive();
}

TunnelState TunnelConnection::state() const noexcept {
    return impl_->state;
}

const std::string& TunnelConnection::remote_address() const {
    return impl_->remote_address;
}

void TunnelConnection::set_tls(std::unique_ptr<rmt::security::TlsPskContext> tls) {
    impl_->tls = std::move(tls);
}

}  // namespace rmt::tunnel
