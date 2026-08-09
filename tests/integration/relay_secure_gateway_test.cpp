#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <asio.hpp>

#include "rmt/frp/relay_secure_gateway.h"
#include "rmt/security/secure_channel.h"
#include "rmt/security/windows_tls_identity.h"
#include "rmt/test.h"

namespace {

using rmt::frp::RelayMappingId;
using rmt::frp::RelaySecureGateway;
using rmt::frp::RelaySecureGatewayError;
using rmt::frp::RelaySecureGatewayErrorCode;
using rmt::frp::RelaySecureGatewayOptions;
using rmt::frp::RelaySecureGatewayRole;
using rmt::security::TlsSpkiPin;
using rmt::security::WindowsTlsIdentity;
using tcp = asio::ip::tcp;

constexpr auto kTestTimeout = std::chrono::seconds(15);

bool run_until(asio::io_context& io, const std::function<bool()>& predicate,
               std::chrono::steady_clock::duration timeout = kTestTimeout) {
    if (predicate()) {
        return true;
    }
    auto expired = std::make_shared<bool>(false);
    auto timer = std::make_shared<asio::steady_timer>(io);
    timer->expires_after(timeout);
    timer->async_wait([expired, timer](const std::error_code& error) {
        if (!error) {
            *expired = true;
        }
    });
    while (!predicate() && !*expired) {
        io.restart();
        io.run_one();
    }
    std::error_code ignored;
    timer->cancel(ignored);
    return predicate();
}

std::shared_ptr<WindowsTlsIdentity> create_identity() {
    auto result = WindowsTlsIdentity::create();
    auto* identity = rmt::security::windows_tls_identity_value(result);
    RMT_CHECK_MSG(identity != nullptr,
                  "failed to create gateway test TLS identity");
    if (identity == nullptr) {
        return {};
    }
    return std::make_shared<WindowsTlsIdentity>(std::move(*identity));
}

RelayMappingId mapping_id(std::uint8_t seed) {
    RelayMappingId result{};
    for (std::size_t index = 0; index < result.size(); ++index) {
        result[index] = static_cast<std::uint8_t>(seed + index * 17U);
    }
    return result;
}

struct EventLog {
    std::vector<RelaySecureGatewayErrorCode> codes;
    std::vector<std::string> messages;

    bool contains(RelaySecureGatewayErrorCode code) const {
        return std::find(codes.begin(), codes.end(), code) != codes.end();
    }
};

class HalfCloseTarget
    : public std::enable_shared_from_this<HalfCloseTarget> {
public:
    struct Connection
        : public std::enable_shared_from_this<Connection> {
        Connection(tcp::socket socket, std::vector<std::uint8_t> response,
                   bool echo_request)
            : socket(std::move(socket)),
              response(std::move(response)),
              echo_request(echo_request) {}

        void start() { read(); }

        void read() {
            auto self = shared_from_this();
            socket.async_read_some(
                asio::buffer(buffer),
                [self](const std::error_code& error, std::size_t size) {
                    if (!error && size != 0) {
                        self->request.insert(self->request.end(),
                                             self->buffer.begin(),
                                             self->buffer.begin() + size);
                        self->read();
                        return;
                    }
                    if (error == asio::error::eof) {
                        self->write_response();
                    }
                });
        }

        void write_response() {
            if (echo_request) {
                response = request;
            }
            auto self = shared_from_this();
            asio::async_write(
                socket, asio::buffer(response),
                [self](const std::error_code& error, std::size_t written) {
                    self->write_error = error;
                    self->written = written;
                    std::error_code ignored;
                    self->socket.shutdown(tcp::socket::shutdown_send,
                                          ignored);
                    self->done = true;
                });
        }

        tcp::socket socket;
        std::array<std::uint8_t, 4096> buffer{};
        std::vector<std::uint8_t> request;
        std::vector<std::uint8_t> response;
        bool echo_request = false;
        bool done = false;
        std::size_t written = 0;
        std::error_code write_error;
    };

    HalfCloseTarget(asio::io_context& io,
                    std::vector<std::uint8_t> response = {},
                    bool echo_request = true)
        : acceptor_(io,
                    tcp::endpoint(asio::ip::address_v4::loopback(), 0)),
          response_(std::move(response)),
          echo_request_(echo_request) {}

    void start() { accept(); }

    std::uint16_t port() const { return acceptor_.local_endpoint().port(); }

    std::size_t accepted() const { return connections_.size(); }

    const std::vector<std::uint8_t>& request(std::size_t index = 0) const {
        return connections_[index]->request;
    }

    bool done(std::size_t index = 0) const {
        return index < connections_.size() && connections_[index]->done;
    }

    void close() {
        std::error_code ignored;
        acceptor_.close(ignored);
        for (const auto& connection : connections_) {
            connection->socket.close(ignored);
        }
    }

private:
    void accept() {
        auto socket = std::make_shared<tcp::socket>(
            static_cast<asio::io_context&>(acceptor_.get_executor().context()));
        auto self = shared_from_this();
        acceptor_.async_accept(
            *socket, [self, socket](const std::error_code& error) mutable {
                if (!error) {
                    auto connection = std::make_shared<Connection>(
                        std::move(*socket), self->response_,
                        self->echo_request_);
                    self->connections_.push_back(connection);
                    connection->start();
                    self->accept();
                }
            });
    }

    tcp::acceptor acceptor_;
    std::vector<std::uint8_t> response_;
    bool echo_request_ = true;
    std::vector<std::shared_ptr<Connection>> connections_;
};

std::uint8_t stream_byte(std::size_t offset) {
    return static_cast<std::uint8_t>(offset * 29U + 11U);
}

class StreamingEchoTarget
    : public std::enable_shared_from_this<StreamingEchoTarget> {
public:
    explicit StreamingEchoTarget(asio::io_context& io)
        : acceptor_(io,
                    tcp::endpoint(asio::ip::address_v4::loopback(), 0)),
          socket_(io) {}

    void start() {
        auto self = shared_from_this();
        acceptor_.async_accept(
            socket_, [self](const std::error_code& error) {
                self->accept_error_ = error;
                if (!error) {
                    self->accepted_ = true;
                    self->read();
                }
            });
    }

    std::uint16_t port() const { return acceptor_.local_endpoint().port(); }
    bool accepted() const { return accepted_; }
    bool done() const { return done_; }
    bool valid() const { return valid_; }
    std::size_t received() const { return received_; }

    void close() {
        std::error_code ignored;
        acceptor_.close(ignored);
        socket_.close(ignored);
    }

private:
    void read() {
        auto self = shared_from_this();
        socket_.async_read_some(
            asio::buffer(buffer_),
            [self](const std::error_code& error, std::size_t size) {
                if (!error && size != 0) {
                    for (std::size_t index = 0; index < size; ++index) {
                        if (self->buffer_[index] !=
                            stream_byte(self->received_ + index)) {
                            self->valid_ = false;
                        }
                    }
                    self->received_ += size;
                    self->write_echo(size);
                    return;
                }
                if (error == asio::error::eof) {
                    std::error_code ignored;
                    self->socket_.shutdown(tcp::socket::shutdown_send,
                                           ignored);
                    self->done_ = true;
                } else {
                    self->valid_ = false;
                    self->done_ = true;
                }
            });
    }

    void write_echo(std::size_t size) {
        auto self = shared_from_this();
        asio::async_write(
            socket_, asio::buffer(buffer_.data(), size),
            [self, size](const std::error_code& error,
                         std::size_t written) {
                if (error || written != size) {
                    self->valid_ = false;
                    self->done_ = true;
                    return;
                }
                self->read();
            });
    }

    tcp::acceptor acceptor_;
    tcp::socket socket_;
    std::array<std::uint8_t, 64U * 1024U> buffer_{};
    std::error_code accept_error_;
    std::size_t received_ = 0;
    bool accepted_ = false;
    bool done_ = false;
    bool valid_ = true;
};

class StreamingClient
    : public std::enable_shared_from_this<StreamingClient> {
public:
    StreamingClient(tcp::socket socket, std::size_t total,
                    std::chrono::milliseconds read_delay)
        : socket_(std::move(socket)),
          read_timer_(socket_.get_executor()),
          total_(total),
          read_delay_(read_delay) {}

    void start() {
        write_next();
        read_next();
    }

    bool done() const { return done_; }
    bool valid() const { return valid_; }
    std::size_t sent() const { return sent_; }
    std::size_t received() const { return received_; }

private:
    void write_next() {
        if (sent_ == total_) {
            std::error_code ignored;
            socket_.shutdown(tcp::socket::shutdown_send, ignored);
            send_closed_ = true;
            return;
        }
        const auto size = std::min(write_buffer_.size(), total_ - sent_);
        for (std::size_t index = 0; index < size; ++index) {
            write_buffer_[index] = stream_byte(sent_ + index);
        }
        auto self = shared_from_this();
        asio::async_write(
            socket_, asio::buffer(write_buffer_.data(), size),
            [self, size](const std::error_code& error,
                         std::size_t written) {
                if (error || written != size) {
                    self->valid_ = false;
                    self->done_ = true;
                    return;
                }
                self->sent_ += written;
                self->write_next();
            });
    }

    void read_next() {
        auto self = shared_from_this();
        socket_.async_read_some(
            asio::buffer(read_buffer_),
            [self](const std::error_code& error, std::size_t size) {
                if (!error && size != 0) {
                    for (std::size_t index = 0; index < size; ++index) {
                        if (self->read_buffer_[index] !=
                            stream_byte(self->received_ + index)) {
                            self->valid_ = false;
                        }
                    }
                    self->received_ += size;
                    if (self->received_ > self->total_) {
                        self->valid_ = false;
                    }
                    if (self->read_delay_.count() == 0) {
                        self->read_next();
                    } else {
                        self->read_timer_.expires_after(self->read_delay_);
                        self->read_timer_.async_wait(
                            [self](const std::error_code& timer_error) {
                                if (timer_error) {
                                    self->valid_ = false;
                                    self->done_ = true;
                                    return;
                                }
                                self->read_next();
                            });
                    }
                    return;
                }
                self->read_error_ = error;
                self->done_ = true;
                if (error != asio::error::eof ||
                    self->received_ != self->total_ ||
                    !self->send_closed_) {
                    self->valid_ = false;
                }
            });
    }

    tcp::socket socket_;
    asio::steady_timer read_timer_;
    std::array<std::uint8_t, 64U * 1024U> write_buffer_{};
    std::array<std::uint8_t, 64U * 1024U> read_buffer_{};
    std::error_code read_error_;
    std::size_t total_ = 0;
    std::chrono::milliseconds read_delay_{0};
    std::size_t sent_ = 0;
    std::size_t received_ = 0;
    bool send_closed_ = false;
    bool done_ = false;
    bool valid_ = true;
};

struct ClientExchange
    : public std::enable_shared_from_this<ClientExchange> {
    ClientExchange(tcp::socket socket, std::vector<std::uint8_t> request)
        : socket(std::move(socket)), request(std::move(request)) {}

    void start() {
        auto self = shared_from_this();
        asio::async_write(
            socket, asio::buffer(request),
            [self](const std::error_code& error, std::size_t written) {
                self->write_error = error;
                self->written = written;
                if (!error) {
                    std::error_code ignored;
                    self->socket.shutdown(tcp::socket::shutdown_send,
                                          ignored);
                }
            });
        read();
    }

    void read() {
        auto self = shared_from_this();
        socket.async_read_some(
            asio::buffer(buffer),
            [self](const std::error_code& error, std::size_t size) {
                if (!error && size != 0) {
                    self->response.insert(self->response.end(),
                                          self->buffer.begin(),
                                          self->buffer.begin() + size);
                    self->read();
                    return;
                }
                self->read_error = error;
                self->done = true;
            });
    }

    tcp::socket socket;
    std::vector<std::uint8_t> request;
    std::vector<std::uint8_t> response;
    std::array<std::uint8_t, 3072> buffer{};
    std::size_t written = 0;
    bool done = false;
    std::error_code write_error;
    std::error_code read_error;
};

struct GatewayPair {
    std::shared_ptr<RelaySecureGateway> remote_m;
    std::shared_ptr<RelaySecureGateway> remote_e;
    std::shared_ptr<EventLog> m_events = std::make_shared<EventLog>();
    std::shared_ptr<EventLog> e_events = std::make_shared<EventLog>();
};

RelaySecureGatewayOptions base_options(
    RelaySecureGatewayRole role,
    const std::shared_ptr<WindowsTlsIdentity>& local_identity,
    const TlsSpkiPin& remote_pin, const RelayMappingId& id,
    std::uint64_t generation, tcp::endpoint next_hop,
    const std::shared_ptr<EventLog>& events) {
    RelaySecureGatewayOptions options;
    options.role = role;
    options.next_hop = std::move(next_hop);
    options.mapping_id = id;
    options.generation = generation;
    options.local_identity = local_identity;
    options.expected_remote_spki_pin = remote_pin;
    options.open_timeout = std::chrono::seconds(5);
    options.close_timeout = std::chrono::seconds(15);
    options.relay_chunk_size = 64U * 1024U;
    options.session_closed_handler =
        [events](std::uint64_t, RelaySecureGatewayError error) {
            events->codes.push_back(error.code);
            events->messages.push_back(error.message);
        };
    return options;
}

bool start_gateway(asio::io_context& io,
                   const std::shared_ptr<RelaySecureGateway>& gateway) {
    auto done = std::make_shared<bool>(false);
    auto error = std::make_shared<RelaySecureGatewayError>();
    gateway->async_start(
        [done, error](RelaySecureGatewayError result, std::uint16_t) {
            *error = std::move(result);
            *done = true;
        });
    const bool completed = run_until(io, [done] { return *done; });
    RMT_CHECK_MSG(completed, "gateway start timed out");
    RMT_CHECK(!*error);
    RMT_CHECK(gateway->running());
    RMT_CHECK(gateway->local_port() != 0);
    return completed && !*error;
}

GatewayPair start_pair_with_limits(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity,
    tcp::endpoint target, RelayMappingId m_id, RelayMappingId e_id,
    std::uint64_t m_generation, std::uint64_t e_generation,
    std::size_t remote_m_max_connections,
    std::size_t remote_e_max_connections,
    std::optional<TlsSpkiPin> m_expected_pin = std::nullopt) {
    GatewayPair pair;
    auto e_options = base_options(
        RelaySecureGatewayRole::RemoteE, remote_e_identity,
        remote_m_identity->spki_pin(), e_id, e_generation, target,
        pair.e_events);
    e_options.max_connections = remote_e_max_connections;
    pair.remote_e = RelaySecureGateway::create(io, std::move(e_options));
    if (!start_gateway(io, pair.remote_e)) {
        return pair;
    }
    auto m_options = base_options(
        RelaySecureGatewayRole::RemoteM, remote_m_identity,
        m_expected_pin.value_or(remote_e_identity->spki_pin()), m_id,
        m_generation,
        tcp::endpoint(asio::ip::address_v4::loopback(),
                      pair.remote_e->local_port()),
        pair.m_events);
    m_options.max_connections = remote_m_max_connections;
    pair.remote_m = RelaySecureGateway::create(io, std::move(m_options));
    (void)start_gateway(io, pair.remote_m);
    return pair;
}

GatewayPair start_pair(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity,
    tcp::endpoint target, RelayMappingId m_id, RelayMappingId e_id,
    std::uint64_t m_generation = 7, std::uint64_t e_generation = 7,
    std::size_t max_connections = 128,
    std::optional<TlsSpkiPin> m_expected_pin = std::nullopt) {
    return start_pair_with_limits(
        io, remote_m_identity, remote_e_identity, std::move(target), m_id,
        e_id, m_generation, e_generation, max_connections, max_connections,
        std::move(m_expected_pin));
}

void stop_pair(asio::io_context& io, GatewayPair& pair) {
    auto callbacks = std::make_shared<int>(0);
    if (pair.remote_m) {
        pair.remote_m->async_stop(
            [callbacks](RelaySecureGatewayError error) {
                RMT_CHECK(!error);
                ++*callbacks;
            });
    }
    if (pair.remote_e) {
        pair.remote_e->async_stop(
            [callbacks](RelaySecureGatewayError error) {
                RMT_CHECK(!error);
                ++*callbacks;
            });
    }
    RMT_CHECK_MSG(run_until(io, [callbacks] { return *callbacks == 2; }),
                  "gateway pair stop timed out");
}

tcp::socket connect_user(asio::io_context& io,
                         const GatewayPair& pair) {
    tcp::socket socket(io);
    std::error_code error;
    socket.connect(
        tcp::endpoint(asio::ip::address_v4::loopback(),
                      pair.remote_m->local_port()),
        error);
    RMT_CHECK(!error);
    return socket;
}

void test_transparent_large_data_and_half_close(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity) {
    auto target = std::make_shared<HalfCloseTarget>(io);
    target->start();
    const auto id = mapping_id(0x31);
    auto pair = start_pair(
        io, remote_m_identity, remote_e_identity,
        tcp::endpoint(asio::ip::address_v4::loopback(), target->port()), id,
        id);

    std::vector<std::uint8_t> payload(2U * 1024U * 1024U);
    for (std::size_t index = 0; index < payload.size(); ++index) {
        payload[index] = static_cast<std::uint8_t>(index * 29U + 11U);
    }
    auto exchange = std::make_shared<ClientExchange>(
        connect_user(io, pair), payload);
    exchange->start();
    RMT_CHECK_MSG(run_until(io, [exchange] { return exchange->done; }),
                  "large transparent half-close exchange timed out");
    RMT_CHECK(!exchange->write_error);
    RMT_CHECK(exchange->written == payload.size());
    RMT_CHECK(exchange->read_error == asio::error::eof);
    if (exchange->response != payload) {
        std::printf("large exchange response: expected=%zu actual=%zu read=%d\n",
                    payload.size(), exchange->response.size(),
                    exchange->read_error.value());
    }
    if (!pair.m_events->contains(RelaySecureGatewayErrorCode::Ok) ||
        !pair.e_events->contains(RelaySecureGatewayErrorCode::Ok)) {
        std::printf("large exchange events: M=");
        for (const auto code : pair.m_events->codes) {
            std::printf("%d,", static_cast<int>(code));
        }
        std::printf(" E=");
        for (const auto code : pair.e_events->codes) {
            std::printf("%d,", static_cast<int>(code));
        }
        std::printf("\n");
        for (const auto& message : pair.m_events->messages) {
            std::printf("M message=%s\n", message.c_str());
        }
        for (const auto& message : pair.e_events->messages) {
            std::printf("E message=%s\n", message.c_str());
        }
    }
    RMT_CHECK(exchange->response == payload);
    RMT_CHECK(target->accepted() == 1);
    RMT_CHECK(target->request() == payload);
    RMT_CHECK(target->done());
    RMT_CHECK_MSG(
        run_until(io, [&pair] {
            return pair.remote_m->active_connections() == 0 &&
                   pair.remote_e->active_connections() == 0;
        }),
        "graceful gateway sessions did not drain");
    RMT_CHECK(pair.m_events->contains(RelaySecureGatewayErrorCode::Ok));
    RMT_CHECK(pair.e_events->contains(RelaySecureGatewayErrorCode::Ok));
    stop_pair(io, pair);
    target->close();
}

void test_exact_payload_boundaries(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity) {
    const std::array<std::size_t, 3> sizes{
        1U, 16U * 1024U, 64U * 1024U};
    for (std::size_t case_index = 0; case_index < sizes.size(); ++case_index) {
        auto target = std::make_shared<HalfCloseTarget>(io);
        target->start();
        const auto id = mapping_id(
            static_cast<std::uint8_t>(0x34U + case_index));
        auto pair = start_pair(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            id, id);
        std::vector<std::uint8_t> payload(sizes[case_index]);
        for (std::size_t index = 0; index < payload.size(); ++index) {
            payload[index] =
                static_cast<std::uint8_t>(index * 17U + case_index + 3U);
        }
        auto exchange = std::make_shared<ClientExchange>(
            connect_user(io, pair), payload);
        exchange->start();
        RMT_CHECK_MSG(run_until(io, [exchange] { return exchange->done; }),
                      "exact-size half-close exchange timed out");
        RMT_CHECK(!exchange->write_error);
        RMT_CHECK(exchange->written == payload.size());
        RMT_CHECK(exchange->read_error == asio::error::eof);
        RMT_CHECK(exchange->response == payload);
        RMT_CHECK(target->accepted() == 1);
        RMT_CHECK(target->request() == payload);
        RMT_CHECK_MSG(
            run_until(io, [&pair] {
                return pair.remote_m->active_connections() == 0 &&
                       pair.remote_e->active_connections() == 0;
            }),
            "exact-size gateway sessions did not drain");
        stop_pair(io, pair);
        target->close();
    }
}

void test_streaming_100_mib_equivalent_data_plane(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity) {
    constexpr std::size_t kTransferSize = 100U * 1024U * 1024U;
    auto target = std::make_shared<StreamingEchoTarget>(io);
    target->start();
    const auto id = mapping_id(0x39);
    auto pair = start_pair(
        io, remote_m_identity, remote_e_identity,
        tcp::endpoint(asio::ip::address_v4::loopback(), target->port()), id,
        id);
    auto client = std::make_shared<StreamingClient>(
        connect_user(io, pair), kTransferSize,
        std::chrono::milliseconds(1));
    client->start();
    RMT_CHECK_MSG(
        run_until(io, [client] { return client->done(); },
                  std::chrono::seconds(45)),
        "100 MiB streaming gateway exchange timed out");
    RMT_CHECK(client->valid());
    RMT_CHECK(client->sent() == kTransferSize);
    RMT_CHECK(client->received() == kTransferSize);
    RMT_CHECK(target->accepted());
    RMT_CHECK(target->done());
    RMT_CHECK(target->valid());
    RMT_CHECK(target->received() == kTransferSize);
    stop_pair(io, pair);
    target->close();
}

void test_mapping_generation_and_pin_rejection(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity) {
    {
        auto target = std::make_shared<HalfCloseTarget>(io);
        target->start();
        auto pair = start_pair(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            mapping_id(0x41), mapping_id(0x42));
        auto user = connect_user(io, pair);
        RMT_CHECK_MSG(
            run_until(io, [&pair] {
                return pair.m_events->contains(
                           RelaySecureGatewayErrorCode::MappingRejected) &&
                       pair.e_events->contains(
                           RelaySecureGatewayErrorCode::MappingRejected);
            }),
            "wrong mapping id was not rejected");
        RMT_CHECK(target->accepted() == 0);
        stop_pair(io, pair);
        target->close();
    }
    {
        auto target = std::make_shared<HalfCloseTarget>(io);
        target->start();
        const auto id = mapping_id(0x51);
        auto pair = start_pair(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            id, id, 10, 11);
        auto user = connect_user(io, pair);
        RMT_CHECK_MSG(
            run_until(io, [&pair] {
                return pair.m_events->contains(
                           RelaySecureGatewayErrorCode::StaleGeneration) &&
                       pair.e_events->contains(
                           RelaySecureGatewayErrorCode::StaleGeneration);
            }),
            "stale mapping generation was not rejected");
        RMT_CHECK(target->accepted() == 0);
        stop_pair(io, pair);
        target->close();
    }
    {
        auto target = std::make_shared<HalfCloseTarget>(io);
        target->start();
        const auto id = mapping_id(0x61);
        TlsSpkiPin wrong_pin = remote_e_identity->spki_pin();
        wrong_pin[0] ^= 0x80U;
        auto pair = start_pair(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            id, id, 7, 7, 128, wrong_pin);
        auto user = connect_user(io, pair);
        RMT_CHECK_MSG(
            run_until(io, [&pair] {
                return pair.m_events->contains(
                    RelaySecureGatewayErrorCode::AuthenticationFailed);
            }),
            "wrong RemoteE pin was not rejected");
        RMT_CHECK(target->accepted() == 0);
        stop_pair(io, pair);
        target->close();
    }
}

void test_malformed_mapping_open_rejected(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity) {
    auto target = std::make_shared<HalfCloseTarget>(io);
    target->start();
    auto events = std::make_shared<EventLog>();
    const auto id = mapping_id(0x69);
    auto options = base_options(
        RelaySecureGatewayRole::RemoteE, remote_e_identity,
        remote_m_identity->spki_pin(), id, 9,
        tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
        events);
    auto gateway = RelaySecureGateway::create(io, std::move(options));
    RMT_CHECK(start_gateway(io, gateway));

    for (int variant = 0; variant < 3; ++variant) {
        tcp::socket socket(io);
        socket.connect(tcp::endpoint(asio::ip::address_v4::loopback(),
                                     gateway->local_port()));
        rmt::security::SecureChannelOptions channel_options;
        channel_options.role = rmt::security::SecureChannelRole::Client;
        channel_options.peer_authentication =
            rmt::security::SecureChannelPeerAuthentication::Paired;
        channel_options.local_identity = remote_m_identity;
        channel_options.expected_remote_spki_pin =
            remote_e_identity->spki_pin();
        channel_options.handshake_timeout = std::chrono::seconds(5);
        auto channel = rmt::security::SecureChannel::create(
            std::move(socket), std::move(channel_options));
        auto handshake_done = std::make_shared<bool>(false);
        auto handshake_error =
            std::make_shared<rmt::security::SecureChannelError>();
        channel->async_handshake(
            [handshake_done, handshake_error](
                rmt::security::SecureChannelError error) {
                *handshake_error = std::move(error);
                *handshake_done = true;
            });
        RMT_CHECK(run_until(io, [handshake_done] {
            return *handshake_done;
        }));
        RMT_CHECK(!*handshake_error);

        std::vector<std::uint8_t> open(40, 0);
        const std::array<std::uint8_t, 8> magic{
            'R', 'M', 'T', 'M', 'A', 'P', '2', 0};
        std::copy(magic.begin(), magic.end(), open.begin());
        open[8] = 1;
        open[9] = 1;
        open[15] = 24;
        std::copy(id.begin(), id.end(), open.begin() + 16);
        open[39] = 9;
        if (variant == 0) {
            open[9] = 0x7f;
        } else if (variant == 1) {
            open[11] = 1;
        } else {
            open[15] = 25;
            open.push_back(0xa5);
        }

        auto write_done = std::make_shared<bool>(false);
        auto write_error =
            std::make_shared<rmt::security::SecureChannelError>();
        channel->async_write(
            std::move(open),
            [write_done, write_error](
                rmt::security::SecureChannelError error, std::size_t) {
                *write_error = std::move(error);
                *write_done = true;
            });
        RMT_CHECK(run_until(io, [write_done] { return *write_done; }));
        RMT_CHECK(!*write_error);

        auto ack_done = std::make_shared<bool>(false);
        auto ack_error =
            std::make_shared<rmt::security::SecureChannelError>();
        auto ack = std::make_shared<std::vector<std::uint8_t>>();
        channel->async_read_some(
            20, [ack_done, ack_error, ack](
                    rmt::security::SecureChannelError error,
                    std::vector<std::uint8_t> bytes) {
                *ack_error = std::move(error);
                *ack = std::move(bytes);
                *ack_done = true;
            });
        RMT_CHECK(run_until(io, [ack_done] { return *ack_done; }));
        RMT_CHECK(!*ack_error);
        RMT_CHECK(ack->size() == 20);
        if (ack->size() == 20) {
            const std::array<std::uint8_t, 8> ack_magic{
                'R', 'M', 'T', 'A', 'C', 'K', '2', 0};
            RMT_CHECK(std::equal(ack_magic.begin(), ack_magic.end(),
                                 ack->begin()));
            RMT_CHECK((*ack)[8] == 1);
            RMT_CHECK((*ack)[9] == 2);
            RMT_CHECK((*ack)[10] == 0 && (*ack)[11] == 0);
            RMT_CHECK((*ack)[12] == 0 && (*ack)[13] == 0 &&
                      (*ack)[14] == 0 && (*ack)[15] == 4);
            RMT_CHECK((*ack)[16] == 0 && (*ack)[17] == 0 &&
                      (*ack)[18] == 0 &&
                      (*ack)[19] == static_cast<std::uint8_t>(
                                          RelaySecureGatewayErrorCode::
                                              ProtocolError));
        }
        RMT_CHECK_MSG(
            run_until(io, [events, variant] {
                return events->codes.size() >
                           static_cast<std::size_t>(variant) &&
                       events->codes.back() ==
                           RelaySecureGatewayErrorCode::ProtocolError;
            }),
            "malformed mapping-open did not produce protocol rejection");
        channel->cancel();
    }
    RMT_CHECK(target->accepted() == 0);
    auto stopped = std::make_shared<bool>(false);
    gateway->async_stop([stopped](RelaySecureGatewayError error) {
        RMT_CHECK(!error);
        *stopped = true;
    });
    RMT_CHECK(run_until(io, [stopped] { return *stopped; }));
    target->close();
}

void test_target_limit_timeout_cancel_and_concurrent_stop(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity) {
    {
        tcp::acceptor unused(
            io, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
        const auto unused_port = unused.local_endpoint().port();
        unused.close();
        const auto id = mapping_id(0x71);
        auto pair = start_pair(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), unused_port), id,
            id);
        auto user = connect_user(io, pair);
        RMT_CHECK_MSG(
            run_until(io, [&pair] {
                return pair.m_events->contains(
                           RelaySecureGatewayErrorCode::TargetUnavailable) &&
                       pair.e_events->contains(
                           RelaySecureGatewayErrorCode::TargetUnavailable);
            }),
            "unavailable authorized target was not rejected");
        stop_pair(io, pair);
    }
    {
        auto target = std::make_shared<HalfCloseTarget>(io);
        target->start();
        const auto id = mapping_id(0x81);
        auto pair = start_pair_with_limits(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            id, id, 7, 7, 2, 1);
        auto first = connect_user(io, pair);
        RMT_CHECK_MSG(run_until(io, [target] {
                          return target->accepted() == 1;
                      }),
                      "first authorized target was not connected");
        auto second = connect_user(io, pair);
        RMT_CHECK_MSG(
            run_until(io, [&pair] {
                return pair.m_events->contains(
                           RelaySecureGatewayErrorCode::ConnectionLimit) &&
                       pair.e_events->contains(
                           RelaySecureGatewayErrorCode::ConnectionLimit);
            }),
            "second connection did not receive an explicit limit rejection");
        RMT_CHECK(target->accepted() == 1);

        auto callbacks = std::make_shared<int>(0);
        pair.remote_m->async_stop(
            [callbacks](RelaySecureGatewayError error) {
                RMT_CHECK(!error);
                ++*callbacks;
            });
        pair.remote_m->async_stop(
            [callbacks](RelaySecureGatewayError error) {
                RMT_CHECK(!error);
                ++*callbacks;
            });
        pair.remote_e->async_stop(
            [callbacks](RelaySecureGatewayError error) {
                RMT_CHECK(!error);
                ++*callbacks;
            });
        pair.remote_e->async_stop(
            [callbacks](RelaySecureGatewayError error) {
                RMT_CHECK(!error);
                ++*callbacks;
            });
        RMT_CHECK_MSG(run_until(io, [callbacks] {
                          return *callbacks == 4;
                      }),
                      "concurrent gateway stop callbacks timed out");
        RMT_CHECK(*callbacks == 4);
        RMT_CHECK(!pair.remote_m->running());
        RMT_CHECK(!pair.remote_e->running());
        RMT_CHECK(pair.remote_m->active_connections() == 0);
        RMT_CHECK(pair.remote_e->active_connections() == 0);
        const auto m_event_count = pair.m_events->codes.size();
        const auto e_event_count = pair.e_events->codes.size();
        auto drain_done = std::make_shared<bool>(false);
        auto drain_timer = std::make_shared<asio::steady_timer>(io);
        drain_timer->expires_after(std::chrono::milliseconds(100));
        drain_timer->async_wait(
            [drain_done, drain_timer](const std::error_code&) {
                *drain_done = true;
            });
        RMT_CHECK(run_until(io, [drain_done] { return *drain_done; }));
        RMT_CHECK(pair.m_events->codes.size() == m_event_count);
        RMT_CHECK(pair.e_events->codes.size() == e_event_count);
        target->close();
    }
    {
        auto target = std::make_shared<HalfCloseTarget>(io);
        target->start();
        const auto id = mapping_id(0x89);
        auto pair = start_pair_with_limits(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            id, id, 7, 7, 1, 2);
        auto first = connect_user(io, pair);
        RMT_CHECK_MSG(run_until(io, [target] {
                          return target->accepted() == 1;
                      }),
                      "first RemoteM slot did not reach the target");
        const auto e_events_before = pair.e_events->codes.size();
        auto second = connect_user(io, pair);
        RMT_CHECK_MSG(
            run_until(io, [&pair] {
                return pair.m_events->contains(
                    RelaySecureGatewayErrorCode::ConnectionLimit);
            }),
            "RemoteM did not reject before sending a second mapping-open");
        auto settle_done = std::make_shared<bool>(false);
        auto settle_timer = std::make_shared<asio::steady_timer>(io);
        settle_timer->expires_after(std::chrono::milliseconds(200));
        settle_timer->async_wait(
            [settle_done, settle_timer](const std::error_code&) {
                *settle_done = true;
            });
        RMT_CHECK(run_until(io, [settle_done] { return *settle_done; }));
        RMT_CHECK(target->accepted() == 1);
        RMT_CHECK(pair.e_events->codes.size() == e_events_before + 1U);
        if (pair.e_events->codes.size() == e_events_before + 1U) {
            RMT_CHECK(pair.e_events->codes.back() !=
                      RelaySecureGatewayErrorCode::ConnectionLimit);
        }
        stop_pair(io, pair);
        target->close();
    }
    {
        tcp::acceptor silent_acceptor(
            io, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
        auto silent_socket = std::make_shared<tcp::socket>(io);
        silent_acceptor.async_accept(
            *silent_socket, [silent_socket](const std::error_code&) {});
        auto events = std::make_shared<EventLog>();
        auto options = base_options(
            RelaySecureGatewayRole::RemoteM, remote_m_identity,
            remote_e_identity->spki_pin(), mapping_id(0x91), 7,
            silent_acceptor.local_endpoint(), events);
        options.open_timeout = std::chrono::milliseconds(100);
        auto gateway = RelaySecureGateway::create(io, std::move(options));
        RMT_CHECK(start_gateway(io, gateway));
        tcp::socket user(io);
        user.connect(tcp::endpoint(asio::ip::address_v4::loopback(),
                                   gateway->local_port()));
        RMT_CHECK_MSG(run_until(io, [events] {
                          return events->contains(
                              RelaySecureGatewayErrorCode::Timeout);
                      }),
                      "silent visitor handshake did not time out");
        auto stopped = std::make_shared<bool>(false);
        gateway->async_stop([stopped](RelaySecureGatewayError error) {
            RMT_CHECK(!error);
            *stopped = true;
        });
        RMT_CHECK(run_until(io, [stopped] { return *stopped; }));
        std::error_code ignored;
        silent_acceptor.close(ignored);
        silent_socket->close(ignored);
    }
}

void test_abrupt_disconnect_and_gateway_restart(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity) {
    {
        auto target = std::make_shared<HalfCloseTarget>(io);
        target->start();
        const auto id = mapping_id(0x97);
        auto pair = start_pair(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            id, id);
        auto user = connect_user(io, pair);
        RMT_CHECK_MSG(run_until(io, [target] {
                          return target->accepted() == 1;
                      }),
                      "abrupt-disconnect session did not finish authorization");
        std::array<std::uint8_t, 4096> partial{};
        std::error_code error;
        const std::size_t sent = user.send(asio::buffer(partial), 0, error);
        RMT_CHECK(!error);
        RMT_CHECK(sent == partial.size());
        asio::socket_base::linger reset_on_close(true, 0);
        user.set_option(reset_on_close, error);
        RMT_CHECK(!error);
        user.close(error);
        RMT_CHECK(!error);
        RMT_CHECK_MSG(
            run_until(io, [&pair] {
                return pair.remote_m->active_connections() == 0 &&
                       pair.remote_e->active_connections() == 0 &&
                       !pair.m_events->codes.empty() &&
                       !pair.e_events->codes.empty();
            }),
            "abrupt user disconnect did not drain both gateways");
        RMT_CHECK(target->accepted() == 1);
        RMT_CHECK(!pair.m_events->codes.empty());
        RMT_CHECK(!pair.e_events->codes.empty());
        stop_pair(io, pair);
        target->close();
    }
    {
        auto target = std::make_shared<HalfCloseTarget>(io);
        target->start();
        const auto id = mapping_id(0x9a);
        auto first = start_pair(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            id, id, 7, 7);
        RMT_CHECK(first.remote_m->running());
        RMT_CHECK(first.remote_e->running());
        stop_pair(io, first);

        auto restarted = start_pair(
            io, remote_m_identity, remote_e_identity,
            tcp::endpoint(asio::ip::address_v4::loopback(), target->port()),
            id, id, 8, 8);
        std::vector<std::uint8_t> payload(16U * 1024U, 0x5a);
        auto exchange = std::make_shared<ClientExchange>(
            connect_user(io, restarted), payload);
        exchange->start();
        RMT_CHECK_MSG(run_until(io, [exchange] { return exchange->done; }),
                      "restarted gateway pair exchange timed out");
        RMT_CHECK(!exchange->write_error);
        RMT_CHECK(exchange->response == payload);
        RMT_CHECK(target->accepted() == 1);
        RMT_CHECK_MSG(
            run_until(io, [&restarted] {
                return restarted.remote_m->active_connections() == 0 &&
                       restarted.remote_e->active_connections() == 0;
            }),
            "restarted gateway sessions did not drain");
        stop_pair(io, restarted);
        target->close();
    }
}

void test_strict_start_validation(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& identity) {
    RelaySecureGatewayOptions options;
    options.role = RelaySecureGatewayRole::RemoteM;
    options.next_hop = tcp::endpoint(asio::ip::address_v4::any(), 1234);
    options.mapping_id = mapping_id(0xa1);
    options.generation = 1;
    options.local_identity = identity;
    options.expected_remote_spki_pin = identity->spki_pin();
    auto gateway = RelaySecureGateway::create(io, std::move(options));
    auto done = std::make_shared<bool>(false);
    auto result = std::make_shared<RelaySecureGatewayError>();
    gateway->async_start(
        [done, result](RelaySecureGatewayError error, std::uint16_t port) {
            *result = std::move(error);
            RMT_CHECK(port == 0);
            *done = true;
        });
    RMT_CHECK(run_until(io, [done] { return *done; }));
    RMT_CHECK(result->code == RelaySecureGatewayErrorCode::InvalidArgument);
    RMT_CHECK(!gateway->running());

    auto empty_handler_options = RelaySecureGatewayOptions{};
    empty_handler_options.role = RelaySecureGatewayRole::RemoteM;
    empty_handler_options.next_hop =
        tcp::endpoint(asio::ip::address_v4::any(), 1234);
    empty_handler_options.mapping_id = mapping_id(0xa2);
    empty_handler_options.generation = 1;
    empty_handler_options.local_identity = identity;
    empty_handler_options.expected_remote_spki_pin = identity->spki_pin();
    auto empty_handler_gateway = RelaySecureGateway::create(
        io, std::move(empty_handler_options));
    empty_handler_gateway->async_start({});
    auto drained = std::make_shared<bool>(false);
    auto timer = std::make_shared<asio::steady_timer>(io);
    timer->expires_after(std::chrono::milliseconds(10));
    timer->async_wait([drained, timer](const std::error_code&) {
        *drained = true;
    });
    RMT_CHECK(run_until(io, [drained] { return *drained; }));
    empty_handler_gateway->async_stop({});
    RMT_CHECK(!empty_handler_gateway->running());

    auto aggregate_options = base_options(
        RelaySecureGatewayRole::RemoteM, identity, identity->spki_pin(),
        mapping_id(0xa3), 1,
        tcp::endpoint(asio::ip::address_v4::loopback(), 1234),
        std::make_shared<EventLog>());
    aggregate_options.max_connections = 4096;
    aggregate_options.relay_chunk_size = 256U * 1024U;
    auto aggregate_gateway = RelaySecureGateway::create(
        io, std::move(aggregate_options));
    auto aggregate_done = std::make_shared<bool>(false);
    auto aggregate_error = std::make_shared<RelaySecureGatewayError>();
    aggregate_gateway->async_start(
        [aggregate_done, aggregate_error](RelaySecureGatewayError error,
                                           std::uint16_t port) {
            *aggregate_error = std::move(error);
            RMT_CHECK(port == 0);
            *aggregate_done = true;
        });
    RMT_CHECK(run_until(io, [aggregate_done] { return *aggregate_done; }));
    RMT_CHECK(aggregate_error->code ==
              RelaySecureGatewayErrorCode::InvalidArgument);

    auto budget_options = base_options(
        RelaySecureGatewayRole::RemoteM, identity, identity->spki_pin(),
        mapping_id(0xa4), 1,
        tcp::endpoint(asio::ip::address_v4::loopback(), 1234),
        std::make_shared<EventLog>());
    budget_options.max_connections = 128;
    budget_options.relay_chunk_size = 256U * 1024U;
    auto budget_gateway = RelaySecureGateway::create(
        io, std::move(budget_options));
    auto budget_done = std::make_shared<bool>(false);
    auto budget_error = std::make_shared<RelaySecureGatewayError>();
    budget_gateway->async_start(
        [budget_done, budget_error](RelaySecureGatewayError error,
                                     std::uint16_t port) {
            *budget_error = std::move(error);
            RMT_CHECK(port == 0);
            *budget_done = true;
        });
    RMT_CHECK(run_until(io, [budget_done] { return *budget_done; }));
    RMT_CHECK(budget_error->code ==
              RelaySecureGatewayErrorCode::InvalidArgument);

    auto supported_options = base_options(
        RelaySecureGatewayRole::RemoteM, identity, identity->spki_pin(),
        mapping_id(0xa5), 1,
        tcp::endpoint(asio::ip::address_v4::loopback(), 1234),
        std::make_shared<EventLog>());
    supported_options.max_connections = 128;
    supported_options.relay_chunk_size = 64U * 1024U;
    auto supported_gateway = RelaySecureGateway::create(
        io, std::move(supported_options));
    auto supported_done = std::make_shared<bool>(false);
    auto supported_error = std::make_shared<RelaySecureGatewayError>();
    supported_gateway->async_start(
        [supported_done, supported_error](RelaySecureGatewayError error,
                                           std::uint16_t port) {
            *supported_error = std::move(error);
            RMT_CHECK(port != 0);
            *supported_done = true;
        });
    RMT_CHECK(run_until(io, [supported_done] { return *supported_done; }));
    RMT_CHECK(!*supported_error);
    auto stop_done = std::make_shared<bool>(false);
    supported_gateway->async_stop(
        [stop_done](RelaySecureGatewayError error) {
            RMT_CHECK(!error);
            *stop_done = true;
        });
    RMT_CHECK(run_until(io, [stop_done] { return *stop_done; }));
}

}  // namespace

int main() {
    asio::io_context io;
    auto remote_m_identity = create_identity();
    auto remote_e_identity = create_identity();
    if (!remote_m_identity || !remote_e_identity) {
        return 1;
    }

    test_strict_start_validation(io, remote_m_identity);
    test_transparent_large_data_and_half_close(
        io, remote_m_identity, remote_e_identity);
    test_exact_payload_boundaries(
        io, remote_m_identity, remote_e_identity);
    test_streaming_100_mib_equivalent_data_plane(
        io, remote_m_identity, remote_e_identity);
    test_mapping_generation_and_pin_rejection(
        io, remote_m_identity, remote_e_identity);
    test_malformed_mapping_open_rejected(
        io, remote_m_identity, remote_e_identity);
    test_target_limit_timeout_cancel_and_concurrent_stop(
        io, remote_m_identity, remote_e_identity);
    test_abrupt_disconnect_and_gateway_restart(
        io, remote_m_identity, remote_e_identity);

    auto& context = rmt::test::ctx();
    std::printf("relay_secure_gateway_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
