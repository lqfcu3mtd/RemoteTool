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

#include "rmt/security/pairing_transcript.h"
#include "rmt/security/secure_channel.h"
#include "rmt/security/windows_tls_identity.h"
#include "rmt/test.h"

namespace {

using rmt::security::PairingTranscriptInput;
using rmt::security::SecureChannel;
using rmt::security::SecureChannelError;
using rmt::security::SecureChannelErrorCode;
using rmt::security::SecureChannelOptions;
using rmt::security::SecureChannelPeerAuthentication;
using rmt::security::SecureChannelRole;
using rmt::security::SecureChannelState;
using rmt::security::TlsSpkiPin;
using rmt::security::WindowsTlsIdentity;
using tcp = asio::ip::tcp;

constexpr auto kOperationTimeout = std::chrono::seconds(10);

bool run_until(asio::io_context& io, const std::function<bool()>& predicate,
               std::chrono::steady_clock::duration timeout) {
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
    WindowsTlsIdentity* identity =
        rmt::security::windows_tls_identity_value(result);
    RMT_CHECK_MSG(identity != nullptr, "failed to create test TLS identity");
    if (identity == nullptr) {
        return {};
    }
    return std::make_shared<WindowsTlsIdentity>(std::move(*identity));
}

struct CapturingProxy : public std::enable_shared_from_this<CapturingProxy> {
    CapturingProxy(tcp::socket client_side, tcp::socket server_side)
        : client_side(std::move(client_side)),
          server_side(std::move(server_side)) {}

    void start() {
        relay_client_to_server();
        relay_server_to_client();
    }

    void pause_client_to_server() noexcept {
        client_to_server_paused = true;
    }

    void resume_client_to_server() {
        if (!client_to_server_paused) {
            return;
        }
        client_to_server_paused = false;
        if (paused_client_bytes.empty()) {
            relay_client_to_server();
            return;
        }
        auto self = shared_from_this();
        auto bytes = std::make_shared<std::vector<std::uint8_t>>(
            std::move(paused_client_bytes));
        asio::async_write(
            server_side, asio::buffer(*bytes),
            [self, bytes](const std::error_code& write_error,
                          std::size_t /*written*/) {
                if (write_error) {
                    self->close();
                    return;
                }
                self->relay_client_to_server();
            });
    }

    void tamper_next_client_record() noexcept {
        tamper_client_to_server = true;
        tamper_client_bytes_to_skip = 5;
    }

    void append_after_next_client_record() noexcept {
        append_after_client_record = true;
        buffered_client_record.clear();
    }

    void relay_client_to_server() {
        auto self = shared_from_this();
        client_side.async_read_some(
            asio::buffer(client_buffer),
            [self](const std::error_code& error, std::size_t size) {
                if (error || size == 0) {
                    std::error_code ignored;
                    self->server_side.shutdown(tcp::socket::shutdown_send,
                                               ignored);
                    return;
                }
                if (self->append_after_client_record) {
                    self->buffered_client_record.insert(
                        self->buffered_client_record.end(),
                        self->client_buffer.begin(),
                        self->client_buffer.begin() + size);
                    if (self->buffered_client_record.size() < 5) {
                        self->relay_client_to_server();
                        return;
                    }
                    const std::size_t record_size =
                        5U +
                        (static_cast<std::size_t>(
                             self->buffered_client_record[3])
                         << 8U) +
                        self->buffered_client_record[4];
                    if (record_size > 64U * 1024U + 5U) {
                        self->close();
                        return;
                    }
                    if (self->buffered_client_record.size() < record_size) {
                        self->relay_client_to_server();
                        return;
                    }
                    auto bytes =
                        std::make_shared<std::vector<std::uint8_t>>(
                            std::move(self->buffered_client_record));
                    bytes->insert(bytes->end(), {0xdeU, 0xadU, 0xbeU,
                                                 0xefU, 0x01U});
                    self->client_to_server.insert(
                        self->client_to_server.end(), bytes->begin(),
                        bytes->end());
                    self->append_after_client_record = false;
                    asio::async_write(
                        self->server_side, asio::buffer(*bytes),
                        [self, bytes](const std::error_code& write_error,
                                      std::size_t /*written*/) {
                            if (write_error) {
                                self->close();
                                return;
                            }
                            self->relay_client_to_server();
                        });
                    return;
                }
                if (self->tamper_client_to_server) {
                    if (size > self->tamper_client_bytes_to_skip) {
                        self->client_buffer[self->tamper_client_bytes_to_skip] ^=
                            0x01U;
                        self->tamper_client_to_server = false;
                    } else {
                        self->tamper_client_bytes_to_skip -= size;
                    }
                }
                self->client_to_server.insert(
                    self->client_to_server.end(), self->client_buffer.begin(),
                    self->client_buffer.begin() + size);
                auto bytes = std::make_shared<std::vector<std::uint8_t>>(
                    self->client_buffer.begin(),
                    self->client_buffer.begin() + size);
                if (self->client_to_server_paused) {
                    self->paused_client_bytes = *bytes;
                    return;
                }
                asio::async_write(
                    self->server_side, asio::buffer(*bytes),
                    [self, bytes](const std::error_code& write_error,
                                  std::size_t /*written*/) {
                        if (write_error) {
                            self->close();
                            return;
                        }
                        self->relay_client_to_server();
                    });
            });
    }

    void relay_server_to_client() {
        auto self = shared_from_this();
        server_side.async_read_some(
            asio::buffer(server_buffer),
            [self](const std::error_code& error, std::size_t size) {
                if (error || size == 0) {
                    std::error_code ignored;
                    self->client_side.shutdown(tcp::socket::shutdown_send,
                                               ignored);
                    return;
                }
                self->server_to_client.insert(
                    self->server_to_client.end(), self->server_buffer.begin(),
                    self->server_buffer.begin() + size);
                auto bytes = std::make_shared<std::vector<std::uint8_t>>(
                    self->server_buffer.begin(),
                    self->server_buffer.begin() + size);
                asio::async_write(
                    self->client_side, asio::buffer(*bytes),
                    [self, bytes](const std::error_code& write_error,
                                  std::size_t /*written*/) {
                        if (write_error) {
                            self->close();
                            return;
                        }
                        self->relay_server_to_client();
                    });
            });
    }

    void close() {
        std::error_code ignored;
        client_side.close(ignored);
        server_side.close(ignored);
    }

    tcp::socket client_side;
    tcp::socket server_side;
    std::array<std::uint8_t, 7> client_buffer{};
    std::array<std::uint8_t, 7> server_buffer{};
    std::vector<std::uint8_t> client_to_server;
    std::vector<std::uint8_t> server_to_client;
    bool client_to_server_paused = false;
    std::vector<std::uint8_t> paused_client_bytes;
    bool tamper_client_to_server = false;
    std::size_t tamper_client_bytes_to_skip = 0;
    bool append_after_client_record = false;
    std::vector<std::uint8_t> buffered_client_record;
};

struct ProxiedSockets {
    tcp::socket client;
    tcp::socket server;
    std::shared_ptr<CapturingProxy> proxy;
};

ProxiedSockets make_proxied_sockets(asio::io_context& io) {
    tcp::acceptor server_acceptor(
        io, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    tcp::acceptor proxy_acceptor(
        io, tcp::endpoint(asio::ip::address_v4::loopback(), 0));

    tcp::socket client(io);
    client.connect(proxy_acceptor.local_endpoint());
    tcp::socket proxy_client(io);
    proxy_acceptor.accept(proxy_client);

    tcp::socket proxy_server(io);
    proxy_server.connect(server_acceptor.local_endpoint());
    tcp::socket server(io);
    server_acceptor.accept(server);

    auto proxy = std::make_shared<CapturingProxy>(
        std::move(proxy_client), std::move(proxy_server));
    proxy->start();
    return {std::move(client), std::move(server), std::move(proxy)};
}

std::pair<tcp::socket, tcp::socket> make_direct_sockets(
    asio::io_context& io) {
    tcp::acceptor acceptor(
        io, tcp::endpoint(asio::ip::address_v4::loopback(), 0));
    tcp::socket client(io);
    client.connect(acceptor.local_endpoint());
    tcp::socket server(io);
    acceptor.accept(server);
    return {std::move(client), std::move(server)};
}

SecureChannelOptions pairing_options(
    SecureChannelRole role,
    const std::shared_ptr<WindowsTlsIdentity>& identity) {
    SecureChannelOptions options;
    options.role = role;
    options.peer_authentication = SecureChannelPeerAuthentication::Pairing;
    options.local_identity = identity;
    options.handshake_timeout = std::chrono::seconds(5);
    return options;
}

SecureChannelOptions paired_options(
    SecureChannelRole role,
    const std::shared_ptr<WindowsTlsIdentity>& identity,
    const TlsSpkiPin& expected_remote_pin) {
    SecureChannelOptions options;
    options.role = role;
    options.peer_authentication = SecureChannelPeerAuthentication::Paired;
    options.local_identity = identity;
    options.expected_remote_spki_pin = expected_remote_pin;
    options.handshake_timeout = std::chrono::seconds(5);
    return options;
}

struct HandshakeResult {
    int callback_count = 0;
    SecureChannelError client_error;
    SecureChannelError server_error;
};

HandshakeResult handshake_pair(
    asio::io_context& io, const std::shared_ptr<SecureChannel>& client,
    const std::shared_ptr<SecureChannel>& server,
    bool diagnose_errors = true) {
    auto result = std::make_shared<HandshakeResult>();
    client->async_handshake([result](SecureChannelError error) {
        result->client_error = std::move(error);
        ++result->callback_count;
    });
    server->async_handshake([result](SecureChannelError error) {
        result->server_error = std::move(error);
        ++result->callback_count;
    });
    const bool completed = run_until(
        io, [result] { return result->callback_count == 2; },
        kOperationTimeout);
    RMT_CHECK_MSG(completed, "TLS handshake pair timed out");
    if (diagnose_errors && result->client_error) {
        std::fprintf(stderr,
                     "client handshake error: code=%d native=%u message=%s\n",
                     static_cast<int>(result->client_error.code),
                     result->client_error.native_code,
                     result->client_error.message.c_str());
    }
    if (diagnose_errors && result->server_error) {
        std::fprintf(stderr,
                     "server handshake error: code=%d native=%u message=%s\n",
                     static_cast<int>(result->server_error.code),
                     result->server_error.native_code,
                     result->server_error.message.c_str());
    }
    return *result;
}

PairingTranscriptInput make_pairing_input(
    const TlsSpkiPin& remote_m_pin, const TlsSpkiPin& remote_e_pin) {
    PairingTranscriptInput input;
    for (std::size_t index = 0; index < input.session_id.size(); ++index) {
        input.session_id[index] = static_cast<std::uint8_t>(index + 1);
    }
    input.remote_m_spki_pin = remote_m_pin;
    input.remote_e_spki_pin = remote_e_pin;
    for (std::size_t index = 0; index < input.remote_m_nonce.size(); ++index) {
        input.remote_m_nonce[index] =
            static_cast<std::uint8_t>(0x20U + index);
        input.remote_e_nonce[index] =
            static_cast<std::uint8_t>(0x80U + index);
    }
    return input;
}

std::vector<std::uint8_t> pairing_context(
    const PairingTranscriptInput& input) {
    auto result = rmt::security::build_pairing_transcript(input);
    auto* context = std::get_if<std::vector<std::uint8_t>>(&result);
    RMT_CHECK_MSG(context != nullptr, "failed to build pairing context");
    return context == nullptr ? std::vector<std::uint8_t>{} : *context;
}

struct CodePairResult {
    int callback_count = 0;
    SecureChannelError client_error;
    SecureChannelError server_error;
    std::string client_code;
    std::string server_code;
};

struct DataTransferResult {
    int callback_count = 0;
    SecureChannelError client_error;
    SecureChannelError server_error;
    std::size_t client_size = 0;
    std::size_t server_size = 0;
};

CodePairResult derive_code_pair(
    asio::io_context& io, const std::shared_ptr<SecureChannel>& client,
    const std::shared_ptr<SecureChannel>& server,
    const std::vector<std::uint8_t>& context) {
    auto result = std::make_shared<CodePairResult>();
    client->async_derive_pairing_code(
        context, [result](SecureChannelError error, std::string code) {
            result->client_error = std::move(error);
            result->client_code = std::move(code);
            ++result->callback_count;
        });
    server->async_derive_pairing_code(
        context, [result](SecureChannelError error, std::string code) {
            result->server_error = std::move(error);
            result->server_code = std::move(code);
            ++result->callback_count;
        });
    const bool completed = run_until(
        io, [result] { return result->callback_count == 2; },
        kOperationTimeout);
    RMT_CHECK_MSG(completed, "pairing exporter timed out");
    return *result;
}

struct ReadCollector : public std::enable_shared_from_this<ReadCollector> {
    ReadCollector(std::shared_ptr<SecureChannel> channel,
                  std::size_t target_size, std::size_t fragment_size)
        : channel(std::move(channel)),
          target_size(target_size),
          fragment_size(fragment_size) {}

    void start() { read_next(); }

    void read_next() {
        const std::size_t remaining = target_size - bytes.size();
        auto self = shared_from_this();
        channel->async_read_some(
            std::min(fragment_size, remaining),
            [self](SecureChannelError read_error,
                   std::vector<std::uint8_t> chunk) {
                ++self->callback_count;
                if (read_error) {
                    self->error = std::move(read_error);
                    self->done = true;
                    return;
                }
                self->bytes.insert(self->bytes.end(), chunk.begin(),
                                   chunk.end());
                if (self->bytes.size() == self->target_size) {
                    self->done = true;
                    return;
                }
                if (self->bytes.size() > self->target_size || chunk.empty()) {
                    self->error = {SecureChannelErrorCode::InternalError,
                                   "invalid test read progress", 0};
                    self->done = true;
                    return;
                }
                self->read_next();
            });
    }

    std::shared_ptr<SecureChannel> channel;
    std::size_t target_size = 0;
    std::size_t fragment_size = 0;
    int callback_count = 0;
    bool done = false;
    SecureChannelError error;
    std::vector<std::uint8_t> bytes;
};

bool contains_sequence(const std::vector<std::uint8_t>& haystack,
                       const std::vector<std::uint8_t>& needle) {
    return std::search(haystack.begin(), haystack.end(), needle.begin(),
                       needle.end()) != haystack.end();
}

void test_pairing_data_and_close(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& remote_m_identity,
    const std::shared_ptr<WindowsTlsIdentity>& remote_e_identity) {
    auto sockets = make_proxied_sockets(io);
    auto client_options =
        pairing_options(SecureChannelRole::Client, remote_m_identity);
    client_options.max_write_queue_bytes = 256U * 1024U;
    auto client = SecureChannel::create(
        std::move(sockets.client), std::move(client_options));
    auto server = SecureChannel::create(
        std::move(sockets.server),
        pairing_options(SecureChannelRole::Server, remote_e_identity));

    auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(handshake.callback_count == 2);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);
    RMT_CHECK(client->state() == SecureChannelState::PairingPending);
    RMT_CHECK(server->state() == SecureChannelState::PairingPending);
    RMT_CHECK(client->remote_spki_pin() == remote_e_identity->spki_pin());
    RMT_CHECK(server->remote_spki_pin() == remote_m_identity->spki_pin());

    auto gated = std::make_shared<DataTransferResult>();
    client->async_read_some(
        1, [gated](SecureChannelError error,
                   std::vector<std::uint8_t> /*data*/) {
            gated->client_error = std::move(error);
            ++gated->callback_count;
        });
    server->async_write(
        std::vector<std::uint8_t>{0x31U},
        [gated](SecureChannelError error, std::size_t /*written*/) {
            gated->server_error = std::move(error);
            ++gated->callback_count;
        });
    RMT_CHECK_MSG(run_until(io, [gated] { return gated->callback_count == 2; },
                            kOperationTimeout),
                  "PairingPending read/write gate callbacks timed out");
    RMT_CHECK(gated->client_error.code ==
              SecureChannelErrorCode::InvalidState);
    RMT_CHECK(gated->server_error.code ==
              SecureChannelErrorCode::InvalidState);
    RMT_CHECK(client->state() == SecureChannelState::PairingPending);
    RMT_CHECK(server->state() == SecureChannelState::PairingPending);

    auto invalid_context = std::make_shared<CodePairResult>();
    client->async_derive_pairing_code(
        std::vector<std::uint8_t>(rmt::security::kPairingContextSize),
        [invalid_context](SecureChannelError error, std::string /*code*/) {
            invalid_context->client_error = std::move(error);
            ++invalid_context->callback_count;
        });
    RMT_CHECK_MSG(run_until(io,
                            [invalid_context] {
                                return invalid_context->callback_count == 1;
                            },
                            kOperationTimeout),
                  "invalid pairing context callback timed out");
    RMT_CHECK(invalid_context->client_error.code ==
              SecureChannelErrorCode::InvalidArgument);
    RMT_CHECK(client->state() == SecureChannelState::PairingPending);

    const auto input = make_pairing_input(remote_m_identity->spki_pin(),
                                          remote_e_identity->spki_pin());
    const auto context = pairing_context(input);
    auto mismatched_identity_input = input;
    mismatched_identity_input.remote_e_spki_pin[0] ^= 0x40U;
    auto mismatched_identity_codes = derive_code_pair(
        io, client, server, pairing_context(mismatched_identity_input));
    RMT_CHECK(mismatched_identity_codes.client_error.code ==
              SecureChannelErrorCode::InvalidArgument);
    RMT_CHECK(mismatched_identity_codes.server_error.code ==
              SecureChannelErrorCode::InvalidArgument);
    RMT_CHECK(client->state() == SecureChannelState::PairingPending);
    RMT_CHECK(server->state() == SecureChannelState::PairingPending);

    auto codes = derive_code_pair(io, client, server, context);
    RMT_CHECK(codes.callback_count == 2);
    RMT_CHECK(!codes.client_error);
    RMT_CHECK(!codes.server_error);
    RMT_CHECK(codes.client_code.size() == 6);
    RMT_CHECK(codes.client_code == codes.server_code);

    bool alternate_context_changed_code = false;
    for (std::size_t variant = 0; variant < 4; ++variant) {
        auto changed_input = input;
        changed_input.remote_e_nonce[variant] ^=
            static_cast<std::uint8_t>(0x51U + variant);
        auto changed_codes = derive_code_pair(
            io, client, server, pairing_context(changed_input));
        RMT_CHECK(!changed_codes.client_error);
        RMT_CHECK(!changed_codes.server_error);
        RMT_CHECK(changed_codes.client_code == changed_codes.server_code);
        alternate_context_changed_code =
            alternate_context_changed_code ||
            changed_codes.client_code != codes.client_code;
    }
    RMT_CHECK(alternate_context_changed_code);

    // Restore the canonical comparison before local confirmation.
    auto restored_codes = derive_code_pair(io, client, server, context);
    RMT_CHECK(!restored_codes.client_error);
    RMT_CHECK(!restored_codes.server_error);
    RMT_CHECK(restored_codes.client_code == codes.client_code);

    auto confirmation = std::make_shared<HandshakeResult>();
    client->async_confirm_pairing(
        true, [confirmation](SecureChannelError error) {
            confirmation->client_error = std::move(error);
            ++confirmation->callback_count;
        });
    server->async_confirm_pairing(
        true, [confirmation](SecureChannelError error) {
            confirmation->server_error = std::move(error);
            ++confirmation->callback_count;
        });
    RMT_CHECK_MSG(run_until(io,
                            [confirmation] {
                                return confirmation->callback_count == 2;
                            },
                            kOperationTimeout),
                  "pairing confirmation timed out");
    RMT_CHECK(!confirmation->client_error);
    RMT_CHECK(!confirmation->server_error);
    RMT_CHECK(client->state() == SecureChannelState::Open);
    RMT_CHECK(server->state() == SecureChannelState::Open);

    auto oversized_read = std::make_shared<DataTransferResult>();
    client->async_read_some(
        64U * 1024U + 1U,
        [oversized_read](SecureChannelError error,
                         std::vector<std::uint8_t> /*data*/) {
            oversized_read->client_error = std::move(error);
            ++oversized_read->callback_count;
        });
    RMT_CHECK_MSG(run_until(io,
                            [oversized_read] {
                                return oversized_read->callback_count == 1;
                            },
                            kOperationTimeout),
                  "oversized read rejection timed out");
    RMT_CHECK(oversized_read->client_error.code ==
              SecureChannelErrorCode::InvalidArgument);

    const std::string sentinel_text =
        "RMT-STAGE-C-PLAINTEXT-SENTINEL-7f3d0b9a-DO-NOT-APPEAR-ON-WIRE";
    const std::vector<std::uint8_t> sentinel(sentinel_text.begin(),
                                              sentinel_text.end());
    std::vector<std::uint8_t> client_payload(220000);
    std::vector<std::uint8_t> server_payload(170000);
    for (std::size_t index = 0; index < client_payload.size(); ++index) {
        client_payload[index] = static_cast<std::uint8_t>(index * 31U + 7U);
    }
    for (std::size_t index = 0; index < server_payload.size(); ++index) {
        server_payload[index] = static_cast<std::uint8_t>(index * 17U + 3U);
    }
    std::copy(sentinel.begin(), sentinel.end(),
              client_payload.begin() + 8193);
    std::copy(sentinel.rbegin(), sentinel.rend(),
              server_payload.begin() + 4097);

    auto server_reader = std::make_shared<ReadCollector>(
        server, client_payload.size(), 997);
    auto client_reader = std::make_shared<ReadCollector>(
        client, server_payload.size(), 613);
    server_reader->start();
    client_reader->start();

    auto writes = std::make_shared<DataTransferResult>();
    client->async_write(
        client_payload,
        [writes](SecureChannelError error, std::size_t size) {
            writes->client_error = std::move(error);
            writes->client_size = size;
            ++writes->callback_count;
        });
    auto queue_limit = std::make_shared<DataTransferResult>();
    client->async_write(
        std::vector<std::uint8_t>(64U * 1024U, 0x5aU),
        [queue_limit](SecureChannelError error, std::size_t size) {
            queue_limit->client_error = std::move(error);
            queue_limit->client_size = size;
            ++queue_limit->callback_count;
        });
    server->async_write(
        server_payload,
        [writes](SecureChannelError error, std::size_t size) {
            writes->server_error = std::move(error);
            writes->server_size = size;
            ++writes->callback_count;
        });
    RMT_CHECK_MSG(
        run_until(io,
                  [&] {
                       return writes->callback_count == 2 &&
                              queue_limit->callback_count == 1 &&
                              server_reader->done &&
                              client_reader->done;
                  },
                  kOperationTimeout),
        "encrypted bidirectional data transfer timed out");
    RMT_CHECK(!writes->client_error);
    RMT_CHECK(!writes->server_error);
    RMT_CHECK(queue_limit->client_error.code ==
              SecureChannelErrorCode::BufferLimit);
    RMT_CHECK(queue_limit->client_size == 0);
    RMT_CHECK(!server_reader->error);
    RMT_CHECK(!client_reader->error);
    RMT_CHECK(writes->client_size == client_payload.size());
    RMT_CHECK(writes->server_size == server_payload.size());
    RMT_CHECK(server_reader->bytes == client_payload);
    RMT_CHECK(client_reader->bytes == server_payload);
    RMT_CHECK(!contains_sequence(sockets.proxy->client_to_server, sentinel));
    std::vector<std::uint8_t> reversed_sentinel(sentinel.rbegin(),
                                                 sentinel.rend());
    RMT_CHECK(
        !contains_sequence(sockets.proxy->server_to_client,
                           reversed_sentinel));

    auto close_result = std::make_shared<std::pair<int, int>>(0, 0);
    auto on_close = [close_result](SecureChannelError error) {
        if (error) {
            ++close_result->second;
        }
        ++close_result->first;
    };
    client->async_close(on_close);
    client->async_close(on_close);
    client->async_close(on_close);
    server->async_close(on_close);
    server->async_close(on_close);
    server->async_close(on_close);
    RMT_CHECK_MSG(run_until(io,
                            [close_result] {
                                return close_result->first == 6;
                            },
                            kOperationTimeout),
                  "concurrent TLS shutdown timed out");
    RMT_CHECK(close_result->first == 6);
    RMT_CHECK(close_result->second == 0);
    RMT_CHECK(client->state() == SecureChannelState::Closed);
    RMT_CHECK(server->state() == SecureChannelState::Closed);
    sockets.proxy->close();
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(150));
    RMT_CHECK(close_result->first == 6);
}

void test_wrong_pin_rejected(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_direct_sockets(io);
    TlsSpkiPin wrong_pin = server_identity->spki_pin();
    wrong_pin[0] ^= 0x80U;
    auto client = SecureChannel::create(
        std::move(sockets.first),
        paired_options(SecureChannelRole::Client, client_identity,
                       wrong_pin));
    auto server = SecureChannel::create(
        std::move(sockets.second),
        paired_options(SecureChannelRole::Server, server_identity,
                       client_identity->spki_pin()));
    auto handshake = handshake_pair(io, client, server, false);
    RMT_CHECK(handshake.callback_count == 2);
    RMT_CHECK(handshake.client_error.code ==
              SecureChannelErrorCode::PinMismatch);
    RMT_CHECK(client->state() == SecureChannelState::Failed);
    RMT_CHECK(server->state() == SecureChannelState::Open);
    server->cancel();
}

void test_correct_pins_open(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_direct_sockets(io);
    auto client = SecureChannel::create(
        std::move(sockets.first),
        paired_options(SecureChannelRole::Client, client_identity,
                       server_identity->spki_pin()));
    auto server = SecureChannel::create(
        std::move(sockets.second),
        paired_options(SecureChannelRole::Server, server_identity,
                       client_identity->spki_pin()));
    const auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(handshake.callback_count == 2);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);
    RMT_CHECK(client->state() == SecureChannelState::Open);
    RMT_CHECK(server->state() == SecureChannelState::Open);

    auto close_result = std::make_shared<std::pair<int, int>>(0, 0);
    const auto on_close = [close_result](SecureChannelError error) {
        if (error) {
            ++close_result->second;
        }
        ++close_result->first;
    };
    client->async_close(on_close);
    server->async_close(on_close);
    RMT_CHECK_MSG(run_until(io,
                            [close_result] {
                                return close_result->first == 2;
                            },
                            kOperationTimeout),
                  "paired TLS shutdown timed out");
    RMT_CHECK(close_result->first == 2);
    RMT_CHECK(close_result->second == 0);
}

void test_ciphertext_tamper_rejected(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_proxied_sockets(io);
    auto client = SecureChannel::create(
        std::move(sockets.client),
        paired_options(SecureChannelRole::Client, client_identity,
                       server_identity->spki_pin()));
    auto server = SecureChannel::create(
        std::move(sockets.server),
        paired_options(SecureChannelRole::Server, server_identity,
                       client_identity->spki_pin()));
    const auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);

    auto read_result = std::make_shared<DataTransferResult>();
    server->async_read_some(
        64, [read_result](SecureChannelError error,
                          std::vector<std::uint8_t> data) {
            read_result->server_error = std::move(error);
            read_result->server_size = data.size();
            ++read_result->callback_count;
        });
    sockets.proxy->tamper_next_client_record();
    const std::vector<std::uint8_t> plaintext(
        {'t', 'a', 'm', 'p', 'e', 'r', '-', 'm', 'e'});
    auto write_result = std::make_shared<DataTransferResult>();
    client->async_write(
        plaintext, [write_result](SecureChannelError error, std::size_t size) {
            write_result->client_error = std::move(error);
            write_result->client_size = size;
            ++write_result->callback_count;
        });
    RMT_CHECK_MSG(run_until(io,
                            [read_result] {
                                return read_result->callback_count == 1;
                            },
                            kOperationTimeout),
                  "tampered TLS record was not rejected");
    RMT_CHECK(read_result->callback_count == 1);
    RMT_CHECK(read_result->server_error.code ==
              SecureChannelErrorCode::TlsProtocol);
    RMT_CHECK(read_result->server_size == 0);
    RMT_CHECK(server->state() == SecureChannelState::Failed);
    RMT_CHECK(!contains_sequence(sockets.proxy->client_to_server, plaintext));

    client->cancel();
    sockets.proxy->close();
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(150));
    RMT_CHECK(read_result->callback_count == 1);
    RMT_CHECK(write_result->callback_count == 1);
}

void test_active_write_close_deadline(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_proxied_sockets(io);
    sockets.client.set_option(asio::socket_base::send_buffer_size(1024));
    sockets.proxy->client_side.set_option(
        asio::socket_base::receive_buffer_size(1024));

    auto client_options = paired_options(
        SecureChannelRole::Client, client_identity,
        server_identity->spki_pin());
    client_options.close_timeout = std::chrono::milliseconds(100);
    client_options.max_write_queue_bytes = 16U * 1024U * 1024U;
    client_options.max_write_size = 16U * 1024U * 1024U;
    auto client = SecureChannel::create(std::move(sockets.client),
                                        std::move(client_options));
    auto server = SecureChannel::create(
        std::move(sockets.server),
        paired_options(SecureChannelRole::Server, server_identity,
                       client_identity->spki_pin()));
    const auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);

    sockets.proxy->pause_client_to_server();
    auto write_result = std::make_shared<DataTransferResult>();
    client->async_write(
        std::vector<std::uint8_t>(16U * 1024U * 1024U, 0xa5U),
        [write_result](SecureChannelError error, std::size_t size) {
            write_result->client_error = std::move(error);
            write_result->client_size = size;
            ++write_result->callback_count;
        });
    const bool write_completed_before_close = run_until(
        io, [write_result] { return write_result->callback_count == 1; },
        std::chrono::milliseconds(150));
    RMT_CHECK(!write_completed_before_close);
    RMT_CHECK(write_result->callback_count == 0);
    auto close_result = std::make_shared<HandshakeResult>();
    client->async_close([close_result](SecureChannelError error) {
        close_result->client_error = std::move(error);
        ++close_result->callback_count;
    });
    RMT_CHECK_MSG(
        run_until(io,
                  [write_result, close_result] {
                      return write_result->callback_count == 1 &&
                             close_result->callback_count == 1;
                  },
                  std::chrono::seconds(2)),
        "active TLS write did not obey the close deadline");
    RMT_CHECK(write_result->callback_count == 1);
    RMT_CHECK(close_result->callback_count == 1);
    RMT_CHECK(write_result->client_error.code ==
              SecureChannelErrorCode::IoError);
    RMT_CHECK(close_result->client_error.code ==
              SecureChannelErrorCode::IoError);
    RMT_CHECK(client->state() == SecureChannelState::Failed);

    sockets.proxy->close();
    server->cancel();
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(200));
    RMT_CHECK(write_result->callback_count == 1);
    RMT_CHECK(close_result->callback_count == 1);
}

void test_active_write_drains_before_half_close(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_proxied_sockets(io);
    sockets.client.set_option(asio::socket_base::send_buffer_size(1024));
    sockets.proxy->client_side.set_option(
        asio::socket_base::receive_buffer_size(1024));

    constexpr std::size_t kPayloadSize = 96U * 1024U;
    auto client_options = paired_options(
        SecureChannelRole::Client, client_identity,
        server_identity->spki_pin());
    client_options.max_write_queue_bytes = kPayloadSize;
    client_options.max_write_size = kPayloadSize;
    auto client = SecureChannel::create(std::move(sockets.client),
                                        std::move(client_options));
    auto server = SecureChannel::create(
        std::move(sockets.server),
        paired_options(SecureChannelRole::Server, server_identity,
                       client_identity->spki_pin()));
    const auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);

    std::vector<std::uint8_t> payload(kPayloadSize);
    for (std::size_t index = 0; index < payload.size(); ++index) {
        payload[index] = static_cast<std::uint8_t>((index * 37U) & 0xffU);
    }
    auto reader = std::make_shared<ReadCollector>(server, payload.size(),
                                                  3U * 1024U);
    reader->start();

    struct HalfCloseDrainResult {
        int sequence = 0;
        int write_callback_count = 0;
        int shutdown_callback_count = 0;
        int write_callback_order = 0;
        int shutdown_callback_order = 0;
        std::size_t written = 0;
        SecureChannelError write_error;
        SecureChannelError shutdown_error;
    };
    auto result = std::make_shared<HalfCloseDrainResult>();
    sockets.proxy->pause_client_to_server();
    client->async_write(
        payload, [result](SecureChannelError error, std::size_t written) {
            result->write_error = std::move(error);
            result->written = written;
            result->write_callback_order = ++result->sequence;
            ++result->write_callback_count;
        });
    RMT_CHECK_MSG(
        run_until(io,
                  [proxy = sockets.proxy] {
                      return !proxy->paused_client_bytes.empty();
                  },
                  std::chrono::seconds(2)),
        "bounded proxy did not capture an in-flight TLS record");
    RMT_CHECK(!sockets.proxy->paused_client_bytes.empty());
    RMT_CHECK(result->write_callback_count == 0);

    client->async_shutdown_send([result](SecureChannelError error) {
        result->shutdown_error = std::move(error);
        result->shutdown_callback_order = ++result->sequence;
        ++result->shutdown_callback_count;
    });
    RMT_CHECK_MSG(
        run_until(io,
                  [client] {
                      return client->state() ==
                             SecureChannelState::ShuttingDownSend;
                  },
                  std::chrono::seconds(2)),
        "send shutdown was not accepted while the TLS write was active");
    RMT_CHECK(result->write_callback_count == 0);
    RMT_CHECK(result->shutdown_callback_count == 0);

    sockets.proxy->resume_client_to_server();
    RMT_CHECK_MSG(
        run_until(io,
                  [reader, result] {
                      return reader->done &&
                             result->write_callback_count == 1 &&
                             result->shutdown_callback_count == 1;
                  },
                  kOperationTimeout),
        "active TLS write did not drain before send shutdown");
    RMT_CHECK(!reader->error);
    RMT_CHECK(reader->bytes == payload);
    RMT_CHECK(result->write_callback_count == 1);
    RMT_CHECK(result->shutdown_callback_count == 1);
    RMT_CHECK(!result->write_error);
    RMT_CHECK(!result->shutdown_error);
    RMT_CHECK(result->written == payload.size());
    RMT_CHECK(result->write_callback_order > 0);
    RMT_CHECK(result->write_callback_order < result->shutdown_callback_order);
    RMT_CHECK(client->state() == SecureChannelState::SendClosed);

    struct PeerCloseDrainResult {
        int server_read_callback_count = 0;
        int client_read_callback_count = 0;
        int server_shutdown_callback_count = 0;
        SecureChannelError server_read_error;
        SecureChannelError client_read_error;
        SecureChannelError server_shutdown_error;
    };
    auto peer_close = std::make_shared<PeerCloseDrainResult>();
    server->async_read_some(
        1, [peer_close](SecureChannelError error,
                        std::vector<std::uint8_t> data) {
            peer_close->server_read_error = std::move(error);
            RMT_CHECK(data.empty());
            ++peer_close->server_read_callback_count;
        });
    RMT_CHECK_MSG(
        run_until(io,
                  [peer_close] {
                      return peer_close->server_read_callback_count == 1;
                  },
                  kOperationTimeout),
        "server did not drain the client close_notify");
    RMT_CHECK(peer_close->server_read_error.code ==
              SecureChannelErrorCode::PeerClosed);
    RMT_CHECK(server->state() == SecureChannelState::ReceiveClosed);

    client->async_read_some(
        1, [peer_close](SecureChannelError error,
                        std::vector<std::uint8_t> data) {
            peer_close->client_read_error = std::move(error);
            RMT_CHECK(data.empty());
            ++peer_close->client_read_callback_count;
        });
    server->async_shutdown_send([peer_close](SecureChannelError error) {
        peer_close->server_shutdown_error = std::move(error);
        ++peer_close->server_shutdown_callback_count;
    });
    RMT_CHECK_MSG(
        run_until(io,
                  [peer_close, client, server] {
                      return peer_close->server_read_callback_count == 1 &&
                             peer_close->client_read_callback_count == 1 &&
                             peer_close->server_shutdown_callback_count == 1 &&
                             client->state() == SecureChannelState::Closed &&
                             server->state() == SecureChannelState::Closed;
                  },
                  kOperationTimeout),
        "bidirectional close_notify drain after active write timed out");
    RMT_CHECK(peer_close->server_read_callback_count == 1);
    RMT_CHECK(peer_close->client_read_callback_count == 1);
    RMT_CHECK(peer_close->server_shutdown_callback_count == 1);
    RMT_CHECK(peer_close->client_read_error.code ==
              SecureChannelErrorCode::PeerClosed);
    RMT_CHECK(!peer_close->server_shutdown_error);

    const int reader_callback_count = reader->callback_count;
    sockets.proxy->close();
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(200));
    RMT_CHECK(result->write_callback_count == 1);
    RMT_CHECK(result->shutdown_callback_count == 1);
    RMT_CHECK(peer_close->server_read_callback_count == 1);
    RMT_CHECK(peer_close->client_read_callback_count == 1);
    RMT_CHECK(peer_close->server_shutdown_callback_count == 1);
    RMT_CHECK(reader->callback_count == reader_callback_count);
}

void test_peer_close_notify(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_proxied_sockets(io);
    auto client = SecureChannel::create(
        std::move(sockets.client),
        paired_options(SecureChannelRole::Client, client_identity,
                       server_identity->spki_pin()));
    auto server = SecureChannel::create(
        std::move(sockets.server),
        paired_options(SecureChannelRole::Server, server_identity,
                       client_identity->spki_pin()));
    const auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);

    const std::vector<std::uint8_t> request = {0x10U, 0x20U, 0x30U};
    const std::vector<std::uint8_t> response = {0x41U, 0x42U, 0x43U,
                                                0x44U};
    auto request_result = std::make_shared<DataTransferResult>();
    server->async_read_some(
        request.size(),
        [request_result, request](SecureChannelError error,
                                  std::vector<std::uint8_t> data) {
            request_result->server_error = std::move(error);
            request_result->server_size = data.size();
            RMT_CHECK(data == request);
            ++request_result->callback_count;
        });
    client->async_write(
        request, [request_result](SecureChannelError error,
                                  std::size_t written) {
            request_result->client_error = std::move(error);
            request_result->client_size = written;
            ++request_result->callback_count;
        });
    RMT_CHECK_MSG(
        run_until(io,
                  [request_result] {
                      return request_result->callback_count == 2;
                  },
                  kOperationTimeout),
        "TLS half-close request transfer timed out");
    RMT_CHECK(!request_result->client_error);
    RMT_CHECK(!request_result->server_error);
    RMT_CHECK(request_result->client_size == request.size());
    RMT_CHECK(request_result->server_size == request.size());

    auto half_close = std::make_shared<HandshakeResult>();
    server->async_read_some(
        1, [half_close](SecureChannelError error,
                        std::vector<std::uint8_t> data) {
            half_close->server_error = std::move(error);
            RMT_CHECK(data.empty());
            ++half_close->callback_count;
        });
    client->async_shutdown_send([half_close](SecureChannelError error) {
        half_close->client_error = std::move(error);
        ++half_close->callback_count;
    });
    RMT_CHECK_MSG(
        run_until(io,
                  [half_close] {
                      return half_close->callback_count == 2;
                  },
                  kOperationTimeout),
        "TLS send-side half-close timed out");
    RMT_CHECK(!half_close->client_error);
    RMT_CHECK(half_close->server_error.code ==
              SecureChannelErrorCode::PeerClosed);
    RMT_CHECK(client->state() == SecureChannelState::SendClosed);
    RMT_CHECK(server->state() == SecureChannelState::ReceiveClosed);

    auto rejected_write = std::make_shared<DataTransferResult>();
    client->async_write(
        std::vector<std::uint8_t>{0x99U},
        [rejected_write](SecureChannelError error, std::size_t written) {
            rejected_write->client_error = std::move(error);
            rejected_write->client_size = written;
            ++rejected_write->callback_count;
        });
    RMT_CHECK_MSG(
        run_until(io,
                  [rejected_write] {
                      return rejected_write->callback_count == 1;
                  },
                  kOperationTimeout),
        "write-after-half-close rejection timed out");
    RMT_CHECK(rejected_write->client_error.code ==
              SecureChannelErrorCode::InvalidState);
    RMT_CHECK(rejected_write->client_size == 0);

    auto response_result = std::make_shared<DataTransferResult>();
    client->async_read_some(
        response.size(),
        [response_result, response](SecureChannelError error,
                                    std::vector<std::uint8_t> data) {
            response_result->client_error = std::move(error);
            response_result->client_size = data.size();
            RMT_CHECK(data == response);
            ++response_result->callback_count;
        });
    server->async_write(
        response, [response_result](SecureChannelError error,
                                    std::size_t written) {
            response_result->server_error = std::move(error);
            response_result->server_size = written;
            ++response_result->callback_count;
        });
    RMT_CHECK_MSG(
        run_until(io,
                  [response_result] {
                      return response_result->callback_count == 2;
                  },
                  kOperationTimeout),
        "TLS response after peer half-close timed out");
    RMT_CHECK(!response_result->client_error);
    RMT_CHECK(!response_result->server_error);
    RMT_CHECK(response_result->client_size == response.size());
    RMT_CHECK(response_result->server_size == response.size());

    auto finish = std::make_shared<HandshakeResult>();
    client->async_read_some(
        1, [finish](SecureChannelError error,
                    std::vector<std::uint8_t> data) {
            finish->client_error = std::move(error);
            RMT_CHECK(data.empty());
            ++finish->callback_count;
        });
    server->async_shutdown_send([finish](SecureChannelError error) {
        finish->server_error = std::move(error);
        ++finish->callback_count;
    });
    RMT_CHECK_MSG(
        run_until(io,
                  [finish, client, server] {
                      return finish->callback_count == 2 &&
                             client->state() == SecureChannelState::Closed &&
                             server->state() == SecureChannelState::Closed;
                  },
                  kOperationTimeout),
        "TLS bidirectional half-close completion timed out");
    RMT_CHECK(finish->client_error.code ==
              SecureChannelErrorCode::PeerClosed);
    RMT_CHECK(!finish->server_error);

    sockets.proxy->close();
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(150));
    RMT_CHECK(half_close->callback_count == 2);
    RMT_CHECK(finish->callback_count == 2);
}

void test_half_close_deadline(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_direct_sockets(io);
    auto client_options = paired_options(
        SecureChannelRole::Client, client_identity,
        server_identity->spki_pin());
    client_options.close_timeout = std::chrono::milliseconds(120);
    auto client = SecureChannel::create(std::move(sockets.first),
                                        std::move(client_options));
    auto server = SecureChannel::create(
        std::move(sockets.second),
        paired_options(SecureChannelRole::Server, server_identity,
                       client_identity->spki_pin()));
    const auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);

    auto result = std::make_shared<HandshakeResult>();
    client->async_read_some(
        1, [result](SecureChannelError error,
                    std::vector<std::uint8_t> data) {
            result->client_error = std::move(error);
            RMT_CHECK(data.empty());
            ++result->callback_count;
        });
    client->async_shutdown_send([result](SecureChannelError error) {
        result->server_error = std::move(error);
        ++result->callback_count;
    });
    RMT_CHECK_MSG(
        run_until(io,
                  [result] { return result->callback_count == 2; },
                  std::chrono::seconds(2)),
        "TLS half-close total deadline did not complete pending read");
    RMT_CHECK(!result->server_error);
    RMT_CHECK(result->client_error.code == SecureChannelErrorCode::IoError);
    RMT_CHECK(client->state() == SecureChannelState::Failed);
    server->cancel();
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(150));
    RMT_CHECK(result->callback_count == 2);
}

void test_close_notify_trailing_ciphertext_rejected(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_proxied_sockets(io);
    auto proxy = sockets.proxy;
    auto client = SecureChannel::create(
        std::move(sockets.client),
        paired_options(SecureChannelRole::Client, client_identity,
                       server_identity->spki_pin()));
    auto server = SecureChannel::create(
        std::move(sockets.server),
        paired_options(SecureChannelRole::Server, server_identity,
                       client_identity->spki_pin()));
    const auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);

    auto result = std::make_shared<HandshakeResult>();
    server->async_read_some(
        1, [result](SecureChannelError error,
                    std::vector<std::uint8_t> data) {
            result->server_error = std::move(error);
            RMT_CHECK(data.empty());
            ++result->callback_count;
        });
    proxy->append_after_next_client_record();
    client->async_shutdown_send([result](SecureChannelError error) {
        result->client_error = std::move(error);
        ++result->callback_count;
    });
    RMT_CHECK_MSG(
        run_until(io, [result] { return result->callback_count == 2; },
                  kOperationTimeout),
        "close_notify trailing ciphertext rejection timed out");
    RMT_CHECK(!result->client_error);
    RMT_CHECK(result->server_error.code ==
              SecureChannelErrorCode::TlsProtocol);
    RMT_CHECK(server->state() == SecureChannelState::Failed);
    client->cancel();
    proxy->close();
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(150));
    RMT_CHECK(result->callback_count == 2);
}

void test_simultaneous_half_close_without_reads(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& client_identity,
    const std::shared_ptr<WindowsTlsIdentity>& server_identity) {
    auto sockets = make_direct_sockets(io);
    auto client_options = paired_options(
        SecureChannelRole::Client, client_identity,
        server_identity->spki_pin());
    auto server_options = paired_options(
        SecureChannelRole::Server, server_identity,
        client_identity->spki_pin());
    client_options.close_timeout = std::chrono::milliseconds(150);
    server_options.close_timeout = std::chrono::milliseconds(150);
    auto client = SecureChannel::create(std::move(sockets.first),
                                        std::move(client_options));
    auto server = SecureChannel::create(std::move(sockets.second),
                                        std::move(server_options));
    const auto handshake = handshake_pair(io, client, server);
    RMT_CHECK(!handshake.client_error);
    RMT_CHECK(!handshake.server_error);

    auto result = std::make_shared<std::pair<int, int>>(0, 0);
    const auto on_shutdown = [result](SecureChannelError error) {
        if (error) {
            ++result->second;
        }
        ++result->first;
    };
    client->async_shutdown_send(on_shutdown);
    client->async_shutdown_send(on_shutdown);
    server->async_shutdown_send(on_shutdown);
    server->async_shutdown_send(on_shutdown);
    RMT_CHECK_MSG(
        run_until(io, [result] { return result->first == 4; },
                  kOperationTimeout),
        "simultaneous TLS send shutdown callbacks timed out");
    RMT_CHECK(result->first == 4);
    RMT_CHECK(result->second == 0);
    RMT_CHECK_MSG(
        run_until(io,
                  [client, server] {
                      return client->state() == SecureChannelState::Failed &&
                             server->state() == SecureChannelState::Failed;
                  },
                  std::chrono::seconds(2)),
        "half-close without an application reader was not bounded");
    RMT_CHECK(client->state() == SecureChannelState::Failed);
    RMT_CHECK(server->state() == SecureChannelState::Failed);
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(150));
    RMT_CHECK(result->first == 4);
}

void test_missing_identity_rejected(asio::io_context& io) {
    auto sockets = make_direct_sockets(io);
    SecureChannelOptions options;
    options.role = SecureChannelRole::Client;
    options.peer_authentication = SecureChannelPeerAuthentication::Pairing;
    auto channel = SecureChannel::create(std::move(sockets.first),
                                         std::move(options));
    auto handshake = std::make_shared<HandshakeResult>();
    channel->async_handshake([handshake](SecureChannelError error) {
        handshake->client_error = std::move(error);
        ++handshake->callback_count;
    });
    RMT_CHECK_MSG(run_until(io,
                            [handshake] {
                                return handshake->callback_count == 1;
                            },
                            std::chrono::seconds(2)),
                  "missing TLS identity rejection timed out");
    RMT_CHECK(handshake->client_error.code ==
              SecureChannelErrorCode::InvalidArgument);
    RMT_CHECK(channel->state() == SecureChannelState::Failed);
    (void)run_until(io, [] { return false; },
                    std::chrono::milliseconds(100));
    RMT_CHECK(handshake->callback_count == 1);
}

void test_timeout_and_cancel(
    asio::io_context& io,
    const std::shared_ptr<WindowsTlsIdentity>& identity) {
    {
        auto sockets = make_direct_sockets(io);
        auto options = pairing_options(SecureChannelRole::Client, identity);
        options.handshake_timeout = std::chrono::milliseconds(100);
        auto channel = SecureChannel::create(std::move(sockets.first),
                                             std::move(options));
        auto handshake = std::make_shared<HandshakeResult>();
        channel->async_handshake([handshake](SecureChannelError result) {
            handshake->client_error = std::move(result);
            ++handshake->callback_count;
        });
        RMT_CHECK_MSG(run_until(io,
                                [handshake] {
                                    return handshake->callback_count == 1;
                                },
                                std::chrono::seconds(2)),
                      "handshake timeout callback did not run");
        RMT_CHECK(handshake->callback_count == 1);
        RMT_CHECK(handshake->client_error.code ==
                  SecureChannelErrorCode::HandshakeTimeout);
        RMT_CHECK(channel->state() == SecureChannelState::Failed);
        (void)run_until(io, [] { return false; },
                        std::chrono::milliseconds(150));
        RMT_CHECK(handshake->callback_count == 1);
    }

    {
        auto sockets = make_direct_sockets(io);
        auto channel = SecureChannel::create(
            std::move(sockets.first),
            pairing_options(SecureChannelRole::Client, identity));
        auto handshake = std::make_shared<HandshakeResult>();
        channel->async_handshake([handshake](SecureChannelError result) {
            handshake->client_error = std::move(result);
            ++handshake->callback_count;
        });
        channel->cancel();
        RMT_CHECK_MSG(run_until(io,
                                [handshake] {
                                    return handshake->callback_count == 1;
                                },
                                std::chrono::seconds(2)),
                      "handshake cancel callback did not run");
        RMT_CHECK(handshake->callback_count == 1);
        RMT_CHECK(handshake->client_error.code ==
                  SecureChannelErrorCode::Cancelled);
        RMT_CHECK(channel->state() == SecureChannelState::Failed);
        (void)run_until(io, [] { return false; },
                        std::chrono::milliseconds(150));
        RMT_CHECK(handshake->callback_count == 1);
    }
}

}  // namespace

int main() {
    asio::io_context io;
    auto remote_m_identity = create_identity();
    auto remote_e_identity = create_identity();
    if (!remote_m_identity || !remote_e_identity) {
        return 1;
    }

    test_pairing_data_and_close(io, remote_m_identity, remote_e_identity);
    test_correct_pins_open(io, remote_m_identity, remote_e_identity);
    test_wrong_pin_rejected(io, remote_m_identity, remote_e_identity);
    test_ciphertext_tamper_rejected(io, remote_m_identity,
                                    remote_e_identity);
    test_active_write_close_deadline(io, remote_m_identity,
                                     remote_e_identity);
    test_active_write_drains_before_half_close(
        io, remote_m_identity, remote_e_identity);
    test_peer_close_notify(io, remote_m_identity, remote_e_identity);
    test_half_close_deadline(io, remote_m_identity, remote_e_identity);
    test_close_notify_trailing_ciphertext_rejected(
        io, remote_m_identity, remote_e_identity);
    test_simultaneous_half_close_without_reads(
        io, remote_m_identity, remote_e_identity);
    test_missing_identity_rejected(io);
    test_timeout_and_cancel(io, remote_m_identity);

    auto& context = rmt::test::ctx();
    std::printf("secure_channel_loopback_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
