#pragma once

#include <asio.hpp>
#include <array>
#include <functional>
#include <memory>
#include <string>

#include "model.h"
#include "rmt/security/windows_tls_identity.h"

namespace rmt::lite {

// Only the public 16-byte lookup value is sent before TLS. A second,
// independent 16-byte value is checked inside the mutually pinned channel.
using SshRoute = std::array<unsigned char, 16>;
using SshTicket = std::array<unsigned char, 32>;
using SshPreface = std::array<unsigned char, 17>;
constexpr SshPreface kControlPreface{'S'};
constexpr unsigned char kSshData = 'D';

bool valid_ssh_service(const Target& target);
bool same_service(const Target& a, const Target& b);
bool valid_ticket(const SshTicket& ticket);

// Instances belong to one manually approved row. Each owns its listener
// (M only), pending handshakes and SSH connections. Dropping it revokes all.
class SshAccess {
public:
    using Socket = asio::ip::tcp::socket;
    using Identity = std::shared_ptr<security::WindowsTlsIdentity>;
    using Notice = std::function<void(const wchar_t*)>;
    using Request = std::function<void(const SshTicket&)>;

    static std::shared_ptr<SshAccess> listen(asio::io_context& io, Identity identity,
        const security::TlsSpkiPin& pin, int& local_port, Request request, Notice notice);
    static std::shared_ptr<SshAccess> approve(asio::io_context& io, Identity identity,
        const security::TlsSpkiPin& pin, const asio::ip::tcp::endpoint& company,
        const std::vector<Target>& registry, const Target& requested, Notice notice);
    virtual ~SshAccess() = default;
    virtual std::chrono::steady_clock::time_point expires_at() const = 0;
    virtual bool accept(const SshRoute& route, Socket& socket) = 0;
    virtual bool open(const SshTicket& ticket) = 0;
};

}  // namespace rmt::lite
