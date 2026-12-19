#include "ssh_access.h"

#include <algorithm>
#include <chrono>
#include <map>
#include <set>
#include <utility>

#include "rmt/platform/exclusive_listener.h"
#include "rmt/platform/secure_random.h"
#include "rmt/security/secure_channel.h"

namespace rmt::lite {
namespace {

using namespace std::chrono_literals;
using Tcp = asio::ip::tcp;
using Bytes = std::vector<std::uint8_t>;
using Channel = security::SecureChannel;
using Role = security::SecureChannelRole;
using Clock = std::chrono::steady_clock;
constexpr std::size_t kChunk = 16384;
constexpr std::size_t kMaxSessions = 4;
constexpr std::size_t kMaxAttempts = 256;

bool private_service(const std::wstring& address, asio::ip::address_v4& out) {
    if (address.empty() || address.size() > 15 ||
        address.find_first_not_of(L".0123456789") != std::wstring::npos) return false;
    std::string ascii;
    for (const auto c : address) ascii.push_back(static_cast<char>(c));
    std::error_code error;
    out = asio::ip::make_address_v4(ascii, error);
    if (error || ascii != out.to_string()) return false;
    const auto b = out.to_bytes();
    return out == asio::ip::address_v4::loopback() || b[0] == 10 ||
           (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168);
}

SshRoute route_of(const SshTicket& ticket) {
    SshRoute route{};
    std::copy_n(ticket.begin(), route.size(), route.begin());
    return route;
}

// SSH identification must be the first line at both ends. In particular no
// bytes from the operator go to the service before it identifies as SSH-2.
enum class Banner { Incomplete, Invalid, Accepted };

Banner banner(const Bytes& bytes) {
    constexpr std::string_view prefix = "SSH-2.0-";
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i >= 255) return Banner::Invalid;
        if (i < prefix.size() && bytes[i] != static_cast<unsigned char>(prefix[i]))
            return Banner::Invalid;
        if (bytes[i] == '\r') {
            if (i <= prefix.size() || bytes[prefix.size()] == ' ' || i >= 254)
                return Banner::Invalid;
            if (i + 1 == bytes.size()) return Banner::Incomplete;
            return bytes[i + 1] == '\n' ? Banner::Accepted : Banner::Invalid;
        }
        if (bytes[i] < 32 || bytes[i] > 126) return Banner::Invalid;
    }
    return bytes.size() >= 255 ? Banner::Invalid : Banner::Incomplete;
}

class SshSession final : public std::enable_shared_from_this<SshSession> {
public:
    using Closed = std::function<void(const wchar_t*)>;

    SshSession(asio::io_context& io, SshAccess::Identity identity, const security::TlsSpkiPin& pin,
               SshTicket ticket, Closed closed)
        : service_(io), transport_(io), timer_(io), identity_(std::move(identity)),
          pin_(pin), ticket_(ticket), closed_(std::move(closed)) {}

    void wait_client(Tcp::socket client) {
        service_ = std::move(client);
        arm();
    }

    bool take(Tcp::socket& transport) {
        if (stopped_ || tls_ || !service_.is_open() || !in_time()) return false;
        transport_ = std::move(transport);
        handshake(Role::Client);
        return true;
    }

    void connect(const Tcp::endpoint& company, const Tcp::endpoint& registered) {
        registered_ = registered;
        arm();
        preface_[0] = kSshData;
        std::copy_n(ticket_.begin(), SshRoute{}.size(), preface_.begin() + 1);
        transport_.async_connect(company, [self = shared_from_this()](std::error_code ec) {
            if (!self->in_time()) return;
            if (ec) return self->finish(L"S12 · 公司端数据连接失败");
            asio::async_write(self->transport_, asio::buffer(self->preface_),
                [self](std::error_code error, std::size_t) {
                    if (!self->in_time()) return;
                    if (error) return self->finish(L"S12 · 公司端数据连接失败");
                    self->handshake(Role::Server);
                });
        });
    }

    void cancel() {
        if (stopped_) return;
        stopped_ = true;
        std::error_code ignored;
        timer_.cancel(ignored);
        service_.close(ignored);
        transport_.close(ignored);
        if (tls_) tls_->cancel();
    }

private:
    void finish(const wchar_t* reason = nullptr) {
        if (stopped_) return;
        cancel();
        closed_(reason);
    }

    void arm() {
        timer_.expires_after(15s);
        timer_.async_wait([self = shared_from_this()](std::error_code err) {
            if (!err && !self->ready_) self->finish(L"S13 · SSH 连接建立超时");
        });
    }

    bool in_time() {
        if (!stopped_ && !ready_ && Clock::now() >= timer_.expiry())
            finish(L"S13 · SSH 连接建立超时");
        return !stopped_;
    }

    void handshake(Role role) {
        security::SecureChannelOptions options;
        options.role = role;
        options.peer_authentication = security::SecureChannelPeerAuthentication::Paired;
        options.local_identity = identity_;
        options.expected_remote_spki_pin = pin_;
        options.max_write_queue_bytes = 2 * kChunk;
        options.max_write_size = 2 * kChunk;
        tls_ = Channel::create(std::move(transport_), std::move(options));
        tls_->async_handshake([self = shared_from_this(), role](auto error) {
            if (!self->in_time()) return;
            if (error) return self->finish(L"S14 · 数据连接身份验证失败");
            if (role == Role::Client) self->send_binding(true);
            else self->receive_binding(false);
        });
    }

    void send_binding(bool company) {
        Bytes proof(ticket_.begin(), ticket_.end());
        tls_->async_write(std::move(proof), [self = shared_from_this(), company](auto ec, auto size) {
            if (!self->in_time()) return;
            if (ec || size != self->ticket_.size())
                return self->finish(L"S15 · SSH 授权与本次连接不匹配");
            if (company) self->receive_binding(true);
            else self->connect_registered();
        });
    }

    void receive_binding(bool company) {
        tls_->async_read_some(ticket_.size() - check_.size(),
            [self = shared_from_this(), company](auto ec, Bytes part) {
                if (!self->in_time()) return;
                if (ec || part.empty()) return self->finish(L"S15 · 未收到 SSH 会话确认");
                self->check_.insert(self->check_.end(), part.begin(), part.end());
                if (self->check_.size() < self->ticket_.size())
                    return self->receive_binding(company);
                if (self->check_.size() != self->ticket_.size() ||
                    !std::equal(self->check_.begin(), self->check_.end(), self->ticket_.begin()))
                    return self->finish(L"S15 · SSH 授权与本次连接不匹配");
                if (company) self->start_exchange();
                else self->send_binding(false);
            });
    }

    void connect_registered() {
        service_.async_connect(registered_, [self = shared_from_this()](std::error_code ec) {
            if (!self->in_time()) return;
            if (ec) return self->finish(L"S16 · 已登记的 SSH 服务无法连接");
            self->start_exchange();
        });
    }

    void start_exchange() {
        reading_service_ = true;
        reading_channel_ = true;
        read_service();
        read_channel();
    }

    void ready_if_identified() {
        if (!service_identified_ || !peer_identified_ || ready_) return;
        ready_ = true;
        std::error_code ignored;
        timer_.cancel(ignored);
    }

    void drain() {
        if (draining_) return;
        draining_ = true;
        timer_.expires_after(5s);
        timer_.async_wait([self = shared_from_this()](std::error_code ec) {
            if (!ec) self->finish();
        });
    }

    void read_service() {
        service_.async_read_some(asio::buffer(buffer_),
            [self = shared_from_this()](std::error_code ec, std::size_t n) {
                if (!self->in_time()) return;
                if (ec || !n) {
                    if (!self->ready_ || ec != asio::error::eof) return self->finish();
                    self->drain();
                    self->tls_->async_shutdown_send([self](auto error) {
                        self->reading_service_ = false;
                        if (error || !self->reading_channel_) self->finish();
                    });
                    return;
                }
                auto& out = self->to_tls_;
                out.insert(out.end(), self->buffer_.data(), self->buffer_.data() + n);
                if (!self->service_identified_) {
                    switch (banner(out)) {
                    case Banner::Invalid: return self->finish(L"S17 · 仅接受 SSH-2.0 服务和客户端");
                    case Banner::Incomplete: return self->read_service();
                    case Banner::Accepted: break;
                    }
                    self->service_identified_ = true;
                    self->ready_if_identified();
                    if (self->peer_identified_) self->write_service();
                }
                self->write_channel();
            });
    }

    void write_channel() {
        Bytes data;
        data.swap(to_tls_);
        const auto size = data.size();
        tls_->async_write(std::move(data), [self = shared_from_this(), size](auto error, auto n) {
            if (!self->in_time()) return;
            if (error || n != size) return self->finish();
            self->read_service();
        });
    }

    void read_channel() {
        tls_->async_read_some(kChunk, [self = shared_from_this()](auto error, Bytes part) {
            if (!self->in_time()) return;
            if (error || part.empty()) {
                if (!self->ready_ || error.code != security::SecureChannelErrorCode::PeerClosed)
                    return self->finish();
                self->reading_channel_ = false;
                self->drain();
                std::error_code ec;
                self->service_.shutdown(Tcp::socket::shutdown_send, ec);
                if (ec || !self->reading_service_) self->finish();
                return;
            }
            auto& out = self->to_service_;
            out.insert(out.end(), part.begin(), part.end());
            if (!self->peer_identified_) {
                switch (banner(out)) {
                case Banner::Invalid: return self->finish(L"S17 · SSH 标识无效");
                case Banner::Incomplete: return self->read_channel();
                case Banner::Accepted: break;
                }
                self->peer_identified_ = true;
                self->ready_if_identified();
                if (!self->service_identified_) return;
            }
            self->write_service();
        });
    }

    void write_service() {
        asio::async_write(service_, asio::buffer(to_service_),
            [self = shared_from_this()](std::error_code ec, std::size_t) {
                if (!self->in_time()) return;
                if (ec) return self->finish();
                self->to_service_.clear();
                self->read_channel();
            });
    }

    Tcp::socket service_, transport_;
    asio::steady_timer timer_;
    SshAccess::Identity identity_;
    security::TlsSpkiPin pin_;
    SshTicket ticket_;
    Closed closed_;
    Tcp::endpoint registered_;
    SshPreface preface_{};
    std::shared_ptr<Channel> tls_;
    std::array<std::uint8_t, kChunk> buffer_{};
    Bytes check_, to_tls_, to_service_;
    bool service_identified_ = false, peer_identified_ = false;
    bool reading_service_ = false, reading_channel_ = false;
    bool ready_ = false, stopped_ = false, draining_ = false;
};

class Access final : public SshAccess, public std::enable_shared_from_this<Access> {
public:
    Access(asio::io_context& io, Identity identity, security::TlsSpkiPin pin, Notice notice)
        : io_(io), identity_(std::move(identity)), pin_(pin), notice_(std::move(notice)),
          listener_(io) {}

    ~Access() override {
        std::error_code ignored;
        listener_.close(ignored);
        for (auto& item : sessions_) item.second->cancel();
    }

    Clock::time_point expires_at() const override { return until_; }

    bool listen_local(int& port, Request request) {
        if (!request || port < 0 || port > 65535) return false;
        request_ = std::move(request);
        std::error_code ec;
        listener_.open(Tcp::v4(), ec);
        if (!ec) ec = platform::require_exclusive_listener(listener_);
        if (!ec) listener_.bind({asio::ip::address_v4::loopback(), static_cast<unsigned short>(port)}, ec);
        if (!ec) listener_.listen(static_cast<int>(kMaxSessions), ec);
        if (ec) return false;
        const auto bound = listener_.local_endpoint(ec);
        if (ec) return false;
        port = bound.port();
        wait_local();
        return true;
    }

    void set_registered(Tcp::endpoint company, Tcp::endpoint service) {
        company_ = company;
        registered_ = service;
    }

    bool accept(const SshRoute& route, Socket& socket) override {
        if (!request_ || Clock::now() >= until_) return false;
        auto it = sessions_.find(route);
        return it != sessions_.end() && it->second->take(socket);
    }

    bool open(const SshTicket& ticket) override {
        if (request_ || !registered_.port() || !valid_ticket(ticket) ||
            Clock::now() >= until_ || used_.size() >= kMaxAttempts ||
            !used_.insert(route_of(ticket)).second || sessions_.size() >= kMaxSessions) return false;
        auto session = create_session(ticket);
        if (!session) return false;
        session->connect(company_, registered_);
        return true;
    }

private:
    std::shared_ptr<SshSession> create_session(const SshTicket& ticket) {
        const auto route = route_of(ticket);
        if (sessions_.count(route)) return {};
        auto result = std::make_shared<SshSession>(io_, identity_, pin_, ticket,
            [weak = weak_from_this(), route](const wchar_t* reason) {
                if (auto self = weak.lock()) {
                    self->sessions_.erase(route);
                    if (reason) self->notice_(reason);
                }
            });
        sessions_.emplace(route, result);
        return result;
    }

    void wait_local() {
        listener_.async_accept([weak = weak_from_this()](std::error_code error, Socket client) {
            auto self = weak.lock();
            if (!self || Clock::now() >= self->until_) return;
            if (error) return self->notice_(nullptr);
            self->wait_local();
            std::error_code ec;
            const auto addr = client.remote_endpoint(ec).address();
            if (ec || addr != asio::ip::address_v4::loopback()) return;
            if (self->sessions_.size() >= kMaxSessions)
                return self->notice_(L"S18 · 本项 SSH 并发连接已满");
            if (self->used_.size() >= kMaxAttempts)
                return self->notice_(L"S20 · 已到本次 SSH 连接总数上限，请停止后重新申请");
            SshTicket ticket{};
            platform::WindowsSecureRandom rng;
            auto result = rng.fill(ticket.data(), ticket.size());
            if (!frp::frp_value(result) || !valid_ticket(ticket) ||
                !self->used_.insert(route_of(ticket)).second)
                return self->notice_(L"S19 · 无法创建 SSH 会话");
            auto session = self->create_session(ticket);
            if (!session) return self->notice_(L"S19 · 无法创建 SSH 会话");
            session->wait_client(std::move(client));
            self->request_(ticket);
        });
    }

    asio::io_context& io_;
    Identity identity_;
    security::TlsSpkiPin pin_;
    Notice notice_;
    Tcp::acceptor listener_;
    Request request_;
    Tcp::endpoint company_, registered_;
    std::map<SshRoute, std::shared_ptr<SshSession>> sessions_;
    std::set<SshRoute> used_;
    const Clock::time_point until_ = Clock::now() + 30min;
};

}  // namespace

bool valid_ticket(const SshTicket& ticket) {
    return route_of(ticket) != SshRoute{} &&
           std::any_of(ticket.begin() + 16, ticket.end(), [](auto c) { return c != 0; });
}

bool same_service(const Target& a, const Target& b) {
    return a.port == b.port && a.address == b.address;
}

bool valid_ssh_service(const Target& target) {
    asio::ip::address_v4 ip;
    return target.port > 0 && target.port <= 65535 && private_service(target.address, ip);
}

std::vector<Target> parse_ssh_targets(std::wstring_view text) {
    if (text.empty() || text.size() > 256) return {};
    std::vector<Target> result;
    for (;;) {
        if (result.size() >= 8) return {};
        const auto end = text.find_first_of(L",，");
        auto item = text.substr(0, end);
        const auto start = item.find_first_not_of(L" \t");
        if (start == std::wstring_view::npos) return {};
        item = item.substr(start, item.find_last_not_of(L" \t") - start + 1);
        const auto sep = item.find(L':');
        if (sep == std::wstring_view::npos || sep + 1 == item.size() || item.size() - sep > 6)
            return {};
        Target service{0, 0, std::wstring(item.substr(0, sep))};
        for (const auto c : item.substr(sep + 1)) {
            if (c < L'0' || c > L'9') return {};
            service.port = service.port * 10 + static_cast<int>(c - L'0');
        }
        if (!valid_ssh_service(service) ||
            std::any_of(result.begin(), result.end(),
                [&](const Target& t) { return same_service(t, service); })) return {};
        result.push_back(std::move(service));
        if (end == std::wstring_view::npos) return result;
        text.remove_prefix(end + 1);
    }
}

std::shared_ptr<SshAccess> SshAccess::listen(asio::io_context& io, Identity identity,
    const security::TlsSpkiPin& pin, int& local_port, Request request, Notice notice) {
    if (!identity || pin == security::TlsSpkiPin{} || !notice) return {};
    auto access = std::make_shared<Access>(io, std::move(identity), pin, std::move(notice));
    if (!access->listen_local(local_port, std::move(request))) return {};
    return access;
}

std::shared_ptr<SshAccess> SshAccess::approve(asio::io_context& io, Identity identity,
    const security::TlsSpkiPin& pin, const Tcp::endpoint& company,
    const std::vector<Target>& registry, const Target& requested, Notice notice) {
    if (!identity || pin == security::TlsSpkiPin{} || !notice || !company.port() ||
        !company.address().is_v4() || company.address().is_unspecified()) return {};
    // Construct the local destination strictly from the operator's protected
    // registration. Network messages are only a request, never a dial address.
    auto it = std::find_if(registry.begin(), registry.end(),
        [&](const Target& t) { return same_service(t, requested); });
    asio::ip::address_v4 ip;
    if (it == registry.end() || !valid_ssh_service(*it) || !private_service(it->address, ip))
        return {};
    const Tcp::endpoint service(ip, static_cast<unsigned short>(it->port));
    if (service == company) return {};
    auto access = std::make_shared<Access>(io, std::move(identity), pin, std::move(notice));
    access->set_registered(company, service);
    return access;
}

}  // namespace rmt::lite
