#include "model.h"
#include "link.h"
#include "name_query.h"
#include "ssh_access.h"

#include <algorithm>
#include <bitset>
#include <chrono>
#include <map>
#include <set>
#include <utility>

#include "rmt/common/base64.h"
#include "rmt/config/json_writer.h"
#include "rmt/frp/relay_secure_gateway.h"
#include "rmt/platform/exclusive_listener.h"
#include "rmt/platform/secure_random.h"

namespace rmt::lite {
namespace {

using Tcp = asio::ip::tcp;
using Json = config::JsonValue;
using Type = control::ControlMessageType;
using Gateway = frp::RelaySecureGateway;
using Identity = security::WindowsTlsIdentity;
using Clock = std::chrono::steady_clock;
using Id = std::uint32_t;
using namespace std::chrono_literals;
constexpr std::size_t kSites = 8;
constexpr std::size_t kRows = 32;
constexpr std::size_t kBatch = 8;
constexpr std::size_t kConcurrent = 8;

Tcp::endpoint local(int port) {
    return {asio::ip::address_v4::loopback(), static_cast<unsigned short>(port)};
}

bool port_valid(int n) { return n > 0 && n <= 65535; }

bool unicast(const asio::ip::address_v4& ip) {
    const auto first = ip.to_bytes()[0];
    return first != 0 && first < 224;
}

// RemoteM accepts a specific interface address only. RemoteE also accepts
// ASCII DNS names (including A-labels), never URLs, literals with ports, or
// noncanonical numbers which the resolver could reinterpret as IPv4.
bool parse_host(const std::wstring& input, bool company, asio::ip::address_v4& ip) {
    std::string host;
    if (input.empty() || input.size() > 253) return false;
    for (wchar_t c : input) {
        if (c > 127) return false;
        host.push_back(static_cast<char>(c));
    }
    std::error_code error;
    ip = asio::ip::make_address_v4(host, error);
    if (!error) return unicast(ip) && host == ip.to_string();
    if (company) return false;
    ip = {};
    std::size_t length = 0;
    bool has_letter = false;
    char prev = 0;
    for (char c : host) {
        if (c == '.') {
            if (!length || prev == '-') return false;
            length = 0;
            has_letter = false;
        } else {
            if (c == '-' && !length) return false;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) has_letter = true;
            else if (!(c >= '0' && c <= '9') && c != '-') return false;
            if (++length > 63) return false;
        }
        prev = c;
    }
    if (!length || prev == '-' || !has_letter) return false;
    // Reject hex address literals, without excluding DNS names like 0x01.example.org.
    const auto last = host.substr(host.size() - length);
    return !((last.rfind("0x", 0) == 0 || last.rfind("0X", 0) == 0) &&
             last.find_first_not_of("0123456789abcdefABCDEF", 2) == std::string::npos);
}

bool held(Stage stage) {
    return stage == Stage::Pending || stage == Stage::Starting || stage == Stage::Active;
}

std::wstring hostname() {
    wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD count = MAX_COMPUTERNAME_LENGTH + 1;
    return GetComputerNameW(name, &count) ? std::wstring(name, count) : L"RemoteE";
}

std::string encode(const std::wstring& value) {
    if (value.empty() || value.size() > 80) return {};
    std::string out(value.size() * 4, '\0');
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), out.data(), static_cast<int>(out.size()), nullptr, nullptr);
    out.resize(static_cast<std::size_t>(count));
    return out;
}

bool valid_label(const std::wstring& value, std::size_t limit) {
    if (value.empty() || value.size() > limit || encode(value).empty()) return false;
    bool visible = false;
    for (wchar_t c : value) {
        if (c < 32 || (c >= 127 && c <= 159) || (c >= 0x200b && c <= 0x200f) ||
            (c >= 0x2028 && c <= 0x202e) || (c >= 0x2060 && c <= 0x206f) || c == 0xfeff)
            return false;
        if (c != L' ' && c != 0x3000 && c != 0xa0) visible = true;
    }
    return visible;
}

std::wstring label(const Json& obj, const char* key, std::size_t limit) {
    const auto* field = obj.find(key);
    if (!field || !field->is_string()) return {};
    const auto& bytes = *field->try_as_string();
    if (bytes.empty() || bytes.size() > limit * 4) return {};
    std::wstring text(limit, L'\0');
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(),
        static_cast<int>(bytes.size()), text.data(), static_cast<int>(limit));
    text.resize(static_cast<std::size_t>(n));
    return valid_label(text, limit) ? text : L"";
}

int number(const Json& obj, const char* key, int max = 65535) {
    const auto* field = obj.find(key);
    const auto n = field ? field->as_int().value_or(-1) : -1;
    return n >= 0 && n <= max ? static_cast<int>(n) : -1;
}

enum class Consent { Explicit, Reused, Session };

struct Slot {
    Clock::time_point deadline = Clock::now() + 120s;
    std::shared_ptr<Gateway> gateway;
    std::shared_ptr<SshAccess> access;
    Consent consent = Consent::Explicit;
    int bridge = 0;
};

struct Peer {
    explicit Peer(LinkMode mode) : protocol(mode) {}
    const LinkMode protocol;
    Site site{};
    std::shared_ptr<Identity> identity;
    std::shared_ptr<Link> link;
    security::TlsSpkiPin pin{};
    Tcp::endpoint company_endpoint;
    std::map<Id, Slot> slots;
    std::set<int> approved;
    std::bitset<65536> manual_only;
    bool approve_new = false;
    Id last = 0;

    Mapping* find(Id id) {
        for (auto& row : site.rows) if (row.id == id) return &row;
        return nullptr;
    }

    void send(Type type, config::JsonObject object) {
        link->send({type, config::write_json(Json::make_object(std::move(object)))});
    }

    void append(const std::vector<Target>& targets, const std::wstring& reason) {
        for (auto target : targets) {
            if (site.rows.size() >= kRows) {
                auto it = std::find_if(site.rows.begin(), site.rows.end(),
                    [](const Mapping& row) { return !held(row.stage); });
                site.rows.erase(it);
            }
            site.rows.push_back({++last, target, reason, Stage::Pending, L"等待现场确认"});
            slots.emplace(last, Slot{});
        }
    }
};

using Session = std::shared_ptr<Peer>;

struct Incoming {
    explicit Incoming(Tcp::socket accepted)
        : socket(std::move(accepted)), timeout(socket.get_executor()) {}
    Tcp::socket socket;
    asio::steady_timer timeout;
    SshPreface header{};
    void cancel() {
        std::error_code ignored;
        timeout.cancel(ignored);
        socket.close(ignored);
    }
};
}  // namespace

struct Model::State : std::enable_shared_from_this<State> {
    explicit State(bool is_company) : company(is_company) {}
    asio::io_context io;
    const bool company;
    const std::wstring computer = hostname();
    std::wstring name = computer;
    std::wstring status = company ? L"请先启动本机监听" : L"请先打开同机 RemoteM 并启动监听";
    std::shared_ptr<Tcp::acceptor> listener;
    std::shared_ptr<Tcp::socket> connecting;
    std::unique_ptr<NameQuery> resolver;
    asio::steady_timer connect_timer{io};
    asio::steady_timer accept_timer{io};
    LinkMode mode = LinkMode::Loopback;
    std::vector<Target> registered;
    std::set<std::shared_ptr<Incoming>> incoming;
    std::map<Id, Session> peers;
    Id serial = 0;
    bool accepting = false;
    bool dirty = true;
    bool reuse = true;
    int port = 0;

    Session peer(Id key) const {
        const auto it = peers.find(key);
        return it == peers.end() ? nullptr : it->second;
    }

    void notify(std::wstring text) {
        status = std::move(text);
        dirty = true;
    }

    void close(Id id, const std::wstring& reason) {
        auto p = peer(id);
        if (!p) return;
        peers.erase(id);
        p->slots.clear();
        if (p->link) p->link->stop();
        if (!company) {
            registered.clear();
            port = 0;
        }
        notify(reason);
        accept_next();
    }

    void shutdown() {
        std::error_code ignored;
        if (listener) listener->close(ignored);
        listener.reset();
        for (const auto& item : incoming) item->cancel();
        incoming.clear();
        registered.clear();
        accepting = false;
        accept_timer.cancel(ignored);
        connect_timer.cancel(ignored);
        resolver.reset();
        if (connecting) connecting->close(ignored);
        connecting.reset();
        while (!peers.empty()) close(peers.begin()->first, L"连接已关闭");
        port = 0;
        notify(L"已停止");
    }

    void classify(Tcp::socket socket) {
        auto item = std::make_shared<Incoming>(std::move(socket));
        incoming.insert(item);
        item->timeout.expires_after(5s);
        item->timeout.async_wait([weak = weak_from_this(), item](std::error_code error) {
            auto self = weak.lock();
            if (self && !error && self->incoming.count(item)) item->cancel();
        });
        asio::async_read(item->socket, asio::buffer(item->header),
            [weak = weak_from_this(), item](std::error_code error, std::size_t n) {
                auto self = weak.lock();
                if (!self || !self->incoming.erase(item)) return;
                std::error_code ignored;
                item->timeout.cancel(ignored);
                self->accept_next();
                if (error || n != item->header.size() || Clock::now() >= item->timeout.expiry())
                    return;
                if (item->header == kControlPreface) {
                    if (self->peers.size() < kSites) self->attach(std::move(item->socket));
                    return;
                }
                if (item->header.front() != kSshData) return;
                SshRoute route{};
                std::copy_n(item->header.begin() + 1, route.size(), route.begin());
                for (const auto& entry : self->peers) {
                    const auto& p = entry.second;
                    if (p->protocol != LinkMode::Ssh || p->site.phase != Phase::Online) continue;
                    for (const auto& slot : p->slots) {
                        const auto& access = slot.second.access;
                        if (access && access->accept(route, item->socket)) return;
                    }
                }
            });
    }

    void accept_next() {
        if (!listener || accepting ||
            (mode == LinkMode::Ssh ? incoming.size() >= 16 : peers.size() >= kSites)) return;
        accepting = true;
        listener->async_accept([weak = weak_from_this(), active = listener](
                std::error_code error, Tcp::socket socket) {
            auto self = weak.lock();
            if (!self || self->listener != active) return;
            if (error) {
                self->shutdown();
                self->notify(L"M01 · 监听异常，请重新启动");
                return;
            }
            if (self->mode == LinkMode::Ssh) self->classify(std::move(socket));
            else self->attach(std::move(socket));
            if (self->mode != LinkMode::Loopback) {
                // Throttle identity allocation even if an unconfirmed client
                // disconnects immediately. The per-window peer cap still applies.
                self->accept_timer.expires_after(self->mode == LinkMode::Ssh ? 75ms : 500ms);
                self->accept_timer.async_wait([weak, active](std::error_code ec) {
                    auto owner = weak.lock();
                    if (!ec && owner && owner->listener == active) {
                        owner->accepting = false;
                        owner->accept_next();
                    }
                });
            } else {
                self->accepting = false;
                self->accept_next();
            }
        });
    }

    void dial(std::vector<Tcp::endpoint> endpoints) {
        if (endpoints.empty()) {
            shutdown();
            notify(L"P04 · 域名没有可用的 IPv4 地址");
            return;
        }
        auto socket = connecting;
        asio::async_connect(*socket, endpoints, [weak = weak_from_this(), socket](
                std::error_code ec, const Tcp::endpoint&) {
            auto self = weak.lock();
            if (!self || self->connecting != socket) return;
            if (Clock::now() >= self->connect_timer.expiry()) {
                self->shutdown();
                self->notify(L"P05 · 等待公司端超时");
                return;
            }
            if (ec) {
                self->shutdown();
                self->notify(L"P06 · 无法连接，请检查域名、端口和公司端监听地址");
                return;
            }
            if (self->mode == LinkMode::Ssh) {
                asio::async_write(*socket, asio::buffer(kControlPreface),
                    [weak, socket](std::error_code error, std::size_t n) {
                        auto owner = weak.lock();
                        if (!owner || owner->connecting != socket) return;
                        if (error || n != kControlPreface.size() ||
                            Clock::now() >= owner->connect_timer.expiry()) {
                            owner->shutdown();
                            owner->notify(L"P09 · SSH 申请通道未能建立");
                            return;
                        }
                        owner->connecting.reset();
                        std::error_code ignored;
                        owner->connect_timer.cancel(ignored);
                        owner->attach(std::move(*socket));
                    });
                return;
            }
            self->connecting.reset();
            std::error_code ignored;
            self->connect_timer.cancel(ignored);
            self->attach(std::move(*socket));
        });
    }

    void start_network_client(const std::wstring& host, asio::ip::address_v4 ip) {
        connecting = std::make_shared<Tcp::socket>(io);
        connect_timer.expires_after(12s);
        auto weak = weak_from_this();
        connect_timer.async_wait([weak, socket = connecting](std::error_code ec) {
            auto self = weak.lock();
            if (!ec && self && self->connecting == socket) {
                const bool resolving = self->resolver != nullptr;
                self->shutdown();
                self->notify(resolving ? L"P03 · 域名解析超时" : L"P05 · 等待公司端超时");
            }
        });
        const auto service = static_cast<unsigned short>(port);
        if (!ip.is_unspecified()) {
            notify(L"正在连接公司端");
            dial({Tcp::endpoint(ip, service)});
            return;
        }
        notify(L"正在解析公司端域名");
        resolver = std::make_unique<NameQuery>(host);
    }

    void finish_resolution() {
        if (!resolver || resolver->status() == WSA_IO_PENDING) return;
        auto query = std::move(resolver);
        const bool timed_out = Clock::now() >= connect_timer.expiry();
        if (timed_out || query->status() != ERROR_SUCCESS) {
            shutdown();
            notify(timed_out ? L"P03 · 域名解析超时" : L"P02 · 域名解析失败，请核对公司端域名");
            return;
        }
        std::vector<Tcp::endpoint> addresses;
        for (auto* p = query->addresses(); p && addresses.size() < 8; p = p->ai_next) {
            if (p->ai_family != AF_INET || !p->ai_addr || p->ai_addrlen != sizeof(sockaddr_in) ||
                p->ai_addr->sa_family != AF_INET) continue;
            const auto* v4 = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
            const asio::ip::address_v4 address(ntohl(v4->sin_addr.s_addr));
            if (!unicast(address)) continue;
            const Tcp::endpoint endpoint(address, static_cast<unsigned short>(port));
            if (std::find(addresses.begin(), addresses.end(), endpoint) == addresses.end())
                addresses.push_back(endpoint);
        }
        notify(L"域名已解析，正在连接公司端");
        dial(std::move(addresses));
    }

    std::wstring start(int requested, const std::wstring* address = nullptr,
                       const std::vector<Target>* services = nullptr) {
        if (port != 0) return L"M02 · 请先停止当前连接";
        if (!port_valid(requested)) return L"M03 · 端口须在 1 到 65535 之间";
        auto ip = asio::ip::address_v4::loopback();
        if (address && !parse_host(*address, company, ip))
            return company ? L"P01 · 请输入本机具体的 IPv4 地址，不能使用通配地址"
                           : L"P01 · 请填写域名或 IPv4 地址，不要包含协议、端口或路径";
        mode = services ? LinkMode::Ssh : address ? LinkMode::Presence : LinkMode::Loopback;
        registered.clear();
        if (services) {
            if (company != services->empty() || services->size() > kBatch) return L"S01 · 现场请登记 1～8 个 SSH 服务";
            std::set<std::pair<std::wstring, int>> seen;
            for (const auto& t : *services)
                if (!valid_ssh_service(t) || t.local || !seen.emplace(t.address, t.port).second)
                    return L"S02 · SSH 登记地址无效或重复";
            registered = *services;
        }
        std::error_code error;
        if (company) {
            auto a = std::make_shared<Tcp::acceptor>(io);
            a->open(Tcp::v4(), error);
            if (!error) error = platform::require_exclusive_listener(*a);
            if (!error) a->bind({ip, static_cast<unsigned short>(requested)}, error);
            if (!error) a->listen(static_cast<int>(kSites), error);
            if (error) return L"M04 · 监听失败，请检查本机 IPv4 和端口占用";
            listener = std::move(a);
            port = requested;
            accept_next();
            notify(services ? L"等待现场端连接 · SSH 逐项审批" :
                   address ? L"等待现场端连接 · 仅核验在线状态" : L"等待同机 RemoteE 连接");
        } else if (address) {
            port = requested;
            start_network_client(*address, ip);
        } else {
            connecting = std::make_shared<Tcp::socket>(io);
            connecting->open(Tcp::v4(), error);
            if (!error) connecting->bind(local(0), error);
            if (error || connecting->local_endpoint(error).port() == requested || error) {
                connecting.reset();
                return L"E01 · 无法创建本机连接";
            }
            port = requested;
            notify(L"正在连接同机 RemoteM");
            auto weak = weak_from_this();
            connect_timer.expires_after(5s);
            connect_timer.async_wait([weak, socket = connecting](std::error_code ec) {
                auto self = weak.lock();
                if (!ec && self && self->connecting == socket) {
                    self->shutdown();
                    self->notify(L"E02 · 等待公司端超时");
                }
            });
            connecting->async_connect(local(port), [weak, socket = connecting](std::error_code ec) {
                auto self = weak.lock();
                if (!self || self->connecting != socket) return;
                self->connecting.reset();
                std::error_code ignored;
                self->connect_timer.cancel(ignored);
                if (ec) {
                    self->port = 0;
                    self->notify(L"E03 · 请检查同机 RemoteM 是否已在该端口监听");
                } else {
                    self->attach(std::move(*socket));
                }
            });
        }
        return {};
    }

    void attach(Tcp::socket socket) {
        std::error_code error;
        const auto remote = socket.remote_endpoint(error);
        if (error || !remote.address().is_v4() || !unicast(remote.address().to_v4())) {
            if (!company) port = 0;
            notify(L"P07 · 无法确认对端 IPv4 地址");
            return;
        }
        const auto address = remote.address().to_string();
        const auto id = ++serial;
        auto created = Identity::create();
        auto* identity = security::windows_tls_identity_value(created);
        if (!identity || id == 0) {
            if (!company) port = 0;
            notify(L"L20 · 无法建立临时身份");
            return;
        }
        auto p = std::make_shared<Peer>(mode);
        if (!company && mode == LinkMode::Ssh) p->company_endpoint = remote;
        peers.emplace(id, p);
        p->site = {id, company ? L"待核对现场" : L"RemoteM", {}, Phase::Connecting, {}, {},
                   std::wstring(address.begin(), address.end())};
        p->identity = std::make_shared<Identity>(std::move(*identity));
        auto weak = weak_from_this();
        Callbacks cb;
        cb.compare = [weak, id](std::string digits) {
            auto self = weak.lock();
            auto current = self ? self->peer(id) : nullptr;
            if (!current) return;
            current->site.phase = Phase::Compare;
            current->site.digits.assign(digits.begin(), digits.end());
            self->notify(L"请在两端核对六位数字，不一致请断开");
        };
        cb.ready = [weak, id](security::TlsSpkiPin pin) {
            auto self = weak.lock();
            auto current = self ? self->peer(id) : nullptr;
            if (!current) return;
            if (current->protocol != LinkMode::Presence) current->pin = pin;
            current->site.phase = Phase::Online;
            self->notify(current->protocol == LinkMode::Ssh ? L"已连接 · SSH 服务须现场逐项批准" :
                         current->protocol == LinkMode::Presence
                ? L"双方已确认 · 仅核验在线状态，不提供端口转发" : L"双方已确认 · 本机加密会话");
            if (!self->company)
                current->send(Type::Status, {{"name", Json::make_string(encode(self->name))}});
        };
        cb.receive = [weak, id](control::ControlFrame frame) {
            auto self = weak.lock();
            auto current = self ? self->peer(id) : nullptr;
            if (current && !self->receive(current, frame))
                self->close(id, L"L21 · 无效控制消息，连接已关闭");
        };
        cb.failure = [weak, id](std::wstring error) {
            if (auto self = weak.lock()) self->close(id, error);
        };
        p->link = make_link(std::move(socket), company, p->identity, std::move(cb), p->protocol);
        notify(mode != LinkMode::Loopback ? L"正在建立跨机加密连接" : L"正在建立本机加密连接");
        p->link->start();
    }

    std::wstring validate(const Peer& p, const std::vector<Target>& batch,
                          const std::wstring& reason) const {
        if (batch.empty() || batch.size() > kBatch || p.slots.size()+batch.size() > kConcurrent)
            return L"A01 · 每个现场同时最多 8 项申请或映射";
        if (p.last > 1000000U-batch.size()) return L"A02 · 连接请求数已达上限，请重新连接";
        if (!valid_label(reason, 80)) return L"A03 · 请填写 1 至 80 个字符的有效申请原因";
        if (p.protocol == LinkMode::Ssh) {
            std::set<std::pair<std::wstring, int>> used;
            std::set<int> local_ports;
            if (company) local_ports.insert(port);
            for (const auto& entry : peers) {
                for (const auto& row : entry.second->site.rows) {
                    if (!held(row.stage)) continue;
                    if (entry.second.get() == &p)
                        used.emplace(row.target.address, row.target.port);
                    if (row.target.local) local_ports.insert(row.target.local);
                }
            }
            for (const auto& t : batch) {
                if (!valid_ssh_service(t) || t.local < 0 || t.local > 65535)
                    return L"S03 · 请填写内网 IPv4 和有效 SSH 端口";
                if (!used.emplace(t.address, t.port).second)
                    return L"A04 · SSH 目标重复或已有申请";
                if (t.local && !local_ports.insert(t.local).second)
                    return L"A07 · 公司端入口重复或已占用";
            }
            return {};
        }
        std::set<int> reserved{port}, targets;
        for (const auto& entry : peers) {
            for (const auto& item : entry.second->slots)
                if (item.second.bridge) reserved.insert(item.second.bridge);
            for (const auto& row : entry.second->site.rows) {
                if (!held(row.stage)) continue;
                if (entry.second.get() == &p && std::any_of(batch.begin(), batch.end(),
                    [&](Target t) { return t.port == row.target.port; }))
                    return L"A04 · 该目标已申请或已启用";
                if (row.target.local) reserved.insert(row.target.local);
                targets.insert(row.target.port);
            }
        }
        std::set<int> selected;
        for (auto t : batch) {
            if (!t.address.empty() || !port_valid(t.port) || t.local < 0 || t.local > 65535)
                return L"A05 · 目标端口应为 1 至 65535，本机端口可为 0";
            if (!selected.insert(t.port).second) return L"A06 · 同一批次不能重复申请目标";
            if (t.local && !reserved.insert(t.local).second) return L"A07 · 本机端口已被占用";
            targets.insert(t.port);
        }
        for (int target : targets)
            if (reserved.count(target)) return L"A08 · 目标不能指向控制端口或本机映射入口";
        return {};
    }

    void finish(const Session& p, Mapping& row, Stage stage, const wchar_t* detail,
                bool signal = false) {
        if (!held(row.stage)) return;
        p->slots.erase(row.id);
        row.stage = stage;
        row.detail = detail;
        dirty = true;
        if (signal) p->send(stage == Stage::Failed ? Type::Error : Type::Revocation,
                            {{"id", Json::make_int(row.id)}});
    }

    bool conflicts(const Peer& p, Id id, int candidate, bool user_port) const {
        if (!port_valid(candidate) || candidate == port) return true;
        for (const auto& entry : peers) {
            const auto& other = *entry.second;
            for (const auto& item : other.slots)
                if (item.second.bridge == candidate) return true;
            for (const auto& row : other.site.rows) {
                if (!held(row.stage)) continue;
                if (row.target.port == candidate) return true;
                if (row.target.local == candidate && (!user_port || &p != &other || row.id != id))
                    return true;
            }
        }
        return false;
    }

    bool expired(const Session& p, Mapping& row) {
        const bool active = row.stage == Stage::Active && p->protocol == LinkMode::Ssh;
        if (!active && row.stage != Stage::Pending && row.stage != Stage::Starting) return false;
        if (Clock::now() < p->slots.at(row.id).deadline) return false;
        finish(p, row, Stage::Stopped, active ? L"S10 · 本次 30 分钟授权已结束" : L"A09 · 申请或启动超时", true);
        return true;
    }

    void start_gateway(const Session& p, Mapping& row, frp::RelayMappingId token, int upstream);
    void authorize(const Session& p, Mapping& row, Consent consent);
    void approve_ssh(const Session& p, Mapping& row);
    SshAccess::Notice ssh_notice(Id site, Id id);
    bool ssh_message(const Session& p, Mapping* row, Type type, const Json& obj);
    bool receive(const Session& p, const control::ControlFrame& frame);
    bool batch_received(const Session& p, const Json& obj);
    void expire();
};

void Model::State::start_gateway(const Session& p, Mapping& row,
                                 frp::RelayMappingId token, int upstream) {
    if (p->protocol != LinkMode::Loopback) {
        close(p->site.id, L"P08 · 跨机核验不支持端口映射");
        return;
    }
    const auto sid = p->site.id;
    const auto id = row.id;
    auto& slot = p->slots.at(id);
    frp::RelaySecureGatewayOptions options;
    options.role = company ? frp::RelaySecureGatewayRole::RemoteM
                           : frp::RelaySecureGatewayRole::RemoteE;
    options.listen_port = company ? static_cast<unsigned short>(row.target.local) : 0;
    options.next_hop = local(upstream);
    options.mapping_id = token;
    options.generation = 1;  // Each approval is a new, non-renewable random mapping.
    options.local_identity = p->identity;
    options.expected_remote_spki_pin = p->pin;
    options.max_connections = 4;
    auto weak = weak_from_this();
    options.session_closed_handler = [weak, sid, id](std::uint64_t, frp::RelaySecureGatewayError e) {
        auto self = weak.lock();
        auto owner = self ? self->peer(sid) : nullptr;
        auto* item = owner ? owner->find(id) : nullptr;
        if (!item || !held(item->stage) || !e ||
            e.code == frp::RelaySecureGatewayErrorCode::PeerClosed ||
            e.code == frp::RelaySecureGatewayErrorCode::Cancelled) return;
        item->detail = L"数据连接失败 G" + std::to_wstring(static_cast<int>(e.code)) +
                       L" · 请检查本机目标服务";
        self->notify(item->detail);
    };
    row.stage = Stage::Starting;
    row.detail = L"等待两端建立本机入口";
    slot.deadline = Clock::now() + 12s;
    slot.gateway = Gateway::create(io, std::move(options));
    dirty = true;
    slot.gateway->async_start([weak, sid, id, token](frp::RelaySecureGatewayError err,
                                                    std::uint16_t bound) {
        auto self = weak.lock();
        auto owner = self ? self->peer(sid) : nullptr;
        auto* item = owner ? owner->find(id) : nullptr;
        if (!item || item->stage != Stage::Starting) return;  // concurrent stop
        if (self->expired(owner, *item)) return;
        if (err || self->conflicts(*owner, id, bound, self->company)) {
            self->finish(owner, *item, Stage::Failed, L"G01 · 端口冲突或网关启动失败", true);
            return;
        }
        if (self->company) {
            item->target.local = bound;
            item->stage = Stage::Active;
            item->detail = L"本机入口已监听 · 使用时连接目标";
            owner->send(Type::Status, {{"id", Json::make_int(id)}, {"local", Json::make_int(bound)}});
        } else {
            auto encoded = common::base64_encode(token.data(), token.size());
            auto* value = common::base64_encoded_value(encoded);
            if (!value) {
                self->finish(owner, *item, Stage::Failed, L"G02 · 映射编码失败", true);
                return;
            }
            owner->slots.at(id).bridge = bound;
            owner->send(Type::Approval, {{"id", Json::make_int(id)},
                                        {"entry", Json::make_int(bound)},
                                        {"token", Json::make_string(*value)}});
        }
        self->dirty = true;
    });
}

void Model::State::authorize(const Session& p, Mapping& row, Consent consent) {
    frp::RelayMappingId token{};
    platform::WindowsSecureRandom random;
    auto result = random.fill(token.data(), token.size());
    if (!frp::frp_value(result) || token == frp::RelayMappingId{}) {
        finish(p, row, Stage::Failed, L"G03 · 无法创建映射标识", true);
        return;
    }
    p->slots.at(row.id).consent = consent;
    start_gateway(p, row, token, row.target.port);
}

SshAccess::Notice Model::State::ssh_notice(Id site, Id id) {
    return [weak = weak_from_this(), site, id](const wchar_t* message) {
        auto self = weak.lock();
        auto owner = self ? self->peer(site) : nullptr;
        auto* item = owner ? owner->find(id) : nullptr;
        if (!item || !held(item->stage)) return;
        if (!message) {
            self->finish(owner, *item, Stage::Failed, L"S06 · SSH 入口已停止", true);
            return;
        }
        item->detail = message;
        self->notify(message);
    };
}

void Model::State::approve_ssh(const Session& p, Mapping& row) {
    auto& slot = p->slots.at(row.id);
    slot.access = SshAccess::approve(io, p->identity, p->pin, p->company_endpoint,
                                     registered, row.target, ssh_notice(p->site.id, row.id));
    if (!slot.access) {
        finish(p, row, Stage::Failed, L"S07 · 登记无效或与公司端冲突", true);
        return;
    }
    slot.deadline = Clock::now() + 12s;
    row.stage = Stage::Starting;
    row.detail = L"已同意，等待公司端建立本机入口";
    dirty = true;
    p->send(Type::Approval, {{"id", Json::make_int(row.id)}, {"approved", Json::make_bool(true)}});
}

bool Model::State::ssh_message(const Session& p, Mapping* row, Type type, const Json& obj) {
    // The message never selects a destination or a company address. Only a
    // currently live approval from this exact paired control link can be used.
    if (obj.size() != 2) return false;
    const bool terminal = !row || !held(row->stage);
    if (company && type == Type::Approval) {
        const auto* denied = obj.find("denied");
        const auto* field = denied ? denied : obj.find("approved");
        if (!field || !field->as_bool().value_or(false)) return false;
        if (terminal) return true;
        if (row->stage != Stage::Pending) return false;
        if (denied) {
            finish(p, *row, Stage::Rejected, L"现场未登记或已拒绝本次申请");
            return true;
        }
        const auto id = row->id;
        auto request = [weak = weak_from_this(), site = p->site.id, id](const SshTicket& ticket) {
            auto self = weak.lock();
            auto owner = self ? self->peer(site) : nullptr;
            auto* item = owner ? owner->find(id) : nullptr;
            if (!item || item->stage != Stage::Active || self->expired(owner, *item)) return;
            auto encoded = common::base64_encode(ticket.data(), ticket.size());
            auto* key = common::base64_encoded_value(encoded);
            if (!key) {
                self->finish(owner, *item, Stage::Failed, L"S08 · 创建 SSH 连接失败", true);
                return;
            }
            owner->send(Type::Status, {{"id", Json::make_int(id)}, {"ssh", Json::make_string(*key)}});
        };
        int bound = row->target.local;
        auto access = SshAccess::listen(io, p->identity, p->pin, bound, std::move(request),
                                        ssh_notice(p->site.id, id));
        bool reserved = bound == port;
        for (const auto& entry : peers) {
            for (const auto& other : entry.second->site.rows) {
                if (&other != row && held(other.stage) && other.target.local == bound)
                    reserved = true;
            }
        }
        if (!access || reserved) {
            finish(p, *row, Stage::Failed, L"S09 · 本机 SSH 入口被占用，请更换端口", true);
            return true;
        }
        auto& slot = p->slots.at(id);
        slot.access = std::move(access);
        slot.deadline = slot.access->expires_at();
        row->target.local = bound;
        row->stage = Stage::Active;
        row->detail = L"入口已就绪 · 请在 SSH 客户端核对主机密钥";
        dirty = true;
        p->send(Type::Status, {{"id", Json::make_int(id)}, {"local", Json::make_int(bound)}});
        return true;
    }
    if (company || type != Type::Status) return false;
    if (obj.find("local")) {
        const int bound = number(obj, "local");
        if (!port_valid(bound)) return false;
        if (terminal) return true;
        if (row->stage != Stage::Starting || (row->target.local && row->target.local != bound))
            return false;
        auto& slot = p->slots.at(row->id);
        if (!slot.access) return false;
        row->target.local = bound;
        row->stage = Stage::Active;
        slot.deadline = slot.access->expires_at();
        row->detail = L"已批准 SSH · 可随时停止";
        dirty = true;
        return true;
    }
    const auto* key = obj.find("ssh");
    if (!key || !key->is_string() || key->try_as_string()->size() != 44) return false;
    auto decoded = common::base64_decode(*key->try_as_string());
    const auto* bytes = common::base64_decoded_value(decoded);
    SshTicket ticket{};
    if (!bytes || bytes->size() != ticket.size()) return false;
    std::copy(bytes->begin(), bytes->end(), ticket.begin());
    if (!valid_ticket(ticket)) return false;
    if (terminal) return true;
    if (row->stage != Stage::Active) return false;
    auto& slot = p->slots.at(row->id);
    if (!slot.access) return false;
    if (!slot.access->open(ticket)) notify(L"S18 · 已拒绝重复、过期或超限的 SSH 连接");
    return true;
}

bool Model::State::batch_received(const Session& p, const Json& obj) {
    if (company || obj.size() != 3 || !obj.find("targets")) return false;
    const auto first = number(obj, "first", 1000000);
    if (first != static_cast<int>(p->last + 1)) return false;
    const auto* list = obj.find("targets")->try_as_array();
    if (!list || list->empty() || list->size() > kBatch) return false;
    const auto reason = label(obj, "reason", 80);
    std::vector<Target> batch;
    for (const auto& item : *list) {
        const bool ssh = p->protocol == LinkMode::Ssh;
        if (!item.is_object() || item.size() != (ssh ? 3U : 2U)) return false;
        batch.push_back({number(item, "port"), number(item, "local"),
                         ssh ? label(item, "ip", 15) : L""});
    }
    if (!validate(*p, batch, reason).empty()) return false;
    p->append(batch, reason);
    for (Id id = static_cast<Id>(first); id <= p->last; ++id) {
        auto* row = p->find(id);
        if (p->protocol == LinkMode::Ssh) {
            if (std::none_of(registered.begin(), registered.end(),
                    [&](const Target& t) { return same_service(t, row->target); })) {
                finish(p, *row, Stage::Rejected, L"S04 · 现场没有登记此 SSH 服务");
                p->send(Type::Approval, {{"id", Json::make_int(id)}, {"denied", Json::make_bool(true)}});
            }
            continue;
        }
        if (p->manual_only.test(row->target.port)) continue;
        if (p->approved.count(row->target.port)) {
            if (reuse) authorize(p, *row, Consent::Reused);
        } else if (p->approve_new) {
            authorize(p, *row, Consent::Session);
        }
    }
    notify(L"收到 " + std::to_wstring(batch.size()) + L" 项访问申请");
    return true;
}

bool Model::State::receive(const Session& p, const control::ControlFrame& frame) {
    if (p->site.phase != Phase::Online) return false;
    const auto parsed = config::parse_json(frame.json_payload, {5, 64});
    const auto* obj = config::try_get_json_value(parsed);
    if (!obj || !obj->is_object()) return false;
    const auto type = frame.type;
    if (company && type == Type::Status && obj->size() == 1) {
        auto remote_name = label(*obj, "name", 32);
        if (remote_name.empty()) return false;
        p->site.name = std::move(remote_name);
        dirty = true;
        return true;
    }
    if (p->protocol == LinkMode::Presence) return false;
    if (type == Type::MappingMutation) return batch_received(p, *obj);
    const int serial_id = number(*obj, "id", 1000000);
    if (serial_id <= 0 || static_cast<Id>(serial_id) > p->last) return false;
    auto* row = p->find(static_cast<Id>(serial_id));
    if (row) expired(p, *row);
    // A revocation may cross an in-flight approval or listener confirmation.
    // IDs are contiguous, never reused, and only terminal rows can be pruned.
    // Validate late messages but never recreate a discarded mapping.
    if (type == Type::Revocation || type == Type::Error) {
        if (obj->size() != 1) return false;
        if (!row) return true;
        if (type == Type::Error)
            finish(p, *row, Stage::Failed, L"G04 · 对端无法建立映射");
        else
            finish(p, *row, Stage::Stopped, L"对端已停止");
        return true;
    }
    if (p->protocol == LinkMode::Ssh) return ssh_message(p, row, type, *obj);
    if (company && type == Type::Approval) {
        if (obj->size() == 2 && obj->find("denied") &&
            obj->find("denied")->as_bool().value_or(false)) {
            if (!row || row->stage == Stage::Stopped) return true;
            if (row->stage != Stage::Pending) return false;
            finish(p, *row, Stage::Rejected, L"现场拒绝了本次申请");
            return true;
        }
        const int entry = number(*obj, "entry");
        const auto* key = obj->find("token");
        if (obj->size() != 3 || !port_valid(entry) || !key || !key->is_string()) return false;
        auto decoded = common::base64_decode(*key->try_as_string());
        const auto* bytes = common::base64_decoded_value(decoded);
        frp::RelayMappingId token{};
        if (!bytes || bytes->size() != token.size()) return false;
        std::copy(bytes->begin(), bytes->end(), token.begin());
        if (token == frp::RelayMappingId{}) return false;
        if (!row || row->stage == Stage::Stopped) return true;
        if (row->stage != Stage::Pending) return false;
        if (conflicts(*p, row->id, entry, false)) {
            finish(p, *row, Stage::Failed, L"G05 · 对端入口端口冲突", true);
            return true;
        }
        p->slots.at(row->id).bridge = entry;
        start_gateway(p, *row, token, entry);
        return true;
    }
    if (!company && type == Type::Status && obj->size() == 2) {
        const auto bound = number(*obj, "local");
        if (!port_valid(bound)) return false;
        if (!row || row->stage == Stage::Stopped) return true;
        if (row->stage != Stage::Starting ||
            (row->target.local && row->target.local != bound) ||
            conflicts(*p, row->id, bound, true)) return false;
        row->target.local = bound;
        row->stage = Stage::Active;
        switch (p->slots.at(row->id).consent) {
        case Consent::Explicit: row->detail = L"已获现场批准"; break;
        case Consent::Reused: row->detail = L"已复用本次连接授权"; break;
        case Consent::Session: row->detail = L"新端口自动审批 · 仅本次"; break;
        }
        dirty = true;
        return true;
    }
    return false;
}

void Model::State::expire() {
    for (const auto& item : peers) {
        const auto& p = item.second;
        for (auto& row : p->site.rows) expired(p, row);
    }
}

Model::Model(bool company) : state_(std::make_shared<State>(company)) {}

Model::~Model() {
    stop();
    auto& io = state_->io;
    if (io.stopped()) io.restart();
    io.run_for(500ms);
}

bool Model::pump() {
    auto& s = *state_;
    s.finish_resolution();
    s.expire();
    if (s.io.stopped()) s.io.restart();
    const auto until = Clock::now() + 6ms;
    for (int i = 0; i < 256 && Clock::now() < until; ++i)
        if (s.io.poll_one() == 0) break;
    return std::exchange(s.dirty, false);
}

View Model::view() const {
    const auto& s = *state_;
    View snapshot{s.port != 0, s.port, s.status, s.name, s.reuse, {}, {}};
    snapshot.presence = snapshot.running && s.mode == LinkMode::Presence;
    snapshot.ssh = snapshot.running && s.mode == LinkMode::Ssh;
    if (snapshot.presence || snapshot.ssh) snapshot.reuse = false;
    for (const auto& entry : s.peers) {
        snapshot.sites.push_back(entry.second->site);
        if (!s.company) {
            snapshot.approve_new = entry.second->approve_new;
            const auto& ports = entry.second->approved;
            snapshot.remembered.assign(ports.begin(), ports.end());
        }
    }
    return snapshot;
}

std::wstring Model::start(int port) { return state_->start(port); }
std::wstring Model::start_presence(const std::wstring& address, int port) {
    return state_->start(port, &address);
}
std::wstring Model::start_ssh(const std::wstring& address, int port, const std::vector<Target>& services) {
    return state_->start(port, &address, &services);
}
void Model::stop() { state_->shutdown(); }
void Model::disconnect(Id site) { state_->close(site, L"本次连接已结束"); }

std::wstring Model::confirm(Id site) {
    auto p = state_->peer(site);
    if (!p || p->site.phase != Phase::Compare) return L"L22 · 没有待确认的连接";
    p->site.phase = Phase::Waiting;
    p->site.digits.clear();
    state_->notify(L"等待另一端完成核对");
    p->link->confirm();
    return {};
}

std::wstring Model::rename(Id site, const std::wstring& name) {
    auto& s = *state_;
    if (!name.empty() && !valid_label(name, 32)) return L"N01 · 名称无效或超过 32 个字符";
    if (s.company) {
        auto p = s.peer(site);
        if (!p) return L"N02 · 请选择当前现场";
        p->site.alias = name;
        s.notify(L"本次连接备注已更新");
    } else {
        s.name = name.empty() ? s.computer : name;
        for (const auto& entry : s.peers) {
            if (entry.second->site.phase == Phase::Online)
                entry.second->send(Type::Status, {{"name", Json::make_string(encode(s.name))}});
        }
        s.notify(L"现场名称已更新");
    }
    return {};
}

std::wstring Model::submit(Id site, const std::vector<Target>& targets, const std::wstring& reason) {
    auto& s = *state_;
    auto p = s.peer(site);
    if (!s.company || !p || p->site.phase != Phase::Online) return L"M05 · 需要已确认的现场";
    if (p->protocol == LinkMode::Presence) return L"P08 · 跨机核验不支持端口映射";
    auto error = s.validate(*p, targets, reason);
    if (!error.empty()) return error;
    config::JsonArray list;
    for (const auto& t : targets) {
        config::JsonObject fields{{"port", Json::make_int(t.port)}, {"local", Json::make_int(t.local)}};
        if (p->protocol == LinkMode::Ssh) fields.emplace_back("ip", Json::make_string(encode(t.address)));
        list.push_back(Json::make_object(std::move(fields)));
    }
    const auto first = p->last + 1;
    p->append(targets, reason);
    p->send(Type::MappingMutation, {{"first", Json::make_int(first)},
                                   {"targets", Json::make_array(std::move(list))},
                                   {"reason", Json::make_string(encode(reason))}});
    s.notify(p->protocol == LinkMode::Ssh ? L"已提交 SSH 申请，等待现场逐项审批" : L"已提交本机访问申请");
    return {};
}

std::wstring Model::decide(Id site, Id id, bool approve, bool remember) {
    auto& s = *state_;
    auto p = s.peer(site);
    auto* row = p ? p->find(id) : nullptr;
    if (s.company || !row || p->protocol == LinkMode::Presence ||
        p->site.phase != Phase::Online || row->stage != Stage::Pending)
        return L"E04 · 请选择待审批的目标";
    if (s.expired(p, *row)) return L"A09 · 申请已过期";
    if (p->protocol == LinkMode::Ssh) {
        if (remember) return L"S05 · 跨机 SSH 仅支持本次逐项批准";
        if (approve) {
            s.approve_ssh(p, *row);
            return {};
        }
    }
    if (!approve) {
        p->manual_only.set(row->target.port);
        s.finish(p, *row, Stage::Rejected, L"本次申请已拒绝");
        p->send(Type::Approval, {{"id", Json::make_int(id)}, {"denied", Json::make_bool(true)}});
        return {};
    }
    if (remember) {
        if (p->approved.size() >= kRows && !p->approved.count(row->target.port))
            return L"E05 · 请先移除不用的授权";
        p->approved.insert(row->target.port);
        p->manual_only.reset(row->target.port);
    }
    s.authorize(p, *row, Consent::Explicit);
    return {};
}

void Model::revoke(Id site, Id id) {
    auto p = state_->peer(site);
    if (!p || p->protocol == LinkMode::Presence) return;
    if (auto* row = p->find(id)) {
        if (!state_->company && held(row->stage) &&
            p->slots.at(id).consent == Consent::Session)
            p->manual_only.set(row->target.port);
        state_->finish(p, *row, Stage::Stopped, L"已停止本次映射", true);
    }
}

void Model::set_reuse(bool enabled) {
    auto& s = *state_;
    if (s.company || (s.port && s.mode != LinkMode::Loopback)) return;
    s.reuse = enabled;
    s.dirty = true;
    if (enabled) return;
    for (const auto& entry : s.peers) {
        const auto& p = entry.second;
        for (auto& row : p->site.rows)
            if (held(row.stage) && p->slots.at(row.id).consent == Consent::Reused)
                s.finish(p, row, Stage::Stopped, L"已关闭自动授权", true);
    }
}

std::wstring Model::set_approve_new(Id id, bool enabled) {
    auto& s = *state_;
    auto p = s.peer(id);
    if (s.company || !p || p->protocol != LinkMode::Loopback || p->site.phase != Phase::Online)
        return L"E06 · 只允许已核对的现场端设置本次审批";
    p->approve_new = enabled;
    if (!enabled) {
        for (auto& row : p->site.rows)
            if (held(row.stage) && p->slots.at(row.id).consent == Consent::Session)
                s.finish(p, row, Stage::Stopped, L"临时审批已关闭", true);
    }
    s.notify(enabled ? L"仅本次连接自动审批新本机端口" : L"新端口需人工审批");
    return {};
}

void Model::forget(int port) {
    auto& s = *state_;
    if (s.company || (s.port && s.mode != LinkMode::Loopback)) return;
    for (const auto& entry : s.peers) {
        const auto& p = entry.second;
        if (!p->approved.erase(port)) continue;
        p->manual_only.set(port);
        s.dirty = true;
        for (auto& row : p->site.rows)
            if (row.target.port == port) s.finish(p, row, Stage::Stopped, L"已撤销授权", true);
    }
}

}  // namespace rmt::lite
