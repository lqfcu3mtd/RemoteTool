#include "link.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <utility>
#include <variant>
#include <vector>

#include "rmt/config/strict_json.h"
#include "rmt/control/secure_control_channel.h"
#include "rmt/platform/secure_random.h"
#include "rmt/security/pairing_transcript.h"
#include "rmt/security/secure_channel.h"

namespace rmt::lite {
namespace {

using namespace std::chrono_literals;
using Tcp = asio::ip::tcp;
using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;
using control::ControlFrame;
using control::ControlMessageType;
using security::WindowsTlsIdentity;

constexpr std::size_t kApplicationLimit = 8192;
constexpr std::array<std::uint8_t, 4> kLocalMagic{'R', 'L', 'T', '1'};
constexpr std::array<std::uint8_t, 4> kPresenceMagic{'R', 'L', 'P', '1'};
constexpr std::array<std::uint8_t, 4> kSshMagic{'R', 'L', 'S', '1'};
const auto& magic_for(LinkMode mode) {
    return mode == LinkMode::Ssh ? kSshMagic :
           mode == LinkMode::Presence ? kPresenceMagic : kLocalMagic;
}
constexpr std::size_t kPrefix = kLocalMagic.size() + 1;
constexpr auto kHandshakeTimeout = 12s;
constexpr auto kConfirmationTimeout = 120s;
constexpr auto kHeartbeatPeriod = 5s;
constexpr auto kIdleTimeout = 20s;

// The sole pre-TLS exchange carries public randomness, never identity or
// application data. Both roles bind these bytes to the TLS exporter.
std::size_t hello_size(bool company) {
    return kPrefix + security::kPairingNonceSize +
           (company ? security::kPairingSessionIdSize : 0U);
}

bool load_hello(const Bytes& bytes, bool company, LinkMode mode,
                security::PairingTranscriptInput& input) {
    const auto& magic = magic_for(mode);
    if (bytes.size() != hello_size(company) ||
        !std::equal(magic.begin(), magic.end(), bytes.begin()) ||
        bytes[magic.size()] != (company ? 'M' : 'E')) {
        return false;
    }
    auto p = bytes.data() + kPrefix;
    if (company) {
        std::copy_n(p, input.session_id.size(), input.session_id.begin());
        if (input.session_id == security::PairingSessionId{}) return false;
        p += input.session_id.size();
    }
    auto& nonce = company ? input.remote_m_nonce : input.remote_e_nonce;
    std::copy_n(p, nonce.size(), nonce.begin());
    return nonce != security::PairingNonce{};
}

const char* confirmation(bool company, LinkMode mode) {
    // Bind the protocol choice inside TLS even if a cleartext prefix was altered.
    if (mode == LinkMode::Presence)
        return company ? R"({"presence":"M"})" : R"({"presence":"E"})";
    if (mode == LinkMode::Ssh)
        return company ? R"({"ssh":"M"})" : R"({"ssh":"E"})";
    return company ? R"({"lite":"M"})" : R"({"lite":"E"})";
}

bool application_frame(const ControlFrame& frame, LinkMode mode, bool sender_is_company) {
    if (mode == LinkMode::Presence) {
        if (sender_is_company || frame.type != ControlMessageType::Status ||
            frame.json_payload.size() > 384) return false;
        auto result = config::parse_json(frame.json_payload, {2, 3});
        const auto* obj = config::try_get_json_value(result);
        const auto* name = obj ? obj->find("name") : nullptr;
        return obj && obj->size() == 1 && name && name->is_string() &&
               !name->try_as_string()->empty() && name->try_as_string()->size() <= 128;
    }
    if (mode == LinkMode::Ssh) {
        if (frame.json_payload.size() > 2048) return false;
        switch (frame.type) {
        case ControlMessageType::MappingMutation: return sender_is_company;
        case ControlMessageType::Approval: return !sender_is_company;
        case ControlMessageType::Revocation:
        case ControlMessageType::Status:
        case ControlMessageType::Error: return true;
        default: return false;
        }
    }
    if (mode != LinkMode::Loopback) return false;
    if (frame.json_payload.size() > kApplicationLimit) return false;
    switch (frame.type) {
    case ControlMessageType::Status:
    case ControlMessageType::MappingMutation:
    case ControlMessageType::Approval:
    case ControlMessageType::Revocation:
    case ControlMessageType::Error:
        return true;
    default:
        return false;
    }
}

// The window pumps one io_context. Async operations never own the Link, so
// closing a site drops all future callbacks even while a read is in flight.
class SessionLink final : public Link, public std::enable_shared_from_this<SessionLink> {
    enum class Phase { New, Starting, Compare, Confirming, Online, Failed, Stopped };

public:
    SessionLink(Tcp::socket socket, bool company, std::shared_ptr<WindowsTlsIdentity> identity,
                Callbacks callbacks, LinkMode mode)
        : socket_(std::make_shared<Tcp::socket>(std::move(socket))),
          timer_(socket_->get_executor()),
          company_(company), mode_(mode), identity_(std::move(identity)),
          callbacks_(std::move(callbacks)) {}

    ~SessionLink() override { stop(); }

    void start() override {
        if (phase_ != Phase::New) return;
        phase_ = Phase::Starting;
        std::error_code ec;
        const auto loopback = asio::ip::address_v4::loopback();
        const auto local = socket_->local_endpoint(ec).address();
        if (ec || !local.is_v4()) return fail(L"L01 · 本地连接地址无效");
        const auto remote = socket_->remote_endpoint(ec).address();
        if (ec || !remote.is_v4() || !identity_ || !callbacks_.compare || !callbacks_.ready ||
            !callbacks_.receive || !callbacks_.failure ||
            (mode_ != LinkMode::Presence && mode_ != LinkMode::Ssh &&
             (mode_ != LinkMode::Loopback || local != loopback || remote != loopback))) {
            return fail(L"L01 · 连接地址或身份不符合当前模式");
        }
        deadline(kHandshakeTimeout, L"L02 · 连接握手超时");
        auto bytes = std::make_shared<Bytes>(hello_size(company_));
        const auto& magic = magic_for(mode_);
        std::copy(magic.begin(), magic.end(), bytes->begin());
        (*bytes)[magic.size()] = company_ ? 'M' : 'E';
        platform::WindowsSecureRandom random;
        auto result = random.fill(bytes->data() + kPrefix, bytes->size() - kPrefix);
        if (!frp::frp_value(result) || !load_hello(*bytes, company_, mode_, transcript_)) {
            return fail(L"L03 · 无法生成核对所需的随机数");
        }
        // Composed operations retain a reference to their stream even when
        // the owning Link is destroyed between partial completions.
        asio::async_write(*socket_, asio::buffer(*bytes),
            [weak = weak_from_this(), socket = socket_, bytes](std::error_code error, std::size_t n) {
                auto self = weak.lock();
                if (!self || self->phase_ != Phase::Starting) return;
                if (error || n != bytes->size()) return self->fail(kHelloError);
                self->read_hello();
            });
    }

    void confirm() override {
        if (phase_ != Phase::Compare) return fail(L"L04 · 当前不能确认配对");
        if (Clock::now() >= timer_.expiry()) return fail(kVerifyTimeout);
        phase_ = Phase::Confirming;
        tls_->async_confirm_pairing(true, [weak = weak_from_this()](auto error) {
            auto self = weak.lock();
            if (!self || self->phase_ != Phase::Confirming) return;
            if (error) return self->fail(L"L05 · 确认配对失败");
            self->control_ = control::SecureControlChannel::create(
                self->tls_, control::SecureControlPurpose::Operational, 128U * 1024U, 64);
            if (!self->control_) return self->fail(L"L06 · 控制通道未就绪");
            // Both sides must send and receive a role-specific confirmation
            // on this TLS session before either may dispatch an application frame.
            self->write({ControlMessageType::Heartbeat, confirmation(self->company_, self->mode_)}, true);
        });
    }

    void send(ControlFrame frame) override {
        if (phase_ != Phase::Online || !application_frame(frame, mode_, company_)) {
            return fail(L"L07 · 当前状态或消息类型不允许发送");
        }
        write(std::move(frame));
    }

    void stop() override {
        if (phase_ == Phase::Stopped) return;
        phase_ = Phase::Stopped;
        cancel_operations();
    }

private:
    static constexpr auto kHelloError = L"L08 · 连接前导信息无效或已断开";
    static constexpr auto kVerifyTimeout = L"L09 · 双方核对超时，请重新连接";

    void deadline(Clock::duration delay, const wchar_t* reason) {
        timer_.expires_after(delay);
        timer_.async_wait([weak = weak_from_this(), due = timer_.expiry(), reason](
                              std::error_code error) {
            auto self = weak.lock();
            if (self && !error && self->timer_.expiry() == due) self->fail(reason);
        });
    }

    void read_hello() {
        auto bytes = std::make_shared<Bytes>(hello_size(!company_));
        asio::async_read(*socket_, asio::buffer(*bytes),
            [weak = weak_from_this(), socket = socket_, bytes](std::error_code error, std::size_t n) {
                auto self = weak.lock();
                if (!self || self->phase_ != Phase::Starting) return;
                if (error || n != bytes->size() ||
                    !load_hello(*bytes, !self->company_, self->mode_, self->transcript_)) {
                    return self->fail(kHelloError);
                }
                self->handshake();
            });
    }

    void handshake() {
        security::SecureChannelOptions options;
        // Exporter role order is fixed by SecureChannel, independently of
        // which process accepted the TCP connection.
        options.role = company_ ? security::SecureChannelRole::Client
                                : security::SecureChannelRole::Server;
        options.peer_authentication = security::SecureChannelPeerAuthentication::Pairing;
        options.local_identity = identity_;
        tls_ = security::SecureChannel::create(std::move(*socket_), std::move(options));
        tls_->async_handshake([weak = weak_from_this()](auto error) {
            auto self = weak.lock();
            if (!self || self->phase_ != Phase::Starting) return;
            const auto pin = self->tls_->remote_spki_pin();
            if (error || !pin ||
                security::constant_time_equal_spki_pin(*pin, self->identity_->spki_pin())) {
                return self->fail(L"L10 · TLS 握手或对端身份检查失败");
            }
            self->derive(*pin);
        });
    }

    void derive(const security::TlsSpkiPin& remote) {
        remote_ = remote;
        transcript_.remote_m_spki_pin = company_ ? identity_->spki_pin() : remote;
        transcript_.remote_e_spki_pin = company_ ? remote : identity_->spki_pin();
        auto context = security::build_pairing_transcript(transcript_);
        auto bytes = std::get_if<Bytes>(&context);
        if (!bytes) return fail(L"L11 · 配对上下文无效");
        tls_->async_derive_pairing_code(std::move(*bytes),
            [weak = weak_from_this()](auto error, std::string digits) {
                auto self = weak.lock();
                if (!self || self->phase_ != Phase::Starting) return;
                if (error || digits.size() != 6 ||
                    digits.find_first_not_of("0123456789") != std::string::npos ||
                    Clock::now() >= self->timer_.expiry()) {
                    return self->fail(L"L12 · 生成核对数字失败或超时");
                }
                self->phase_ = Phase::Compare;
                self->deadline(kConfirmationTimeout, kVerifyTimeout);
                if (self->mode_ != LinkMode::Loopback) {
                    self->tls_->async_wait_pairing_input([weak](auto result) {
                        auto current = weak.lock();
                        if (current && current->phase_ == Phase::Compare && result)
                            current->fail(L"L19 · 对端已离开，核对已取消");
                    });
                }
                self->callbacks_.compare(std::move(digits));
            });
    }

    void write(ControlFrame frame, bool confirming = false) {
        control_->async_send(std::move(frame),
            [weak = weak_from_this(), confirming](auto error) {
                auto self = weak.lock();
                if (!self) return;
                if (error) return self->fail(L"L13 · 控制消息发送失败");
                if (confirming && self->phase_ == Phase::Confirming) self->read();
            });
    }

    void read() {
        control_->async_receive([weak = weak_from_this()](auto result) {
            auto self = weak.lock();
            if (!self || (self->phase_ != Phase::Online &&
                          self->phase_ != Phase::Confirming)) return;
            auto frame = std::get_if<ControlFrame>(&result);
            if (!frame) return self->fail(L"L14 · 对端已断开或消息验证失败");
            // A coalesced frame may complete synchronously. Post one item at
            // a time to bound stack use and give the GUI a chance to cancel.
            asio::post(self->timer_.get_executor(), [weak, message = std::move(*frame)]() mutable {
                if (auto link = weak.lock()) link->process(std::move(message));
            });
        });
    }

    void process(ControlFrame frame) {
        if (phase_ == Phase::Confirming) {
            if (Clock::now() >= timer_.expiry()) return fail(kVerifyTimeout);
            if (frame.type != ControlMessageType::Heartbeat ||
                frame.json_payload != confirmation(!company_, mode_)) {
                return fail(L"L15 · 对端未正确确认本次配对");
            }
            phase_ = Phase::Online;
            last_received_ = Clock::now();
            heartbeat();
            callbacks_.ready(remote_);
        } else if (phase_ == Phase::Online) {
            const auto now = Clock::now();
            if (now - last_received_ >= kIdleTimeout) return fail(L"L18 · 对端心跳超时");
            if (mode_ != LinkMode::Loopback) {
                if (now >= rate_reset_) {
                    rate_reset_ = now + 5s;
                    received_ = 0;
                }
                if (++received_ > (mode_ == LinkMode::Ssh ? 64U : 16U))
                    return fail(L"L24 · 控制消息过于频繁");
            }
            last_received_ = now;
            if (frame.type == ControlMessageType::Heartbeat) {
                if (frame.json_payload != "{}") return fail(L"L16 · 心跳消息无效");
            } else {
                if (!application_frame(frame, mode_, !company_))
                    return fail(L"L17 · 当前模式不支持该消息");
                callbacks_.receive(std::move(frame));
            }
        }
        if (phase_ == Phase::Online) read();
    }

    void heartbeat() {
        timer_.expires_after(kHeartbeatPeriod);
        timer_.async_wait([weak = weak_from_this()](std::error_code error) {
            auto self = weak.lock();
            if (!self || error || self->phase_ != Phase::Online) return;
            if (Clock::now() - self->last_received_ >= kIdleTimeout) {
                return self->fail(L"L18 · 对端心跳超时");
            }
            self->write({ControlMessageType::Heartbeat, "{}"});
            if (self->phase_ == Phase::Online) self->heartbeat();
        });
    }

    void cancel_operations() {
        std::error_code ignored;
        timer_.cancel(ignored);
        if (socket_->is_open()) socket_->close(ignored);
        if (control_) control_->cancel();
        else if (tls_) tls_->cancel();
    }

    void fail(const wchar_t* reason) {
        if (phase_ == Phase::Failed || phase_ == Phase::Stopped) return;
        phase_ = Phase::Failed;
        cancel_operations();
        asio::post(timer_.get_executor(), [weak = weak_from_this(), reason] {
            auto self = weak.lock();
            if (self && self->phase_ == Phase::Failed && self->callbacks_.failure) {
                self->callbacks_.failure(reason);
            }
        });
    }

    std::shared_ptr<Tcp::socket> socket_;
    asio::steady_timer timer_;
    const bool company_;
    const LinkMode mode_;
    std::shared_ptr<WindowsTlsIdentity> identity_;
    Callbacks callbacks_;
    Phase phase_ = Phase::New;
    security::PairingTranscriptInput transcript_{};
    security::TlsSpkiPin remote_{};
    Clock::time_point last_received_{};
    Clock::time_point rate_reset_{};
    unsigned received_ = 0;
    std::shared_ptr<security::SecureChannel> tls_;
    std::shared_ptr<control::SecureControlChannel> control_;
};

}  // namespace

std::shared_ptr<Link> make_link(Tcp::socket socket, bool company,
                                std::shared_ptr<WindowsTlsIdentity> identity,
                                Callbacks handlers, LinkMode mode) {
    return std::make_shared<SessionLink>(std::move(socket), company,
                                         std::move(identity), std::move(handlers), mode);
}

}  // namespace rmt::lite
