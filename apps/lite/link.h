#pragma once

#include <asio.hpp>
#include <functional>
#include <memory>
#include <string>

#include "rmt/control/control_frame.h"
#include "rmt/security/windows_tls_identity.h"

namespace rmt::lite {

// The caller runs a single io_context. Only the loopback protocol supports
// mappings. The separate presence protocol admits name updates E -> M only.
enum class LinkMode { Loopback, Presence, Ssh };

struct Callbacks {
    std::function<void(std::string)> compare;
    std::function<void(security::TlsSpkiPin)> ready;
    std::function<void(control::ControlFrame)> receive;
    std::function<void(std::wstring)> failure;
};

class Link {
public:
    virtual ~Link() = default;
    virtual void start() = 0;
    virtual void confirm() = 0;
    virtual void send(control::ControlFrame frame) = 0;
    virtual void stop() = 0;
};

std::shared_ptr<Link> make_link(asio::ip::tcp::socket socket, bool company,
                                std::shared_ptr<security::WindowsTlsIdentity> identity,
                                Callbacks handlers, LinkMode mode = LinkMode::Loopback);

}  // namespace rmt::lite
