#pragma once

#include <system_error>

#include <asio/ip/tcp.hpp>

namespace rmt::platform {

// Call between open and bind. A failure must abort the bind.
std::error_code require_exclusive_listener(asio::ip::tcp::acceptor& listener);

}  // namespace rmt::platform
