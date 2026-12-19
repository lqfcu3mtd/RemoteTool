#include "rmt/platform/exclusive_listener.h"

#include <winsock2.h>

namespace rmt::platform {

std::error_code require_exclusive_listener(asio::ip::tcp::acceptor& listener) {
    const BOOL enabled = TRUE;
    if (setsockopt(listener.native_handle(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&enabled), sizeof(enabled)) == SOCKET_ERROR) {
        return {WSAGetLastError(), std::system_category()};
    }
    return {};
}

}  // namespace rmt::platform
