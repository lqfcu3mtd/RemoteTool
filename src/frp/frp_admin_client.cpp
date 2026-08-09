#include "rmt/frp/frp_admin_client.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <climits>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/common/base64.h"

namespace rmt::frp {
namespace {

constexpr std::size_t kMaximumStatusTypes = 64;
constexpr std::size_t kMaximumStatusItems = 4096;
constexpr std::size_t kMaximumEncodedResponseBytes =
    kFrpAdminMaximumHeaderBytes + kFrpAdminMaximumBodyBytes + 64U * 1024U;

FrpRuntimeError make_error(FrpRuntimeErrorCode code, std::string message,
                           int native_code = 0, int http_status = 0) {
    return {code, std::move(message), native_code, http_status};
}

void erase_string(std::string& value) noexcept {
    volatile char* bytes = value.empty() ? nullptr : value.data();
    for (std::size_t index = 0; index < value.size(); ++index) {
        bytes[index] = 0;
    }
    value.clear();
}

class StringWiper {
public:
    explicit StringWiper(std::string& value) noexcept : value_(value) {}
    StringWiper(const StringWiper&) = delete;
    StringWiper& operator=(const StringWiper&) = delete;
    ~StringWiper() noexcept { erase_string(value_); }

private:
    std::string& value_;
};

class RequestCredentialWiper {
public:
    explicit RequestCredentialWiper(FrpAdminHttpRequest& request) noexcept
        : request_(request) {}
    RequestCredentialWiper(const RequestCredentialWiper&) = delete;
    RequestCredentialWiper& operator=(const RequestCredentialWiper&) = delete;
    ~RequestCredentialWiper() noexcept {
        for (auto& header : request_.headers) {
            if (header.first == "Authorization") {
                erase_string(header.second);
            }
        }
    }

private:
    FrpAdminHttpRequest& request_;
};

bool contains_control_or_crlf(std::string_view value) noexcept {
    for (const unsigned char character : value) {
        if (character < 0x20U || character == 0x7fU) {
            return true;
        }
    }
    return false;
}

bool is_http_token(std::string_view value) noexcept {
    if (value.empty()) {
        return false;
    }
    for (const unsigned char character : value) {
        const bool alpha_numeric =
            (character >= '0' && character <= '9') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z');
        const bool punctuation =
            character == '!' || character == '#' || character == '$' ||
            character == '%' || character == '&' || character == '\'' ||
            character == '*' || character == '+' || character == '-' ||
            character == '.' || character == '^' || character == '_' ||
            character == '`' || character == '|' || character == '~';
        if (!alpha_numeric && !punctuation) {
            return false;
        }
    }
    return true;
}

bool is_safe_name(std::string_view value) noexcept {
    if (value.empty() || value.size() > 128 || value == "." ||
        value == "..") {
        return false;
    }
    for (const char character : value) {
        const bool allowed =
            (character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') || character == '.' ||
            character == '_' || character == '-';
        if (!allowed) {
            return false;
        }
    }
    return true;
}

bool is_safe_type_name(std::string_view value) noexcept {
    if (value.empty() || value.size() > 32) {
        return false;
    }
    for (const char character : value) {
        if (!((character >= 'a' && character <= 'z') ||
              (character >= '0' && character <= '9') || character == '_' ||
              character == '-')) {
            return false;
        }
    }
    return true;
}

std::string percent_encode_name(std::string_view name) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string encoded;
    encoded.reserve(name.size());
    for (const unsigned char character : name) {
        const bool unreserved =
            (character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') || character == '-' ||
            character == '.' || character == '_' || character == '~';
        if (unreserved) {
            encoded.push_back(static_cast<char>(character));
        } else {
            encoded.push_back('%');
            encoded.push_back(kHex[character >> 4U]);
            encoded.push_back(kHex[character & 0x0fU]);
        }
    }
    return encoded;
}

bool has_only_fields(const config::JsonObject& object,
                     std::initializer_list<std::string_view> allowed) {
    for (const auto& field : object) {
        if (std::find(allowed.begin(), allowed.end(), field.first) ==
            allowed.end()) {
            return false;
        }
    }
    return true;
}

bool is_string_field(const config::JsonObject& object, std::string_view name,
                     bool required, const std::string** output = nullptr) {
    for (const auto& field : object) {
        if (field.first == name) {
            const std::string* value = field.second.try_as_string();
            if (value == nullptr) {
                return false;
            }
            if (output != nullptr) {
                *output = value;
            }
            return true;
        }
    }
    return !required;
}

bool validate_status(const config::JsonValue& value) {
    const config::JsonObject* root = value.try_as_object();
    if (root == nullptr || root->size() > kMaximumStatusTypes) {
        return false;
    }
    std::size_t item_count = 0;
    for (const auto& type_group : *root) {
        if (!is_safe_type_name(type_group.first)) {
            return false;
        }
        const config::JsonArray* statuses = type_group.second.try_as_array();
        if (statuses == nullptr ||
            item_count > kMaximumStatusItems -
                             std::min(kMaximumStatusItems, statuses->size())) {
            return false;
        }
        item_count += statuses->size();
        for (const config::JsonValue& status : *statuses) {
            const config::JsonObject* object = status.try_as_object();
            if (object == nullptr ||
                !has_only_fields(*object,
                                 {"name", "type", "status", "err",
                                  "local_addr", "plugin", "remote_addr",
                                  "source"}) ||
                !is_string_field(*object, "name", true) ||
                !is_string_field(*object, "type", true) ||
                !is_string_field(*object, "status", true) ||
                !is_string_field(*object, "err", true) ||
                !is_string_field(*object, "local_addr", true) ||
                !is_string_field(*object, "plugin", true) ||
                !is_string_field(*object, "remote_addr", true) ||
                !is_string_field(*object, "source", false)) {
                return false;
            }
        }
    }
    return true;
}

FrpRuntimeError status_error(int status, std::string_view body) {
    FrpRuntimeErrorCode code = FrpRuntimeErrorCode::FrpRejected;
    const char* message = "FRP Admin request rejected";
    if (status == 400) {
        code = FrpRuntimeErrorCode::InvalidArgument;
        message = "FRP Admin request was invalid";
    } else if (status == 401) {
        code = FrpRuntimeErrorCode::HttpUnauthorized;
        message = "FRP Admin authentication failed";
    } else if (status == 404) {
        std::string lower(body.substr(0, 512));
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char ch) {
                           return static_cast<char>(std::tolower(ch));
                       });
        if (lower.find("store") != std::string::npos &&
            (lower.find("disabled") != std::string::npos ||
             lower.find("not enabled") != std::string::npos)) {
            code = FrpRuntimeErrorCode::StoreDisabled;
            message = "FRP Store API is disabled";
        } else {
            code = FrpRuntimeErrorCode::HttpNotFound;
            message = "FRP Admin resource was not found";
        }
    } else if (status == 409) {
        code = FrpRuntimeErrorCode::HttpConflict;
        message = "FRP Store mutation conflicted";
    }
    return make_error(code, message, 0, status);
}

bool is_allowed_admin_request(std::string_view method,
                              std::string_view target) noexcept {
    if ((method == "GET" &&
         (target == "/healthz" || target == "/api/status" ||
          target == "/api/store/proxies" ||
          target == "/api/store/visitors")) ||
        (method == "POST" &&
         (target == "/api/stop" || target == "/api/store/proxies" ||
          target == "/api/store/visitors"))) {
        return true;
    }
    const auto item_allowed = [&](std::string_view prefix) {
        if (target.size() <= prefix.size() ||
            target.substr(0, prefix.size()) != prefix) {
            return false;
        }
        return is_safe_name(target.substr(prefix.size()));
    };
    if (method != "GET" && method != "PUT" && method != "DELETE") {
        return false;
    }
    return item_allowed("/api/store/proxies/") ||
           item_allowed("/api/store/visitors/");
}

bool validate_endpoint(const FrpAdminEndpoint& endpoint) noexcept {
    if (endpoint.host != "127.0.0.1" || endpoint.port == 0 ||
        endpoint.timeout.count() <= 0 ||
        endpoint.timeout > std::chrono::seconds(30) || endpoint.user.empty() ||
        endpoint.user.size() > 128 || endpoint.password.empty() ||
        endpoint.password.size() > 512 || endpoint.user.find(':') !=
                                                std::string::npos ||
        contains_control_or_crlf(endpoint.user) ||
        contains_control_or_crlf(endpoint.password)) {
        return false;
    }
    return true;
}

class WinsockSession {
public:
    WinsockSession() noexcept {
        WSADATA data{};
        status_ = ::WSAStartup(MAKEWORD(2, 2), &data);
    }
    ~WinsockSession() {
        if (status_ == 0) {
            ::WSACleanup();
        }
    }
    [[nodiscard]] int status() const noexcept { return status_; }

private:
    int status_ = WSASYSNOTREADY;
};

class SocketHandle {
public:
    explicit SocketHandle(SOCKET value = INVALID_SOCKET) noexcept
        : value_(value) {}
    ~SocketHandle() {
        if (value_ != INVALID_SOCKET) {
            ::closesocket(value_);
        }
    }
    SocketHandle(const SocketHandle&) = delete;
    SocketHandle& operator=(const SocketHandle&) = delete;
    [[nodiscard]] SOCKET get() const noexcept { return value_; }
    [[nodiscard]] bool valid() const noexcept {
        return value_ != INVALID_SOCKET;
    }

private:
    SOCKET value_ = INVALID_SOCKET;
};

enum class SocketWaitResult { Ready, Timeout, Error };

SocketWaitResult wait_socket(SOCKET socket, bool write,
                             std::chrono::steady_clock::time_point deadline,
                             int& native_error) noexcept {
    while (true) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return SocketWaitResult::Timeout;
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::microseconds>(deadline - now);
        timeval timeout{};
        timeout.tv_sec = static_cast<long>(remaining.count() / 1000000);
        timeout.tv_usec = static_cast<long>(remaining.count() % 1000000);
        fd_set read_set;
        fd_set write_set;
        FD_ZERO(&read_set);
        FD_ZERO(&write_set);
        if (write) {
            FD_SET(socket, &write_set);
        } else {
            FD_SET(socket, &read_set);
        }
        const int result = ::select(0, write ? nullptr : &read_set,
                                    write ? &write_set : nullptr, nullptr,
                                    &timeout);
        if (result > 0) {
            return SocketWaitResult::Ready;
        }
        if (result == 0) {
            return SocketWaitResult::Timeout;
        }
        native_error = ::WSAGetLastError();
        if (native_error != WSAEINTR) {
            return SocketWaitResult::Error;
        }
    }
}

FrpRuntimeError socket_error(const char* message, int native_error) {
    return make_error(FrpRuntimeErrorCode::IoError, message, native_error);
}

FrpRuntimeError timeout_error() {
    return make_error(FrpRuntimeErrorCode::HttpTimeout,
                      "FRP Admin request timed out", WSAETIMEDOUT);
}

bool parse_decimal(std::string_view value, std::size_t& output) noexcept {
    if (value.empty()) {
        return false;
    }
    std::size_t result = 0;
    const auto parsed =
        std::from_chars(value.data(), value.data() + value.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) {
        return false;
    }
    output = result;
    return true;
}

std::string ascii_lower(std::string_view value) {
    std::string result(value);
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char ch) {
                       return static_cast<char>(std::tolower(ch));
                   });
    return result;
}

struct ParsedHeaders {
    int status = 0;
    std::size_t body_offset = 0;
    std::optional<std::size_t> content_length;
    bool chunked = false;
};

FrpResult<ParsedHeaders> parse_headers(std::string_view bytes,
                                       std::size_t maximum_header_bytes,
                                       bool require_complete) {
    const std::size_t end = bytes.find("\r\n\r\n");
    if (end == std::string_view::npos) {
        if (!require_complete && bytes.size() <= maximum_header_bytes) {
            return ParsedHeaders{};
        }
        return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                          "FRP Admin HTTP headers are invalid");
    }
    if (end + 4U > maximum_header_bytes) {
        return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                          "FRP Admin HTTP headers exceed limit");
    }

    const std::size_t first_line_end = bytes.find("\r\n");
    if (first_line_end == std::string_view::npos) {
        return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                          "FRP Admin HTTP status line is invalid");
    }
    const std::string_view status_line = bytes.substr(0, first_line_end);
    if (!(status_line.rfind("HTTP/1.1 ", 0) == 0 ||
          status_line.rfind("HTTP/1.0 ", 0) == 0) ||
        status_line.size() < 12) {
        return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                          "FRP Admin HTTP status line is invalid");
    }
    const std::string_view status_text = status_line.substr(9, 3);
    int status = 0;
    const auto parsed_status = std::from_chars(
        status_text.data(), status_text.data() + status_text.size(), status);
    if (parsed_status.ec != std::errc{} || status < 100 || status > 599) {
        return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                          "FRP Admin HTTP status code is invalid");
    }

    ParsedHeaders result;
    result.status = status;
    result.body_offset = end + 4U;
    std::size_t cursor = first_line_end + 2U;
    bool saw_content_length = false;
    bool saw_transfer_encoding = false;
    while (cursor < end) {
        const std::size_t line_end = bytes.find("\r\n", cursor);
        if (line_end == std::string_view::npos || line_end > end) {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin HTTP header line is invalid");
        }
        const std::string_view line = bytes.substr(cursor, line_end - cursor);
        if (line.empty() || line.front() == ' ' || line.front() == '\t') {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin HTTP folded header is rejected");
        }
        const std::size_t colon = line.find(':');
        if (colon == std::string_view::npos ||
            !is_http_token(line.substr(0, colon))) {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin HTTP header is invalid");
        }
        const std::string name = ascii_lower(line.substr(0, colon));
        std::string_view value = line.substr(colon + 1U);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
            value.remove_prefix(1);
        }
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
            value.remove_suffix(1);
        }
        if (contains_control_or_crlf(value)) {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin HTTP header value is invalid");
        }
        if (name == "content-length") {
            std::size_t length = 0;
            if (saw_content_length || !parse_decimal(value, length)) {
                return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                  "FRP Admin Content-Length is invalid");
            }
            saw_content_length = true;
            result.content_length = length;
        } else if (name == "transfer-encoding") {
            if (saw_transfer_encoding || ascii_lower(value) != "chunked") {
                return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                  "FRP Admin Transfer-Encoding is unsupported");
            }
            saw_transfer_encoding = true;
            result.chunked = true;
        } else if (name == "content-encoding" && !value.empty() &&
                   ascii_lower(value) != "identity") {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin content encoding is unsupported");
        }
        cursor = line_end + 2U;
    }
    if (result.chunked && result.content_length.has_value()) {
        return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                          "FRP Admin HTTP framing is ambiguous");
    }
    return result;
}

FrpResult<std::string> decode_chunked(std::string_view encoded,
                                      std::size_t maximum_body_bytes,
                                      bool require_complete) {
    std::string decoded;
    std::size_t cursor = 0;
    while (true) {
        const std::size_t line_end = encoded.find("\r\n", cursor);
        if (line_end == std::string_view::npos) {
            if (!require_complete) {
                return std::string{};
            }
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin chunk size is truncated");
        }
        std::string_view size_text = encoded.substr(cursor, line_end - cursor);
        const std::size_t extension = size_text.find(';');
        if (extension != std::string_view::npos) {
            size_text = size_text.substr(0, extension);
        }
        if (size_text.empty() || size_text.size() > 16) {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin chunk size is invalid");
        }
        std::size_t chunk_size = 0;
        const auto parsed = std::from_chars(
            size_text.data(), size_text.data() + size_text.size(), chunk_size,
            16);
        if (parsed.ec != std::errc{} ||
            parsed.ptr != size_text.data() + size_text.size()) {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin chunk size is invalid");
        }
        cursor = line_end + 2U;
        if (chunk_size == 0) {
            const std::size_t trailer_end = encoded.find("\r\n\r\n", cursor);
            if (cursor + 2U <= encoded.size() &&
                encoded.substr(cursor, 2) == "\r\n") {
                if (cursor + 2U != encoded.size()) {
                    return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                      "FRP Admin chunked body has trailing data");
                }
                return decoded;
            }
            if (trailer_end == std::string_view::npos) {
                if (!require_complete) {
                    return std::string{};
                }
                return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                  "FRP Admin chunk trailer is truncated");
            }
            if (trailer_end + 4U != encoded.size()) {
                return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                  "FRP Admin chunked body has trailing data");
            }
            return decoded;
        }
        if (chunk_size > maximum_body_bytes -
                             std::min(maximum_body_bytes, decoded.size())) {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin HTTP body exceeds limit");
        }
        if (cursor > encoded.size() ||
            chunk_size > encoded.size() - cursor ||
            encoded.size() - cursor - chunk_size < 2U) {
            if (!require_complete) {
                return std::string{};
            }
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin chunk body is truncated");
        }
        decoded.append(encoded.data() + cursor, chunk_size);
        cursor += chunk_size;
        if (encoded.substr(cursor, 2) != "\r\n") {
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin chunk terminator is invalid");
        }
        cursor += 2U;
    }
}

class WinsockLoopbackTransport final : public IFrpAdminTransport {
public:
    FrpResult<FrpAdminHttpResponse> request(
        const FrpAdminEndpoint& endpoint,
        const FrpAdminHttpRequest& request) override {
        static WinsockSession winsock;
        if (winsock.status() != 0) {
            return socket_error("FRP Admin Winsock initialization failed",
                                winsock.status());
        }
        if (!validate_endpoint(endpoint) || request.body.size() >
                                                request.maximum_body_bytes ||
            request.maximum_header_bytes != kFrpAdminMaximumHeaderBytes ||
            request.maximum_body_bytes != kFrpAdminMaximumBodyBytes ||
            request.timeout.count() <= 0 ||
            contains_control_or_crlf(request.method) ||
            contains_control_or_crlf(request.target) ||
            !is_allowed_admin_request(request.method, request.target)) {
            return make_error(FrpRuntimeErrorCode::InvalidArgument,
                              "FRP Admin transport input is invalid");
        }

        std::string wire;
        wire.reserve(std::min(
            request.maximum_header_bytes + request.body.size(),
            request.maximum_header_bytes + request.maximum_body_bytes));
        wire = request.method + " " + request.target +
               " HTTP/1.1\r\nHost: 127.0.0.1:" +
               std::to_string(endpoint.port) +
               "\r\nConnection: close\r\n";
        StringWiper wire_wiper(wire);
        for (const auto& header : request.headers) {
            if (!is_http_token(header.first) ||
                contains_control_or_crlf(header.second)) {
                return make_error(FrpRuntimeErrorCode::InvalidArgument,
                                  "FRP Admin HTTP header is invalid");
            }
            wire += header.first + ": " + header.second + "\r\n";
        }
        wire += "Content-Length: " + std::to_string(request.body.size()) +
                "\r\n\r\n" + request.body;
        if (wire.size() > request.maximum_header_bytes +
                              request.maximum_body_bytes) {
            return make_error(FrpRuntimeErrorCode::InvalidArgument,
                              "FRP Admin HTTP request exceeds limit");
        }

        SocketHandle socket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        if (!socket.valid()) {
            return socket_error("FRP Admin socket creation failed",
                                ::WSAGetLastError());
        }
        u_long nonblocking = 1;
        if (::ioctlsocket(socket.get(), FIONBIO, &nonblocking) != 0) {
            return socket_error("FRP Admin socket setup failed",
                                ::WSAGetLastError());
        }

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(endpoint.port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        const auto deadline = std::chrono::steady_clock::now() + request.timeout;
        if (::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address),
                      sizeof(address)) == SOCKET_ERROR) {
            const int connect_error = ::WSAGetLastError();
            if (connect_error != WSAEWOULDBLOCK &&
                connect_error != WSAEINPROGRESS &&
                connect_error != WSAEINVAL) {
                return socket_error("FRP Admin loopback connect failed",
                                    connect_error);
            }
            int wait_error = 0;
            const SocketWaitResult wait =
                wait_socket(socket.get(), true, deadline, wait_error);
            if (wait == SocketWaitResult::Timeout) {
                return timeout_error();
            }
            if (wait == SocketWaitResult::Error) {
                return socket_error("FRP Admin loopback connect failed",
                                    wait_error);
            }
            int socket_status = 0;
            int status_size = sizeof(socket_status);
            if (::getsockopt(socket.get(), SOL_SOCKET, SO_ERROR,
                             reinterpret_cast<char*>(&socket_status),
                             &status_size) != 0 ||
                socket_status != 0) {
                return socket_error("FRP Admin loopback connect failed",
                                    socket_status != 0 ? socket_status
                                                       : ::WSAGetLastError());
            }
        }

        std::size_t sent = 0;
        while (sent < wire.size()) {
            int wait_error = 0;
            const SocketWaitResult wait =
                wait_socket(socket.get(), true, deadline, wait_error);
            if (wait == SocketWaitResult::Timeout) {
                return timeout_error();
            }
            if (wait == SocketWaitResult::Error) {
                return socket_error("FRP Admin HTTP write failed", wait_error);
            }
            const std::size_t remaining = wire.size() - sent;
            const int chunk = static_cast<int>(std::min<std::size_t>(
                remaining, static_cast<std::size_t>(INT_MAX)));
            const int result = ::send(socket.get(), wire.data() + sent, chunk, 0);
            if (result == SOCKET_ERROR) {
                const int error = ::WSAGetLastError();
                if (error == WSAEWOULDBLOCK) {
                    continue;
                }
                return socket_error("FRP Admin HTTP write failed", error);
            }
            if (result == 0) {
                return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                  "FRP Admin HTTP write was truncated");
            }
            sent += static_cast<std::size_t>(result);
        }

        std::string response;
        response.reserve(4096);
        StringWiper response_wiper(response);
        bool peer_closed = false;
        while (!peer_closed) {
            int wait_error = 0;
            const SocketWaitResult wait =
                wait_socket(socket.get(), false, deadline, wait_error);
            if (wait == SocketWaitResult::Timeout) {
                return timeout_error();
            }
            if (wait == SocketWaitResult::Error) {
                return socket_error("FRP Admin HTTP read failed", wait_error);
            }
            std::array<char, 8192> buffer{};
            const int received =
                ::recv(socket.get(), buffer.data(),
                       static_cast<int>(buffer.size()), 0);
            if (received == 0) {
                peer_closed = true;
                break;
            }
            if (received == SOCKET_ERROR) {
                const int error = ::WSAGetLastError();
                if (error == WSAEWOULDBLOCK) {
                    continue;
                }
                return socket_error("FRP Admin HTTP read failed", error);
            }
            if (response.size() > kMaximumEncodedResponseBytes -
                                      static_cast<std::size_t>(received)) {
                return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                  "FRP Admin HTTP response exceeds limit");
            }
            response.append(buffer.data(), static_cast<std::size_t>(received));

            auto header_result = parse_headers(
                response, request.maximum_header_bytes, false);
            if (const FrpRuntimeError* error = frp_error(header_result)) {
                return *error;
            }
            const ParsedHeaders* headers = frp_value(header_result);
            if (headers != nullptr && headers->status != 0) {
                const std::size_t available = response.size() - headers->body_offset;
                if (headers->content_length.has_value() &&
                    available >= *headers->content_length) {
                    break;
                }
                if (headers->chunked) {
                    auto decoded = decode_chunked(
                        std::string_view(response).substr(headers->body_offset),
                        request.maximum_body_bytes, false);
                    if (frp_error(decoded) != nullptr) {
                        return *frp_error(decoded);
                    }
                    if (const std::string* body = frp_value(decoded);
                        body != nullptr && !body->empty()) {
                        break;
                    }
                }
            }
        }

        auto header_result =
            parse_headers(response, request.maximum_header_bytes, true);
        const ParsedHeaders* headers = frp_value(header_result);
        if (headers == nullptr) {
            return *frp_error(header_result);
        }
        const std::string_view encoded_body(response.data() + headers->body_offset,
                                            response.size() - headers->body_offset);
        std::string body;
        if (headers->content_length.has_value()) {
            if (*headers->content_length > request.maximum_body_bytes ||
                encoded_body.size() != *headers->content_length) {
                return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                  "FRP Admin HTTP body length is invalid");
            }
            body.assign(encoded_body);
        } else if (headers->chunked) {
            auto decoded = decode_chunked(encoded_body,
                                          request.maximum_body_bytes, true);
            const std::string* decoded_body = frp_value(decoded);
            if (decoded_body == nullptr) {
                return *frp_error(decoded);
            }
            body = *decoded_body;
        } else {
            if (!peer_closed || encoded_body.size() > request.maximum_body_bytes) {
                return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                                  "FRP Admin HTTP body framing is invalid");
            }
            body.assign(encoded_body);
        }
        return FrpAdminHttpResponse{headers->status, std::move(body)};
    }
};

}  // namespace

FrpAdminClient::FrpAdminClient(
    FrpAdminEndpoint endpoint,
    std::unique_ptr<IFrpAdminTransport> owned_transport,
    IFrpAdminTransport* transport) noexcept
    : endpoint_(std::move(endpoint)),
      owned_transport_(std::move(owned_transport)),
      transport_(transport) {}

FrpAdminClient::CreateResult FrpAdminClient::create(
    FrpAdminEndpoint endpoint, IFrpAdminTransport* test_transport) noexcept {
    if (!validate_endpoint(endpoint)) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "FRP Admin endpoint must be authenticated loopback");
    }
    try {
        std::unique_ptr<IFrpAdminTransport> owned;
        IFrpAdminTransport* transport = test_transport;
        if (transport == nullptr) {
            owned = std::make_unique<WinsockLoopbackTransport>();
            transport = owned.get();
        }
        return FrpAdminClient(std::move(endpoint), std::move(owned), transport);
    } catch (...) {
        return make_error(FrpRuntimeErrorCode::InternalError,
                          "FRP Admin client creation failed");
    }
}

FrpAdminClient::FrpAdminClient(FrpAdminClient&& other) noexcept
    : endpoint_(std::move(other.endpoint_)),
      owned_transport_(std::move(other.owned_transport_)),
      transport_(other.transport_) {
    if (owned_transport_) {
        transport_ = owned_transport_.get();
    }
    other.transport_ = nullptr;
    other.erase_credentials();
}

FrpAdminClient& FrpAdminClient::operator=(FrpAdminClient&& other) noexcept {
    if (this != &other) {
        erase_credentials();
        endpoint_ = std::move(other.endpoint_);
        owned_transport_ = std::move(other.owned_transport_);
        transport_ = owned_transport_ ? owned_transport_.get()
                                      : other.transport_;
        other.transport_ = nullptr;
        other.erase_credentials();
    }
    return *this;
}

FrpAdminClient::~FrpAdminClient() noexcept {
    erase_credentials();
}

void FrpAdminClient::erase_credentials() noexcept {
    erase_string(endpoint_.user);
    erase_string(endpoint_.password);
}

FrpResult<FrpAdminHttpResponse> FrpAdminClient::perform(
    std::string method, std::string target, std::string body,
    bool authenticated,
    std::optional<std::chrono::milliseconds> maximum_wait) noexcept {
    try {
        StringWiper body_wiper(body);
        if (transport_ == nullptr || body.size() > kFrpAdminMaximumBodyBytes ||
            !is_allowed_admin_request(method, target)) {
            return make_error(FrpRuntimeErrorCode::InternalError,
                              "FRP Admin client is unavailable");
        }
        FrpAdminHttpRequest request;
        RequestCredentialWiper credential_wiper(request);
        request.method = std::move(method);
        request.target = std::move(target);
        request.timeout = maximum_wait.has_value()
                              ? std::min(endpoint_.timeout, *maximum_wait)
                              : endpoint_.timeout;
        if (request.timeout.count() <= 0) {
            return make_error(FrpRuntimeErrorCode::HttpTimeout,
                              "FRP Admin request timed out");
        }
        request.body = std::move(body);
        StringWiper request_body_wiper(request.body);
        if (authenticated) {
            std::string plain = endpoint_.user + ":" + endpoint_.password;
            StringWiper plain_wiper(plain);
            auto encoded_result = common::base64_encode(
                reinterpret_cast<const std::uint8_t*>(plain.data()),
                plain.size());
            std::string* encoded =
                common::base64_encoded_value(encoded_result);
            if (encoded == nullptr) {
                return make_error(FrpRuntimeErrorCode::InternalError,
                                  "FRP Admin authentication encoding failed");
            }
            StringWiper encoded_wiper(*encoded);
            request.headers.emplace_back("Authorization", "Basic " + *encoded);
            request.headers.emplace_back("Accept", "application/json");
        }
        if (!request.body.empty()) {
            request.headers.emplace_back("Content-Type", "application/json");
        }
        auto response = transport_->request(endpoint_, request);
        for (auto& header : request.headers) {
            if (header.first == "Authorization") {
                erase_string(header.second);
            }
        }
        FrpAdminHttpResponse* value = frp_value(response);
        if (value == nullptr) {
            FrpRuntimeError error = *frp_error(response);
            error.message = error.code == FrpRuntimeErrorCode::HttpTimeout
                                ? "FRP Admin request timed out"
                                : "FRP Admin transport failed";
            error.http_status = 0;
            return error;
        }
        if (value->body.size() > kFrpAdminMaximumBodyBytes) {
            erase_string(value->body);
            return make_error(FrpRuntimeErrorCode::HttpProtocolError,
                              "FRP Admin response body exceeds limit");
        }
        if (value->status != 200) {
            FrpRuntimeError error = status_error(value->status, value->body);
            erase_string(value->body);
            return error;
        }
        return std::move(*value);
    } catch (...) {
        return make_error(FrpRuntimeErrorCode::InternalError,
                          "FRP Admin request failed");
    }
}

FrpResult<config::JsonValue> FrpAdminClient::perform_status() noexcept {
    auto response = perform("GET", "/api/status", {}, true);
    FrpAdminHttpResponse* value = frp_value(response);
    if (value == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(value->body);
    auto parsed = config::parse_json(value->body);
    const config::JsonValue* json = config::try_get_json_value(parsed);
    if (json == nullptr) {
        return make_error(FrpRuntimeErrorCode::JsonInvalid,
                          "FRP Admin response JSON is invalid", 0, 200);
    }
    if (!validate_status(*json)) {
        return make_error(FrpRuntimeErrorCode::JsonInvalid,
                          "FRP Admin response JSON shape is invalid", 0, 200);
    }
    return *json;
}

FrpResult<FrpSuccess> FrpAdminClient::health() noexcept {
    auto response = perform("GET", "/healthz", {}, false);
    if (frp_error(response) != nullptr) {
        return *frp_error(response);
    }
    return FrpSuccess{};
}

FrpResult<config::JsonValue> FrpAdminClient::status() noexcept {
    return perform_status();
}

FrpResult<FrpSuccess> FrpAdminClient::stop() noexcept {
    auto response = perform("POST", "/api/stop", {}, true);
    if (frp_error(response) != nullptr) {
        return *frp_error(response);
    }
    return FrpSuccess{};
}

FrpResult<FrpSuccess> FrpAdminClient::stop(
    std::chrono::milliseconds maximum_wait) noexcept {
    auto response = perform("POST", "/api/stop", {}, true, maximum_wait);
    if (frp_error(response) != nullptr) {
        return *frp_error(response);
    }
    return FrpSuccess{};
}

FrpResult<std::vector<StcpProxyStoreSpec>>
FrpAdminClient::list_proxies() noexcept {
    auto response = perform("GET", "/api/store/proxies", {}, true);
    FrpAdminHttpResponse* value = frp_value(response);
    if (value == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(value->body);
    return parse_stcp_proxy_store_list_response(value->body);
}

FrpResult<StcpProxyStoreSpec> FrpAdminClient::get_proxy(
    std::string_view name) noexcept {
    if (!is_safe_name(name)) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "FRP Store proxy name is invalid");
    }
    auto response = perform("GET", "/api/store/proxies/" +
                                       percent_encode_name(name),
                            {}, true);
    FrpAdminHttpResponse* value = frp_value(response);
    if (value == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(value->body);
    return parse_stcp_proxy_store_response(value->body);
}

FrpResult<StcpProxyStoreSpec> FrpAdminClient::create_proxy(
    const StcpProxyStoreSpec& value) noexcept {
    auto body = serialize_stcp_proxy_store_request(value);
    std::string* encoded = frp_value(body);
    if (encoded == nullptr) {
        return *frp_error(body);
    }
    std::string sensitive_body = std::move(*encoded);
    StringWiper body_wiper(sensitive_body);
    auto response = perform("POST", "/api/store/proxies",
                            std::move(sensitive_body), true);
    FrpAdminHttpResponse* result = frp_value(response);
    if (result == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(result->body);
    return parse_stcp_proxy_store_response(result->body);
}

FrpResult<StcpProxyStoreSpec> FrpAdminClient::update_proxy(
    std::string_view name, const StcpProxyStoreSpec& value) noexcept {
    if (!is_safe_name(name) || name != value.name) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "FRP Store proxy update is invalid");
    }
    auto body = serialize_stcp_proxy_store_request(value);
    std::string* encoded = frp_value(body);
    if (encoded == nullptr) {
        return *frp_error(body);
    }
    std::string sensitive_body = std::move(*encoded);
    StringWiper body_wiper(sensitive_body);
    auto response = perform("PUT", "/api/store/proxies/" +
                                       percent_encode_name(name),
                            std::move(sensitive_body), true);
    FrpAdminHttpResponse* result = frp_value(response);
    if (result == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(result->body);
    return parse_stcp_proxy_store_response(result->body);
}

FrpResult<FrpSuccess> FrpAdminClient::delete_proxy(
    std::string_view name) noexcept {
    if (!is_safe_name(name)) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "FRP Store proxy name is invalid");
    }
    auto response = perform("DELETE", "/api/store/proxies/" +
                                          percent_encode_name(name),
                            {}, true);
    if (frp_error(response) != nullptr) {
        return *frp_error(response);
    }
    return FrpSuccess{};
}

FrpProxyStoreMutationOutcome FrpAdminClient::create_proxy_reconciled(
    const StcpProxyStoreSpec& value) noexcept {
    FrpProxyStoreMutationOutcome outcome;
    auto validation = serialize_stcp_proxy_store_request(value);
    std::string* validation_body = frp_value(validation);
    if (validation_body == nullptr) {
        outcome.mutation_error = *frp_error(validation);
        return outcome;
    }
    erase_string(*validation_body);

    auto mutation = create_proxy(value);
    if (StcpProxyStoreSpec* result = frp_value(mutation)) {
        erase_string(result->secret_key);
    } else {
        outcome.mutation_error = *frp_error(mutation);
    }
    auto observation = observe_proxy(value.name);
    if (FrpProxyStoreObservation* observed = frp_value(observation)) {
        outcome.observation = std::move(*observed);
    } else {
        outcome.reconciliation_error = *frp_error(observation);
    }
    return outcome;
}

FrpProxyStoreMutationOutcome FrpAdminClient::update_proxy_reconciled(
    std::string_view name, const StcpProxyStoreSpec& value) noexcept {
    FrpProxyStoreMutationOutcome outcome;
    if (!is_safe_name(name) || name != value.name) {
        outcome.mutation_error = make_error(
            FrpRuntimeErrorCode::InvalidArgument,
            "FRP Store proxy update is invalid");
        return outcome;
    }
    auto validation = serialize_stcp_proxy_store_request(value);
    std::string* validation_body = frp_value(validation);
    if (validation_body == nullptr) {
        outcome.mutation_error = *frp_error(validation);
        return outcome;
    }
    erase_string(*validation_body);

    auto mutation = update_proxy(name, value);
    if (StcpProxyStoreSpec* result = frp_value(mutation)) {
        erase_string(result->secret_key);
    } else {
        outcome.mutation_error = *frp_error(mutation);
    }
    auto observation = observe_proxy(name);
    if (FrpProxyStoreObservation* observed = frp_value(observation)) {
        outcome.observation = std::move(*observed);
    } else {
        outcome.reconciliation_error = *frp_error(observation);
    }
    return outcome;
}

FrpProxyStoreMutationOutcome FrpAdminClient::delete_proxy_reconciled(
    std::string_view name) noexcept {
    FrpProxyStoreMutationOutcome outcome;
    if (!is_safe_name(name)) {
        outcome.mutation_error = make_error(
            FrpRuntimeErrorCode::InvalidArgument,
            "FRP Store proxy name is invalid");
        return outcome;
    }
    auto mutation = delete_proxy(name);
    if (const FrpRuntimeError* error = frp_error(mutation)) {
        outcome.mutation_error = *error;
    }
    auto observation = observe_proxy(name);
    if (FrpProxyStoreObservation* observed = frp_value(observation)) {
        outcome.observation = std::move(*observed);
    } else {
        outcome.reconciliation_error = *frp_error(observation);
    }
    return outcome;
}

FrpResult<std::vector<StcpVisitorStoreSpec>>
FrpAdminClient::list_visitors() noexcept {
    auto response = perform("GET", "/api/store/visitors", {}, true);
    FrpAdminHttpResponse* value = frp_value(response);
    if (value == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(value->body);
    return parse_stcp_visitor_store_list_response(value->body);
}

FrpResult<StcpVisitorStoreSpec> FrpAdminClient::get_visitor(
    std::string_view name) noexcept {
    if (!is_safe_name(name)) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "FRP Store visitor name is invalid");
    }
    auto response = perform("GET", "/api/store/visitors/" +
                                       percent_encode_name(name),
                            {}, true);
    FrpAdminHttpResponse* value = frp_value(response);
    if (value == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(value->body);
    return parse_stcp_visitor_store_response(value->body);
}

FrpResult<StcpVisitorStoreSpec> FrpAdminClient::create_visitor(
    const StcpVisitorStoreSpec& value) noexcept {
    auto body = serialize_stcp_visitor_store_request(value);
    std::string* encoded = frp_value(body);
    if (encoded == nullptr) {
        return *frp_error(body);
    }
    std::string sensitive_body = std::move(*encoded);
    StringWiper body_wiper(sensitive_body);
    auto response = perform("POST", "/api/store/visitors",
                            std::move(sensitive_body), true);
    FrpAdminHttpResponse* result = frp_value(response);
    if (result == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(result->body);
    return parse_stcp_visitor_store_response(result->body);
}

FrpResult<StcpVisitorStoreSpec> FrpAdminClient::update_visitor(
    std::string_view name, const StcpVisitorStoreSpec& value) noexcept {
    if (!is_safe_name(name) || name != value.name) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "FRP Store visitor update is invalid");
    }
    auto body = serialize_stcp_visitor_store_request(value);
    std::string* encoded = frp_value(body);
    if (encoded == nullptr) {
        return *frp_error(body);
    }
    std::string sensitive_body = std::move(*encoded);
    StringWiper body_wiper(sensitive_body);
    auto response = perform("PUT", "/api/store/visitors/" +
                                       percent_encode_name(name),
                            std::move(sensitive_body), true);
    FrpAdminHttpResponse* result = frp_value(response);
    if (result == nullptr) {
        return *frp_error(response);
    }
    StringWiper response_wiper(result->body);
    return parse_stcp_visitor_store_response(result->body);
}

FrpResult<FrpSuccess> FrpAdminClient::delete_visitor(
    std::string_view name) noexcept {
    if (!is_safe_name(name)) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "FRP Store visitor name is invalid");
    }
    auto response = perform("DELETE", "/api/store/visitors/" +
                                          percent_encode_name(name),
                            {}, true);
    if (frp_error(response) != nullptr) {
        return *frp_error(response);
    }
    return FrpSuccess{};
}

FrpVisitorStoreMutationOutcome FrpAdminClient::create_visitor_reconciled(
    const StcpVisitorStoreSpec& value) noexcept {
    FrpVisitorStoreMutationOutcome outcome;
    auto validation = serialize_stcp_visitor_store_request(value);
    std::string* validation_body = frp_value(validation);
    if (validation_body == nullptr) {
        outcome.mutation_error = *frp_error(validation);
        return outcome;
    }
    erase_string(*validation_body);

    auto mutation = create_visitor(value);
    if (StcpVisitorStoreSpec* result = frp_value(mutation)) {
        erase_string(result->secret_key);
    } else {
        outcome.mutation_error = *frp_error(mutation);
    }
    auto observation = observe_visitor(value.name);
    if (FrpVisitorStoreObservation* observed = frp_value(observation)) {
        outcome.observation = std::move(*observed);
    } else {
        outcome.reconciliation_error = *frp_error(observation);
    }
    return outcome;
}

FrpVisitorStoreMutationOutcome FrpAdminClient::update_visitor_reconciled(
    std::string_view name, const StcpVisitorStoreSpec& value) noexcept {
    FrpVisitorStoreMutationOutcome outcome;
    if (!is_safe_name(name) || name != value.name) {
        outcome.mutation_error = make_error(
            FrpRuntimeErrorCode::InvalidArgument,
            "FRP Store visitor update is invalid");
        return outcome;
    }
    auto validation = serialize_stcp_visitor_store_request(value);
    std::string* validation_body = frp_value(validation);
    if (validation_body == nullptr) {
        outcome.mutation_error = *frp_error(validation);
        return outcome;
    }
    erase_string(*validation_body);

    auto mutation = update_visitor(name, value);
    if (StcpVisitorStoreSpec* result = frp_value(mutation)) {
        erase_string(result->secret_key);
    } else {
        outcome.mutation_error = *frp_error(mutation);
    }
    auto observation = observe_visitor(name);
    if (FrpVisitorStoreObservation* observed = frp_value(observation)) {
        outcome.observation = std::move(*observed);
    } else {
        outcome.reconciliation_error = *frp_error(observation);
    }
    return outcome;
}

FrpVisitorStoreMutationOutcome FrpAdminClient::delete_visitor_reconciled(
    std::string_view name) noexcept {
    FrpVisitorStoreMutationOutcome outcome;
    if (!is_safe_name(name)) {
        outcome.mutation_error = make_error(
            FrpRuntimeErrorCode::InvalidArgument,
            "FRP Store visitor name is invalid");
        return outcome;
    }
    auto mutation = delete_visitor(name);
    if (const FrpRuntimeError* error = frp_error(mutation)) {
        outcome.mutation_error = *error;
    }
    auto observation = observe_visitor(name);
    if (FrpVisitorStoreObservation* observed = frp_value(observation)) {
        outcome.observation = std::move(*observed);
    } else {
        outcome.reconciliation_error = *frp_error(observation);
    }
    return outcome;
}

FrpResult<FrpProxyStoreObservation> FrpAdminClient::observe_proxy(
    std::string_view name) noexcept {
    auto result = get_proxy(name);
    if (StcpProxyStoreSpec* value = frp_value(result)) {
        return FrpProxyStoreObservation{FrpStorePresence::Present,
                                        std::move(*value)};
    }
    const FrpRuntimeError* error = frp_error(result);
    if (error != nullptr && error->code == FrpRuntimeErrorCode::HttpNotFound) {
        return FrpProxyStoreObservation{};
    }
    return *error;
}

FrpResult<FrpVisitorStoreObservation> FrpAdminClient::observe_visitor(
    std::string_view name) noexcept {
    auto result = get_visitor(name);
    if (StcpVisitorStoreSpec* value = frp_value(result)) {
        return FrpVisitorStoreObservation{FrpStorePresence::Present,
                                          std::move(*value)};
    }
    const FrpRuntimeError* error = frp_error(result);
    if (error != nullptr && error->code == FrpRuntimeErrorCode::HttpNotFound) {
        return FrpVisitorStoreObservation{};
    }
    return *error;
}

}  // namespace rmt::frp
