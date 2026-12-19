#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <memory>
#include <string>
#include <utility>

// Older MinGW headers omit this declaration. The import is in ws2_32.
#ifdef __MINGW32__
extern "C" WINSOCK_API_LINKAGE INT WSAAPI GetAddrInfoExCancel(LPHANDLE);
#endif

namespace rmt::lite {

// A pending system lookup must never own the window, Model or io_context.
// Winsock can still finish after cancellation. Its completion holds only
// request storage and publishes the result to the existing GUI timer.
class NameQuery {
    struct Request : WSAOVERLAPPED {
        explicit Request(const std::wstring& value) : WSAOVERLAPPED{}, host(value) {
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;
        }
        ~Request() {
            if (result) FreeAddrInfoExW(result);
        }
        std::wstring host;
        ADDRINFOEXW hints{};
        PADDRINFOEXW result = nullptr;
        std::atomic<DWORD> status{WSA_IO_PENDING};
        std::shared_ptr<Request> in_flight;
    };

    static void CALLBACK complete(DWORD status, DWORD, LPWSAOVERLAPPED overlapped) noexcept {
        auto hold = std::move(static_cast<Request*>(overlapped)->in_flight);
        hold->status.store(status, std::memory_order_release);
    }

public:
    explicit NameQuery(const std::wstring& host) : request_(std::make_shared<Request>(host)) {
        request_->in_flight = request_;
        const auto rc = GetAddrInfoExW(request_->host.c_str(), nullptr, NS_DNS, nullptr,
            &request_->hints, &request_->result, nullptr, request_.get(), complete, &cancel_);
        if (rc != WSA_IO_PENDING) complete(static_cast<DWORD>(rc), 0, request_.get());
    }
    NameQuery(const NameQuery&) = delete;
    NameQuery& operator=(const NameQuery&) = delete;

    ~NameQuery() {
        // Cancellation racing a completion can report an already expired handle.
        // Either way, a late completion cannot access the next connection.
        if (cancel_ && status() == WSA_IO_PENDING) GetAddrInfoExCancel(&cancel_);
    }

    DWORD status() const { return request_->status.load(std::memory_order_acquire); }
    const ADDRINFOEXW* addresses() const {
        return status() == ERROR_SUCCESS ? request_->result : nullptr;
    }

private:
    const std::shared_ptr<Request> request_;
    HANDLE cancel_ = nullptr;
};

}  // namespace rmt::lite
