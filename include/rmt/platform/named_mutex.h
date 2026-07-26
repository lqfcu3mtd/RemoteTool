#pragma once

#include <chrono>
#include <utility>

#include "rmt/frp/frp_result.h"
#include "rmt/frp/frp_types.h"

namespace rmt::platform {

// Move-only ownership token for an acquired named mutex. The release callback
// lets both the Win32 implementation and deterministic tests use the same
// RAII contract without exposing HANDLE in a public header.
class NamedMutexLease {
public:
    using ReleaseFunction = void (*)(void*) noexcept;

    NamedMutexLease() noexcept = default;
    NamedMutexLease(void* state, ReleaseFunction release,
                    bool abandoned) noexcept
        : state_(state), release_(release), abandoned_(abandoned) {}

    NamedMutexLease(const NamedMutexLease&) = delete;
    NamedMutexLease& operator=(const NamedMutexLease&) = delete;

    NamedMutexLease(NamedMutexLease&& other) noexcept
        : state_(std::exchange(other.state_, nullptr)),
          release_(std::exchange(other.release_, nullptr)),
          abandoned_(std::exchange(other.abandoned_, false)) {}

    NamedMutexLease& operator=(NamedMutexLease&& other) noexcept {
        if (this != &other) {
            reset();
            state_ = std::exchange(other.state_, nullptr);
            release_ = std::exchange(other.release_, nullptr);
            abandoned_ = std::exchange(other.abandoned_, false);
        }
        return *this;
    }

    ~NamedMutexLease() noexcept { reset(); }

    [[nodiscard]] bool valid() const noexcept { return state_ != nullptr; }
    [[nodiscard]] bool abandoned() const noexcept { return abandoned_; }

private:
    void reset() noexcept {
        if (state_ != nullptr && release_ != nullptr) {
            release_(state_);
        }
        state_ = nullptr;
        release_ = nullptr;
        abandoned_ = false;
    }

    void* state_ = nullptr;
    ReleaseFunction release_ = nullptr;
    bool abandoned_ = false;
};

class INamedMutex {
public:
    virtual ~INamedMutex() = default;

    // Implementations use one fixed Global\\<Product>.FRP.Runtime.<SID hash>
    // name per product. The bundle hash must never participate in the name.
    [[nodiscard]] virtual rmt::frp::FrpResult<NamedMutexLease> acquire(
        rmt::frp::ProductKind product,
        std::chrono::milliseconds timeout = std::chrono::seconds(10)) = 0;
};

class WindowsNamedMutex final : public INamedMutex {
public:
    [[nodiscard]] rmt::frp::FrpResult<NamedMutexLease> acquire(
        rmt::frp::ProductKind product,
        std::chrono::milliseconds timeout =
            std::chrono::seconds(10)) override;
};

}  // namespace rmt::platform
