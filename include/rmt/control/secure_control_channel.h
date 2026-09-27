#pragma once

#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <variant>

#include "rmt/control/control_frame.h"
#include "rmt/security/secure_channel.h"

namespace rmt::control {

enum class SecureControlErrorCode {
    InvalidArgument,
    InvalidState,
    ChannelFailure,
    ProtocolFailure,
    QueueLimit,
    Cancelled,
};

struct SecureControlError {
    SecureControlErrorCode code = SecureControlErrorCode::InvalidArgument;
    std::string context;
};

enum class SecureControlPurpose { Pairing, Operational };

// RMC1-only framed control transport over an already authenticated
// SecureChannel. It owns bounded read/write queues, accepts one logical read
// at a time, and completes every accepted callback exactly once.
class SecureControlChannel {
public:
    using SendHandler = std::function<void(std::optional<SecureControlError>)>;
    using ReceiveHandler = std::function<void(
        std::variant<ControlFrame, SecureControlError>)>;

    static std::shared_ptr<SecureControlChannel> create(
        std::shared_ptr<security::SecureChannel> channel,
        SecureControlPurpose purpose,
        std::size_t maximum_queued_bytes = 256U * 1024U,
        std::size_t maximum_queued_frames = 64U);

    SecureControlChannel(const SecureControlChannel&) = delete;
    SecureControlChannel& operator=(const SecureControlChannel&) = delete;
    ~SecureControlChannel();

    void async_send(ControlFrame frame, SendHandler handler);
    void async_receive(ReceiveHandler handler);
    void async_close(SendHandler handler);
    void cancel() noexcept;

private:
    struct Impl;
    explicit SecureControlChannel(std::shared_ptr<Impl> impl)
        : impl_(std::move(impl)) {}
    std::shared_ptr<Impl> impl_;
};

}  // namespace rmt::control
