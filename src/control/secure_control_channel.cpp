#include "rmt/control/secure_control_channel.h"

#include <utility>

namespace rmt::control {
namespace {

SecureControlError make_error(SecureControlErrorCode code,
                              std::string context) {
    return {code, std::move(context)};
}

bool allowed_type(SecureControlPurpose purpose, ControlMessageType type) {
    if (purpose == SecureControlPurpose::Pairing) {
        return type == ControlMessageType::Pairing ||
               type == ControlMessageType::IdentityProof ||
               type == ControlMessageType::Error;
    }
    return type != ControlMessageType::Pairing &&
           type != ControlMessageType::IdentityProof;
}

}  // namespace

struct SecureControlChannel::Impl
    : public std::enable_shared_from_this<SecureControlChannel::Impl> {
    struct PendingWrite {
        std::vector<std::uint8_t> bytes;
        std::size_t accounted_size = 0;
        SendHandler handler;
    };

    Impl(std::shared_ptr<security::SecureChannel> value,
         SecureControlPurpose use, std::size_t byte_limit,
         std::size_t frame_limit)
        : channel(std::move(value)), maximum_queued_bytes(byte_limit),
          maximum_queued_frames(frame_limit), purpose(use) {}

    void send(ControlFrame frame, SendHandler handler) {
        if (!allowed_type(purpose, frame.type)) {
            handler(make_error(SecureControlErrorCode::ProtocolFailure,
                               "control frame type is forbidden for channel purpose"));
            return;
        }
        auto encoded = encode_control_frame(frame);
        auto* bytes = std::get_if<std::vector<std::uint8_t>>(&encoded);
        if (bytes == nullptr) {
            handler(make_error(SecureControlErrorCode::ProtocolFailure,
                               std::get<ControlFrameFailure>(encoded).context));
            return;
        }
        bool start = false;
        std::optional<SecureControlError> immediate;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (stopped) {
                immediate = make_error(SecureControlErrorCode::InvalidState,
                                       "control channel is stopped");
            } else if (bytes->size() > maximum_queued_bytes ||
                       writes.size() >= maximum_queued_frames ||
                       queued_bytes > maximum_queued_bytes - bytes->size()) {
                immediate = make_error(SecureControlErrorCode::QueueLimit,
                                       "control write queue limit exceeded");
            } else {
                const std::size_t size = bytes->size();
                queued_bytes += size;
                writes.push_back(
                    {std::move(*bytes), size, std::move(handler)});
                start = !write_active;
                if (start) write_active = true;
            }
        }
        if (immediate) {
            handler(std::move(immediate));
            return;
        }
        if (start) write_next();
    }

    void write_next() {
        std::vector<std::uint8_t> bytes;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (stopped || writes.empty()) {
                write_active = false;
                return;
            }
            bytes = std::move(writes.front().bytes);
        }
        auto self = shared_from_this();
        channel->async_write(
            std::move(bytes),
            [self](security::SecureChannelError error, std::size_t) {
                SendHandler completed;
                bool again = false;
                {
                    std::lock_guard<std::mutex> lock(self->mutex);
                    if (self->writes.empty()) return;
                    self->queued_bytes -=
                        self->writes.front().accounted_size;
                    completed = std::move(self->writes.front().handler);
                    self->writes.pop_front();
                    again = !self->writes.empty() && !self->stopped;
                    if (!again) self->write_active = false;
                }
                if (error) {
                    completed(make_error(
                        SecureControlErrorCode::ChannelFailure,
                        "SecureChannel control write failed"));
                    self->fail_all(make_error(
                        SecureControlErrorCode::ChannelFailure,
                        "SecureChannel control transport failed"));
                } else {
                    completed(std::nullopt);
                    if (again) self->write_next();
                }
            });
    }

    void receive(ReceiveHandler handler) {
        std::optional<ControlFrame> ready;
        std::optional<SecureControlError> immediate;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (stopped) {
                immediate = make_error(SecureControlErrorCode::InvalidState,
                                       "control channel is stopped");
            } else if (receive_handler) {
                immediate = make_error(
                    SecureControlErrorCode::InvalidState,
                    "a control receive is already pending");
            } else if (!frames.empty()) {
                ready = std::move(frames.front());
                frames.pop_front();
            } else {
                receive_handler = std::move(handler);
                if (read_active) return;
                read_active = true;
            }
        }
        if (immediate) {
            handler(std::move(*immediate));
        } else if (ready.has_value()) {
            handler(std::move(*ready));
        } else {
            read_next();
        }
    }

    std::variant<std::vector<ControlFrame>, ControlFrameFailure> decode(
        const std::vector<std::uint8_t>& bytes) {
        std::lock_guard<std::mutex> lock(decoder_mutex);
        return decoder.consume(bytes.data(), bytes.size());
    }

    void reset_decoder() noexcept {
        std::lock_guard<std::mutex> lock(decoder_mutex);
        decoder.reset();
    }

    void read_next() {
        auto self = shared_from_this();
        channel->async_read_some(
            16U * 1024U,
            [self](security::SecureChannelError error,
                   std::vector<std::uint8_t> bytes) {
                if (error || bytes.empty()) {
                    self->fail_all(make_error(
                        SecureControlErrorCode::ChannelFailure,
                        "SecureChannel control read failed"));
                    return;
                }
                auto decoded = self->decode(bytes);
                auto* decoded_frames =
                    std::get_if<std::vector<ControlFrame>>(&decoded);
                if (decoded_frames == nullptr) {
                    self->fail_all(make_error(
                        SecureControlErrorCode::ProtocolFailure,
                        std::get<ControlFrameFailure>(decoded).context));
                    return;
                }
                if (decoded_frames->size() > self->maximum_queued_frames) {
                    self->fail_all(make_error(
                        SecureControlErrorCode::QueueLimit,
                        "coalesced control frames exceed receive queue limit"));
                    return;
                }
                for (const auto& frame : *decoded_frames) {
                    if (!allowed_type(self->purpose, frame.type)) {
                        self->fail_all(make_error(
                            SecureControlErrorCode::ProtocolFailure,
                            "received control type is forbidden for channel purpose"));
                        return;
                    }
                }
                ReceiveHandler completed;
                std::optional<ControlFrame> result;
                bool again = false;
                bool overflow = false;
                {
                    std::lock_guard<std::mutex> lock(self->mutex);
                    if (self->stopped) return;
                    if (self->frames.size() + decoded_frames->size() >
                        self->maximum_queued_frames) {
                        self->read_active = false;
                        overflow = true;
                    } else for (auto& frame : *decoded_frames) {
                        self->frames.push_back(std::move(frame));
                    }
                    if (self->receive_handler && !self->frames.empty()) {
                        completed = std::move(self->receive_handler);
                        self->receive_handler = {};
                        result = std::move(self->frames.front());
                        self->frames.pop_front();
                    }
                    again = !completed && self->receive_handler &&
                            self->frames.empty();
                    self->read_active = again;
                }
                if (overflow) {
                    self->fail_all(make_error(
                        SecureControlErrorCode::QueueLimit,
                        "control receive queue limit exceeded"));
                    return;
                }
                if (completed) completed(std::move(*result));
                if (again) self->read_next();
            });
    }

    void fail_all(SecureControlError error) noexcept {
        std::deque<PendingWrite> pending_writes;
        ReceiveHandler pending_read;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (stopped) return;
            stopped = true;
            read_active = false;
            write_active = false;
            queued_bytes = 0;
            pending_writes.swap(writes);
            pending_read = std::move(receive_handler);
            frames.clear();
        }
        reset_decoder();
        channel->cancel();
        for (auto& pending : pending_writes) pending.handler(error);
        if (pending_read) pending_read(error);
    }

    void close(SendHandler handler) {
        std::deque<PendingWrite> pending_writes;
        ReceiveHandler pending_read;
        bool already_stopped = false;
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (stopped) {
                already_stopped = true;
            } else {
                stopped = true;
                read_active = false;
                write_active = false;
                queued_bytes = 0;
                pending_writes.swap(writes);
                pending_read = std::move(receive_handler);
                frames.clear();
            }
        }
        if (already_stopped) {
            handler(make_error(SecureControlErrorCode::InvalidState,
                               "control channel is already stopped"));
            return;
        }
        const auto cancelled = make_error(SecureControlErrorCode::Cancelled,
                                          "control channel is closing");
        reset_decoder();
        for (auto& pending : pending_writes) pending.handler(cancelled);
        if (pending_read) pending_read(cancelled);
        channel->async_close(
            [handler = std::move(handler)](security::SecureChannelError error) {
                if (error) {
                    handler(make_error(SecureControlErrorCode::ChannelFailure,
                                       "SecureChannel close failed"));
                } else {
                    handler(std::nullopt);
                }
            });
    }

    std::shared_ptr<security::SecureChannel> channel;
    const std::size_t maximum_queued_bytes;
    const std::size_t maximum_queued_frames;
    const SecureControlPurpose purpose;
    std::mutex mutex;
    std::mutex decoder_mutex;
    ControlFrameDecoder decoder;
    std::deque<ControlFrame> frames;
    std::deque<PendingWrite> writes;
    ReceiveHandler receive_handler;
    std::size_t queued_bytes = 0;
    bool read_active = false;
    bool write_active = false;
    bool stopped = false;
};

std::shared_ptr<SecureControlChannel> SecureControlChannel::create(
    std::shared_ptr<security::SecureChannel> channel,
    SecureControlPurpose purpose,
    std::size_t maximum_queued_bytes,
    std::size_t maximum_queued_frames) {
    if (!channel || maximum_queued_bytes < kControlHeaderSize ||
        maximum_queued_frames == 0U || maximum_queued_frames > 4096U ||
        channel->state() != security::SecureChannelState::Open) {
        return {};
    }
    return std::shared_ptr<SecureControlChannel>(new SecureControlChannel(
        std::make_shared<Impl>(std::move(channel), purpose,
                               maximum_queued_bytes, maximum_queued_frames)));
}

SecureControlChannel::~SecureControlChannel() { cancel(); }

void SecureControlChannel::async_send(ControlFrame frame,
                                      SendHandler handler) {
    if (!handler) return;
    impl_->send(std::move(frame), std::move(handler));
}

void SecureControlChannel::async_receive(ReceiveHandler handler) {
    if (!handler) return;
    impl_->receive(std::move(handler));
}

void SecureControlChannel::async_close(SendHandler handler) {
    if (!handler) return;
    impl_->close(std::move(handler));
}

void SecureControlChannel::cancel() noexcept {
    impl_->fail_all(make_error(SecureControlErrorCode::Cancelled,
                               "control channel was cancelled"));
}

}  // namespace rmt::control
