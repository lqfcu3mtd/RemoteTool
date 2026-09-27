#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace rmt::control {

constexpr std::uint32_t kControlMagic = 0x524D4331U;  // "RMC1", never RMT/1 or data-plane magic.
constexpr std::uint8_t kControlVersion = 1;
constexpr std::size_t kControlHeaderSize = 12;
constexpr std::uint32_t kMaxControlPayload = 64U * 1024U;

enum class ControlMessageType : std::uint16_t {
    Pairing = 0x0001,
    IdentityProof = 0x0002,
    MappingMutation = 0x0010,
    Approval = 0x0011,
    Status = 0x0020,
    Heartbeat = 0x0021,
    Revocation = 0x0030,
    Error = 0x007f,
};

struct ControlFrame {
    ControlMessageType type = ControlMessageType::Error;
    std::string json_payload;
};

enum class ControlFrameError {
    InvalidArgument,
    BadMagic,
    UnsupportedVersion,
    UnknownType,
    InvalidFlags,
    FrameTooLarge,
    InvalidUtf8,
    InvalidJson,
    InvalidSchema,
};

struct ControlFrameFailure {
    ControlFrameError code = ControlFrameError::InvalidArgument;
    std::string context;
};

using ControlFrameResult = std::variant<ControlFrame, ControlFrameFailure>;
using ControlBytesResult = std::variant<std::vector<std::uint8_t>, ControlFrameFailure>;

ControlBytesResult encode_control_frame(const ControlFrame& frame);

class ControlFrameDecoder {
public:
    std::variant<std::vector<ControlFrame>, ControlFrameFailure> consume(
        const std::uint8_t* data, std::size_t size);
    void reset() noexcept { buffered_.clear(); }
    std::size_t buffered_size() const noexcept { return buffered_.size(); }

private:
    std::vector<std::uint8_t> buffered_;
};

struct ControlRequestEnvelope {
    std::string request_id;
    std::string mapping_id;
    std::uint64_t generation = 0;
    std::string canonical_body;
};

using ControlEnvelopeResult = std::variant<ControlRequestEnvelope, ControlFrameFailure>;

// Parses the exact request envelope. The root accepts only request_id,
// mapping_id, generation and body; body accepts exactly allowed_body_fields.
ControlEnvelopeResult parse_control_request_envelope(
    std::string_view json,
    const std::vector<std::string_view>& allowed_body_fields);

}  // namespace rmt::control
