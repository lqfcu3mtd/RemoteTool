#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <vector>

namespace rmt::security {

inline constexpr std::size_t kPairingSessionIdSize = 16;
inline constexpr std::size_t kPairingNonceSize = 32;
inline constexpr std::size_t kTlsSpkiPinSize = 32;
inline constexpr std::size_t kPairingContextSize = 158;

using PairingSessionId = std::array<std::uint8_t, kPairingSessionIdSize>;
using PairingNonce = std::array<std::uint8_t, kPairingNonceSize>;
using PairingSpkiPin = std::array<std::uint8_t, kTlsSpkiPinSize>;

struct PairingTranscriptInput {
    PairingSessionId session_id{};
    PairingSpkiPin remote_m_spki_pin{};
    PairingSpkiPin remote_e_spki_pin{};
    PairingNonce remote_m_nonce{};
    PairingNonce remote_e_nonce{};
};

enum class PairingTranscriptErrorCode {
    InvalidSessionId,
    InvalidRemoteMIdentity,
    InvalidRemoteEIdentity,
    InvalidRemoteMNonce,
    InvalidRemoteENonce,
};

struct PairingTranscriptError {
    PairingTranscriptErrorCode code = PairingTranscriptErrorCode::InvalidSessionId;
};

using PairingTranscriptResult =
    std::variant<std::vector<std::uint8_t>, PairingTranscriptError>;

// Produces the fixed-width exporter context for Stage C pairing. RemoteM and
// RemoteE fields are role-addressed, not lexicographically sorted, so swapping
// roles necessarily changes the context. No display name or device_id is
// accepted by this API.
[[nodiscard]] PairingTranscriptResult build_pairing_transcript(
    const PairingTranscriptInput& input);

}  // namespace rmt::security
