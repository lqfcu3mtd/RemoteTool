#include "rmt/security/pairing_transcript.h"

#include <algorithm>
#include <iterator>

namespace rmt::security {
namespace {

constexpr std::array<std::uint8_t, 12> kHeader = {
    'R', 'M', 'T', '-', 'P', 'A', 'I', 'R', 0, 0, 0, 1,
};
constexpr std::uint8_t kRemoteMRole = 'M';
constexpr std::uint8_t kRemoteERole = 'E';

template <std::size_t Size>
bool all_zero(const std::array<std::uint8_t, Size>& value) noexcept {
    return std::all_of(value.begin(), value.end(), [](std::uint8_t byte) {
        return byte == 0;
    });
}

template <std::size_t Size>
void append(std::vector<std::uint8_t>& output,
            const std::array<std::uint8_t, Size>& value) {
    output.insert(output.end(), value.begin(), value.end());
}

}  // namespace

PairingTranscriptResult build_pairing_transcript(
    const PairingTranscriptInput& input) {
    if (all_zero(input.session_id)) {
        return PairingTranscriptError{
            PairingTranscriptErrorCode::InvalidSessionId};
    }
    if (all_zero(input.remote_m_spki_pin)) {
        return PairingTranscriptError{
            PairingTranscriptErrorCode::InvalidRemoteMIdentity};
    }
    if (all_zero(input.remote_e_spki_pin)) {
        return PairingTranscriptError{
            PairingTranscriptErrorCode::InvalidRemoteEIdentity};
    }
    if (all_zero(input.remote_m_nonce)) {
        return PairingTranscriptError{
            PairingTranscriptErrorCode::InvalidRemoteMNonce};
    }
    if (all_zero(input.remote_e_nonce)) {
        return PairingTranscriptError{
            PairingTranscriptErrorCode::InvalidRemoteENonce};
    }

    std::vector<std::uint8_t> output;
    output.reserve(kPairingContextSize);
    append(output, kHeader);
    append(output, input.session_id);
    output.push_back(kRemoteMRole);
    append(output, input.remote_m_spki_pin);
    append(output, input.remote_m_nonce);
    output.push_back(kRemoteERole);
    append(output, input.remote_e_spki_pin);
    append(output, input.remote_e_nonce);
    return output;
}

}  // namespace rmt::security
