#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <variant>
#include <vector>

#include "rmt/security/pairing_transcript.h"
#include "rmt/test.h"

namespace {

using rmt::security::PairingTranscriptError;
using rmt::security::PairingTranscriptErrorCode;
using rmt::security::PairingTranscriptInput;

PairingTranscriptInput valid_input() {
    PairingTranscriptInput input;
    for (std::size_t index = 0; index < input.session_id.size(); ++index) {
        input.session_id[index] = static_cast<std::uint8_t>(index + 1);
    }
    for (std::size_t index = 0; index < input.remote_m_spki_pin.size(); ++index) {
        input.remote_m_spki_pin[index] = static_cast<std::uint8_t>(0x10 + index);
        input.remote_e_spki_pin[index] = static_cast<std::uint8_t>(0x40 + index);
        input.remote_m_nonce[index] = static_cast<std::uint8_t>(0x70 + index);
        input.remote_e_nonce[index] = static_cast<std::uint8_t>(0xA0 + index);
    }
    return input;
}

const std::vector<std::uint8_t>& require_value(
    const rmt::security::PairingTranscriptResult& result) {
    RMT_CHECK(std::holds_alternative<std::vector<std::uint8_t>>(result));
    return std::get<std::vector<std::uint8_t>>(result);
}

void test_deterministic_role_bound_context() {
    const auto input = valid_input();
    const auto first = rmt::security::build_pairing_transcript(input);
    const auto second = rmt::security::build_pairing_transcript(input);
    const auto& first_bytes = require_value(first);
    const auto& second_bytes = require_value(second);
    RMT_CHECK(first_bytes.size() == rmt::security::kPairingContextSize);
    RMT_CHECK(first_bytes == second_bytes);

    auto swapped = input;
    std::swap(swapped.remote_m_spki_pin, swapped.remote_e_spki_pin);
    std::swap(swapped.remote_m_nonce, swapped.remote_e_nonce);
    const auto swapped_result = rmt::security::build_pairing_transcript(swapped);
    RMT_CHECK(first_bytes != require_value(swapped_result));

    auto changed_session = input;
    changed_session.session_id.back() ^= 0x01;
    const auto changed_result =
        rmt::security::build_pairing_transcript(changed_session);
    RMT_CHECK(first_bytes != require_value(changed_result));
}

void check_zero_rejected(PairingTranscriptInput input,
                         PairingTranscriptErrorCode expected) {
    const auto result = rmt::security::build_pairing_transcript(input);
    RMT_CHECK(std::holds_alternative<PairingTranscriptError>(result));
    RMT_CHECK(std::get<PairingTranscriptError>(result).code == expected);
}

void test_zero_security_fields_rejected() {
    auto input = valid_input();
    input.session_id.fill(0);
    check_zero_rejected(input, PairingTranscriptErrorCode::InvalidSessionId);

    input = valid_input();
    input.remote_m_spki_pin.fill(0);
    check_zero_rejected(
        input, PairingTranscriptErrorCode::InvalidRemoteMIdentity);

    input = valid_input();
    input.remote_e_spki_pin.fill(0);
    check_zero_rejected(
        input, PairingTranscriptErrorCode::InvalidRemoteEIdentity);

    input = valid_input();
    input.remote_m_nonce.fill(0);
    check_zero_rejected(input, PairingTranscriptErrorCode::InvalidRemoteMNonce);

    input = valid_input();
    input.remote_e_nonce.fill(0);
    check_zero_rejected(input, PairingTranscriptErrorCode::InvalidRemoteENonce);
}

}  // namespace

int main() {
    test_deterministic_role_bound_context();
    test_zero_security_fields_rejected();
    auto& context = rmt::test::ctx();
    std::printf("pairing_transcript_test: %d passed, %d failed\n",
                context.passed,
                context.failed);
    return context.ok() ? 0 : 1;
}
