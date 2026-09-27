#include <cstdint>
#include <cstdio>
#include <string>
#include <variant>
#include <vector>

#include "rmt/control/control_frame.h"
#include "rmt/test.h"

using namespace rmt::control;

namespace {
const ControlFrameFailure* error_of(const ControlBytesResult& result) {
    return std::get_if<ControlFrameFailure>(&result);
}
}  // namespace

int main() {
    ControlFrame frame{ControlMessageType::MappingMutation,
        R"({"request_id":"req-1","mapping_id":"map-1","generation":1,"body":{"enabled":true}})"};
    auto encoded = encode_control_frame(frame);
    const auto* bytes = std::get_if<std::vector<std::uint8_t>>(&encoded);
    RMT_CHECK(bytes != nullptr);
    if (bytes != nullptr) {
        RMT_CHECK(bytes->size() == kControlHeaderSize + frame.json_payload.size());
        RMT_CHECK((*bytes)[0] == 'R' && (*bytes)[1] == 'M' && (*bytes)[2] == 'C' && (*bytes)[3] == '1');
        RMT_CHECK(!((*bytes)[2] == 'T'));  // Distinct from Legacy RMT1.
        ControlFrameDecoder decoder;
        auto first = decoder.consume(bytes->data(), 5);
        const auto* first_frames = std::get_if<std::vector<ControlFrame>>(&first);
        RMT_CHECK(first_frames != nullptr && first_frames->empty());
        auto second = decoder.consume(bytes->data() + 5, bytes->size() - 5);
        const auto* frames = std::get_if<std::vector<ControlFrame>>(&second);
        RMT_CHECK(frames != nullptr && frames->size() == 1);
        if (frames != nullptr && !frames->empty()) {
            RMT_CHECK((*frames)[0].type == ControlMessageType::MappingMutation);
            RMT_CHECK((*frames)[0].json_payload == frame.json_payload);
        }
        std::vector<std::uint8_t> two = *bytes;
        two.insert(two.end(), bytes->begin(), bytes->end());
        ControlFrameDecoder multi;
        auto multi_result = multi.consume(two.data(), two.size());
        const auto* multi_frames = std::get_if<std::vector<ControlFrame>>(&multi_result);
        RMT_CHECK(multi_frames != nullptr && multi_frames->size() == 2);
    }

    RMT_CHECK(error_of(encode_control_frame({static_cast<ControlMessageType>(0xffff), "{}"})) != nullptr);
    RMT_CHECK(error_of(encode_control_frame({ControlMessageType::Heartbeat, "[]"})) != nullptr);
    RMT_CHECK(error_of(encode_control_frame({ControlMessageType::Heartbeat, "{\"x\":1,}"})) != nullptr);
    std::string invalid_utf8{"{\"x\":\""};
    invalid_utf8.push_back(static_cast<char>(0xc0));
    invalid_utf8 += "\"}";
    const auto invalid_encoded = encode_control_frame({ControlMessageType::Heartbeat, invalid_utf8});
    const auto* utf8_error = error_of(invalid_encoded);
    RMT_CHECK(utf8_error != nullptr && utf8_error->code == ControlFrameError::InvalidUtf8);

    std::string too_large(kMaxControlPayload + 1U, 'x');
    RMT_CHECK(error_of(encode_control_frame({ControlMessageType::Heartbeat, too_large})) != nullptr);

    if (bytes != nullptr) {
        auto bad_magic = *bytes;
        bad_magic[3] = '2';
        ControlFrameDecoder decoder;
        auto result = decoder.consume(bad_magic.data(), bad_magic.size());
        const auto* e = std::get_if<ControlFrameFailure>(&result);
        RMT_CHECK(e != nullptr && e->code == ControlFrameError::BadMagic);

        auto unknown = *bytes;
        unknown[6] = 0x55; unknown[7] = 0x55;
        ControlFrameDecoder decoder2;
        result = decoder2.consume(unknown.data(), unknown.size());
        e = std::get_if<ControlFrameFailure>(&result);
        RMT_CHECK(e != nullptr && e->code == ControlFrameError::UnknownType);
    }

    auto envelope = parse_control_request_envelope(frame.json_payload, {"enabled"});
    const auto* parsed = std::get_if<ControlRequestEnvelope>(&envelope);
    RMT_CHECK(parsed != nullptr);
    if (parsed != nullptr) {
        RMT_CHECK(parsed->request_id == "req-1");
        RMT_CHECK(parsed->mapping_id == "map-1");
        RMT_CHECK(parsed->generation == 1);
        RMT_CHECK(parsed->canonical_body == "{\"enabled\":true}");
    }
    auto unknown_root = parse_control_request_envelope(
        R"({"request_id":"r","mapping_id":"m","generation":1,"body":{},"device_id":"credential"})", {});
    RMT_CHECK(std::get_if<ControlFrameFailure>(&unknown_root) != nullptr);
    auto unknown_body = parse_control_request_envelope(
        R"({"request_id":"r","mapping_id":"m","generation":1,"body":{"secret":true}})", {"enabled"});
    RMT_CHECK(std::get_if<ControlFrameFailure>(&unknown_body) != nullptr);
    auto zero_generation = parse_control_request_envelope(
        R"({"request_id":"r","mapping_id":"m","generation":0,"body":{}})", {});
    RMT_CHECK(std::get_if<ControlFrameFailure>(&zero_generation) != nullptr);
    auto duplicate = parse_control_request_envelope(
        R"({"request_id":"r","request_id":"x","mapping_id":"m","generation":1,"body":{}})", {});
    RMT_CHECK(std::get_if<ControlFrameFailure>(&duplicate) != nullptr);
    auto floating = parse_control_request_envelope(
        R"({"request_id":"r","mapping_id":"m","generation":1,"body":{"n":1.5}})", {"n"});
    RMT_CHECK(std::get_if<ControlFrameFailure>(&floating) != nullptr);

    std::printf("control_frame_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
