#include "rmt/control/control_frame.h"

#include <algorithm>
#include <array>
#include <limits>
#include <sstream>
#include <unordered_set>

#include "rmt/config/strict_json.h"

namespace rmt::control {
namespace {

ControlFrameFailure failure(ControlFrameError code, std::string context) {
    return ControlFrameFailure{code, std::move(context)};
}

bool known_type(std::uint16_t raw) noexcept {
    switch (static_cast<ControlMessageType>(raw)) {
        case ControlMessageType::Pairing:
        case ControlMessageType::IdentityProof:
        case ControlMessageType::MappingMutation:
        case ControlMessageType::Approval:
        case ControlMessageType::Status:
        case ControlMessageType::Heartbeat:
        case ControlMessageType::Revocation:
        case ControlMessageType::Error:
            return true;
    }
    return false;
}

bool valid_utf8(std::string_view value) noexcept {
    std::size_t i = 0;
    while (i < value.size()) {
        const auto first = static_cast<unsigned char>(value[i]);
        if (first <= 0x7fU) {
            ++i;
            continue;
        }
        std::size_t extra = 0;
        std::uint32_t cp = 0;
        if (first >= 0xc2U && first <= 0xdfU) {
            extra = 1; cp = first & 0x1fU;
        } else if (first >= 0xe0U && first <= 0xefU) {
            extra = 2; cp = first & 0x0fU;
        } else if (first >= 0xf0U && first <= 0xf4U) {
            extra = 3; cp = first & 0x07U;
        } else {
            return false;
        }
        if (i + extra >= value.size()) return false;
        for (std::size_t j = 1; j <= extra; ++j) {
            const auto next = static_cast<unsigned char>(value[i + j]);
            if ((next & 0xc0U) != 0x80U) return false;
            cp = (cp << 6U) | (next & 0x3fU);
        }
        if ((extra == 2 && cp < 0x800U) || (extra == 3 && cp < 0x10000U) ||
            cp > 0x10ffffU || (cp >= 0xd800U && cp <= 0xdfffU)) return false;
        i += extra + 1U;
    }
    return true;
}

void put_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8U));
    out.push_back(static_cast<std::uint8_t>(value));
}
void put_be32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 24U));
    out.push_back(static_cast<std::uint8_t>(value >> 16U));
    out.push_back(static_cast<std::uint8_t>(value >> 8U));
    out.push_back(static_cast<std::uint8_t>(value));
}
std::uint16_t get_be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8U) | p[1]);
}
std::uint32_t get_be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24U) |
           (static_cast<std::uint32_t>(p[1]) << 16U) |
           (static_cast<std::uint32_t>(p[2]) << 8U) | p[3];
}

bool valid_identifier(std::string_view value) noexcept {
    if (value.empty() || value.size() > 64U) return false;
    return std::all_of(value.begin(), value.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '-' || c == '_';
    });
}

void append_json_string(std::string_view value, std::string& out) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (const unsigned char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20U) {
                    out += "\\u00";
                    out.push_back(kHex[c >> 4U]);
                    out.push_back(kHex[c & 0x0fU]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

bool append_canonical_json(const rmt::config::JsonValue& value, std::string& out) {
    using rmt::config::JsonType;
    switch (value.type()) {
        case JsonType::Null: out += "null"; return true;
        case JsonType::Bool: out += *value.as_bool() ? "true" : "false"; return true;
        case JsonType::Int: out += std::to_string(*value.as_int()); return true;
        case JsonType::Double: return false;  // Avoid platform-dependent signed material.
        case JsonType::String: append_json_string(*value.try_as_string(), out); return true;
        case JsonType::Array: {
            out.push_back('[');
            const auto* array = value.try_as_array();
            for (std::size_t i = 0; i < array->size(); ++i) {
                if (i != 0) out.push_back(',');
                if (!append_canonical_json((*array)[i], out)) return false;
            }
            out.push_back(']'); return true;
        }
        case JsonType::Object: {
            std::vector<const std::pair<std::string, rmt::config::JsonValue>*> fields;
            for (const auto& field : *value.try_as_object()) fields.push_back(&field);
            std::sort(fields.begin(), fields.end(), [](const auto* lhs, const auto* rhs) {
                return lhs->first < rhs->first;
            });
            out.push_back('{');
            for (std::size_t i = 0; i < fields.size(); ++i) {
                if (i != 0) out.push_back(',');
                append_json_string(fields[i]->first, out); out.push_back(':');
                if (!append_canonical_json(fields[i]->second, out)) return false;
            }
            out.push_back('}'); return true;
        }
    }
    return false;
}

ControlFrameFailure validate_json(std::string_view json) {
    if (!valid_utf8(json)) return failure(ControlFrameError::InvalidUtf8, "payload is not canonical UTF-8");
    auto parsed = rmt::config::parse_json(json, {16, 4096});
    const auto* value = rmt::config::try_get_json_value(parsed);
    if (value == nullptr || value->try_as_object() == nullptr)
        return failure(ControlFrameError::InvalidJson, "payload must be a strict JSON object");
    return failure(ControlFrameError::InvalidArgument, {});
}

}  // namespace

ControlBytesResult encode_control_frame(const ControlFrame& frame) {
    if (!known_type(static_cast<std::uint16_t>(frame.type)))
        return failure(ControlFrameError::UnknownType, "control type is not allowlisted");
    if (frame.json_payload.size() > kMaxControlPayload)
        return failure(ControlFrameError::FrameTooLarge, "control payload exceeds 64 KiB");
    const auto checked = validate_json(frame.json_payload);
    if (!checked.context.empty()) return checked;
    std::vector<std::uint8_t> out;
    out.reserve(kControlHeaderSize + frame.json_payload.size());
    put_be32(out, kControlMagic);
    out.push_back(kControlVersion);
    out.push_back(0);
    put_be16(out, static_cast<std::uint16_t>(frame.type));
    put_be32(out, static_cast<std::uint32_t>(frame.json_payload.size()));
    out.insert(out.end(), frame.json_payload.begin(), frame.json_payload.end());
    return out;
}

std::variant<std::vector<ControlFrame>, ControlFrameFailure> ControlFrameDecoder::consume(
    const std::uint8_t* data, std::size_t size) {
    if (size != 0 && data == nullptr)
        return failure(ControlFrameError::InvalidArgument, "null input with non-zero size");
    std::vector<ControlFrame> frames;
    std::size_t offset = 0;
    while (offset < size) {
        if (buffered_.size() < kControlHeaderSize) {
            const std::size_t count = std::min(kControlHeaderSize - buffered_.size(), size - offset);
            buffered_.insert(buffered_.end(), data + offset, data + offset + count);
            offset += count;
            if (buffered_.size() < kControlHeaderSize) break;
        }
        const auto* p = buffered_.data();
        if (get_be32(p) != kControlMagic) return failure(ControlFrameError::BadMagic, "not RMC1 control data");
        if (p[4] != kControlVersion) return failure(ControlFrameError::UnsupportedVersion, "unsupported control version");
        if (p[5] != 0) return failure(ControlFrameError::InvalidFlags, "control flags must be zero");
        const auto raw_type = get_be16(p + 6);
        if (!known_type(raw_type)) return failure(ControlFrameError::UnknownType, "control type is not allowlisted");
        const auto length = get_be32(p + 8);
        if (length > kMaxControlPayload) return failure(ControlFrameError::FrameTooLarge, "control payload exceeds 64 KiB");
        const std::size_t total = kControlHeaderSize + length;
        const std::size_t count = std::min(total - buffered_.size(), size - offset);
        buffered_.insert(buffered_.end(), data + offset, data + offset + count);
        offset += count;
        if (buffered_.size() < total) break;
        std::string json(buffered_.begin() + static_cast<std::ptrdiff_t>(kControlHeaderSize),
                         buffered_.begin() + static_cast<std::ptrdiff_t>(total));
        const auto checked = validate_json(json);
        if (!checked.context.empty()) return checked;
        frames.push_back({static_cast<ControlMessageType>(raw_type), std::move(json)});
        buffered_.clear();
    }
    return frames;
}

ControlEnvelopeResult parse_control_request_envelope(
    std::string_view json, const std::vector<std::string_view>& allowed_body_fields) {
    if (json.size() > kMaxControlPayload) return failure(ControlFrameError::FrameTooLarge, "request exceeds 64 KiB");
    if (!valid_utf8(json)) return failure(ControlFrameError::InvalidUtf8, "request is not UTF-8");
    auto parsed = rmt::config::parse_json(json, {8, 1024});
    const auto* root = rmt::config::try_get_json_value(parsed);
    if (root == nullptr || root->try_as_object() == nullptr)
        return failure(ControlFrameError::InvalidJson, "request must be a strict JSON object");
    static const std::unordered_set<std::string> kRootFields{
        "request_id", "mapping_id", "generation", "body"};
    for (const auto& field : *root->try_as_object())
        if (kRootFields.count(field.first) == 0)
            return failure(ControlFrameError::InvalidSchema, "unknown request field: " + field.first);
    const auto* request = root->find("request_id");
    const auto* mapping = root->find("mapping_id");
    const auto* generation = root->find("generation");
    const auto* body = root->find("body");
    if (request == nullptr || mapping == nullptr || generation == nullptr || body == nullptr ||
        request->try_as_string() == nullptr || mapping->try_as_string() == nullptr ||
        !generation->as_int().has_value() || body->try_as_object() == nullptr)
        return failure(ControlFrameError::InvalidSchema, "missing or wrongly typed request field");
    if (!valid_identifier(*request->try_as_string()) || !valid_identifier(*mapping->try_as_string()))
        return failure(ControlFrameError::InvalidSchema, "request and mapping IDs must be opaque ASCII IDs");
    const auto gen = *generation->as_int();
    if (gen <= 0) return failure(ControlFrameError::InvalidSchema, "generation must be positive");
    std::unordered_set<std::string_view> allowed(allowed_body_fields.begin(), allowed_body_fields.end());
    for (const auto& field : *body->try_as_object())
        if (allowed.count(field.first) == 0)
            return failure(ControlFrameError::InvalidSchema, "unknown body field: " + field.first);
    std::string canonical;
    if (!append_canonical_json(*body, canonical))
        return failure(ControlFrameError::InvalidSchema, "floating-point body values are forbidden");
    return ControlRequestEnvelope{*request->try_as_string(), *mapping->try_as_string(),
                                  static_cast<std::uint64_t>(gen), std::move(canonical)};
}

}  // namespace rmt::control
