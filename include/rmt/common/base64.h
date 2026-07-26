#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace rmt::common {

struct Base64Error {
    std::string message;
};

using Base64EncodeResult = std::variant<std::string, Base64Error>;
using Base64DecodeResult = std::variant<std::vector<std::uint8_t>, Base64Error>;

// Encodes with the RFC 4648 base64 alphabet and canonical '=' padding.
// A null pointer is accepted only when size is zero.
Base64EncodeResult base64_encode(const std::uint8_t* data, std::size_t size);

// Strict RFC 4648 decoder. Whitespace, the URL-safe alphabet, missing or
// misplaced padding, and non-canonical encodings with non-zero pad bits are
// rejected.
Base64DecodeResult base64_decode(std::string_view text);

inline std::string* base64_encoded_value(Base64EncodeResult& result) noexcept {
    return std::get_if<std::string>(&result);
}

inline const std::string* base64_encoded_value(
    const Base64EncodeResult& result) noexcept {
    return std::get_if<std::string>(&result);
}

inline std::string* base64_encoded_value(Base64EncodeResult&&) = delete;
inline const std::string* base64_encoded_value(const Base64EncodeResult&&) = delete;

inline std::vector<std::uint8_t>* base64_decoded_value(
    Base64DecodeResult& result) noexcept {
    return std::get_if<std::vector<std::uint8_t>>(&result);
}

inline const std::vector<std::uint8_t>* base64_decoded_value(
    const Base64DecodeResult& result) noexcept {
    return std::get_if<std::vector<std::uint8_t>>(&result);
}

inline std::vector<std::uint8_t>* base64_decoded_value(Base64DecodeResult&&) = delete;
inline const std::vector<std::uint8_t>* base64_decoded_value(
    const Base64DecodeResult&&) = delete;

inline Base64Error* base64_error(Base64EncodeResult& result) noexcept {
    return std::get_if<Base64Error>(&result);
}

inline const Base64Error* base64_error(const Base64EncodeResult& result) noexcept {
    return std::get_if<Base64Error>(&result);
}

inline Base64Error* base64_error(Base64DecodeResult& result) noexcept {
    return std::get_if<Base64Error>(&result);
}

inline const Base64Error* base64_error(const Base64DecodeResult& result) noexcept {
    return std::get_if<Base64Error>(&result);
}

inline Base64Error* base64_error(Base64EncodeResult&&) = delete;
inline const Base64Error* base64_error(const Base64EncodeResult&&) = delete;
inline Base64Error* base64_error(Base64DecodeResult&&) = delete;
inline const Base64Error* base64_error(const Base64DecodeResult&&) = delete;

}  // namespace rmt::common
