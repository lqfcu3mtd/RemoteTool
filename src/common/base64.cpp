#include "rmt/common/base64.h"

#include <limits>

namespace rmt::common {
namespace {

constexpr char kBase64Alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

Base64Error make_error(const char* message) {
    return Base64Error{message};
}

int decode_digit(char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') {
        return ch - 'A';
    }
    if (ch >= 'a' && ch <= 'z') {
        return ch - 'a' + 26;
    }
    if (ch >= '0' && ch <= '9') {
        return ch - '0' + 52;
    }
    if (ch == '+') {
        return 62;
    }
    if (ch == '/') {
        return 63;
    }
    return -1;
}

}  // namespace

Base64EncodeResult base64_encode(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        if (size == 0) {
            return std::string{};
        }
        return make_error("base64 input pointer is null for non-empty input");
    }

    std::string encoded;
    if (size == 0) {
        return encoded;
    }

    const std::size_t full_groups = size / 3;
    const bool has_tail = (size % 3) != 0;
    const std::size_t max_groups_by_size =
        std::numeric_limits<std::size_t>::max() / 4;
    const std::size_t max_groups_by_string = encoded.max_size() / 4;
    const std::size_t max_groups =
        max_groups_by_size < max_groups_by_string ? max_groups_by_size
                                                   : max_groups_by_string;

    if (full_groups > max_groups ||
        (full_groups == max_groups && has_tail)) {
        return make_error("base64 encoded output size would overflow");
    }

    const std::size_t group_count = full_groups + (has_tail ? 1U : 0U);
    encoded.reserve(group_count * 4);

    std::size_t offset = 0;
    while (size - offset >= 3) {
        const std::uint32_t bits =
            (static_cast<std::uint32_t>(data[offset]) << 16) |
            (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
            static_cast<std::uint32_t>(data[offset + 2]);
        encoded.push_back(kBase64Alphabet[(bits >> 18) & 0x3FU]);
        encoded.push_back(kBase64Alphabet[(bits >> 12) & 0x3FU]);
        encoded.push_back(kBase64Alphabet[(bits >> 6) & 0x3FU]);
        encoded.push_back(kBase64Alphabet[bits & 0x3FU]);
        offset += 3;
    }

    const std::size_t remaining = size - offset;
    if (remaining == 1) {
        const std::uint32_t bits =
            static_cast<std::uint32_t>(data[offset]) << 16;
        encoded.push_back(kBase64Alphabet[(bits >> 18) & 0x3FU]);
        encoded.push_back(kBase64Alphabet[(bits >> 12) & 0x3FU]);
        encoded.push_back('=');
        encoded.push_back('=');
    } else if (remaining == 2) {
        const std::uint32_t bits =
            (static_cast<std::uint32_t>(data[offset]) << 16) |
            (static_cast<std::uint32_t>(data[offset + 1]) << 8);
        encoded.push_back(kBase64Alphabet[(bits >> 18) & 0x3FU]);
        encoded.push_back(kBase64Alphabet[(bits >> 12) & 0x3FU]);
        encoded.push_back(kBase64Alphabet[(bits >> 6) & 0x3FU]);
        encoded.push_back('=');
    }

    return encoded;
}

Base64DecodeResult base64_decode(std::string_view text) {
    if (text.empty()) {
        return std::vector<std::uint8_t>{};
    }
    if ((text.size() % 4) != 0) {
        return make_error("base64 input length is not a multiple of four");
    }

    const std::size_t quartet_count = text.size() / 4;
    std::size_t decoded_size = quartet_count * 3;
    if (text[text.size() - 1] == '=') {
        --decoded_size;
    }
    if (text[text.size() - 2] == '=') {
        --decoded_size;
    }

    std::vector<std::uint8_t> decoded;
    if (decoded_size > decoded.max_size()) {
        return make_error("base64 decoded output is too large");
    }
    decoded.reserve(decoded_size);

    for (std::size_t quartet = 0; quartet < quartet_count; ++quartet) {
        const std::size_t offset = quartet * 4;
        const char ch0 = text[offset];
        const char ch1 = text[offset + 1];
        const char ch2 = text[offset + 2];
        const char ch3 = text[offset + 3];
        const bool is_last = quartet + 1 == quartet_count;

        const int value0 = decode_digit(ch0);
        const int value1 = decode_digit(ch1);
        if (value0 < 0 || value1 < 0) {
            return make_error("base64 input contains an illegal character or padding");
        }

        if (ch2 == '=') {
            if (!is_last || ch3 != '=') {
                return make_error("base64 padding is misplaced");
            }
            if ((value1 & 0x0F) != 0) {
                return make_error("base64 input has non-zero pad bits");
            }
            decoded.push_back(static_cast<std::uint8_t>(
                (static_cast<unsigned int>(value0) << 2) |
                (static_cast<unsigned int>(value1) >> 4)));
            continue;
        }

        const int value2 = decode_digit(ch2);
        if (value2 < 0) {
            return make_error("base64 input contains an illegal character");
        }

        decoded.push_back(static_cast<std::uint8_t>(
            (static_cast<unsigned int>(value0) << 2) |
            (static_cast<unsigned int>(value1) >> 4)));

        if (ch3 == '=') {
            if (!is_last) {
                return make_error("base64 padding is misplaced");
            }
            if ((value2 & 0x03) != 0) {
                return make_error("base64 input has non-zero pad bits");
            }
            decoded.push_back(static_cast<std::uint8_t>(
                (static_cast<unsigned int>(value1) << 4) |
                (static_cast<unsigned int>(value2) >> 2)));
            continue;
        }

        const int value3 = decode_digit(ch3);
        if (value3 < 0) {
            return make_error("base64 input contains an illegal character");
        }
        decoded.push_back(static_cast<std::uint8_t>(
            (static_cast<unsigned int>(value1) << 4) |
            (static_cast<unsigned int>(value2) >> 2)));
        decoded.push_back(static_cast<std::uint8_t>(
            (static_cast<unsigned int>(value2) << 6) |
            static_cast<unsigned int>(value3)));
    }

    return decoded;
}

}  // namespace rmt::common
