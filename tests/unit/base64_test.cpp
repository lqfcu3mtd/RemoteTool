#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "rmt/common/base64.h"
#include "rmt/test.h"

using namespace rmt::common;

namespace {

std::vector<std::uint8_t> bytes_of(std::string_view text) {
    return std::vector<std::uint8_t>(text.begin(), text.end());
}

void check_encode(std::string_view plain, std::string_view expected) {
    const auto* data = reinterpret_cast<const std::uint8_t*>(plain.data());
    auto result = base64_encode(data, plain.size());
    const std::string* value = base64_encoded_value(result);
    RMT_CHECK_MSG(value != nullptr, "base64 encode unexpectedly failed");
    if (value != nullptr) {
        RMT_CHECK_MSG(*value == expected, "base64 encoding mismatch");
    }
    RMT_CHECK(base64_error(result) == nullptr);
}

void check_decode(std::string_view encoded, std::string_view expected) {
    auto result = base64_decode(encoded);
    const std::vector<std::uint8_t>* value = base64_decoded_value(result);
    RMT_CHECK_MSG(value != nullptr, "base64 decode unexpectedly failed");
    if (value != nullptr) {
        RMT_CHECK_MSG(*value == bytes_of(expected), "base64 decoding mismatch");
    }
    RMT_CHECK(base64_error(result) == nullptr);
}

void check_decode_error(std::string_view encoded) {
    auto result = base64_decode(encoded);
    const Base64Error* error = base64_error(result);
    RMT_CHECK_MSG(error != nullptr, "invalid base64 input was accepted");
    if (error != nullptr) {
        RMT_CHECK_MSG(!error->message.empty(), "base64 decode error message is empty");
    }
    RMT_CHECK(base64_decoded_value(result) == nullptr);
}

void run_rfc_4648_vectors() {
    struct Vector {
        std::string_view plain;
        std::string_view encoded;
    };
    constexpr Vector vectors[] = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"},
    };

    for (const auto& vector : vectors) {
        check_encode(vector.plain, vector.encoded);
        check_decode(vector.encoded, vector.plain);
    }
}

void run_binary_tests() {
    {
        const std::vector<std::uint8_t> input = {0xFB, 0xEF, 0xFF};
        auto encoded = base64_encode(input.data(), input.size());
        const std::string* value = base64_encoded_value(encoded);
        RMT_CHECK(value != nullptr);
        if (value != nullptr) {
            RMT_CHECK(*value == "++//");
        }

        auto decoded = base64_decode("++//");
        const std::vector<std::uint8_t>* bytes = base64_decoded_value(decoded);
        RMT_CHECK(bytes != nullptr);
        if (bytes != nullptr) {
            RMT_CHECK(*bytes == input);
        }
    }
    {
        std::vector<std::uint8_t> input(256);
        for (std::size_t i = 0; i < input.size(); ++i) {
            input[i] = static_cast<std::uint8_t>(i);
        }

        auto encoded = base64_encode(input.data(), input.size());
        const std::string* text = base64_encoded_value(encoded);
        RMT_CHECK(text != nullptr);
        if (text != nullptr) {
            auto decoded = base64_decode(*text);
            const std::vector<std::uint8_t>* bytes = base64_decoded_value(decoded);
            RMT_CHECK(bytes != nullptr);
            if (bytes != nullptr) {
                RMT_CHECK(*bytes == input);
            }
        }
    }

    check_decode("/w==", std::string_view("\xFF", 1));
    check_decode("//8=", std::string_view("\xFF\xFF", 2));
}

void run_empty_and_size_safety_tests() {
    {
        auto result = base64_encode(nullptr, 0);
        const std::string* value = base64_encoded_value(result);
        RMT_CHECK(value != nullptr);
        if (value != nullptr) {
            RMT_CHECK(value->empty());
        }
    }
    {
        const std::uint8_t byte = 0;
        auto result = base64_encode(&byte, 0);
        const std::string* value = base64_encoded_value(result);
        RMT_CHECK(value != nullptr);
        if (value != nullptr) {
            RMT_CHECK(value->empty());
        }
    }
    {
        auto result = base64_decode({});
        const std::vector<std::uint8_t>* value = base64_decoded_value(result);
        RMT_CHECK(value != nullptr);
        if (value != nullptr) {
            RMT_CHECK(value->empty());
        }
    }
    {
        auto result = base64_encode(nullptr, 1);
        const Base64Error* error = base64_error(result);
        RMT_CHECK(error != nullptr);
        if (error != nullptr) {
            RMT_CHECK(!error->message.empty());
        }
        RMT_CHECK(base64_encoded_value(result) == nullptr);
    }
    {
        // The overflow check must run before the encoder reads from data.
        const std::uint8_t byte = 0;
        auto result = base64_encode(
            &byte, std::numeric_limits<std::size_t>::max());
        const Base64Error* error = base64_error(result);
        RMT_CHECK(error != nullptr);
        if (error != nullptr) {
            RMT_CHECK(!error->message.empty());
        }
        RMT_CHECK(base64_encoded_value(result) == nullptr);
    }
}

void run_strict_rejection_tests() {
    // Truncated and unpadded data; strict RFC 4648 input is a multiple of four.
    for (std::string_view text : {"A", "AA", "AAA", "AAAAA", "TQ", "TWE"}) {
        check_decode_error(text);
    }

    // Whitespace is never ignored.
    for (std::string_view text : {" TQ=", "T Q=", "TQ =", "TQ= ", "TQ\n="}) {
        check_decode_error(text);
    }
    constexpr char whitespace[] = {' ', '\t', '\r', '\n', '\f', '\v'};
    for (char ch : whitespace) {
        std::string text = "AAAA";
        text[1] = ch;
        check_decode_error(text);
    }

    // URL-safe '-' and '_' are not part of the standard alphabet.
    for (std::string_view text : {"AA-A", "AA_A", "----", "____"}) {
        check_decode_error(text);
    }

    // Other illegal bytes, including embedded NUL and non-ASCII input.
    for (std::string_view text : {"AA*A", "AA.A", "AA:A", "AA,A"}) {
        check_decode_error(text);
    }
    {
        const std::string embedded_nul("AA\0A", 4);
        check_decode_error(embedded_nul);
    }
    {
        std::string non_ascii = "AAA";
        non_ascii.push_back(static_cast<char>(0xFF));
        check_decode_error(non_ascii);
    }

    // Padding must be canonical, final, and limited to one or two characters.
    for (std::string_view text : {
             "=AAA", "A=AA", "AA=A", "A===", "====", "AA==AAAA",
             "AAA=AAAA", "AAAA=AAA", "AA======", "AAAA===="}) {
        check_decode_error(text);
    }

    // Canonical pad bits are zero. These decode to the same bytes as a
    // canonical spelling only if a decoder incorrectly discards non-zero bits.
    check_decode_error("AB==");
    check_decode_error("Af==");
    check_decode_error("AAB=");
    check_decode_error("AAF=");

    // Exercise every possible low-bit value in the padded alphabet positions.
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (std::size_t value = 0; value < alphabet.size(); ++value) {
        std::string encoded = "AA==";
        encoded[1] = alphabet[value];
        auto result = base64_decode(encoded);
        RMT_CHECK((base64_decoded_value(result) != nullptr) == ((value & 0x0F) == 0));
    }
    for (std::size_t value = 0; value < alphabet.size(); ++value) {
        std::string encoded = "AAA=";
        encoded[2] = alphabet[value];
        auto result = base64_decode(encoded);
        RMT_CHECK((base64_decoded_value(result) != nullptr) == ((value & 0x03) == 0));
    }
}

}  // namespace

int main() {
    run_rfc_4648_vectors();
    run_binary_tests();
    run_empty_and_size_safety_tests();
    run_strict_rejection_tests();

    auto& context = rmt::test::ctx();
    std::printf("base64_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
