#include "rmt/config/json_writer.h"

#include <charconv>
#include <cmath>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>

namespace rmt::config {
namespace {

bool is_serializable(const JsonValue& value) {
    switch (value.type()) {
        case JsonType::Null:
        case JsonType::Bool:
        case JsonType::Int:
        case JsonType::String:
            return true;

        case JsonType::Double: {
            const auto number = value.as_double();
            return number.has_value() && std::isfinite(*number);
        }

        case JsonType::Array: {
            const JsonArray* array = value.try_as_array();
            if (array == nullptr) {
                return false;
            }
            for (const JsonValue& element : *array) {
                if (!is_serializable(element)) {
                    return false;
                }
            }
            return true;
        }

        case JsonType::Object: {
            const JsonObject* object = value.try_as_object();
            if (object == nullptr) {
                return false;
            }

            // JsonObject is deliberately a vector, so malformed trees can be
            // constructed through make_object even though parse_json rejects
            // duplicate keys. Reject them here as well. The quadratic scan
            // avoids an auxiliary allocation and config objects are small.
            for (std::size_t i = 0; i < object->size(); ++i) {
                for (std::size_t j = 0; j < i; ++j) {
                    if ((*object)[i].first == (*object)[j].first) {
                        return false;
                    }
                }
                if (!is_serializable((*object)[i].second)) {
                    return false;
                }
            }
            return true;
        }
    }

    return false;
}

void append_quoted(std::string_view text, std::string& output) {
    static constexpr char kHex[] = "0123456789abcdef";

    output.push_back('"');
    for (char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if (c == '"') {
            output += "\\\"";
        } else if (c == '\\') {
            output += "\\\\";
        } else if (byte < 0x20) {
            // Use one canonical spelling for every C0 control byte instead of
            // mixing the short escapes (\n, \t, ...) with \u escapes.
            output += "\\u00";
            output.push_back(kHex[(byte >> 4) & 0x0f]);
            output.push_back(kHex[byte & 0x0f]);
        } else {
            output.push_back(c);
        }
    }
    output.push_back('"');
}

template <typename Integer>
bool append_integer(Integer number, std::string& output) {
    char buffer[std::numeric_limits<Integer>::digits10 + 3]{};
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), number);
    if (result.ec != std::errc{}) {
        return false;
    }
    output.append(buffer, result.ptr);
    return true;
}

bool append_double(double number, std::string& output) {
    if (!std::isfinite(number)) {
        return false;
    }

    // Floating-point to_chars is locale-independent. max_digits10 guarantees
    // that parsing the emitted decimal reconstructs the original finite value.
    char buffer[128]{};
    const auto result = std::to_chars(
        buffer, buffer + sizeof(buffer), number, std::chars_format::general,
        std::numeric_limits<double>::max_digits10);
    if (result.ec != std::errc{}) {
        return false;
    }

    output.append(buffer, result.ptr);

    // Keep an integral-valued JsonValue::Double syntactically distinct from an
    // integer. This also preserves the sign and type of negative zero through
    // the strict parser ("-0.0" rather than "-0").
    const std::string_view formatted(buffer,
                                     static_cast<std::size_t>(result.ptr - buffer));
    if (formatted.find_first_of(".eE") == std::string_view::npos) {
        output += ".0";
    }
    return true;
}

bool append_value(const JsonValue& value, std::string& output) {
    switch (value.type()) {
        case JsonType::Null:
            output += "null";
            return true;

        case JsonType::Bool: {
            const auto boolean = value.as_bool();
            if (!boolean.has_value()) {
                return false;
            }
            output += *boolean ? "true" : "false";
            return true;
        }

        case JsonType::Int: {
            const auto integer = value.as_int();
            return integer.has_value() && append_integer(*integer, output);
        }

        case JsonType::Double: {
            const auto number = value.as_double();
            return number.has_value() && append_double(*number, output);
        }

        case JsonType::String: {
            const std::string* string = value.try_as_string();
            if (string == nullptr) {
                return false;
            }
            append_quoted(*string, output);
            return true;
        }

        case JsonType::Array: {
            const JsonArray* array = value.try_as_array();
            if (array == nullptr) {
                return false;
            }
            output.push_back('[');
            for (std::size_t i = 0; i < array->size(); ++i) {
                if (i != 0) {
                    output.push_back(',');
                }
                if (!append_value((*array)[i], output)) {
                    return false;
                }
            }
            output.push_back(']');
            return true;
        }

        case JsonType::Object: {
            const JsonObject* object = value.try_as_object();
            if (object == nullptr) {
                return false;
            }
            output.push_back('{');
            for (std::size_t i = 0; i < object->size(); ++i) {
                if (i != 0) {
                    output.push_back(',');
                }
                append_quoted((*object)[i].first, output);
                output.push_back(':');
                if (!append_value((*object)[i].second, output)) {
                    return false;
                }
            }
            output.push_back('}');
            return true;
        }
    }

    return false;
}

}  // namespace

std::string write_json(const JsonValue& value) {
    if (!is_serializable(value)) {
        return {};
    }

    std::string output;
    if (!append_value(value, output)) {
        return {};
    }
    return output;
}

}  // namespace rmt::config
