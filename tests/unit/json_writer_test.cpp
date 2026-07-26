// Deterministic JSON writer tests. Pure C++17, no platform APIs.

#include <charconv>
#include <cmath>
#include <limits>
#include <locale>
#include <string>
#include <system_error>

#include "rmt/config/json_writer.h"
#include "rmt/config/strict_json.h"
#include "rmt/test.h"

using namespace rmt::config;

namespace {

class CommaDecimalPoint final : public std::numpunct<char> {
protected:
    char do_decimal_point() const override { return ','; }
};

std::string control_escape(unsigned value) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string result = "\\u00";
    result.push_back(kHex[(value >> 4) & 0x0f]);
    result.push_back(kHex[value & 0x0f]);
    return result;
}

void run_all_types_and_roundtrip_tests() {
    JsonValue root = JsonValue::make_object({
        {"z_null", JsonValue::make_null()},
        {"a_true", JsonValue::make_bool(true)},
        {"m_false", JsonValue::make_bool(false)},
        {"min_int", JsonValue::make_int(std::numeric_limits<long long>::min())},
        {"max_int", JsonValue::make_int(std::numeric_limits<long long>::max())},
        {"number", JsonValue::make_double(1.25)},
        {"text", JsonValue::make_string("RemoteTool")},
        {"array", JsonValue::make_array({
            JsonValue::make_int(7),
            JsonValue::make_string("nested"),
            JsonValue::make_object({{"leaf", JsonValue::make_bool(false)}}),
        })},
        {"empty_object", JsonValue::make_object({})},
        {"empty_array", JsonValue::make_array({})},
    });

    const std::string json = write_json(root);
    const std::string expected =
        "{\"z_null\":null,\"a_true\":true,\"m_false\":false,"
        "\"min_int\":-9223372036854775808,"
        "\"max_int\":9223372036854775807,\"number\":1.25,"
        "\"text\":\"RemoteTool\","
        "\"array\":[7,\"nested\",{\"leaf\":false}],"
        "\"empty_object\":{},\"empty_array\":[]}";
    RMT_CHECK(json == expected);

    const JsonParseResult parsed = parse_json(json);
    RMT_CHECK(json_parse_ok(parsed));
    const JsonValue* roundtrip = try_get_json_value(parsed);
    RMT_CHECK(roundtrip != nullptr);
    if (roundtrip == nullptr) {
        return;
    }

    const JsonObject* object = roundtrip->try_as_object();
    RMT_CHECK(object != nullptr);
    if (object != nullptr) {
        RMT_CHECK(object->size() == 10);
        RMT_CHECK((*object)[0].first == "z_null");
        RMT_CHECK((*object)[1].first == "a_true");
        RMT_CHECK((*object)[2].first == "m_false");
        RMT_CHECK((*object)[7].first == "array");
    }
    RMT_CHECK(roundtrip->find("z_null")->is_null());
    RMT_CHECK(roundtrip->find("a_true")->as_bool() == true);
    RMT_CHECK(roundtrip->find("m_false")->as_bool() == false);
    RMT_CHECK(roundtrip->find("min_int")->as_int() ==
              std::numeric_limits<long long>::min());
    RMT_CHECK(roundtrip->find("max_int")->as_int() ==
              std::numeric_limits<long long>::max());
    RMT_CHECK(roundtrip->find("number")->as_double() == 1.25);
    RMT_CHECK(*roundtrip->find("text")->try_as_string() == "RemoteTool");

    const JsonValue* array = roundtrip->find("array");
    RMT_CHECK(array != nullptr && array->is_array() && array->size() == 3);
    if (array != nullptr && array->size() == 3) {
        RMT_CHECK(array->at(0)->as_int() == 7);
        RMT_CHECK(*array->at(1)->try_as_string() == "nested");
        RMT_CHECK(array->at(2)->find("leaf")->as_bool() == false);
    }
}

void run_escape_tests() {
    std::string controls;
    std::string expected = "\"";
    for (unsigned i = 0; i < 0x20; ++i) {
        controls.push_back(static_cast<char>(i));
        expected += control_escape(i);
    }
    controls += "\"\\/";
    expected += "\\\"\\\\/\"";

    const std::string json = write_json(JsonValue::make_string(controls));
    RMT_CHECK(json == expected);
    const JsonParseResult parsed = parse_json(json);
    RMT_CHECK(json_parse_ok(parsed));
    const JsonValue* value = try_get_json_value(parsed);
    RMT_CHECK(value != nullptr && value->is_string());
    if (value != nullptr && value->try_as_string() != nullptr) {
        RMT_CHECK(*value->try_as_string() == controls);
    }

    std::string key = "key";
    key.push_back('\0');
    key += "\"\\";
    const JsonValue object =
        JsonValue::make_object({{key, JsonValue::make_int(7)}});
    const std::string key_json = write_json(object);
    RMT_CHECK(key_json == "{\"key\\u0000\\\"\\\\\":7}");

    const JsonParseResult key_parsed = parse_json(key_json);
    RMT_CHECK(json_parse_ok(key_parsed));
    const JsonValue* key_root = try_get_json_value(key_parsed);
    RMT_CHECK(key_root != nullptr && key_root->find(key) != nullptr);
    if (key_root != nullptr && key_root->find(key) != nullptr) {
        RMT_CHECK(key_root->find(key)->as_int() == 7);
    }

    RMT_CHECK(write_json(JsonValue::make_string("")) == "\"\"");
}

void run_number_tests() {
    const std::locale original_locale = std::locale();
    std::locale::global(std::locale(original_locale, new CommaDecimalPoint));
    const std::string locale_json = write_json(JsonValue::make_double(1234.5));
    std::locale::global(original_locale);
    RMT_CHECK(locale_json == "1234.5");

    RMT_CHECK(write_json(JsonValue::make_double(0.1)) ==
              "0.10000000000000001");
    RMT_CHECK(write_json(JsonValue::make_double(0.0)) == "0.0");
    RMT_CHECK(write_json(JsonValue::make_double(42.0)) == "42.0");
    RMT_CHECK(write_json(JsonValue::make_double(-42.0)) == "-42.0");

    const std::string negative_zero = write_json(JsonValue::make_double(-0.0));
    RMT_CHECK(negative_zero == "-0.0");
    const JsonParseResult zero_parsed = parse_json(negative_zero);
    RMT_CHECK(json_parse_ok(zero_parsed));
    const JsonValue* zero = try_get_json_value(zero_parsed);
    RMT_CHECK(zero != nullptr && zero->is_double());
    if (zero != nullptr && zero->as_double().has_value()) {
        RMT_CHECK(std::signbit(*zero->as_double()));
    }

    const double precise = std::nextafter(1.0, 2.0);
    const std::string precise_json = write_json(JsonValue::make_double(precise));
    RMT_CHECK(precise_json == "1.0000000000000002");
    const JsonParseResult precise_parsed = parse_json(precise_json);
    RMT_CHECK(json_parse_ok(precise_parsed));
    const JsonValue* precise_value = try_get_json_value(precise_parsed);
    RMT_CHECK(precise_value != nullptr && precise_value->as_double() == precise);

    const double extremes[] = {
        std::numeric_limits<double>::lowest(),
        std::numeric_limits<double>::min(),
        std::numeric_limits<double>::max(),
    };
    for (double extreme : extremes) {
        const std::string extreme_json =
            write_json(JsonValue::make_double(extreme));
        RMT_CHECK(!extreme_json.empty());
        RMT_CHECK(extreme_json.find(',') == std::string::npos);
        RMT_CHECK(write_json(JsonValue::make_double(extreme)) == extreme_json);

        const JsonParseResult extreme_parsed = parse_json(extreme_json);
        RMT_CHECK(json_parse_ok(extreme_parsed));
        const JsonValue* extreme_value = try_get_json_value(extreme_parsed);
        RMT_CHECK(extreme_value != nullptr &&
                  extreme_value->as_double() == extreme);
    }

    // The existing strict parser treats strtod ERANGE as invalid, including a
    // representable subnormal. The writer must still serialize every finite
    // double deterministically; parser policy is outside this task.
    const double subnormals[] = {
        std::numeric_limits<double>::denorm_min(),
        std::nextafter(std::numeric_limits<double>::min(), 0.0),
    };
    for (double subnormal : subnormals) {
        const std::string subnormal_json =
            write_json(JsonValue::make_double(subnormal));
        RMT_CHECK(!subnormal_json.empty());
        RMT_CHECK(subnormal_json.find_first_of("eE") != std::string::npos);
        RMT_CHECK(subnormal_json.find(',') == std::string::npos);
        RMT_CHECK(write_json(JsonValue::make_double(subnormal)) ==
                  subnormal_json);

        double reparsed = 0.0;
        const auto conversion = std::from_chars(
            subnormal_json.data(),
            subnormal_json.data() + subnormal_json.size(), reparsed,
            std::chars_format::general);
        RMT_CHECK(conversion.ec == std::errc{});
        RMT_CHECK(conversion.ptr ==
                  subnormal_json.data() + subnormal_json.size());
        RMT_CHECK(reparsed == subnormal);
    }

    RMT_CHECK(write_json(JsonValue::make_double(1.0)) == "1.0");
}

void run_rejection_tests() {
    const double infinity = std::numeric_limits<double>::infinity();
    const double nan = std::numeric_limits<double>::quiet_NaN();
    RMT_CHECK(write_json(JsonValue::make_double(infinity)).empty());
    RMT_CHECK(write_json(JsonValue::make_double(-infinity)).empty());
    RMT_CHECK(write_json(JsonValue::make_double(nan)).empty());

    const JsonValue nested_non_finite = JsonValue::make_object({
        {"before", JsonValue::make_int(1)},
        {"nested", JsonValue::make_array({
            JsonValue::make_string("partial output must be discarded"),
            JsonValue::make_double(infinity),
        })},
    });
    RMT_CHECK(write_json(nested_non_finite).empty());

    const JsonValue duplicate = JsonValue::make_object({
        {"duplicate", JsonValue::make_int(1)},
        {"duplicate", JsonValue::make_int(2)},
    });
    RMT_CHECK(write_json(duplicate).empty());

    const JsonValue nested_duplicate = JsonValue::make_array({
        JsonValue::make_string("before"),
        JsonValue::make_object({
            {"same", JsonValue::make_bool(true)},
            {"same", JsonValue::make_bool(false)},
        }),
    });
    RMT_CHECK(write_json(nested_duplicate).empty());
}

}  // namespace

int main() {
    run_all_types_and_roundtrip_tests();
    run_escape_tests();
    run_number_tests();
    run_rejection_tests();

    auto& context = rmt::test::ctx();
    std::printf("json_writer_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
