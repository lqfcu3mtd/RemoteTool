#include "rmt/identity/identity_binding.h"

#include <algorithm>
#include <limits>
#include <utility>

#include "rmt/common/base64.h"
#include "rmt/config/json_writer.h"
#include "rmt/config/strict_json.h"
#include "rmt/platform/sha256.h"

namespace rmt::identity {
namespace {

IdentityBindingError error(IdentityBindingErrorCode code,
                           std::string message) {
    return {code, std::move(message)};
}

template <std::size_t Size>
bool all_zero(const std::array<std::uint8_t, Size>& bytes) noexcept {
    std::uint8_t value = 0;
    for (const std::uint8_t byte : bytes) {
        value = static_cast<std::uint8_t>(value | byte);
    }
    return value == 0;
}

bool valid_utf8_display_name(std::string_view value) noexcept {
    if (value.empty() || value.size() > 128U) {
        return false;
    }
    std::size_t offset = 0;
    while (offset < value.size()) {
        const auto first = static_cast<unsigned char>(value[offset]);
        if (first < 0x80U) {
            if (first < 0x20U || first == 0x7FU) {
                return false;
            }
            ++offset;
            continue;
        }
        std::size_t continuation_count = 0;
        std::uint32_t scalar = 0;
        if ((first & 0xE0U) == 0xC0U) {
            continuation_count = 1;
            scalar = first & 0x1FU;
            if (scalar < 2U) {
                return false;
            }
        } else if ((first & 0xF0U) == 0xE0U) {
            continuation_count = 2;
            scalar = first & 0x0FU;
        } else if ((first & 0xF8U) == 0xF0U) {
            continuation_count = 3;
            scalar = first & 0x07U;
        } else {
            return false;
        }
        if (offset + continuation_count >= value.size()) {
            return false;
        }
        for (std::size_t index = 1; index <= continuation_count; ++index) {
            const auto byte =
                static_cast<unsigned char>(value[offset + index]);
            if ((byte & 0xC0U) != 0x80U) {
                return false;
            }
            scalar = (scalar << 6U) | (byte & 0x3FU);
        }
        const std::uint32_t minimum = continuation_count == 1U
                                          ? 0x80U
                                          : (continuation_count == 2U
                                                 ? 0x800U
                                                 : 0x10000U);
        if (scalar < minimum || scalar > 0x10FFFFU ||
            (scalar >= 0xD800U && scalar <= 0xDFFFU)) {
            return false;
        }
        offset += continuation_count + 1U;
    }
    return true;
}

bool valid_key_reference(std::string_view value) noexcept {
    if (value.empty() || value.size() > 256U) {
        return false;
    }
    return std::all_of(value.begin(), value.end(), [](char character) {
        return (character >= 'a' && character <= 'z') ||
               (character >= 'A' && character <= 'Z') ||
               (character >= '0' && character <= '9') || character == '.' ||
               character == '_' || character == ':' || character == '-';
    });
}

char hex_digit(std::uint8_t value) noexcept {
    return value < 10U ? static_cast<char>('0' + value)
                       : static_cast<char>('a' + value - 10U);
}

template <std::size_t Size>
std::string encode_hex(const std::array<std::uint8_t, Size>& bytes) {
    std::string result(Size * 2U, '0');
    for (std::size_t index = 0; index < Size; ++index) {
        result[index * 2U] = hex_digit(bytes[index] >> 4U);
        result[index * 2U + 1U] = hex_digit(bytes[index] & 0x0FU);
    }
    return result;
}

int hex_value(char character) noexcept {
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    return -1;
}

template <std::size_t Size>
bool decode_hex(std::string_view text,
                std::array<std::uint8_t, Size>& output) noexcept {
    if (text.size() != Size * 2U) {
        return false;
    }
    for (std::size_t index = 0; index < Size; ++index) {
        const int high = hex_value(text[index * 2U]);
        const int low = hex_value(text[index * 2U + 1U]);
        if (high < 0 || low < 0) {
            return false;
        }
        output[index] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return true;
}

config::JsonValue encode_identity(const PublicIdentity& identity) {
    const common::Base64EncodeResult encoded_der = common::base64_encode(
        identity.canonical_spki_der.data(),
        identity.canonical_spki_der.size());
    const std::string* der_text = common::base64_encoded_value(encoded_der);
    config::JsonObject object;
    object.emplace_back("algorithm",
                        config::JsonValue::make_string("ecdsa-p256"));
    object.emplace_back(
        "spki_sha256",
        config::JsonValue::make_string(encode_hex(identity.spki_sha256)));
    object.emplace_back(
        "spki_der",
        config::JsonValue::make_string(der_text == nullptr ? std::string()
                                                           : *der_text));
    return config::JsonValue::make_object(std::move(object));
}

std::optional<IdentityBindingError> decode_identity(
    const config::JsonValue* value, PublicIdentity& output,
    std::string_view field_name) {
    const config::JsonObject* object =
        value == nullptr ? nullptr : value->try_as_object();
    if (object == nullptr || object->size() != 3U) {
        return error(IdentityBindingErrorCode::InvalidIdentity,
                     std::string(field_name) + " must contain exactly "
                     "algorithm, spki_sha256, and spki_der");
    }
    const config::JsonValue* algorithm_value = value->find("algorithm");
    const config::JsonValue* pin_value = value->find("spki_sha256");
    const config::JsonValue* der_value = value->find("spki_der");
    const std::string* algorithm = algorithm_value == nullptr
                                       ? nullptr
                                       : algorithm_value->try_as_string();
    const std::string* pin =
        pin_value == nullptr ? nullptr : pin_value->try_as_string();
    const std::string* der =
        der_value == nullptr ? nullptr : der_value->try_as_string();
    common::Base64DecodeResult decoded_der =
        der == nullptr ? common::Base64DecodeResult{common::Base64Error{}}
                       : common::base64_decode(*der);
    std::vector<std::uint8_t>* der_bytes =
        common::base64_decoded_value(decoded_der);
    if (algorithm == nullptr || *algorithm != "ecdsa-p256" ||
        pin == nullptr || !decode_hex(*pin, output.spki_sha256) ||
        der_bytes == nullptr) {
        return error(IdentityBindingErrorCode::InvalidIdentity,
                     std::string(field_name) +
                         " must be a non-zero ECDSA P-256 SPKI pin");
    }
    output.algorithm = IdentityAlgorithm::EcdsaP256;
    output.canonical_spki_der = std::move(*der_bytes);
    if (!validate_public_identity(output)) {
        return error(IdentityBindingErrorCode::InvalidIdentity,
                     std::string(field_name) +
                         " SPKI DER is non-canonical or mismatches its pin");
    }
    return std::nullopt;
}

const std::string* string_field(const config::JsonValue& root,
                                std::string_view name) noexcept {
    const config::JsonValue* value = root.find(name);
    return value == nullptr ? nullptr : value->try_as_string();
}

}  // namespace

bool validate_public_identity(const PublicIdentity& identity) noexcept {
    // Canonical DER for id-ecPublicKey + prime256v1 + uncompressed point is
    // exactly 91 bytes. Requiring the one canonical length encoding avoids an
    // ASN.1 normalization ambiguity at this protocol boundary.
    static constexpr std::uint8_t kPrefix[] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE,
        0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
    if (identity.algorithm != IdentityAlgorithm::EcdsaP256 ||
        all_zero(identity.spki_sha256) ||
        identity.canonical_spki_der.size() != 91U ||
        !std::equal(std::begin(kPrefix), std::end(kPrefix),
                    identity.canonical_spki_der.begin())) {
        return false;
    }
    std::uint8_t coordinate_bits = 0;
    for (std::size_t index = sizeof(kPrefix);
         index < identity.canonical_spki_der.size(); ++index) {
        coordinate_bits = static_cast<std::uint8_t>(
            coordinate_bits | identity.canonical_spki_der[index]);
    }
    if (coordinate_bits == 0U) {
        return false;
    }
    const auto digest_result =
        platform::sha256_bytes(std::string_view(
            reinterpret_cast<const char*>(identity.canonical_spki_der.data()),
            identity.canonical_spki_der.size()));
    const platform::Sha256Digest* digest = frp::frp_value(digest_result);
    return digest != nullptr &&
           std::equal(digest->begin(), digest->end(),
                      identity.spki_sha256.begin());
}

std::optional<IdentityBindingError> validate_identity_binding(
    const IdentityBinding& binding) {
    if (all_zero(binding.binding_id)) {
        return error(IdentityBindingErrorCode::InvalidBindingId,
                     "binding_id must not be all zero");
    }
    if (!validate_public_identity(binding.remote_m_identity) ||
        !validate_public_identity(binding.peer_identity) ||
        binding.remote_m_identity.spki_sha256 ==
            binding.peer_identity.spki_sha256) {
        return error(IdentityBindingErrorCode::InvalidIdentity,
                     "identities must be distinct non-zero ECDSA P-256 pins");
    }
    if (!valid_key_reference(binding.local_key_reference)) {
        return error(IdentityBindingErrorCode::InvalidIdentity,
                     "local_key_reference must be a bounded opaque token");
    }
    if ((binding.local_role == IdentityRole::RemoteE &&
         binding.kind != PairingKind::RemoteMRemoteE) ||
        (binding.local_role == IdentityRole::RemoteS &&
         binding.kind != PairingKind::RemoteMRemoteS)) {
        return error(IdentityBindingErrorCode::InvalidKind,
                     "local role does not match pairing kind");
    }
    if (!valid_utf8_display_name(binding.peer_display_name)) {
        return error(IdentityBindingErrorCode::InvalidDisplayName,
                     "peer_display_name must be valid printable UTF-8 with "
                     "1 through 128 bytes");
    }
    if (binding.kind == PairingKind::RemoteMRemoteS) {
        if (!binding.remote_m_namespace.has_value() ||
            all_zero(*binding.remote_m_namespace)) {
            return error(IdentityBindingErrorCode::InvalidNamespace,
                         "M/S binding requires a non-zero private namespace");
        }
    } else if (binding.remote_m_namespace.has_value()) {
        return error(IdentityBindingErrorCode::InvalidNamespace,
                     "M/E binding must not contain an S namespace");
    }
    if (binding.created_unix_ms <= 0) {
        return error(IdentityBindingErrorCode::InvalidTimestamp,
                     "created_unix_ms must be positive");
    }
    if (binding.generation == 0U ||
        binding.generation >
            static_cast<std::uint64_t>(std::numeric_limits<long long>::max())) {
        return error(IdentityBindingErrorCode::InvalidGeneration,
                     "generation is outside the supported range");
    }
    return std::nullopt;
}

std::variant<std::string, IdentityBindingError> encode_identity_binding(
    const IdentityBinding& binding) {
    if (const auto validation = validate_identity_binding(binding)) {
        return *validation;
    }
    config::JsonObject object;
    object.emplace_back("schema_version", config::JsonValue::make_int(1));
    object.emplace_back(
        "binding_id",
        config::JsonValue::make_string(encode_hex(binding.binding_id)));
    object.emplace_back(
        "kind", config::JsonValue::make_string(
                    binding.kind == PairingKind::RemoteMRemoteE
                        ? "remote_m_remote_e"
                        : "remote_m_remote_s"));
    const char* role = binding.local_role == IdentityRole::RemoteM
                           ? "remote_m"
                           : (binding.local_role == IdentityRole::RemoteE
                                  ? "remote_e"
                                  : "remote_s");
    object.emplace_back("local_role",
                        config::JsonValue::make_string(role));
    object.emplace_back(
        "local_key_reference",
        config::JsonValue::make_string(binding.local_key_reference));
    object.emplace_back("remote_m_identity",
                        encode_identity(binding.remote_m_identity));
    object.emplace_back("peer_identity", encode_identity(binding.peer_identity));
    object.emplace_back(
        "peer_display_name",
        config::JsonValue::make_string(binding.peer_display_name));
    object.emplace_back(
        "remote_m_namespace",
        binding.remote_m_namespace.has_value()
            ? config::JsonValue::make_string(
                  encode_hex(*binding.remote_m_namespace))
            : config::JsonValue::make_null());
    object.emplace_back("created_unix_ms",
                        config::JsonValue::make_int(binding.created_unix_ms));
    object.emplace_back(
        "generation",
        config::JsonValue::make_int(static_cast<long long>(binding.generation)));
    object.emplace_back("revoked",
                        config::JsonValue::make_bool(binding.revoked));
    std::string encoded =
        config::write_json(config::JsonValue::make_object(std::move(object)));
    if (encoded.empty()) {
        return error(IdentityBindingErrorCode::InvalidJson,
                     "binding JSON serialization failed");
    }
    return encoded;
}

IdentityBindingResult decode_identity_binding(std::string_view json) {
    if (json.empty() || json.size() > 8192U) {
        return error(IdentityBindingErrorCode::InvalidJson,
                     "binding JSON size is outside 1 through 8192 bytes");
    }
    const config::JsonParseResult parsed =
        config::parse_json(json, config::JsonParseLimits{5U, 32U});
    const config::JsonValue* root = config::try_get_json_value(parsed);
    const config::JsonObject* object =
        root == nullptr ? nullptr : root->try_as_object();
    if (object == nullptr || object->size() != 12U) {
        return error(IdentityBindingErrorCode::InvalidSchema,
                     "binding must contain exactly the version 1 fields");
    }
    const auto schema = root->find("schema_version") == nullptr
                            ? std::optional<long long>{}
                            : root->find("schema_version")->as_int();
    if (!schema.has_value() || *schema != 1) {
        return error(IdentityBindingErrorCode::InvalidSchema,
                     "schema_version must be 1");
    }

    IdentityBinding binding;
    const std::string* binding_id = string_field(*root, "binding_id");
    if (binding_id == nullptr || !decode_hex(*binding_id, binding.binding_id)) {
        return error(IdentityBindingErrorCode::InvalidBindingId,
                     "binding_id must be 32 lowercase hexadecimal characters");
    }
    const std::string* kind = string_field(*root, "kind");
    if (kind == nullptr) {
        return error(IdentityBindingErrorCode::InvalidKind,
                     "kind must be a string");
    }
    if (*kind == "remote_m_remote_e") {
        binding.kind = PairingKind::RemoteMRemoteE;
    } else if (*kind == "remote_m_remote_s") {
        binding.kind = PairingKind::RemoteMRemoteS;
    } else {
        return error(IdentityBindingErrorCode::InvalidKind,
                     "kind is not supported");
    }
    const std::string* local_role = string_field(*root, "local_role");
    if (local_role == nullptr) {
        return error(IdentityBindingErrorCode::InvalidKind,
                     "local_role must be a string");
    }
    if (*local_role == "remote_m") {
        binding.local_role = IdentityRole::RemoteM;
    } else if (*local_role == "remote_e") {
        binding.local_role = IdentityRole::RemoteE;
    } else if (*local_role == "remote_s") {
        binding.local_role = IdentityRole::RemoteS;
    } else {
        return error(IdentityBindingErrorCode::InvalidKind,
                     "local_role is not supported");
    }
    const std::string* key_reference =
        string_field(*root, "local_key_reference");
    if (key_reference == nullptr) {
        return error(IdentityBindingErrorCode::InvalidIdentity,
                     "local_key_reference must be a string");
    }
    binding.local_key_reference = *key_reference;
    if (auto identity_error = decode_identity(
            root->find("remote_m_identity"), binding.remote_m_identity,
            "remote_m_identity")) {
        return *identity_error;
    }
    if (auto identity_error = decode_identity(
            root->find("peer_identity"), binding.peer_identity,
            "peer_identity")) {
        return *identity_error;
    }
    const std::string* display_name = string_field(*root, "peer_display_name");
    if (display_name == nullptr) {
        return error(IdentityBindingErrorCode::InvalidDisplayName,
                     "peer_display_name must be a string");
    }
    binding.peer_display_name = *display_name;

    const config::JsonValue* namespace_value = root->find("remote_m_namespace");
    if (namespace_value == nullptr) {
        return error(IdentityBindingErrorCode::InvalidNamespace,
                     "remote_m_namespace is required");
    }
    if (!namespace_value->is_null()) {
        const std::string* namespace_text = namespace_value->try_as_string();
        NamespaceId namespace_id{};
        if (namespace_text == nullptr ||
            !decode_hex(*namespace_text, namespace_id)) {
            return error(IdentityBindingErrorCode::InvalidNamespace,
                         "remote_m_namespace must be null or lowercase hex");
        }
        binding.remote_m_namespace = namespace_id;
    }
    const auto timestamp = root->find("created_unix_ms") == nullptr
                               ? std::optional<long long>{}
                               : root->find("created_unix_ms")->as_int();
    const auto generation = root->find("generation") == nullptr
                                ? std::optional<long long>{}
                                : root->find("generation")->as_int();
    const auto revoked = root->find("revoked") == nullptr
                             ? std::optional<bool>{}
                             : root->find("revoked")->as_bool();
    if (!timestamp.has_value()) {
        return error(IdentityBindingErrorCode::InvalidTimestamp,
                     "created_unix_ms must be an integer");
    }
    if (!generation.has_value() || *generation <= 0) {
        return error(IdentityBindingErrorCode::InvalidGeneration,
                     "generation must be a positive integer");
    }
    if (!revoked.has_value()) {
        return error(IdentityBindingErrorCode::InvalidSchema,
                     "revoked must be a boolean");
    }
    binding.created_unix_ms = *timestamp;
    binding.generation = static_cast<std::uint64_t>(*generation);
    binding.revoked = *revoked;
    if (const auto validation = validate_identity_binding(binding)) {
        return *validation;
    }
    return binding;
}

}  // namespace rmt::identity
