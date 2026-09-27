#include <cstdio>
#include <string>
#include <variant>

#include "rmt/identity/identity_binding.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"

namespace {

using rmt::identity::IdentityBinding;
using rmt::identity::IdentityBindingError;
using rmt::identity::IdentityBindingErrorCode;
using rmt::identity::IdentityRole;
using rmt::identity::PairingKind;

IdentityBinding valid_binding(PairingKind kind) {
    IdentityBinding binding;
    for (std::size_t index = 0; index < binding.binding_id.size(); ++index) {
        binding.binding_id[index] = static_cast<std::uint8_t>(index + 1U);
    }
    static constexpr std::uint8_t prefix[] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE,
        0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
        0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
    auto make_identity = [](std::uint8_t seed) {
        rmt::identity::PublicIdentity identity;
        identity.canonical_spki_der.assign(std::begin(prefix), std::end(prefix));
        for (std::size_t index = 0; index < 64U; ++index) {
            identity.canonical_spki_der.push_back(
                static_cast<std::uint8_t>(seed + index));
        }
        const auto digest = rmt::platform::sha256_bytes(
            std::string_view(reinterpret_cast<const char*>(
                                 identity.canonical_spki_der.data()),
                             identity.canonical_spki_der.size()));
        identity.spki_sha256 = *rmt::frp::frp_value(digest);
        return identity;
    };
    binding.remote_m_identity = make_identity(0x10U);
    binding.peer_identity = make_identity(0x80U);
    binding.kind = kind;
    binding.local_role = IdentityRole::RemoteM;
    binding.local_key_reference = "cng-key:local-1";
    binding.peer_display_name = "Field device \xE4\xB8\x80";
    binding.created_unix_ms = 1786291200000LL;
    if (kind == PairingKind::RemoteMRemoteS) {
        rmt::identity::NamespaceId value{};
        for (std::size_t index = 0; index < value.size(); ++index) {
            value[index] = static_cast<std::uint8_t>(0xC0U + index);
        }
        binding.remote_m_namespace = value;
    }
    return binding;
}

std::string require_encoded(
    const std::variant<std::string, IdentityBindingError>& result) {
    RMT_CHECK(std::holds_alternative<std::string>(result));
    return std::get<std::string>(result);
}

IdentityBinding require_decoded(
    const rmt::identity::IdentityBindingResult& result) {
    RMT_CHECK(std::holds_alternative<IdentityBinding>(result));
    return std::get<IdentityBinding>(result);
}

void expect_error(std::string json, IdentityBindingErrorCode code) {
    const auto result = rmt::identity::decode_identity_binding(json);
    RMT_CHECK(std::holds_alternative<IdentityBindingError>(result));
    if (const auto* actual = std::get_if<IdentityBindingError>(&result)) {
        RMT_CHECK(actual->code == code);
    }
}

void test_round_trip_and_identity_not_name() {
    const IdentityBinding me = valid_binding(PairingKind::RemoteMRemoteE);
    const std::string me_json =
        require_encoded(rmt::identity::encode_identity_binding(me));
    RMT_CHECK(me_json.find("device_id") == std::string::npos);
    const IdentityBinding decoded =
        require_decoded(rmt::identity::decode_identity_binding(me_json));
    RMT_CHECK(decoded.binding_id == me.binding_id);
    RMT_CHECK(decoded.peer_display_name == me.peer_display_name);
    RMT_CHECK(decoded.peer_identity.spki_sha256 ==
              me.peer_identity.spki_sha256);
    RMT_CHECK(!decoded.remote_m_namespace.has_value());

    const IdentityBinding ms = valid_binding(PairingKind::RemoteMRemoteS);
    const std::string ms_json =
        require_encoded(rmt::identity::encode_identity_binding(ms));
    const IdentityBinding decoded_ms =
        require_decoded(rmt::identity::decode_identity_binding(ms_json));
    RMT_CHECK(decoded_ms.remote_m_namespace == ms.remote_m_namespace);

    IdentityBinding renamed = me;
    renamed.peer_display_name = "Same cryptographic identity, new label";
    RMT_CHECK(!rmt::identity::validate_identity_binding(renamed).has_value());
    RMT_CHECK(renamed.peer_identity.spki_sha256 ==
              me.peer_identity.spki_sha256);
}

void test_strict_schema_and_values() {
    const std::string json = require_encoded(
        rmt::identity::encode_identity_binding(
            valid_binding(PairingKind::RemoteMRemoteE)));

    std::string unknown = json;
    unknown.insert(unknown.size() - 1U, ",\"device_id\":\"not-identity\"");
    expect_error(unknown, IdentityBindingErrorCode::InvalidSchema);

    std::string uppercase = json;
    const std::string pin_field = "\"spki_sha256\":\"";
    const std::size_t pin = uppercase.find(pin_field);
    RMT_CHECK(pin != std::string::npos);
    uppercase[pin + pin_field.size()] = 'A';
    expect_error(uppercase, IdentityBindingErrorCode::InvalidIdentity);

    std::string duplicate = json;
    duplicate.insert(duplicate.size() - 1U, ",\"revoked\":false");
    expect_error(duplicate, IdentityBindingErrorCode::InvalidSchema);

    IdentityBinding same_identity =
        valid_binding(PairingKind::RemoteMRemoteE);
    same_identity.peer_identity = same_identity.remote_m_identity;
    const auto invalid =
        rmt::identity::validate_identity_binding(same_identity);
    RMT_CHECK(invalid.has_value());
    RMT_CHECK(invalid->code == IdentityBindingErrorCode::InvalidIdentity);

    IdentityBinding missing_namespace =
        valid_binding(PairingKind::RemoteMRemoteS);
    missing_namespace.remote_m_namespace.reset();
    RMT_CHECK(rmt::identity::validate_identity_binding(missing_namespace)
                  .has_value());
}

void test_parser_resource_limits() {
    std::string oversized(8193U, ' ');
    expect_error(oversized, IdentityBindingErrorCode::InvalidJson);
    expect_error("{}", IdentityBindingErrorCode::InvalidSchema);
    expect_error("{\"schema_version\":1,}",
                 IdentityBindingErrorCode::InvalidSchema);
}

}  // namespace

int main() {
    test_round_trip_and_identity_not_name();
    test_strict_schema_and_values();
    test_parser_resource_limits();
    auto& context = rmt::test::ctx();
    std::printf("identity_binding_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
