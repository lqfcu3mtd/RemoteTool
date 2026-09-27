#include <array>
#include <cstdio>
#include <variant>
#include <vector>

#include "rmt/identity/windows_long_term_identity_provider.h"
#include "rmt/test.h"

namespace {

using namespace rmt::identity;

class Lookup final : public BoundIdentityLookup {
public:
    bool is_key_bound(std::string_view locator) const noexcept override {
        return bound && locator == key;
    }
    bool bound = false;
    std::string key;
};

std::vector<std::uint8_t> transcript() {
    static constexpr char label[] = "RMT-PAIR-COMMIT-V1";
    std::vector<std::uint8_t> result(label, label + sizeof(label) - 1U);
    result.push_back(1U);
    for (std::size_t index = 0; index < rmt::security::kPairingSessionIdSize;
         ++index) {
        result.push_back(static_cast<std::uint8_t>(index + 1U));
    }
    for (std::size_t index = 0; index < 16U; ++index) {
        result.push_back(static_cast<std::uint8_t>(0x20U + index));
    }
    result.push_back(0U);
    result.insert(result.end(), 16U, 0U);
    for (std::size_t index = 0; index < 32U; ++index) {
        result.push_back(static_cast<std::uint8_t>(0x40U + index));
    }
    for (std::size_t index = 0; index < 32U; ++index) {
        result.push_back(static_cast<std::uint8_t>(0x80U + index));
    }
    return result;
}

void test_persistent_sign_verify_and_discard() {
    Lookup lookup;
    WindowsLongTermIdentityProvider provider(IdentityRole::RemoteE, &lookup);
    auto generated = provider.generate_local_ecdsa_p256(
        PairingKind::RemoteMRemoteE, IdentityRole::RemoteE);
    auto* pending = std::get_if<PendingLongTermIdentity>(&generated);
    RMT_CHECK(pending != nullptr);
    if (pending == nullptr) {
        return;
    }
    lookup.key = pending->key_reference;
    auto der_result = provider.current_canonical_spki_der();
    auto* der = std::get_if<std::vector<std::uint8_t>>(&der_result);
    RMT_CHECK(der != nullptr);
    const auto message = transcript();
    auto signature_result = provider.sign_ecdsa_p256(
        pending->key_reference, message.data(), message.size());
    auto* signature =
        std::get_if<std::vector<std::uint8_t>>(&signature_result);
    RMT_CHECK(signature != nullptr);
    if (der != nullptr && signature != nullptr) {
        WindowsPairingCommitVerifier verifier;
        RMT_CHECK(verifier.verify_ecdsa_p256(
            pending->public_identity, message.data(), message.size(),
            signature->data(), signature->size()));
        auto tampered = message;
        tampered.back() ^= 1U;
        RMT_CHECK(!verifier.verify_ecdsa_p256(
            pending->public_identity, tampered.data(), tampered.size(),
            signature->data(), signature->size()));
        auto wrong_pin = pending->public_identity;
        wrong_pin.spki_sha256[0] ^= 1U;
        RMT_CHECK(!verifier.verify_ecdsa_p256(
            wrong_pin, message.data(), message.size(), signature->data(),
            signature->size()));
    }
    auto arbitrary = provider.sign_ecdsa_p256(
        pending->key_reference,
        reinterpret_cast<const std::uint8_t*>("not canonical"), 13U);
    RMT_CHECK(std::holds_alternative<PairingError>(arbitrary));
    const std::string locator = pending->key_reference;
    provider.discard_unbound(locator);
    rmt::security::PersistentIdentityOptions options;
    options.role = rmt::security::PersistentIdentityRole::RemoteE;
    auto missing = rmt::security::WindowsTlsIdentity::open_persistent(
        locator, options);
    RMT_CHECK(rmt::security::windows_tls_identity_error(missing) != nullptr);
}

void test_bound_candidate_survives_and_reopens() {
    Lookup lookup;
    std::string locator;
    LocalIdentityRecord record;
    {
        WindowsLongTermIdentityProvider provider(IdentityRole::RemoteM,
                                                 &lookup);
        auto generated = provider.generate_local_ecdsa_p256(
            PairingKind::RemoteMRemoteE, IdentityRole::RemoteM);
        auto* pending = std::get_if<PendingLongTermIdentity>(&generated);
        RMT_CHECK(pending != nullptr);
        if (pending == nullptr) {
            return;
        }
        locator = pending->key_reference;
        lookup.key = locator;
        lookup.bound = true;
        record.role = IdentityRole::RemoteM;
        record.key_locator = locator;
        record.public_identity = pending->public_identity;
        provider.discard_unbound(locator);
    }
    WindowsLongTermIdentityProvider reopened(IdentityRole::RemoteM, &lookup);
    RMT_CHECK(!reopened.open_existing(record).has_value());
    lookup.bound = false;
    RMT_CHECK(!rmt::security::WindowsTlsIdentity::delete_persistent(locator)
                   .has_value());
}

}  // namespace

int main() {
    test_persistent_sign_verify_and_discard();
    test_bound_candidate_survives_and_reopens();
    auto& context = rmt::test::ctx();
    std::printf("windows_long_term_identity_provider_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
