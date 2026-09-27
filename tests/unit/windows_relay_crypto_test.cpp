#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#include "rmt/authorization/windows_relay_crypto.h"
#include "rmt/test.h"

using namespace rmt::authorization;

namespace {

class Resolver final : public RelayActiveIdentityResolver {
public:
    Status status = Status::Active;
    std::optional<rmt::identity::PublicIdentity> identity;
    Result resolve_active(const PublicKeyId& pin) const override {
        if (status != Status::Active || !identity.has_value())
            return {status, std::nullopt};
        if (identity->spki_sha256 != pin)
            return {Status::NotFound, std::nullopt};
        return {Status::Active, identity};
    }
};

}  // namespace

int main() {
    auto created = rmt::security::WindowsTlsIdentity::create();
    auto* identity = rmt::security::windows_tls_identity_value(created);
    RMT_CHECK(identity != nullptr);
    if (identity == nullptr) return 1;

    Resolver resolver;
    rmt::identity::PublicIdentity public_identity;
    public_identity.spki_sha256 = identity->spki_pin();
    public_identity.canonical_spki_der = identity->spki_der();
    resolver.identity = public_identity;
    RMT_CHECK(rmt::identity::validate_public_identity(public_identity));

    WindowsRelayMessageSigner signer(*identity);
    WindowsRelayMessageVerifier verifier(resolver);
    const std::vector<std::uint8_t> message{'r', 'e', 'l', 'a', 'y'};
    std::vector<std::uint8_t> signature;
    RMT_CHECK(signer.sign(message, signature));
    RMT_CHECK(signature.size() == 64U);
    RMT_CHECK(verifier.verify(public_identity.spki_sha256, message, signature));
    RMT_CHECK(verifier.verify_spki(public_identity.spki_sha256,
                                   public_identity.canonical_spki_der,
                                   message, signature));

    auto tampered_message = message;
    tampered_message[0] ^= 1U;
    RMT_CHECK(!verifier.verify(public_identity.spki_sha256,
                               tampered_message, signature));
    auto tampered_signature = signature;
    tampered_signature[0] ^= 1U;
    RMT_CHECK(!verifier.verify(public_identity.spki_sha256,
                               message, tampered_signature));
    auto wrong_pin = public_identity.spki_sha256;
    wrong_pin[0] ^= 1U;
    RMT_CHECK(!verifier.verify(wrong_pin, message, signature));
    RMT_CHECK(!verifier.verify_spki(wrong_pin,
                                    public_identity.canonical_spki_der,
                                    message, signature));
    auto wrong_der = public_identity.canonical_spki_der;
    wrong_der.back() ^= 1U;
    RMT_CHECK(!verifier.verify_spki(public_identity.spki_sha256,
                                    wrong_der, message, signature));
    resolver.status = RelayActiveIdentityResolver::Status::Unavailable;
    RMT_CHECK(!verifier.verify(public_identity.spki_sha256, message, signature));
    resolver.status = RelayActiveIdentityResolver::Status::NotFound;
    RMT_CHECK(!verifier.verify(public_identity.spki_sha256, message, signature));

    std::vector<std::uint8_t> empty_signature;
    RMT_CHECK(signer.sign({}, empty_signature));
    RMT_CHECK(verifier.verify_spki(public_identity.spki_sha256,
                                   public_identity.canonical_spki_der,
                                   {}, empty_signature));

    std::printf("windows_relay_crypto_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
