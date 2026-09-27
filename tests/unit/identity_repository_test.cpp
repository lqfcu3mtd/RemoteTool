#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <variant>

#include <windows.h>

#include "rmt/authorization/windows_relay_crypto.h"
#include "rmt/identity/identity_repository.h"
#include "rmt/identity/windows_long_term_identity_provider.h"
#include "rmt/platform/atomic_file_writer.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"

namespace {

namespace fs = std::filesystem;
using namespace rmt::identity;

fs::path test_root() {
    static std::atomic<unsigned long> counter{0};
    fs::path root = fs::temp_directory_path() /
        ("rmt_identity_repo_" + std::to_string(::GetCurrentProcessId()) +
         "_" + std::to_string(counter.fetch_add(1)));
    std::error_code ignored;
    fs::remove_all(root, ignored);
    RMT_CHECK(fs::create_directories(root / "state"));
    return fs::absolute(root).lexically_normal();
}

rmt::frp::RuntimePaths paths(const fs::path& root) {
    rmt::frp::RuntimePaths result;
    result.product_root = root;
    result.runtime_root = root / "runtime";
    result.state_root = root / "state";
    result.runtime_state_root = root / "runtime-state";
    result.logs_root = root / "logs";
    return result;
}

class FailingWriter final : public rmt::platform::IAtomicFileWriter {
public:
    rmt::frp::FrpResult<rmt::frp::FrpSuccess> write(
        const fs::path&, std::string_view) override {
        return rmt::frp::FrpRuntimeError{
            rmt::frp::FrpRuntimeErrorCode::IoError, "injected", 0, 0};
    }
};

IdentityBinding binding_from(PendingLongTermIdentity local,
                             IdentityRole role, std::uint8_t seed,
                             std::string display = "same display") {
    IdentityBinding binding;
    binding.local_role = role;
    binding.kind = role == IdentityRole::RemoteS
                       ? PairingKind::RemoteMRemoteS
                       : PairingKind::RemoteMRemoteE;
    binding.local_key_reference = std::move(local.key_reference);
    for (std::size_t i = 0; i < binding.binding_id.size(); ++i) {
        binding.binding_id[i] = static_cast<std::uint8_t>(seed + i);
    }
    PublicIdentity remote;
    remote.canonical_spki_der = local.public_identity.canonical_spki_der;
    remote.canonical_spki_der.back() ^= static_cast<std::uint8_t>(seed | 1U);
    const auto remote_digest =
        rmt::platform::sha256_bytes(std::string_view(
            reinterpret_cast<const char*>(remote.canonical_spki_der.data()),
            remote.canonical_spki_der.size()));
    remote.spki_sha256 = *rmt::frp::frp_value(remote_digest);
    if (role == IdentityRole::RemoteM) {
        binding.remote_m_identity = local.public_identity;
        binding.peer_identity = remote;
    } else {
        binding.remote_m_identity = remote;
        binding.peer_identity = local.public_identity;
    }
    binding.peer_display_name = std::move(display);
    binding.created_unix_ms = 1786291200000LL;
    if (role == IdentityRole::RemoteS) {
        NamespaceId id{};
        id.fill(seed);
        binding.remote_m_namespace = id;
    }
    return binding;
}

void overwrite(const fs::path& file, std::string_view bytes) {
    std::ofstream stream(file, std::ios::binary | std::ios::trunc);
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

std::string read_all(const fs::path& file) {
    std::ifstream stream(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(stream),
                       std::istreambuf_iterator<char>());
}

std::string pin_hex(const PublicIdentity& identity) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(64U);
    for (std::uint8_t value : identity.spki_sha256) {
        result.push_back(digits[value >> 4U]);
        result.push_back(digits[value & 0x0FU]);
    }
    return result;
}

void test_prepare_restart_activate_and_same_name() {
    const fs::path root = test_root();
    rmt::platform::WindowsAtomicFileWriter writer;
    ProductIdentityRepository repository(paths(root), writer);
    WindowsLongTermIdentityProvider provider(IdentityRole::RemoteE,
                                             &repository);
    auto generated = provider.generate_local_ecdsa_p256(
        PairingKind::RemoteMRemoteE, IdentityRole::RemoteE);
    auto* pending = std::get_if<PendingLongTermIdentity>(&generated);
    RMT_CHECK(pending != nullptr);
    if (pending == nullptr) return;
    const std::string locator = pending->key_reference;
    const IdentityBinding first =
        binding_from(*pending, IdentityRole::RemoteE, 1U);
    RMT_CHECK(std::holds_alternative<CommitSuccess>(
        repository.prepare_if_absent(first)));
    auto prepared = repository.load_verified();
    auto* prepared_state = std::get_if<IdentityRepositoryState>(&prepared);
    RMT_CHECK(prepared_state != nullptr);
    RMT_CHECK(prepared_state != nullptr && prepared_state->bindings.empty());
    RMT_CHECK(prepared_state != nullptr &&
              prepared_state->pending_bindings.size() == 1U);
    rmt::authorization::RepositoryRelayAuthorizationResolver pending_resolver(
        repository);
    const auto pending_identity = pending_resolver.resolve_active(
        first.peer_identity.spki_sha256);
    RMT_CHECK(pending_identity.status ==
              rmt::authorization::RelayActiveIdentityResolver::Status::NotFound);
    RMT_CHECK(!pending_identity.identity.has_value());

    ProductIdentityRepository restarted(paths(root), writer);
    auto restart_state_result = restarted.load_verified();
    auto* restart_state =
        std::get_if<IdentityRepositoryState>(&restart_state_result);
    RMT_CHECK(restart_state != nullptr && restart_state->bindings.empty());
    RMT_CHECK(std::holds_alternative<CommitSuccess>(
        restarted.activate(first.binding_id)));
    auto active_result = restarted.load_verified();
    auto* active = std::get_if<IdentityRepositoryState>(&active_result);
    RMT_CHECK(active != nullptr && active->bindings.size() == 1U);
    RMT_CHECK(active != nullptr && active->pending_bindings.empty());

    IdentityBinding second = first;
    second.binding_id[0] = 0x70U;
    second.remote_m_identity.canonical_spki_der.back() ^= 0x11U;
    const auto second_digest = rmt::platform::sha256_bytes(
        std::string_view(reinterpret_cast<const char*>(
                             second.remote_m_identity.canonical_spki_der.data()),
                         second.remote_m_identity.canonical_spki_der.size()));
    second.remote_m_identity.spki_sha256 =
        *rmt::frp::frp_value(second_digest);
    second.peer_display_name = first.peer_display_name;
    RMT_CHECK(std::holds_alternative<CommitSuccess>(
        restarted.prepare_if_absent(second)));
    IdentityBinding duplicate_peer = second;
    duplicate_peer.binding_id[0] ^= 1U;
    RMT_CHECK(std::holds_alternative<PairingError>(
        restarted.prepare_if_absent(duplicate_peer)));
    restarted.abort_pending(second.binding_id);
    RMT_CHECK(!rmt::security::WindowsTlsIdentity::delete_persistent(locator)
                   .has_value());
    std::error_code ignored;
    fs::remove_all(root, ignored);
}

void test_atomic_failure_and_corruption_fail_closed() {
    const fs::path root = test_root();
    rmt::platform::WindowsAtomicFileWriter writer;
    ProductIdentityRepository good(paths(root), writer);
    WindowsLongTermIdentityProvider provider(IdentityRole::RemoteM, &good);
    auto generated = provider.generate_local_ecdsa_p256(
        PairingKind::RemoteMRemoteE, IdentityRole::RemoteM);
    auto* pending = std::get_if<PendingLongTermIdentity>(&generated);
    RMT_CHECK(pending != nullptr);
    if (pending == nullptr) return;
    const std::string locator = pending->key_reference;
    IdentityBinding binding = binding_from(*pending, IdentityRole::RemoteM, 3U);
    FailingWriter failing_writer;
    ProductIdentityRepository failing(paths(root), failing_writer);
    RMT_CHECK(std::holds_alternative<PairingError>(
        failing.prepare_if_absent(binding)));
    RMT_CHECK(!fs::exists(root / "state" / "identity-bindings.json"));
    RMT_CHECK(std::holds_alternative<CommitSuccess>(
        good.prepare_if_absent(binding)));
    const fs::path state_file = root / "state" / "identity-bindings.json";
    const std::string valid_state = read_all(state_file);
    std::string mismatched_state = valid_state;
    const std::string actual_pin = pin_hex(pending->public_identity);
    std::string wrong_pin = actual_pin;
    wrong_pin[0] = wrong_pin[0] == '0' ? '1' : '0';
    std::size_t offset = 0;
    while ((offset = mismatched_state.find(actual_pin, offset)) !=
           std::string::npos) {
        mismatched_state.replace(offset, actual_pin.size(), wrong_pin);
        offset += wrong_pin.size();
    }
    overwrite(state_file, mismatched_state);
    ProductIdentityRepository mismatch(paths(root), writer);
    RMT_CHECK(std::holds_alternative<IdentityRepositoryError>(
        mismatch.load_verified()));
    overwrite(root / "state" / "identity-bindings.json",
              "{\"schema_version\":0,\"local_identity\":null,\"bindings\":[]}");
    ProductIdentityRepository corrupt(paths(root), writer);
    RMT_CHECK(std::holds_alternative<IdentityRepositoryError>(
        corrupt.load_verified()));
    overwrite(root / "state" / "identity-bindings.json", "not json");
    RMT_CHECK(std::holds_alternative<IdentityRepositoryError>(
        corrupt.load_verified()));
    RMT_CHECK(!rmt::security::WindowsTlsIdentity::delete_persistent(locator)
                   .has_value());
    std::error_code ignored;
    fs::remove_all(root, ignored);
}

}  // namespace

int main() {
    test_prepare_restart_activate_and_same_name();
    test_atomic_failure_and_corruption_fail_closed();
    auto& context = rmt::test::ctx();
    std::printf("identity_repository_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
