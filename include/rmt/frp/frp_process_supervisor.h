#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "rmt/frp/frp_admin_client.h"
#include "rmt/frp/frp_binary_verifier.h"
#include "rmt/frp/frp_result.h"

namespace rmt::frp {

enum class FrpProcessRole : std::uint8_t {
    RemoteMClient = 1,
    RemoteEClient = 2,
    RemoteSServer = 3,
};

enum class FrpProcessState : std::uint8_t {
    Stopped = 1,
    Verifying = 2,
    Starting = 3,
    Running = 4,
    Stopping = 5,
    Faulted = 6,
};

struct FrpProcessOptions {
    FrpProcessRole role = FrpProcessRole::RemoteMClient;
    std::filesystem::path executable;
    std::filesystem::path config;
    std::filesystem::path working_directory;
    // Exactly four distinct immutable files used by the generated FRP
    // configuration (CA, certificate, private key, and token). Their order
    // carries no meaning. Every file is guarded from before verification
    // until runtime cleanup.
    std::vector<std::filesystem::path> credential_inputs;
    FrpManifestFile manifest_entry;
    std::string expected_version;

    // Required for RemoteM/RemoteE and borrowed until stop() completes.
    // RemoteS has no Store stop endpoint and must leave this null.
    FrpAdminClient* admin_client = nullptr;

    // Values copied here are removed from captured diagnostic output. They are
    // never included in errors and are wiped when the supervisor is destroyed.
    std::vector<std::string> redacted_values;
    std::size_t output_limit = 64U * 1024U;
    std::chrono::milliseconds verify_timeout{5000};
    std::chrono::milliseconds termination_timeout{2000};
    std::chrono::milliseconds server_drain_timeout{5000};
};

struct FrpProcessOutput {
    std::string stdout_text;
    std::string stderr_text;
    bool stdout_truncated = false;
    bool stderr_truncated = false;
};

// Owns one verified FRP process and its Windows Job. Public operations are
// synchronous and bounded. The child is always launched by absolute
// application path with a separately constructed argv; no command shell is
// involved.
class FrpProcessSupervisor {
public:
    explicit FrpProcessSupervisor(const IFrpBinaryVerifier& verifier);
    FrpProcessSupervisor(const FrpProcessSupervisor&) = delete;
    FrpProcessSupervisor& operator=(const FrpProcessSupervisor&) = delete;
    ~FrpProcessSupervisor() noexcept;

    [[nodiscard]] FrpResult<FrpSuccess> start(
        FrpProcessOptions options) noexcept;
    [[nodiscard]] FrpResult<FrpSuccess> stop() noexcept;
    [[nodiscard]] FrpResult<FrpSuccess> cancel() noexcept;

    // RemoteS updates this from its authoritative mapping/session accounting.
    // stop() will not terminate frps until the count reaches zero.
    [[nodiscard]] FrpResult<FrpSuccess> update_active_connections(
        std::size_t count) noexcept;

    [[nodiscard]] FrpProcessState state() const noexcept;
    [[nodiscard]] std::optional<FrpRuntimeError> last_error() const;
    [[nodiscard]] FrpProcessOutput output() const;
    [[nodiscard]] std::uint32_t process_id() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace rmt::frp
