#pragma once

#include <chrono>
#include <filesystem>
#include <string>
#include <string_view>

#include "rmt/frp/frp_manifest.h"
#include "rmt/frp/frp_result.h"

namespace rmt::frp {

class IExecutableVersionProbe {
public:
    virtual ~IExecutableVersionProbe() = default;

    [[nodiscard]] virtual FrpResult<std::string> probe(
        const std::filesystem::path& path,
        std::chrono::milliseconds timeout) = 0;
};

// Full on-disk verifier seam used by the embedded runtime manager. The
// concrete verifier preserves the trust order size -> SHA-256 -> PE x64 ->
// --version, so corrupt bytes are never handed to the executable probe.
class IFrpBinaryVerifier {
public:
    virtual ~IFrpBinaryVerifier() = default;

    [[nodiscard]] virtual FrpResult<FrpSuccess> verify(
        const std::filesystem::path& path, const FrpManifestFile& entry,
        std::string_view expected_version) const = 0;
};

class FrpBinaryVerifier final : public IFrpBinaryVerifier {
public:
    explicit FrpBinaryVerifier(
        IExecutableVersionProbe& version_probe,
        std::chrono::milliseconds version_timeout = std::chrono::seconds(5))
        noexcept;

    [[nodiscard]] FrpResult<FrpSuccess> verify(
        const std::filesystem::path& path, const FrpManifestFile& entry,
        std::string_view expected_version) const override;

private:
    IExecutableVersionProbe& version_probe_;
    std::chrono::milliseconds version_timeout_;
};

}  // namespace rmt::frp
