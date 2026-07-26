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

class FrpBinaryVerifier {
public:
    explicit FrpBinaryVerifier(
        IExecutableVersionProbe& version_probe,
        std::chrono::milliseconds version_timeout = std::chrono::seconds(5))
        noexcept;

    [[nodiscard]] FrpResult<FrpSuccess> verify(
        const std::filesystem::path& path, const FrpManifestFile& entry,
        std::string_view expected_version) const;

private:
    IExecutableVersionProbe& version_probe_;
    std::chrono::milliseconds version_timeout_;
};

}  // namespace rmt::frp
