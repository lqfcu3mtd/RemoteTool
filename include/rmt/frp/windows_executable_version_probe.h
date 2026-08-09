#pragma once

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <string>

#include "rmt/frp/frp_binary_verifier.h"

namespace rmt::frp {

// Executes an already size/hash/PE-validated Windows executable with the
// single argument --version. The child is started directly with
// CreateProcessW, assigned to a kill-on-close Job before it can run, and its
// combined stdout/stderr is captured with a hard byte limit.
class WindowsExecutableVersionProbe final
    : public IExecutableVersionProbe {
public:
    explicit WindowsExecutableVersionProbe(
        std::size_t output_limit = 4U * 1024U) noexcept;

    [[nodiscard]] FrpResult<std::string> probe(
        const std::filesystem::path& path,
        std::chrono::milliseconds timeout) override;

private:
    std::size_t output_limit_ = 4U * 1024U;
};

}  // namespace rmt::frp
