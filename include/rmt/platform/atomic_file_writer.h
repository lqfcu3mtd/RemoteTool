#pragma once

#include <cstddef>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "rmt/frp/frp_result.h"

namespace rmt::platform {

// Validate every existing component of an absolute path without following
// reparse points. A missing final component (or missing suffix) is allowed so
// callers can validate a future file/directory beneath trusted ancestors.
[[nodiscard]] rmt::frp::FrpResult<rmt::frp::FrpSuccess>
validate_no_reparse_points(const std::filesystem::path& path);

// Open a regular file without following a final reparse point, pin the handle,
// verify its normalized final path, and read at most max_bytes. A missing file
// is represented by nullopt. The implementation probes beyond the limit so a
// file that grows while being read is rejected rather than truncated.
[[nodiscard]] rmt::frp::FrpResult<std::optional<std::string>>
read_file_bounded_no_reparse(const std::filesystem::path& path,
                             std::size_t max_bytes);

// Binary-safe durable replacement interface. Implementations must treat bytes
// as an exact byte sequence; embedded NUL bytes are not terminators.
class IAtomicFileWriter {
public:
    virtual ~IAtomicFileWriter() = default;

    [[nodiscard]] virtual rmt::frp::FrpResult<rmt::frp::FrpSuccess> write(
        const std::filesystem::path& path, std::string_view bytes) = 0;
};

// Explicit test-only failure points for deterministic preservation tests. The
// production constructor installs no callback and therefore cannot silently
// downgrade or inject failures.
enum class AtomicWriteFailurePoint {
    CreateTemp,
    Write,
    Flush,
    Replace,
};

using AtomicWriteFailureInjector =
    std::function<bool(AtomicWriteFailurePoint)>;

class WindowsAtomicFileWriter final : public IAtomicFileWriter {
public:
    WindowsAtomicFileWriter() = default;
    explicit WindowsAtomicFileWriter(AtomicWriteFailureInjector injector)
        : failure_injector_(std::move(injector)) {}

    [[nodiscard]] rmt::frp::FrpResult<rmt::frp::FrpSuccess> write(
        const std::filesystem::path& path,
        std::string_view bytes) override;

private:
    [[nodiscard]] bool should_fail(AtomicWriteFailurePoint point) const noexcept {
        if (!failure_injector_) {
            return false;
        }
        try {
            return failure_injector_(point);
        } catch (...) {
            return true;
        }
    }

    AtomicWriteFailureInjector failure_injector_;
};

}  // namespace rmt::platform
