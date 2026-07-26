#pragma once

#include <filesystem>
#include <optional>
#include <string_view>
#include <utility>

#include "rmt/frp/frp_manifest.h"
#include "rmt/frp/frp_result.h"
#include "rmt/frp/frp_types.h"

namespace rmt::frp {

struct RuntimePaths {
    std::filesystem::path product_root;
    std::filesystem::path runtime_root;
    std::filesystem::path state_root;
    std::filesystem::path runtime_state_root;
    std::filesystem::path logs_root;
};

class RuntimeLayoutProvider {
public:
    RuntimeLayoutProvider(const RuntimeLayoutProvider&) = default;
    RuntimeLayoutProvider(RuntimeLayoutProvider&&) noexcept = default;
    RuntimeLayoutProvider& operator=(const RuntimeLayoutProvider&) = default;
    RuntimeLayoutProvider& operator=(RuntimeLayoutProvider&&) noexcept = default;

    [[nodiscard]] static FrpResult<RuntimeLayoutProvider> create(
        ProductKind product,
        std::optional<std::filesystem::path> root_override = std::nullopt);

    [[nodiscard]] const RuntimePaths& paths() const noexcept { return paths_; }

    [[nodiscard]] FrpResult<std::filesystem::path> runtime_version_dir(
        const FrpManifest& manifest) const;
    [[nodiscard]] FrpResult<std::filesystem::path> instance_state_dir(
        std::string_view instance_id) const;
    [[nodiscard]] FrpResult<FrpSuccess> ensure_directories();

private:
    RuntimeLayoutProvider(std::filesystem::path base_root, RuntimePaths paths)
        : base_root_(std::move(base_root)), paths_(std::move(paths)) {}

    std::filesystem::path base_root_;
    RuntimePaths paths_;
};

}  // namespace rmt::frp
