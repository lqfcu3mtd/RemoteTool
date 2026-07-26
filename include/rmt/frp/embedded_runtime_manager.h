#pragma once

#include <cstddef>
#include <filesystem>
#include <optional>
#include <vector>

#include "rmt/frp/embedded_resource_source.h"
#include "rmt/frp/frp_binary_verifier.h"
#include "rmt/frp/frp_manifest.h"
#include "rmt/frp/frp_result.h"
#include "rmt/frp/frp_types.h"
#include "rmt/frp/runtime_file_ops.h"
#include "rmt/platform/named_mutex.h"

namespace rmt::frp {

struct PreparedRuntimeFile {
    FrpBinaryKind kind;
    std::filesystem::path absolute_path;
    bool extracted;
    bool repaired;
};

struct PreparedRuntime {
    FrpManifest manifest;
    std::filesystem::path runtime_directory;
    std::vector<PreparedRuntimeFile> files;
};

class EmbeddedRuntimeManager {
public:
    EmbeddedRuntimeManager(
        IEmbeddedResourceSource& resources, IRuntimeFileOps& file_ops,
        platform::INamedMutex& named_mutex,
        const IFrpBinaryVerifier& binary_verifier,
        std::optional<std::filesystem::path> root_override = std::nullopt)
        : resources_(resources),
          file_ops_(file_ops),
          named_mutex_(named_mutex),
          binary_verifier_(binary_verifier),
          root_override_(std::move(root_override)) {}

    [[nodiscard]] FrpResult<PreparedRuntime> prepare(ProductKind product);

    // current_runtime_directory is explicit by design: cleanup never relies
    // on mutable "last prepared" state. All supplied paths are canonicalized
    // as direct children of the product runtime root before deletion begins.
    [[nodiscard]] FrpResult<FrpSuccess> cleanup_inactive_versions(
        ProductKind product,
        const std::filesystem::path& current_runtime_directory,
        const std::vector<std::filesystem::path>& active_runtime_directories,
        std::size_t retain_count = 2);

private:
    IEmbeddedResourceSource& resources_;
    IRuntimeFileOps& file_ops_;
    platform::INamedMutex& named_mutex_;
    const IFrpBinaryVerifier& binary_verifier_;
    std::optional<std::filesystem::path> root_override_;
};

}  // namespace rmt::frp
