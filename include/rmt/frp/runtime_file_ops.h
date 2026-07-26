#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "rmt/frp/embedded_resource_source.h"
#include "rmt/frp/frp_manifest.h"
#include "rmt/frp/frp_result.h"

namespace rmt::frp {

struct RuntimeVersionDirectory {
    std::string directory_name;
    std::filesystem::path absolute_path;
    std::filesystem::file_time_type last_write_time{};
    bool reparse_point = false;
};

// Security-sensitive filesystem operations used by EmbeddedRuntimeManager.
// Production implementations must make containment decisions from opened
// Win32 handles/final paths and must reject reparse points. A plain lexical
// path check is not sufficient.
class IRuntimeFileOps {
public:
    virtual ~IRuntimeFileOps() = default;

    // Create or open exactly one direct child of runtime_root and return its
    // canonical absolute path. directory_name must be a single safe component.
    [[nodiscard]] virtual FrpResult<std::filesystem::path>
    ensure_version_directory(const std::filesystem::path& runtime_root,
                             std::string_view directory_name) = 0;

    // Return nullopt only when the declared file is absent. An existing
    // directory, reparse point, escaping final path, size/hash mismatch, or
    // non-x64 PE returns an error. No executable version probe is performed.
    [[nodiscard]] virtual FrpResult<
        std::optional<std::filesystem::path>>
    verify_runtime_file(const std::filesystem::path& runtime_root,
                        std::string_view directory_name,
                        const FrpManifestFile& entry) = 0;

    // Write a cryptographically random CREATE_NEW sibling temporary file,
    // flush and close it, validate its size/SHA/PE against entry, then atomically
    // replace the declared final basename. Temporary files are removed on every
    // non-crash failure. The returned final path is canonical and absolute.
    [[nodiscard]] virtual FrpResult<std::filesystem::path>
    write_runtime_file_atomically(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name, const FrpManifestFile& entry,
        EmbeddedResourceView bytes) = 0;

    // Enumerate direct children only. Reparse entries may be reported with the
    // marker set, but their targets must never be followed.
    [[nodiscard]] virtual FrpResult<std::vector<RuntimeVersionDirectory>>
    enumerate_version_directories(
        const std::filesystem::path& runtime_root) = 0;

    // Resolve an existing candidate to a canonical, non-reparse direct child
    // of runtime_root. This is used for both current and caller-supplied active
    // directories before the cleanup algorithm considers any deletion.
    [[nodiscard]] virtual FrpResult<std::filesystem::path>
    canonicalize_direct_child_directory(
        const std::filesystem::path& runtime_root,
        const std::filesystem::path& candidate) = 0;

    // Delete only the named direct child of runtime_root. Implementations must
    // re-open and revalidate the child immediately before deletion and must
    // preserve it on reparse, escape, or sharing/in-use failures.
    [[nodiscard]] virtual FrpResult<FrpSuccess> remove_version_directory(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name) = 0;
};

class WindowsRuntimeFileOps final : public IRuntimeFileOps {
public:
    [[nodiscard]] FrpResult<std::filesystem::path>
    ensure_version_directory(const std::filesystem::path& runtime_root,
                             std::string_view directory_name) override;

    [[nodiscard]] FrpResult<std::optional<std::filesystem::path>>
    verify_runtime_file(const std::filesystem::path& runtime_root,
                        std::string_view directory_name,
                        const FrpManifestFile& entry) override;

    [[nodiscard]] FrpResult<std::filesystem::path>
    write_runtime_file_atomically(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name, const FrpManifestFile& entry,
        EmbeddedResourceView bytes) override;

    [[nodiscard]] FrpResult<std::vector<RuntimeVersionDirectory>>
    enumerate_version_directories(
        const std::filesystem::path& runtime_root) override;

    [[nodiscard]] FrpResult<std::filesystem::path>
    canonicalize_direct_child_directory(
        const std::filesystem::path& runtime_root,
        const std::filesystem::path& candidate) override;

    [[nodiscard]] FrpResult<FrpSuccess> remove_version_directory(
        const std::filesystem::path& runtime_root,
        std::string_view directory_name) override;
};

}  // namespace rmt::frp
