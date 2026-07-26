#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "rmt/frp/frp_result.h"
#include "rmt/frp/frp_types.h"
#include "rmt/platform/sha256.h"

namespace rmt::frp {

struct FrpManifestFile {
    FrpBinaryKind kind = FrpBinaryKind::Frpc;
    std::uint32_t resource_id = 0;
    std::string file_name;
    std::uint64_t size = 0;
    platform::Sha256Digest sha256{};
};

struct FrpManifest {
    int schema_version = 0;
    std::string frp_version;
    std::string upstream_commit;
    std::string target;
    platform::Sha256Digest bundle_sha256{};
    std::vector<FrpManifestFile> files;

    [[nodiscard]] const FrpManifestFile* find(
        FrpBinaryKind kind) const noexcept;
    [[nodiscard]] std::string runtime_directory_name() const;
};

using RequiredBinarySet = std::vector<FrpBinaryKind>;

// Returns the exact binary set embedded by each product role. An unknown
// product produces an empty set, which parse_frp_manifest rejects as an
// invalid caller argument.
[[nodiscard]] RequiredBinarySet required_binary_set(ProductKind product);

// Parses and validates the build-generated FRP manifest. The manifest must
// describe exactly required_binaries; subsets and supersets are rejected.
[[nodiscard]] FrpResult<FrpManifest> parse_frp_manifest(
    std::string_view json, const RequiredBinarySet& required_binaries);

}  // namespace rmt::frp
