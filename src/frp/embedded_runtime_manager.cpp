#include "rmt/frp/embedded_runtime_manager.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/frp/frp_resource_ids.h"
#include "rmt/frp/runtime_layout.h"
#include "rmt/platform/pe_image_inspector.h"
#include "rmt/platform/sha256.h"

namespace rmt::frp {
namespace {

namespace fs = std::filesystem;

constexpr auto kRuntimeMutexTimeout = std::chrono::seconds(10);

struct VerifiedEmbeddedFile {
    FrpManifestFile entry;
    EmbeddedResourceView payload;
};

FrpRuntimeError make_error(FrpRuntimeErrorCode code, std::string message) {
    return {code, std::move(message), 0, 0};
}

FrpRuntimeError internal_exception_error(std::string_view operation) {
    return make_error(FrpRuntimeErrorCode::InternalError,
                      std::string(operation) + " failed unexpectedly");
}

std::uint32_t fixed_resource_id(FrpBinaryKind kind) noexcept {
    switch (kind) {
        case FrpBinaryKind::Frpc:
            return kFrpcResourceId;
        case FrpBinaryKind::Frps:
            return kFrpsResourceId;
    }
    return 0;
}

bool repairable_integrity_error(const FrpRuntimeError& error) noexcept {
    return error.code == FrpRuntimeErrorCode::HashMismatch ||
           error.code == FrpRuntimeErrorCode::ArchitectureMismatch;
}

FrpResult<FrpSuccess> validate_embedded_payload(
    EmbeddedResourceView payload, const FrpManifestFile& entry) {
    if (payload.data == nullptr && payload.size != 0) {
        return make_error(FrpRuntimeErrorCode::ResourceMissing,
                          "embedded FRP resource has null data");
    }
    if (entry.size != static_cast<std::uint64_t>(payload.size)) {
        return make_error(
            FrpRuntimeErrorCode::HashMismatch,
            "embedded FRP resource size does not match its manifest");
    }

    const auto digest_result =
        platform::sha256_bytes(payload.data, payload.size);
    const auto* digest = frp_value(digest_result);
    if (digest == nullptr) {
        return *frp_error(digest_result);
    }
    if (*digest != entry.sha256) {
        return make_error(
            FrpRuntimeErrorCode::HashMismatch,
            "embedded FRP resource SHA-256 does not match its manifest");
    }

    const auto image_result =
        platform::PeImageInspector::inspect(payload.data, payload.size);
    if (const auto* error = frp_error(image_result)) {
        return *error;
    }
    return FrpSuccess{};
}

FrpResult<FrpManifest> load_manifest(IEmbeddedResourceSource& resources,
                                     ProductKind product) {
    const RequiredBinarySet required = required_binary_set(product);
    if (required.empty()) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "unknown product kind");
    }

    const auto resource_result = resources.load(kFrpManifestResourceId);
    const auto* resource = frp_value(resource_result);
    if (resource == nullptr) {
        return *frp_error(resource_result);
    }
    if (resource->data == nullptr && resource->size != 0) {
        return make_error(FrpRuntimeErrorCode::ResourceMissing,
                          "embedded FRP manifest has null data");
    }
    const std::string_view json(
        reinterpret_cast<const char*>(resource->data), resource->size);
    return parse_frp_manifest(json, required);
}

FrpResult<std::vector<VerifiedEmbeddedFile>> load_and_validate_payloads(
    IEmbeddedResourceSource& resources, const FrpManifest& manifest) {
    std::vector<VerifiedEmbeddedFile> verified;
    verified.reserve(manifest.files.size());

    for (const FrpManifestFile& entry : manifest.files) {
        const std::uint32_t expected_id = fixed_resource_id(entry.kind);
        if (expected_id == 0 || entry.resource_id != expected_id) {
            return make_error(
                FrpRuntimeErrorCode::ManifestInvalid,
                "FRP manifest binary resource_id does not match the fixed mapping");
        }

        const auto resource_result = resources.load(entry.resource_id);
        const auto* resource = frp_value(resource_result);
        if (resource == nullptr) {
            return *frp_error(resource_result);
        }
        const auto validation = validate_embedded_payload(*resource, entry);
        if (const auto* error = frp_error(validation)) {
            return *error;
        }
        verified.push_back(VerifiedEmbeddedFile{entry, *resource});
    }
    return verified;
}

FrpResult<fs::path> validate_returned_file_path(
    const fs::path& path, const fs::path& runtime_directory,
    const FrpManifestFile& entry) {
    if (path.empty() || !path.is_absolute()) {
        return make_error(FrpRuntimeErrorCode::IoError,
                          "runtime file operation returned a non-absolute path");
    }
    const fs::path normalized = path.lexically_normal();
    if (normalized != path || normalized.parent_path() != runtime_directory ||
        normalized.filename().string() != entry.file_name) {
        return make_error(FrpRuntimeErrorCode::IoError,
                          "runtime file operation returned an escaping path");
    }
    return normalized;
}

bool same_path(const fs::path& left, const fs::path& right) {
    return left == right;
}

bool contains_path(const std::vector<fs::path>& paths,
                   const fs::path& candidate) {
    return std::any_of(paths.begin(), paths.end(),
                       [&](const fs::path& path) {
                           return same_path(path, candidate);
                       });
}

}  // namespace

FrpResult<PreparedRuntime> EmbeddedRuntimeManager::prepare(
    ProductKind product) {
    try {
        auto lease_result = named_mutex_.acquire(product, kRuntimeMutexTimeout);
        const auto* lease = frp_value(lease_result);
        if (lease == nullptr) {
            return *frp_error(lease_result);
        }
        if (!lease->valid()) {
            return make_error(FrpRuntimeErrorCode::IoError,
                              "named runtime mutex returned an invalid lease");
        }
        // WAIT_ABANDONED still owns the mutex. The full manifest, embedded
        // payload, disk integrity, and version validation below is deliberately
        // repeated before any path is returned.
        (void)lease->abandoned();

        auto manifest_result = load_manifest(resources_, product);
        FrpManifest* manifest = frp_value(manifest_result);
        if (manifest == nullptr) {
            return *frp_error(manifest_result);
        }

        auto payloads_result =
            load_and_validate_payloads(resources_, *manifest);
        auto* payloads = frp_value(payloads_result);
        if (payloads == nullptr) {
            return *frp_error(payloads_result);
        }

        // RuntimeLayoutProvider::create is read-only. All embedded bytes have
        // passed size/SHA/PE checks before ensure_directories performs the first
        // filesystem mutation.
        auto layout_result =
            RuntimeLayoutProvider::create(product, root_override_);
        auto* layout = frp_value(layout_result);
        if (layout == nullptr) {
            return *frp_error(layout_result);
        }
        const auto directory_result = layout->ensure_directories();
        if (const auto* error = frp_error(directory_result)) {
            return *error;
        }

        const fs::path runtime_root = layout->paths().runtime_root;
        const std::string version_name = manifest->runtime_directory_name();
        auto ensure_result = file_ops_.ensure_version_directory(
            runtime_root, version_name);
        const auto* ensured_directory = frp_value(ensure_result);
        if (ensured_directory == nullptr) {
            return *frp_error(ensure_result);
        }
        auto canonical_result =
            file_ops_.canonicalize_direct_child_directory(
                runtime_root, *ensured_directory);
        const auto* runtime_directory = frp_value(canonical_result);
        if (runtime_directory == nullptr) {
            return *frp_error(canonical_result);
        }
        if (!runtime_directory->is_absolute() ||
            runtime_directory->filename().string() != version_name) {
            return make_error(
                FrpRuntimeErrorCode::IoError,
                "runtime file operations returned an invalid version directory");
        }

        std::vector<PreparedRuntimeFile> prepared_files;
        prepared_files.reserve(payloads->size());
        for (const VerifiedEmbeddedFile& file : *payloads) {
            bool extracted = false;
            bool repaired = false;
            fs::path final_path;

            auto existing_result = file_ops_.verify_runtime_file(
                runtime_root, version_name, file.entry);
            const auto* existing = frp_value(existing_result);
            if (existing == nullptr) {
                const FrpRuntimeError* error = frp_error(existing_result);
                if (error == nullptr || !repairable_integrity_error(*error)) {
                    return error == nullptr
                               ? internal_exception_error(
                                     "runtime file verification")
                               : *error;
                }
                repaired = true;
            } else if (existing->has_value()) {
                final_path = **existing;
            }

            if (final_path.empty()) {
                auto write_result = file_ops_.write_runtime_file_atomically(
                    runtime_root, version_name, file.entry, file.payload);
                const auto* written = frp_value(write_result);
                if (written == nullptr) {
                    return *frp_error(write_result);
                }
                final_path = *written;
                extracted = true;
            }

            auto validated_path_result = validate_returned_file_path(
                final_path, *runtime_directory, file.entry);
            const auto* validated_path = frp_value(validated_path_result);
            if (validated_path == nullptr) {
                return *frp_error(validated_path_result);
            }

            const auto full_verification = binary_verifier_.verify(
                *validated_path, file.entry, manifest->frp_version);
            if (const auto* error = frp_error(full_verification)) {
                return *error;
            }
            prepared_files.push_back(PreparedRuntimeFile{
                file.entry.kind, *validated_path, extracted, repaired});
        }

        return PreparedRuntime{std::move(*manifest), *runtime_directory,
                               std::move(prepared_files)};
    } catch (...) {
        return internal_exception_error("embedded runtime preparation");
    }
}

FrpResult<FrpSuccess> EmbeddedRuntimeManager::cleanup_inactive_versions(
    ProductKind product, const fs::path& current_runtime_directory,
    const std::vector<fs::path>& active_runtime_directories,
    std::size_t retain_count) {
    try {
        auto lease_result = named_mutex_.acquire(product, kRuntimeMutexTimeout);
        const auto* lease = frp_value(lease_result);
        if (lease == nullptr) {
            return *frp_error(lease_result);
        }
        if (!lease->valid()) {
            return make_error(FrpRuntimeErrorCode::IoError,
                              "named runtime mutex returned an invalid lease");
        }

        auto layout_result =
            RuntimeLayoutProvider::create(product, root_override_);
        auto* layout = frp_value(layout_result);
        if (layout == nullptr) {
            return *frp_error(layout_result);
        }
        const auto ensure_result = layout->ensure_directories();
        if (const auto* error = frp_error(ensure_result)) {
            return *error;
        }
        const fs::path runtime_root = layout->paths().runtime_root;

        auto current_result =
            file_ops_.canonicalize_direct_child_directory(
                runtime_root, current_runtime_directory);
        const auto* current = frp_value(current_result);
        if (current == nullptr) {
            return *frp_error(current_result);
        }

        std::vector<fs::path> active;
        active.reserve(active_runtime_directories.size());
        for (const fs::path& supplied : active_runtime_directories) {
            auto active_result =
                file_ops_.canonicalize_direct_child_directory(runtime_root,
                                                               supplied);
            const auto* canonical = frp_value(active_result);
            if (canonical == nullptr) {
                return *frp_error(active_result);
            }
            if (!contains_path(active, *canonical)) {
                active.push_back(*canonical);
            }
        }

        auto entries_result =
            file_ops_.enumerate_version_directories(runtime_root);
        auto* entries = frp_value(entries_result);
        if (entries == nullptr) {
            return *frp_error(entries_result);
        }

        struct Candidate {
            std::string directory_name;
            fs::path canonical_path;
            fs::file_time_type last_write_time;
        };
        std::vector<Candidate> candidates;
        candidates.reserve(entries->size());

        // Validate every enumerated path before the first destructive call.
        for (const RuntimeVersionDirectory& entry : *entries) {
            if (entry.reparse_point) {
                return make_error(
                    FrpRuntimeErrorCode::IoError,
                    "refusing cleanup while a runtime reparse point exists");
            }
            auto candidate_result =
                file_ops_.canonicalize_direct_child_directory(
                    runtime_root, entry.absolute_path);
            const auto* canonical = frp_value(candidate_result);
            if (canonical == nullptr) {
                return *frp_error(candidate_result);
            }
            if (canonical->filename().string() != entry.directory_name) {
                return make_error(
                    FrpRuntimeErrorCode::IoError,
                    "runtime directory enumeration returned an inconsistent name");
            }
            candidates.push_back(Candidate{entry.directory_name, *canonical,
                                           entry.last_write_time});
        }

        std::vector<Candidate> inactive;
        inactive.reserve(candidates.size());
        for (const Candidate& candidate : candidates) {
            if (same_path(candidate.canonical_path, *current) ||
                contains_path(active, candidate.canonical_path)) {
                continue;
            }
            inactive.push_back(candidate);
        }
        std::sort(inactive.begin(), inactive.end(),
                  [](const Candidate& left, const Candidate& right) {
                      if (left.last_write_time != right.last_write_time) {
                          return left.last_write_time > right.last_write_time;
                      }
                      return left.directory_name < right.directory_name;
                  });

        for (std::size_t index = retain_count; index < inactive.size();
             ++index) {
            const auto removal = file_ops_.remove_version_directory(
                runtime_root, inactive[index].directory_name);
            if (const auto* error = frp_error(removal)) {
                return *error;
            }
        }
        return FrpSuccess{};
    } catch (...) {
        return internal_exception_error("inactive runtime cleanup");
    }
}

}  // namespace rmt::frp
