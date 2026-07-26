#include "rmt/frp/frp_manifest.h"

#include <algorithm>
#include <array>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "rmt/config/strict_json.h"

namespace rmt::frp {
namespace {

using config::JsonObject;
using config::JsonValue;

constexpr int kSchemaVersion = 1;
constexpr std::string_view kFrpVersion = "0.69.1";
constexpr std::string_view kUpstreamCommit =
    "8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb";
constexpr std::string_view kTarget = "windows-amd64";

FrpRuntimeError make_manifest_error(std::string_view path,
                                    std::string_view reason) {
    std::string message;
    if (path.empty()) {
        message = "manifest";
    } else {
        message.assign(path);
    }
    message += ": ";
    message.append(reason);
    return {FrpRuntimeErrorCode::ManifestInvalid, std::move(message), 0, 0};
}

FrpRuntimeError make_argument_error(std::string_view reason) {
    return {FrpRuntimeErrorCode::InvalidArgument,
            std::string("required_binary_set: ") + std::string(reason), 0, 0};
}

bool is_allowed_key(std::string_view key,
                    const std::vector<std::string_view>& allowed) {
    for (const std::string_view candidate : allowed) {
        if (candidate == key) {
            return true;
        }
    }
    return false;
}

FrpResult<FrpSuccess> reject_unknown_fields(
    const JsonObject& object, const std::vector<std::string_view>& allowed,
    std::string_view path) {
    for (const auto& member : object) {
        if (!is_allowed_key(member.first, allowed)) {
            std::string field_path;
            if (!path.empty()) {
                field_path.assign(path);
                field_path.push_back('.');
            }
            field_path += member.first;
            return make_manifest_error(field_path, "unknown field");
        }
    }
    return FrpSuccess{};
}

const FrpRuntimeError* error_from(const FrpResult<FrpSuccess>& result) {
    return frp_error(result);
}

bool decode_lowercase_sha256(std::string_view text,
                             platform::Sha256Digest& digest) noexcept {
    if (text.size() != digest.size() * 2U) {
        return false;
    }

    auto hex_value = [](char value) -> int {
        if (value >= '0' && value <= '9') {
            return value - '0';
        }
        if (value >= 'a' && value <= 'f') {
            return 10 + value - 'a';
        }
        return -1;
    };

    for (std::size_t index = 0; index < digest.size(); ++index) {
        const int high = hex_value(text[index * 2U]);
        const int low = hex_value(text[index * 2U + 1U]);
        if (high < 0 || low < 0) {
            return false;
        }
        digest[index] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return true;
}

std::string indexed_path(std::size_t index, std::string_view field = {}) {
    std::string path = "files[" + std::to_string(index) + "]";
    if (!field.empty()) {
        path.push_back('.');
        path.append(field);
    }
    return path;
}

FrpResult<const JsonValue*> required_field(const JsonValue& object,
                                           std::string_view field,
                                           std::string_view path_prefix) {
    const JsonValue* value = object.find(field);
    if (value != nullptr) {
        return value;
    }

    std::string path;
    if (!path_prefix.empty()) {
        path.assign(path_prefix);
        path.push_back('.');
    }
    path.append(field);
    return make_manifest_error(path, "missing required field");
}

FrpResult<std::string> required_string(const JsonValue& object,
                                       std::string_view field,
                                       std::string_view path_prefix) {
    const auto field_result = required_field(object, field, path_prefix);
    const JsonValue* const* field_value = frp_value(field_result);
    if (field_value == nullptr) {
        return *frp_error(field_result);
    }
    if (!(*field_value)->is_string()) {
        std::string path;
        if (!path_prefix.empty()) {
            path.assign(path_prefix);
            path.push_back('.');
        }
        path.append(field);
        return make_manifest_error(path, "must be a string");
    }
    return *(*field_value)->try_as_string();
}

FrpResult<long long> required_integer(const JsonValue& object,
                                      std::string_view field,
                                      std::string_view path_prefix) {
    const auto field_result = required_field(object, field, path_prefix);
    const JsonValue* const* field_value = frp_value(field_result);
    if (field_value == nullptr) {
        return *frp_error(field_result);
    }
    if (!(*field_value)->is_int()) {
        std::string path;
        if (!path_prefix.empty()) {
            path.assign(path_prefix);
            path.push_back('.');
        }
        path.append(field);
        return make_manifest_error(path, "must be an integer");
    }
    return (*field_value)->as_int().value();
}

bool is_known_binary(FrpBinaryKind kind) noexcept {
    return kind == FrpBinaryKind::Frpc || kind == FrpBinaryKind::Frps;
}

FrpResult<FrpSuccess> validate_required_binaries(
    const RequiredBinarySet& required_binaries) {
    if (required_binaries.empty()) {
        return make_argument_error("must not be empty");
    }

    bool has_frpc = false;
    bool has_frps = false;
    for (const FrpBinaryKind kind : required_binaries) {
        if (!is_known_binary(kind)) {
            return make_argument_error("contains an unknown binary kind");
        }
        bool& seen = kind == FrpBinaryKind::Frpc ? has_frpc : has_frps;
        if (seen) {
            return make_argument_error("contains a duplicate binary kind");
        }
        seen = true;
    }
    return FrpSuccess{};
}

FrpResult<FrpBinaryKind> parse_binary_kind(std::string_view text,
                                           std::string_view path) {
    if (text == "frpc") {
        return FrpBinaryKind::Frpc;
    }
    if (text == "frps") {
        return FrpBinaryKind::Frps;
    }
    return make_manifest_error(path, "must be frpc or frps");
}

FrpResult<FrpManifestFile> parse_file_entry(
    const JsonValue& value, std::size_t index,
    std::unordered_set<std::uint32_t>& resource_ids,
    std::array<bool, 2>& seen_kinds) {
    const std::string base_path = indexed_path(index);
    if (!value.is_object()) {
        return make_manifest_error(base_path, "must be an object");
    }

    static const std::vector<std::string_view> kAllowedFields = {
        "kind", "resource_id", "file_name", "size", "sha256"};
    const auto unknown_result = reject_unknown_fields(
        *value.try_as_object(), kAllowedFields, base_path);
    if (const FrpRuntimeError* error = error_from(unknown_result)) {
        return *error;
    }

    FrpManifestFile file;

    const auto kind_text_result = required_string(value, "kind", base_path);
    const std::string* kind_text = frp_value(kind_text_result);
    if (kind_text == nullptr) {
        return *frp_error(kind_text_result);
    }
    const auto kind_result = parse_binary_kind(*kind_text, base_path + ".kind");
    const FrpBinaryKind* kind = frp_value(kind_result);
    if (kind == nullptr) {
        return *frp_error(kind_result);
    }
    file.kind = *kind;
    const std::size_t kind_index =
        file.kind == FrpBinaryKind::Frpc ? 0U : 1U;
    if (seen_kinds[kind_index]) {
        return make_manifest_error(base_path + ".kind",
                                   "duplicate binary kind");
    }
    seen_kinds[kind_index] = true;

    const auto resource_id_result =
        required_integer(value, "resource_id", base_path);
    const long long* resource_id = frp_value(resource_id_result);
    if (resource_id == nullptr) {
        return *frp_error(resource_id_result);
    }
    if (*resource_id <= 0 ||
        static_cast<unsigned long long>(*resource_id) >
            std::numeric_limits<std::uint16_t>::max()) {
        return make_manifest_error(base_path + ".resource_id",
                                   "must be in range 1-65535");
    }
    file.resource_id = static_cast<std::uint32_t>(*resource_id);
    if (!resource_ids.insert(file.resource_id).second) {
        return make_manifest_error(base_path + ".resource_id",
                                   "duplicate resource_id");
    }

    const auto file_name_result =
        required_string(value, "file_name", base_path);
    const std::string* file_name = frp_value(file_name_result);
    if (file_name == nullptr) {
        return *frp_error(file_name_result);
    }
    if (file_name->find('/') != std::string::npos ||
        file_name->find('\\') != std::string::npos) {
        return make_manifest_error(base_path + ".file_name",
                                   "must be a basename without a path");
    }
    const std::string_view expected_name = binary_file_name(file.kind);
    if (*file_name != expected_name) {
        return make_manifest_error(base_path + ".file_name",
                                   "does not match binary kind");
    }
    file.file_name = *file_name;

    const auto size_result = required_integer(value, "size", base_path);
    const long long* size = frp_value(size_result);
    if (size == nullptr) {
        return *frp_error(size_result);
    }
    if (*size <= 0) {
        return make_manifest_error(base_path + ".size", "must be > 0");
    }
    file.size = static_cast<std::uint64_t>(*size);

    const auto sha_result = required_string(value, "sha256", base_path);
    const std::string* sha = frp_value(sha_result);
    if (sha == nullptr) {
        return *frp_error(sha_result);
    }
    if (!decode_lowercase_sha256(*sha, file.sha256)) {
        return make_manifest_error(
            base_path + ".sha256",
            "must be exactly 64 lowercase hexadecimal characters");
    }

    return file;
}

FrpResult<FrpSuccess> validate_exact_binary_set(
    const FrpManifest& manifest,
    const RequiredBinarySet& required_binaries) {
    for (const FrpBinaryKind required : required_binaries) {
        if (manifest.find(required) == nullptr) {
            return make_manifest_error(
                binary_file_name(required).substr(0, 4),
                "required binary is missing");
        }
    }

    for (const FrpManifestFile& file : manifest.files) {
        if (std::find(required_binaries.begin(), required_binaries.end(),
                      file.kind) == required_binaries.end()) {
            return make_manifest_error(binary_file_name(file.kind).substr(0, 4),
                                       "binary is not allowed for this role");
        }
    }

    if (manifest.files.size() != required_binaries.size()) {
        return make_manifest_error("files",
                                   "must exactly match required_binary_set");
    }
    return FrpSuccess{};
}

std::string bundle_hash_input(const FrpManifest& manifest) {
    std::vector<const FrpManifestFile*> sorted_files;
    sorted_files.reserve(manifest.files.size());
    for (const FrpManifestFile& file : manifest.files) {
        sorted_files.push_back(&file);
    }
    std::sort(sorted_files.begin(), sorted_files.end(),
              [](const FrpManifestFile* left,
                 const FrpManifestFile* right) {
                  return binary_file_name(left->kind) <
                         binary_file_name(right->kind);
              });

    std::string input;
    for (const FrpManifestFile* file : sorted_files) {
        const std::string_view kind_name =
            file->kind == FrpBinaryKind::Frpc ? "frpc" : "frps";
        input.append(kind_name);
        input.push_back(':');
        input += std::to_string(file->size);
        input.push_back(':');
        input += platform::sha256_hex(file->sha256);
        input.push_back('\n');
    }
    return input;
}

}  // namespace

const FrpManifestFile* FrpManifest::find(FrpBinaryKind kind) const noexcept {
    for (const FrpManifestFile& file : files) {
        if (file.kind == kind) {
            return &file;
        }
    }
    return nullptr;
}

std::string FrpManifest::runtime_directory_name() const {
    return frp_version + "_" + platform::sha256_hex(bundle_sha256);
}

RequiredBinarySet required_binary_set(ProductKind product) {
    switch (product) {
        case ProductKind::RemoteM:
            return {FrpBinaryKind::Frpc, FrpBinaryKind::Frps};
        case ProductKind::RemoteS:
            return {FrpBinaryKind::Frps};
        case ProductKind::RemoteE:
            return {FrpBinaryKind::Frpc};
    }
    return {};
}

FrpResult<FrpManifest> parse_frp_manifest(
    std::string_view json, const RequiredBinarySet& required_binaries) {
    const auto required_result = validate_required_binaries(required_binaries);
    if (const FrpRuntimeError* error = error_from(required_result)) {
        return *error;
    }

    const config::JsonParseResult parse_result = config::parse_json(json);
    const JsonValue* root = config::try_get_json_value(parse_result);
    if (root == nullptr) {
        const config::JsonParseError* parse_error =
            config::try_get_json_error(parse_result);
        std::string reason = "invalid JSON";
        if (parse_error != nullptr && !parse_error->reason.empty()) {
            reason += " at byte " + std::to_string(parse_error->offset) +
                      ": " + parse_error->reason;
        }
        return make_manifest_error("json", reason);
    }
    if (!root->is_object()) {
        return make_manifest_error("manifest", "root must be an object");
    }

    static const std::vector<std::string_view> kAllowedFields = {
        "schema_version", "frp_version", "upstream_commit", "target",
        "bundle_sha256", "files"};
    const auto unknown_result = reject_unknown_fields(
        *root->try_as_object(), kAllowedFields, {});
    if (const FrpRuntimeError* error = error_from(unknown_result)) {
        return *error;
    }

    FrpManifest manifest;

    const auto schema_result = required_integer(*root, "schema_version", {});
    const long long* schema = frp_value(schema_result);
    if (schema == nullptr) {
        return *frp_error(schema_result);
    }
    if (*schema != kSchemaVersion) {
        return make_manifest_error("schema_version", "must be 1");
    }
    manifest.schema_version = kSchemaVersion;

    const auto version_result = required_string(*root, "frp_version", {});
    const std::string* version = frp_value(version_result);
    if (version == nullptr) {
        return *frp_error(version_result);
    }
    if (*version != kFrpVersion) {
        return make_manifest_error("frp_version", "must be 0.69.1");
    }
    manifest.frp_version = *version;

    const auto commit_result = required_string(*root, "upstream_commit", {});
    const std::string* commit = frp_value(commit_result);
    if (commit == nullptr) {
        return *frp_error(commit_result);
    }
    if (*commit != kUpstreamCommit) {
        return make_manifest_error(
            "upstream_commit",
            "must match pinned 8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb");
    }
    manifest.upstream_commit = *commit;

    const auto target_result = required_string(*root, "target", {});
    const std::string* target = frp_value(target_result);
    if (target == nullptr) {
        return *frp_error(target_result);
    }
    if (*target != kTarget) {
        return make_manifest_error("target", "must be windows-amd64");
    }
    manifest.target = *target;

    const auto bundle_result = required_string(*root, "bundle_sha256", {});
    const std::string* bundle = frp_value(bundle_result);
    if (bundle == nullptr) {
        return *frp_error(bundle_result);
    }
    if (!decode_lowercase_sha256(*bundle, manifest.bundle_sha256)) {
        return make_manifest_error(
            "bundle_sha256",
            "must be exactly 64 lowercase hexadecimal characters");
    }

    const auto files_result = required_field(*root, "files", {});
    const JsonValue* const* files_value = frp_value(files_result);
    if (files_value == nullptr) {
        return *frp_error(files_result);
    }
    if (!(*files_value)->is_array()) {
        return make_manifest_error("files", "must be an array");
    }

    const config::JsonArray& files = *(*files_value)->try_as_array();
    manifest.files.reserve(files.size());
    std::unordered_set<std::uint32_t> resource_ids;
    std::array<bool, 2> seen_kinds = {false, false};
    for (std::size_t index = 0; index < files.size(); ++index) {
        auto file_result =
            parse_file_entry(files[index], index, resource_ids, seen_kinds);
        FrpManifestFile* file = frp_value(file_result);
        if (file == nullptr) {
            return *frp_error(file_result);
        }
        manifest.files.push_back(std::move(*file));
    }

    const auto set_result =
        validate_exact_binary_set(manifest, required_binaries);
    if (const FrpRuntimeError* error = error_from(set_result)) {
        return *error;
    }

    const std::string bundle_input = bundle_hash_input(manifest);
    const auto computed_result = platform::sha256_bytes(bundle_input);
    const platform::Sha256Digest* computed = frp_value(computed_result);
    if (computed == nullptr) {
        return *frp_error(computed_result);
    }
    if (*computed != manifest.bundle_sha256) {
        return make_manifest_error("bundle_sha256",
                                   "does not match manifest file entries");
    }

    return manifest;
}

}  // namespace rmt::frp
