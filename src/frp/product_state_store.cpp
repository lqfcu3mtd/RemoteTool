#include "rmt/frp/product_state_store.h"

#include <optional>
#include <string>
#include <system_error>
#include <utility>

#include "rmt/common/base64.h"
#include "rmt/config/json_writer.h"
#include "rmt/platform/sha256.h"

namespace rmt::frp {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t kMaximumStateBytes = 4U * 1024U * 1024U;

FrpRuntimeError invalid_argument(std::string message) {
    return {FrpRuntimeErrorCode::InvalidArgument, std::move(message), 0, 0};
}

FrpRuntimeError json_invalid(std::string message) {
    return {FrpRuntimeErrorCode::JsonInvalid, std::move(message), 0, 0};
}

FrpRuntimeError internal_error(std::string message) {
    return {FrpRuntimeErrorCode::InternalError, std::move(message), 0, 0};
}

FrpRuntimeError io_error(std::string message,
                         const std::error_code& error = {}) {
    return {
        FrpRuntimeErrorCode::IoError,
        std::move(message) +
            (error ? ": " + error.message() : std::string()),
        error.value(),
        0,
    };
}

bool is_safe_file_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > 255 || name == "." || name == ".." ||
        name.back() == '.' || name.back() == ' ') {
        return false;
    }
    for (const unsigned char character : name) {
        const bool allowed =
            (character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') || character == '.' ||
            character == '_' || character == '-';
        if (!allowed) {
            return false;
        }
    }

    std::string device_name(name.substr(0, name.find('.')));
    for (char& character : device_name) {
        if (character >= 'a' && character <= 'z') {
            character = static_cast<char>(character - 'a' + 'A');
        }
    }
    if (device_name == "CON" || device_name == "PRN" ||
        device_name == "AUX" || device_name == "NUL") {
        return false;
    }
    if (device_name.size() == 4 && device_name[3] >= '1' &&
        device_name[3] <= '9') {
        const std::string prefix = device_name.substr(0, 3);
        if (prefix == "COM" || prefix == "LPT") {
            return false;
        }
    }
    return true;
}

FrpResult<FrpSuccess> validate_descriptor(
    const RuntimePaths& paths, const ProductStateDescriptor& descriptor) {
    if (paths.state_root.empty() || !paths.state_root.is_absolute()) {
        return invalid_argument("state_root must be an absolute path");
    }
    if (!is_safe_file_name(descriptor.file_name) ||
        fs::path(descriptor.file_name).filename() !=
            fs::path(descriptor.file_name)) {
        return invalid_argument(
            "state file_name must be one safe file-name component");
    }
    if (descriptor.schema_version <= 0) {
        return invalid_argument("state schema_version must be positive");
    }
    if (!descriptor.validate) {
        return invalid_argument("state validator must be provided");
    }

    const auto path_validation =
        platform::validate_no_reparse_points(paths.state_root);
    if (const FrpRuntimeError* error = frp_error(path_validation)) {
        return *error;
    }

    std::error_code error;
    const fs::file_status status = fs::symlink_status(paths.state_root, error);
    if (error) {
        return io_error("could not inspect state_root", error);
    }
    if (!fs::is_directory(status) || fs::is_symlink(status)) {
        return io_error("state_root is not a non-reparse directory");
    }
    return FrpSuccess{};
}

FrpResult<std::optional<std::string>> read_bounded_file(
    const fs::path& path) {
    return platform::read_file_bounded_no_reparse(path, kMaximumStateBytes);
}

FrpResult<FrpSuccess> write_state(platform::IAtomicFileWriter& writer,
                                  const fs::path& path,
                                  std::string_view bytes) {
    try {
        return writer.write(path, bytes);
    } catch (...) {
        return internal_error("atomic state writer raised an exception");
    }
}

FrpResult<LoadedProductState> parse_and_validate(
    std::string_view json, StateOrigin origin,
    const ProductStateDescriptor& descriptor) {
    if (json.size() > kMaximumStateBytes) {
        return json_invalid("state JSON exceeds the 4 MiB limit");
    }

    config::JsonParseResult parse_result = config::parse_json(json);
    const config::JsonValue* parsed =
        config::try_get_json_value(parse_result);
    if (parsed == nullptr) {
        const config::JsonParseError* parse_error =
            config::try_get_json_error(parse_result);
        std::string message = "invalid state JSON";
        if (parse_error != nullptr) {
            message += " at line " + std::to_string(parse_error->line) +
                       ", column " +
                       std::to_string(parse_error->column) + ": " +
                       parse_error->reason;
        }
        return json_invalid(std::move(message));
    }
    if (!parsed->is_object()) {
        return json_invalid("state JSON root must be an object");
    }

    const config::JsonValue* schema = parsed->find("schema_version");
    const std::optional<long long> schema_value =
        schema == nullptr ? std::nullopt : schema->as_int();
    if (!schema_value.has_value() ||
        *schema_value != descriptor.schema_version) {
        return json_invalid(
            "state schema_version is missing, has the wrong type, or is not " +
            std::to_string(descriptor.schema_version));
    }

    FrpResult<FrpSuccess> validation = FrpSuccess{};
    try {
        validation = descriptor.validate(*parsed);
    } catch (...) {
        return internal_error("product state validator raised an exception");
    }
    if (const FrpRuntimeError* error = frp_error(validation)) {
        return *error;
    }

    std::string canonical = config::write_json(*parsed);
    if (canonical.empty()) {
        return json_invalid("state JSON could not be serialized canonically");
    }

    return LoadedProductState{*parsed, std::move(canonical), origin};
}

FrpResult<FrpSuccess> ensure_backup_directory(const fs::path& path) {
    const auto path_validation = platform::validate_no_reparse_points(path);
    if (const FrpRuntimeError* error = frp_error(path_validation)) {
        return *error;
    }

    std::error_code status_error;
    fs::file_status status = fs::symlink_status(path, status_error);
    if (!status_error && status.type() != fs::file_type::not_found) {
        if (!fs::is_directory(status) || fs::is_symlink(status)) {
            return io_error(
                "migration-backups is not a non-reparse directory");
        }
        return FrpSuccess{};
    }
    if (status_error &&
        status_error != std::errc::no_such_file_or_directory) {
        return io_error("could not inspect migration-backups", status_error);
    }

    std::error_code create_error;
    if (!fs::create_directory(path, create_error) && create_error) {
        return io_error("could not create migration-backups", create_error);
    }

    status_error.clear();
    const auto created_path_validation =
        platform::validate_no_reparse_points(path);
    if (const FrpRuntimeError* error = frp_error(created_path_validation)) {
        return *error;
    }
    status = fs::symlink_status(path, status_error);
    if (status_error || !fs::is_directory(status) || fs::is_symlink(status)) {
        return io_error("created migration-backups could not be validated",
                        status_error);
    }
    return FrpSuccess{};
}

FrpRuntimeError secret_error(std::string operation,
                             const security::SecretError& error) {
    return {
        FrpRuntimeErrorCode::IoError,
        std::move(operation) + ": " + error.reason,
        0,
        0,
    };
}

}  // namespace

FrpResult<LoadedProductState> ProductStateStore::load() {
    const auto descriptor_validation =
        validate_descriptor(paths_, descriptor_);
    if (const FrpRuntimeError* error = frp_error(descriptor_validation)) {
        return *error;
    }

    const fs::path private_path =
        (paths_.state_root / descriptor_.file_name).lexically_normal();
    auto private_result = read_bounded_file(private_path);
    std::optional<std::string>* private_bytes = frp_value(private_result);
    if (private_bytes == nullptr) {
        return *frp_error(private_result);
    }
    if (private_bytes->has_value()) {
        return parse_and_validate(**private_bytes, StateOrigin::PrivateState,
                                  descriptor_);
    }

    for (const fs::path& candidate : descriptor_.legacy_candidates) {
        if (candidate.empty() || !candidate.is_absolute() ||
            !is_safe_file_name(candidate.filename().string())) {
            return invalid_argument(
                "legacy candidate must be an absolute path with a safe file "
                "name");
        }

        auto legacy_result = read_bounded_file(candidate);
        std::optional<std::string>* legacy_bytes = frp_value(legacy_result);
        if (legacy_bytes == nullptr) {
            return *frp_error(legacy_result);
        }
        if (!legacy_bytes->has_value()) {
            continue;
        }

        auto loaded_result = parse_and_validate(
            **legacy_bytes, StateOrigin::MigratedLegacy, descriptor_);
        LoadedProductState* loaded = frp_value(loaded_result);
        if (loaded == nullptr) {
            return *frp_error(loaded_result);
        }

        auto hash_result = platform::sha256_bytes(**legacy_bytes);
        const platform::Sha256Digest* digest = frp_value(hash_result);
        if (digest == nullptr) {
            return *frp_error(hash_result);
        }

        const fs::path backup_directory =
            paths_.state_root / "migration-backups";
        const auto directory_result =
            ensure_backup_directory(backup_directory);
        if (const FrpRuntimeError* error = frp_error(directory_result)) {
            return *error;
        }

        std::string backup_prefix = candidate.filename().string();
        if (backup_prefix.size() > 186U) {
            backup_prefix.resize(186U);
        }
        const std::string backup_name = backup_prefix + "." +
            platform::sha256_hex(*digest) + ".bak";
        const fs::path backup_path = backup_directory / backup_name;
        auto existing_backup_result = read_bounded_file(backup_path);
        std::optional<std::string>* existing_backup =
            frp_value(existing_backup_result);
        if (existing_backup == nullptr) {
            return *frp_error(existing_backup_result);
        }
        if (existing_backup->has_value()) {
            if (**existing_backup != **legacy_bytes) {
                return io_error(
                    "existing migration backup does not match its SHA-256 "
                    "name");
            }
        } else {
            const auto backup_write =
                write_state(writer_, backup_path, **legacy_bytes);
            if (const FrpRuntimeError* error = frp_error(backup_write)) {
                return *error;
            }
        }

        const auto state_write =
            write_state(writer_, private_path, loaded->canonical_json);
        if (const FrpRuntimeError* error = frp_error(state_write)) {
            return *error;
        }
        return std::move(*loaded);
    }

    return parse_and_validate(descriptor_.embedded_default_json,
                              StateOrigin::EmbeddedDefaults, descriptor_);
}

FrpResult<FrpSuccess> ProductStateStore::save(std::string_view json) {
    const auto descriptor_validation =
        validate_descriptor(paths_, descriptor_);
    if (const FrpRuntimeError* error = frp_error(descriptor_validation)) {
        return *error;
    }

    auto loaded_result =
        parse_and_validate(json, StateOrigin::PrivateState, descriptor_);
    LoadedProductState* loaded = frp_value(loaded_result);
    if (loaded == nullptr) {
        return *frp_error(loaded_result);
    }

    const fs::path private_path =
        (paths_.state_root / descriptor_.file_name).lexically_normal();
    return write_state(writer_, private_path, loaded->canonical_json);
}

FrpResult<config::JsonValue> StateSecretCodec::protect_to_json(
    const std::uint8_t* data, std::size_t length) {
    security::ProtectResult protected_result = store_.protect(data, length);
    const security::ProtectedSecret* protected_secret =
        security::try_get_protected(protected_result);
    if (protected_secret == nullptr) {
        return secret_error("secret protection failed",
                            *security::try_get_protect_error(protected_result));
    }
    if (protected_secret->store_kind != "dpapi") {
        return invalid_argument(
            "secret store returned non-dpapi protected material");
    }

    common::Base64EncodeResult encoded_result = common::base64_encode(
        protected_secret->blob.data(), protected_secret->blob.size());
    const std::string* encoded =
        common::base64_encoded_value(encoded_result);
    if (encoded == nullptr) {
        const common::Base64Error* error = common::base64_error(encoded_result);
        return json_invalid("protected secret Base64 encoding failed: " +
                            (error == nullptr ? std::string("unknown error")
                                              : error->message));
    }

    config::JsonObject object;
    object.emplace_back("kind", config::JsonValue::make_string("dpapi"));
    object.emplace_back("blob", config::JsonValue::make_string(*encoded));
    return config::JsonValue::make_object(std::move(object));
}

FrpResult<std::vector<std::uint8_t>> StateSecretCodec::unprotect_from_json(
    const config::JsonValue& value) {
    const config::JsonObject* object = value.try_as_object();
    if (object == nullptr || object->size() != 2) {
        return json_invalid(
            "protected secret must be an object containing exactly kind and "
            "blob");
    }

    const config::JsonValue* kind_value = value.find("kind");
    const config::JsonValue* blob_value = value.find("blob");
    const std::string* kind =
        kind_value == nullptr ? nullptr : kind_value->try_as_string();
    const std::string* blob =
        blob_value == nullptr ? nullptr : blob_value->try_as_string();
    if (kind == nullptr || blob == nullptr) {
        return json_invalid(
            "protected secret kind and blob must both be strings");
    }
    if (*kind != "dpapi") {
        return json_invalid("protected secret kind must be 'dpapi'");
    }

    common::Base64DecodeResult decoded_result = common::base64_decode(*blob);
    std::vector<std::uint8_t>* decoded =
        common::base64_decoded_value(decoded_result);
    if (decoded == nullptr) {
        const common::Base64Error* error = common::base64_error(decoded_result);
        return json_invalid("protected secret blob is not strict Base64: " +
                            (error == nullptr ? std::string("unknown error")
                                              : error->message));
    }

    security::ProtectedSecret protected_secret;
    protected_secret.blob = std::move(*decoded);
    protected_secret.store_kind = "dpapi";
    security::UnprotectResult plaintext_result =
        store_.unprotect(protected_secret);
    std::vector<std::uint8_t>* plaintext =
        security::try_get_plaintext(plaintext_result);
    if (plaintext == nullptr) {
        return secret_error(
            "secret unprotection failed",
            *security::try_get_unprotect_error(plaintext_result));
    }
    return std::move(*plaintext);
}

}  // namespace rmt::frp
