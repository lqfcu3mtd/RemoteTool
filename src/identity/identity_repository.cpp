#include "rmt/identity/identity_repository.h"

#include <algorithm>
#include <limits>
#include <utility>

#include "rmt/common/base64.h"
#include "rmt/config/json_writer.h"
#include "rmt/security/windows_tls_identity.h"

namespace rmt::identity {
namespace {

constexpr char kStateFileName[] = "identity-bindings.json";
constexpr std::size_t kMaximumBindings = 4096U;

IdentityRepositoryError repository_error(IdentityRepositoryErrorCode code,
                                         std::string message) {
    return {code, std::move(message)};
}

PairingError pairing_error(PairingErrorCode code, std::string message) {
    return {code, std::move(message)};
}

frp::FrpRuntimeError invalid_json(std::string message) {
    return {frp::FrpRuntimeErrorCode::JsonInvalid, std::move(message), 0, 0};
}

template <std::size_t Size>
bool all_zero(const std::array<std::uint8_t, Size>& bytes) noexcept {
    std::uint8_t combined = 0;
    for (const std::uint8_t value : bytes) {
        combined = static_cast<std::uint8_t>(combined | value);
    }
    return combined == 0;
}

char hex_digit(std::uint8_t value) noexcept {
    return value < 10U ? static_cast<char>('0' + value)
                       : static_cast<char>('a' + value - 10U);
}

template <std::size_t Size>
std::string encode_hex(const std::array<std::uint8_t, Size>& bytes) {
    std::string result(Size * 2U, '0');
    for (std::size_t index = 0; index < Size; ++index) {
        result[index * 2U] = hex_digit(bytes[index] >> 4U);
        result[index * 2U + 1U] = hex_digit(bytes[index] & 0x0FU);
    }
    return result;
}

int hex_value(char value) noexcept {
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    return -1;
}

template <std::size_t Size>
bool decode_hex(std::string_view text,
                std::array<std::uint8_t, Size>& output) noexcept {
    if (text.size() != Size * 2U) {
        return false;
    }
    for (std::size_t index = 0; index < Size; ++index) {
        const int high = hex_value(text[index * 2U]);
        const int low = hex_value(text[index * 2U + 1U]);
        if (high < 0 || low < 0) {
            return false;
        }
        output[index] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return true;
}

const char* role_name(IdentityRole role) noexcept {
    switch (role) {
        case IdentityRole::RemoteM:
            return "remote_m";
        case IdentityRole::RemoteE:
            return "remote_e";
        case IdentityRole::RemoteS:
            return "remote_s";
    }
    return "";
}

char role_marker(IdentityRole role) noexcept {
    return role == IdentityRole::RemoteM
               ? 'm'
               : (role == IdentityRole::RemoteE ? 'e' : 's');
}

std::optional<IdentityRole> parse_role(std::string_view role) noexcept {
    if (role == "remote_m") {
        return IdentityRole::RemoteM;
    }
    if (role == "remote_e") {
        return IdentityRole::RemoteE;
    }
    if (role == "remote_s") {
        return IdentityRole::RemoteS;
    }
    return std::nullopt;
}

security::PersistentIdentityRole persistent_role(IdentityRole role) noexcept {
    return role == IdentityRole::RemoteM
               ? security::PersistentIdentityRole::RemoteM
               : (role == IdentityRole::RemoteE
                      ? security::PersistentIdentityRole::RemoteE
                      : security::PersistentIdentityRole::RemoteS);
}

config::JsonValue encode_public_identity(const PublicIdentity& identity) {
    const common::Base64EncodeResult encoded_der = common::base64_encode(
        identity.canonical_spki_der.data(),
        identity.canonical_spki_der.size());
    const std::string* der_text = common::base64_encoded_value(encoded_der);
    config::JsonObject object;
    object.emplace_back("algorithm",
                        config::JsonValue::make_string("ecdsa-p256"));
    object.emplace_back(
        "spki_sha256",
        config::JsonValue::make_string(encode_hex(identity.spki_sha256)));
    object.emplace_back(
        "spki_der",
        config::JsonValue::make_string(der_text == nullptr ? std::string()
                                                           : *der_text));
    return config::JsonValue::make_object(std::move(object));
}

bool decode_public_identity(const config::JsonValue* value,
                            PublicIdentity& output) noexcept {
    const config::JsonObject* object =
        value == nullptr ? nullptr : value->try_as_object();
    if (object == nullptr || object->size() != 3U) {
        return false;
    }
    const config::JsonValue* algorithm_value = value->find("algorithm");
    const config::JsonValue* pin_value = value->find("spki_sha256");
    const config::JsonValue* der_value = value->find("spki_der");
    const std::string* algorithm = algorithm_value == nullptr
                                       ? nullptr
                                       : algorithm_value->try_as_string();
    const std::string* pin =
        pin_value == nullptr ? nullptr : pin_value->try_as_string();
    const std::string* der_text =
        der_value == nullptr ? nullptr : der_value->try_as_string();
    common::Base64DecodeResult der_result =
        der_text == nullptr
            ? common::Base64DecodeResult{common::Base64Error{}}
            : common::base64_decode(*der_text);
    std::vector<std::uint8_t>* der = common::base64_decoded_value(der_result);
    if (algorithm == nullptr || *algorithm != "ecdsa-p256" ||
        pin == nullptr || !decode_hex(*pin, output.spki_sha256) ||
        der == nullptr) {
        return false;
    }
    output.algorithm = IdentityAlgorithm::EcdsaP256;
    output.canonical_spki_der = std::move(*der);
    return validate_public_identity(output);
}

bool locator_matches(const LocalIdentityRecord& record) noexcept {
    const std::string prefix =
        std::string("rmt-id-v1-") + role_marker(record.role) + "-";
    return record.key_locator.size() == prefix.size() + 32U &&
           record.key_locator.compare(0, prefix.size(), prefix) == 0 &&
           record.key_locator.compare(prefix.size(), 32U,
                                      encode_hex(record.internal_id)) == 0;
}

std::optional<LocalIdentityRecord> derive_local_identity(
    const IdentityBinding& binding) {
    LocalIdentityRecord result;
    result.role = binding.local_role;
    result.key_locator = binding.local_key_reference;
    result.public_identity =
        binding.local_role == IdentityRole::RemoteM
            ? binding.remote_m_identity
            : binding.peer_identity;
    const std::string prefix =
        std::string("rmt-id-v1-") + role_marker(result.role) + "-";
    if (result.key_locator.size() != prefix.size() + 32U ||
        result.key_locator.compare(0, prefix.size(), prefix) != 0 ||
        !decode_hex(std::string_view(result.key_locator).substr(prefix.size()),
                    result.internal_id) ||
        all_zero(result.internal_id)) {
        return std::nullopt;
    }
    return result;
}

frp::FrpResult<frp::FrpSuccess> validate_state_json(
    const config::JsonValue& root) {
    const config::JsonObject* object = root.try_as_object();
    if (object == nullptr || object->size() != 3U ||
        root.find("schema_version") == nullptr ||
        root.find("local_identity") == nullptr ||
        root.find("bindings") == nullptr) {
        return invalid_json(
            "identity state must contain exactly schema_version, "
            "local_identity, and bindings");
    }
    const config::JsonValue* local = root.find("local_identity");
    if (!local->is_null()) {
        const config::JsonObject* local_object = local->try_as_object();
        if (local_object == nullptr || local_object->size() != 5U) {
            return invalid_json(
                "local_identity must be null or contain exactly five fields");
        }
        const config::JsonValue* role = local->find("role");
        const config::JsonValue* internal_id = local->find("internal_id");
        const config::JsonValue* locator = local->find("key_locator");
        const config::JsonValue* public_identity =
            local->find("public_identity");
        const config::JsonValue* export_policy =
            local->find("allow_encrypted_export");
        if (role == nullptr || !role->is_string() || internal_id == nullptr ||
            !internal_id->is_string() || locator == nullptr ||
            !locator->is_string() || public_identity == nullptr ||
            export_policy == nullptr || !export_policy->is_bool()) {
            return invalid_json("local_identity field types are invalid");
        }
    }
    const config::JsonArray* bindings =
        root.find("bindings")->try_as_array();
    if (bindings == nullptr || bindings->size() > kMaximumBindings) {
        return invalid_json("bindings must be an array of at most 4096 items");
    }
    for (const config::JsonValue& binding : *bindings) {
        const config::JsonObject* wrapper = binding.try_as_object();
        if (wrapper == nullptr || wrapper->size() != 2U) {
            return invalid_json(
                "each stored binding must contain exactly status and binding");
        }
        const config::JsonValue* status_value = binding.find("status");
        const std::string* status = status_value == nullptr
                                        ? nullptr
                                        : status_value->try_as_string();
        const config::JsonValue* payload = binding.find("binding");
        if (status == nullptr || (*status != "pending" && *status != "active") ||
            payload == nullptr || !payload->is_object()) {
            return invalid_json("stored binding status or payload is invalid");
        }
        const std::string encoded = config::write_json(*payload);
        if (encoded.empty() ||
            !std::holds_alternative<IdentityBinding>(
                decode_identity_binding(encoded))) {
            return invalid_json("a persisted identity binding is invalid");
        }
    }
    return frp::FrpSuccess{};
}

frp::ProductStateDescriptor make_descriptor() {
    frp::ProductStateDescriptor descriptor;
    descriptor.file_name = kStateFileName;
    descriptor.schema_version = 1;
    descriptor.embedded_default_json =
        "{\"schema_version\":1,\"local_identity\":null,\"bindings\":[]}";
    descriptor.validate = validate_state_json;
    return descriptor;
}

IdentityRepositoryLoadResult decode_state(const config::JsonValue& root) {
    IdentityRepositoryState state;
    const config::JsonValue* local = root.find("local_identity");
    if (local != nullptr && !local->is_null()) {
        LocalIdentityRecord record;
        const std::string* role_text = local->find("role")->try_as_string();
        const std::string* id_text =
            local->find("internal_id")->try_as_string();
        const std::string* locator =
            local->find("key_locator")->try_as_string();
        const std::optional<IdentityRole> role =
            role_text == nullptr ? std::nullopt : parse_role(*role_text);
        const std::optional<bool> export_policy =
            local->find("allow_encrypted_export")->as_bool();
        if (!role.has_value() || id_text == nullptr || locator == nullptr ||
            !decode_hex(*id_text, record.internal_id) ||
            all_zero(record.internal_id) || !export_policy.has_value() ||
            *export_policy ||
            !decode_public_identity(local->find("public_identity"),
                                    record.public_identity)) {
            return repository_error(IdentityRepositoryErrorCode::InvalidState,
                                    "local identity schema or policy is invalid");
        }
        record.role = *role;
        record.key_locator = *locator;
        record.allow_encrypted_export = *export_policy;
        if (!locator_matches(record)) {
            return repository_error(IdentityRepositoryErrorCode::InvalidState,
                                    "local identity locator does not match its role and internal id");
        }
        state.local_identity = std::move(record);
    }

    const config::JsonArray* bindings = root.find("bindings")->try_as_array();
    for (const config::JsonValue& value : *bindings) {
        const std::string* status = value.find("status")->try_as_string();
        IdentityBindingResult decoded =
            decode_identity_binding(config::write_json(*value.find("binding")));
        IdentityBinding* binding = std::get_if<IdentityBinding>(&decoded);
        if (binding == nullptr) {
            return repository_error(IdentityRepositoryErrorCode::InvalidState,
                                    "persisted binding could not be decoded");
        }
        if (*status == "active") {
            state.bindings.push_back(std::move(*binding));
        } else {
            state.pending_bindings.push_back(std::move(*binding));
        }
    }

    std::vector<const IdentityBinding*> all_bindings;
    all_bindings.reserve(state.bindings.size() + state.pending_bindings.size());
    for (const IdentityBinding& binding : state.bindings) {
        all_bindings.push_back(&binding);
    }
    for (const IdentityBinding& binding : state.pending_bindings) {
        all_bindings.push_back(&binding);
    }
    for (std::size_t index = 0; index < all_bindings.size(); ++index) {
        const IdentityBinding& binding = *all_bindings[index];
        if (!state.local_identity.has_value() ||
            binding.local_role != state.local_identity->role ||
            binding.local_key_reference != state.local_identity->key_locator) {
            return repository_error(IdentityRepositoryErrorCode::InvalidState,
                                    "binding does not reference the authoritative local identity");
        }
        const PublicIdentity& local_public =
            binding.local_role == IdentityRole::RemoteM
                ? binding.remote_m_identity
                : binding.peer_identity;
        if (local_public.spki_sha256 !=
            state.local_identity->public_identity.spki_sha256) {
            return repository_error(IdentityRepositoryErrorCode::KeyMismatch,
                                    "binding local SPKI does not match authoritative identity");
        }
        const PublicIdentity& cryptographic_peer =
            binding.local_role == IdentityRole::RemoteM
                ? binding.peer_identity
                : binding.remote_m_identity;
        for (std::size_t previous = 0; previous < index; ++previous) {
            const IdentityBinding& other = *all_bindings[previous];
            const PublicIdentity& other_peer =
                other.local_role == IdentityRole::RemoteM
                    ? other.peer_identity
                    : other.remote_m_identity;
            if (binding.binding_id == other.binding_id ||
                cryptographic_peer.spki_sha256 == other_peer.spki_sha256) {
                return repository_error(
                    IdentityRepositoryErrorCode::InvalidState,
                    "duplicate binding id or cryptographic peer identity");
            }
        }
    }
    return state;
}

std::string encode_state(const IdentityRepositoryState& state) {
    config::JsonObject root;
    root.emplace_back("schema_version", config::JsonValue::make_int(1));
    if (state.local_identity.has_value()) {
        const LocalIdentityRecord& local = *state.local_identity;
        config::JsonObject object;
        object.emplace_back("role",
                            config::JsonValue::make_string(role_name(local.role)));
        object.emplace_back(
            "internal_id",
            config::JsonValue::make_string(encode_hex(local.internal_id)));
        object.emplace_back(
            "key_locator",
            config::JsonValue::make_string(local.key_locator));
        object.emplace_back("public_identity",
                            encode_public_identity(local.public_identity));
        object.emplace_back(
            "allow_encrypted_export",
            config::JsonValue::make_bool(local.allow_encrypted_export));
        root.emplace_back("local_identity",
                          config::JsonValue::make_object(std::move(object)));
    } else {
        root.emplace_back("local_identity", config::JsonValue::make_null());
    }
    config::JsonArray bindings;
    bindings.reserve(state.bindings.size() + state.pending_bindings.size());
    auto append_binding = [&bindings](const IdentityBinding& binding,
                                      const char* status) -> bool {
        const auto encoded = encode_identity_binding(binding);
        const std::string* text = std::get_if<std::string>(&encoded);
        if (text == nullptr) {
            return false;
        }
        const config::JsonParseResult parsed = config::parse_json(
            *text, config::JsonParseLimits{5U, 32U});
        const config::JsonValue* value = config::try_get_json_value(parsed);
        if (value == nullptr) {
            return false;
        }
        config::JsonObject wrapper;
        wrapper.emplace_back("status",
                             config::JsonValue::make_string(status));
        wrapper.emplace_back("binding", *value);
        bindings.push_back(config::JsonValue::make_object(std::move(wrapper)));
        return true;
    };
    for (const IdentityBinding& binding : state.bindings) {
        if (!append_binding(binding, "active")) {
            return {};
        }
    }
    for (const IdentityBinding& binding : state.pending_bindings) {
        if (!append_binding(binding, "pending")) {
            return {};
        }
    }
    root.emplace_back("bindings",
                      config::JsonValue::make_array(std::move(bindings)));
    return config::write_json(config::JsonValue::make_object(std::move(root)));
}

}  // namespace

ProductIdentityRepository::ProductIdentityRepository(
    frp::RuntimePaths paths, platform::IAtomicFileWriter& writer)
    : paths_(std::move(paths)), writer_(writer) {}

IdentityRepositoryLoadResult ProductIdentityRepository::load_verified() {
    std::lock_guard<std::mutex> lock(mutex_);
    return load_verified_locked();
}

IdentityRepositoryLoadResult
ProductIdentityRepository::load_verified_locked() {
    frp::ProductStateStore store(paths_, make_descriptor(), writer_);
    auto loaded_result = store.load();
    const frp::LoadedProductState* loaded = frp::frp_value(loaded_result);
    if (loaded == nullptr) {
        return repository_error(IdentityRepositoryErrorCode::PersistenceFailure,
                                frp::frp_error(loaded_result)->message);
    }
    IdentityRepositoryLoadResult decoded = decode_state(loaded->value);
    IdentityRepositoryState* state =
        std::get_if<IdentityRepositoryState>(&decoded);
    if (state == nullptr) {
        return decoded;
    }
    if (state->local_identity.has_value()) {
        security::PersistentIdentityOptions options;
        options.role = persistent_role(state->local_identity->role);
        options.allow_encrypted_export = false;
        auto opened = security::WindowsTlsIdentity::open_persistent(
            state->local_identity->key_locator, options);
        const security::WindowsTlsIdentity* identity =
            security::windows_tls_identity_value(opened);
        if (identity == nullptr) {
            return repository_error(IdentityRepositoryErrorCode::KeyUnavailable,
                                    "authoritative persistent identity key is unavailable or violates policy");
        }
        if (!security::constant_time_equal_spki_pin(
                identity->spki_pin(),
                state->local_identity->public_identity.spki_sha256)) {
            return repository_error(IdentityRepositoryErrorCode::KeyMismatch,
                                    "authoritative persistent identity SPKI does not match state");
        }
    } else if (!state->bindings.empty() || !state->pending_bindings.empty()) {
        return repository_error(IdentityRepositoryErrorCode::InvalidState,
                                "bindings require an authoritative local identity");
    }
    cached_state_ = *state;
    return *state;
}

CommitBindingResult ProductIdentityRepository::prepare_if_absent(
    const IdentityBinding& binding) {
    if (const auto validation = validate_identity_binding(binding)) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "binding failed strict validation: " +
                                 validation->message);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    IdentityRepositoryLoadResult loaded_result = load_verified_locked();
    IdentityRepositoryState* loaded =
        std::get_if<IdentityRepositoryState>(&loaded_result);
    if (loaded == nullptr) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "authoritative identity state could not be loaded and verified");
    }
    IdentityRepositoryState candidate = *loaded;
    const auto candidate_local = derive_local_identity(binding);
    if (!candidate_local.has_value()) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "binding key locator is not a production persistent identity locator");
    }
    security::PersistentIdentityOptions candidate_options;
    candidate_options.role = persistent_role(candidate_local->role);
    candidate_options.allow_encrypted_export = false;
    auto candidate_key = security::WindowsTlsIdentity::open_persistent(
        candidate_local->key_locator, candidate_options);
    const security::WindowsTlsIdentity* candidate_identity =
        security::windows_tls_identity_value(candidate_key);
    if (candidate_identity == nullptr ||
        !security::constant_time_equal_spki_pin(
            candidate_identity->spki_pin(),
            candidate_local->public_identity.spki_sha256)) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "candidate persistent identity is unavailable, violates policy, or mismatches SPKI");
    }
    if (!candidate.local_identity.has_value()) {
        candidate.local_identity = *candidate_local;
    } else if (candidate.local_identity->role != candidate_local->role ||
               candidate.local_identity->key_locator !=
                   candidate_local->key_locator ||
               candidate.local_identity->public_identity.spki_sha256 !=
                   candidate_local->public_identity.spki_sha256) {
        return pairing_error(PairingErrorCode::IdentityConflict,
                             "binding conflicts with the authoritative local identity");
    }

    const PublicIdentity& peer =
        binding.local_role == IdentityRole::RemoteM
            ? binding.peer_identity
            : binding.remote_m_identity;
    std::vector<const IdentityBinding*> existing_bindings;
    existing_bindings.reserve(candidate.bindings.size() +
                              candidate.pending_bindings.size());
    for (const IdentityBinding& existing : candidate.bindings) {
        existing_bindings.push_back(&existing);
    }
    for (const IdentityBinding& existing : candidate.pending_bindings) {
        existing_bindings.push_back(&existing);
    }
    for (const IdentityBinding* existing_pointer : existing_bindings) {
        const IdentityBinding& existing = *existing_pointer;
        const PublicIdentity& existing_peer =
            existing.local_role == IdentityRole::RemoteM
                ? existing.peer_identity
                : existing.remote_m_identity;
        if (existing.binding_id == binding.binding_id ||
            existing_peer.spki_sha256 == peer.spki_sha256) {
            return pairing_error(PairingErrorCode::IdentityConflict,
                                 "binding id or cryptographic peer identity already exists");
        }
    }
    candidate.pending_bindings.push_back(binding);
    const std::string encoded = encode_state(candidate);
    if (encoded.empty()) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "identity state serialization failed");
    }
    frp::ProductStateStore store(paths_, make_descriptor(), writer_);
    const auto saved = store.save(encoded);
    if (frp::frp_error(saved) != nullptr) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "atomic identity state replacement failed");
    }
    cached_state_ = std::move(candidate);
    return CommitSuccess{};
}

CommitBindingResult ProductIdentityRepository::activate(
    const BindingId& binding_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    IdentityRepositoryLoadResult loaded_result = load_verified_locked();
    IdentityRepositoryState* loaded =
        std::get_if<IdentityRepositoryState>(&loaded_result);
    if (loaded == nullptr) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "authoritative identity state could not be loaded for activation");
    }
    IdentityRepositoryState candidate = *loaded;
    const auto pending = std::find_if(
        candidate.pending_bindings.begin(), candidate.pending_bindings.end(),
        [&binding_id](const IdentityBinding& binding) {
            return binding.binding_id == binding_id;
        });
    if (pending == candidate.pending_bindings.end()) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "prepared binding does not exist");
    }
    candidate.bindings.push_back(*pending);
    candidate.pending_bindings.erase(pending);
    const std::string encoded = encode_state(candidate);
    frp::ProductStateStore store(paths_, make_descriptor(), writer_);
    const auto saved = encoded.empty()
                           ? frp::FrpResult<frp::FrpSuccess>{
                                 frp::FrpRuntimeError{
                                     frp::FrpRuntimeErrorCode::InternalError,
                                     "identity activation serialization failed",
                                     0, 0}}
                           : store.save(encoded);
    if (frp::frp_error(saved) != nullptr) {
        return pairing_error(PairingErrorCode::PersistenceFailure,
                             "atomic identity activation failed");
    }
    cached_state_ = std::move(candidate);
    return CommitSuccess{};
}

void ProductIdentityRepository::abort_pending(
    const BindingId& binding_id) noexcept {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        IdentityRepositoryLoadResult loaded_result = load_verified_locked();
        IdentityRepositoryState* loaded =
            std::get_if<IdentityRepositoryState>(&loaded_result);
        if (loaded == nullptr) {
            return;
        }
        IdentityRepositoryState candidate = *loaded;
        const auto original_size = candidate.pending_bindings.size();
        candidate.pending_bindings.erase(
            std::remove_if(candidate.pending_bindings.begin(),
                           candidate.pending_bindings.end(),
                           [&binding_id](const IdentityBinding& binding) {
                               return binding.binding_id == binding_id;
                           }),
            candidate.pending_bindings.end());
        if (candidate.pending_bindings.size() == original_size) {
            return;
        }
        if (candidate.bindings.empty() && candidate.pending_bindings.empty()) {
            candidate.local_identity.reset();
        }
        const std::string encoded = encode_state(candidate);
        frp::ProductStateStore store(paths_, make_descriptor(), writer_);
        if (!encoded.empty()) {
            const auto saved = store.save(encoded);
            if (frp::frp_error(saved) == nullptr) {
                cached_state_ = std::move(candidate);
            }
        }
    } catch (...) {
        // Failure leaves only a non-active Pending recovery record.
    }
}

bool ProductIdentityRepository::is_key_bound(
    std::string_view key_locator) const noexcept {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        return cached_state_.has_value() &&
               cached_state_->local_identity.has_value() &&
               cached_state_->local_identity->key_locator == key_locator &&
               (!cached_state_->bindings.empty() ||
                !cached_state_->pending_bindings.empty());
    } catch (...) {
        return false;
    }
}

}  // namespace rmt::identity
