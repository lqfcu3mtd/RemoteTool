#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "rmt/config/strict_json.h"
#include "rmt/frp/frp_result.h"
#include "rmt/frp/runtime_layout.h"
#include "rmt/platform/atomic_file_writer.h"
#include "rmt/security/secret_store.h"

namespace rmt::frp {

enum class StateOrigin { EmbeddedDefaults, PrivateState, MigratedLegacy };

using ProductStateValidator =
    std::function<FrpResult<FrpSuccess>(const config::JsonValue&)>;

struct ProductStateDescriptor {
    std::string file_name;
    int schema_version = 1;
    std::string embedded_default_json;
    std::vector<std::filesystem::path> legacy_candidates;
    ProductStateValidator validate;
};

struct LoadedProductState {
    config::JsonValue value;
    std::string canonical_json;
    StateOrigin origin;
};

class ProductStateStore {
public:
    ProductStateStore(RuntimePaths paths, ProductStateDescriptor descriptor,
                      platform::IAtomicFileWriter& writer)
        : paths_(std::move(paths)),
          descriptor_(std::move(descriptor)),
          writer_(writer) {}

    [[nodiscard]] FrpResult<LoadedProductState> load();
    [[nodiscard]] FrpResult<FrpSuccess> save(std::string_view json);

private:
    RuntimePaths paths_;
    ProductStateDescriptor descriptor_;
    platform::IAtomicFileWriter& writer_;
};

class StateSecretCodec {
public:
    explicit StateSecretCodec(security::SecretStore& store) : store_(store) {}

    [[nodiscard]] FrpResult<config::JsonValue> protect_to_json(
        const std::uint8_t* data, std::size_t length);
    [[nodiscard]] FrpResult<std::vector<std::uint8_t>> unprotect_from_json(
        const config::JsonValue& value);

private:
    security::SecretStore& store_;
};

}  // namespace rmt::frp
