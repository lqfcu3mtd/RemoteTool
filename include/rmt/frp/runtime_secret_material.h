#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include "rmt/frp/frp_result.h"
#include "rmt/frp/runtime_layout.h"
#include "rmt/platform/secure_random.h"

namespace rmt::frp {

struct FrpLocalAdminCredentials {
    std::string user;
    std::string password;
};

[[nodiscard]] FrpResult<FrpLocalAdminCredentials>
generate_local_admin_credentials(platform::SecureRandom& random);

class PrivateRuntimeSecretFile {
public:
    PrivateRuntimeSecretFile(const PrivateRuntimeSecretFile&) = delete;
    PrivateRuntimeSecretFile& operator=(const PrivateRuntimeSecretFile&) =
        delete;

    PrivateRuntimeSecretFile(PrivateRuntimeSecretFile&& other) noexcept;
    PrivateRuntimeSecretFile& operator=(
        PrivateRuntimeSecretFile&& other) noexcept;

    [[nodiscard]] static FrpResult<PrivateRuntimeSecretFile> create(
        const RuntimePaths& paths, std::string_view instance_id,
        std::string_view file_name, const std::uint8_t* data,
        std::size_t length);

    [[nodiscard]] const std::filesystem::path& path() const noexcept {
        return path_;
    }

    [[nodiscard]] FrpResult<FrpSuccess> remove();

    ~PrivateRuntimeSecretFile() noexcept;

private:
    PrivateRuntimeSecretFile(std::filesystem::path path,
                             void* handle) noexcept;

    void remove_best_effort() noexcept;

    std::filesystem::path path_;
    void* handle_ = nullptr;
};

}  // namespace rmt::frp
