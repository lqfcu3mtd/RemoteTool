#pragma once

#include <filesystem>

#include "rmt/frp/frp_result.h"

namespace rmt::platform {

// Resolve the current user's Local AppData known folder, asking Windows to
// create it when necessary. The production path is obtained exclusively from
// SHGetKnownFolderPath; environment variables are not consulted.
[[nodiscard]] rmt::frp::FrpResult<std::filesystem::path>
local_app_data_directory();

}  // namespace rmt::platform
