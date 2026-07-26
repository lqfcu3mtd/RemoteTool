#include "rmt/platform/local_app_data.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#include <objbase.h>

#include <filesystem>
#include <string>
#include <utility>

namespace rmt::platform {
namespace {

class UniqueCoTaskMemString {
public:
    explicit UniqueCoTaskMemString(PWSTR value) noexcept : value_(value) {}

    UniqueCoTaskMemString(const UniqueCoTaskMemString&) = delete;
    UniqueCoTaskMemString& operator=(const UniqueCoTaskMemString&) = delete;

    UniqueCoTaskMemString(UniqueCoTaskMemString&& other) noexcept
        : value_(std::exchange(other.value_, nullptr)) {}
    UniqueCoTaskMemString& operator=(UniqueCoTaskMemString&&) = delete;

    ~UniqueCoTaskMemString() noexcept {
        if (value_ != nullptr) {
            ::CoTaskMemFree(value_);
        }
    }

    [[nodiscard]] PCWSTR get() const noexcept { return value_; }

private:
    PWSTR value_ = nullptr;
};

rmt::frp::FrpRuntimeError known_folder_error(HRESULT result) {
    return {
        rmt::frp::FrpRuntimeErrorCode::IoError,
        "SHGetKnownFolderPath(FOLDERID_LocalAppData) failed with HRESULT " +
            std::to_string(static_cast<long>(result)),
        static_cast<int>(result),
        0,
    };
}

rmt::frp::FrpRuntimeError invalid_path_error(const char* reason) {
    return {
        rmt::frp::FrpRuntimeErrorCode::IoError,
        std::string("SHGetKnownFolderPath(FOLDERID_LocalAppData) returned ") +
            reason,
        static_cast<int>(ERROR_INVALID_NAME),
        0,
    };
}

}  // namespace

rmt::frp::FrpResult<std::filesystem::path> local_app_data_directory() {
    PWSTR raw_path = nullptr;
    const HRESULT result = ::SHGetKnownFolderPath(
        FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &raw_path);
    UniqueCoTaskMemString owned_path(raw_path);

    if (FAILED(result)) {
        return known_folder_error(result);
    }
    if (owned_path.get() == nullptr || owned_path.get()[0] == L'\0') {
        return invalid_path_error("an empty path");
    }

    std::filesystem::path path(owned_path.get());
    if (path.empty()) {
        return invalid_path_error("an empty path");
    }
    if (!path.is_absolute()) {
        return invalid_path_error("a non-absolute path");
    }
    return path;
}

}  // namespace rmt::platform
