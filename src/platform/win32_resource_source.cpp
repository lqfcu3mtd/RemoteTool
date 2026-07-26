#include "rmt/platform/win32_resource_source.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <limits>
#include <string>

namespace rmt::platform {
namespace {

constexpr WORD kRcDataResourceType = 10;

DWORD last_error_or(DWORD fallback) noexcept {
    const DWORD error = ::GetLastError();
    return error == ERROR_SUCCESS ? fallback : error;
}

rmt::frp::FrpRuntimeError resource_error(
    rmt::frp::FrpRuntimeErrorCode code, const char* operation,
    std::uint32_t resource_id, DWORD native_code) {
    return {
        code,
        std::string(operation) + " failed for RCDATA resource " +
            std::to_string(resource_id) + " with Win32 error " +
            std::to_string(native_code),
        static_cast<int>(native_code),
        0,
    };
}

}  // namespace

rmt::frp::FrpResult<rmt::frp::EmbeddedResourceView>
Win32ResourceSource::load(std::uint32_t resource_id) {
    if (resource_id == 0 ||
        resource_id >
            static_cast<std::uint32_t>(std::numeric_limits<WORD>::max())) {
        return resource_error(rmt::frp::FrpRuntimeErrorCode::InvalidArgument,
                              "resource id validation", resource_id,
                              ERROR_INVALID_PARAMETER);
    }

    HMODULE module = ::GetModuleHandleW(nullptr);
    if (module == nullptr) {
        const DWORD error = last_error_or(ERROR_INVALID_HANDLE);
        return resource_error(rmt::frp::FrpRuntimeErrorCode::IoError,
                              "GetModuleHandleW", resource_id, error);
    }

    HRSRC resource = ::FindResourceW(
        module, MAKEINTRESOURCEW(static_cast<WORD>(resource_id)),
        MAKEINTRESOURCEW(kRcDataResourceType));
    if (resource == nullptr) {
        const DWORD error =
            last_error_or(ERROR_RESOURCE_NAME_NOT_FOUND);
        return resource_error(rmt::frp::FrpRuntimeErrorCode::ResourceMissing,
                              "FindResourceW", resource_id, error);
    }

    HGLOBAL loaded = ::LoadResource(module, resource);
    if (loaded == nullptr) {
        const DWORD error =
            last_error_or(ERROR_RESOURCE_DATA_NOT_FOUND);
        return resource_error(rmt::frp::FrpRuntimeErrorCode::IoError,
                              "LoadResource", resource_id, error);
    }

    const DWORD byte_count = ::SizeofResource(module, resource);
    if (byte_count == 0) {
        const DWORD error =
            last_error_or(ERROR_RESOURCE_DATA_NOT_FOUND);
        return resource_error(rmt::frp::FrpRuntimeErrorCode::IoError,
                              "SizeofResource", resource_id, error);
    }

    const void* bytes = ::LockResource(loaded);
    if (bytes == nullptr) {
        return resource_error(rmt::frp::FrpRuntimeErrorCode::IoError,
                              "LockResource", resource_id,
                              ERROR_RESOURCE_DATA_NOT_FOUND);
    }

    return rmt::frp::EmbeddedResourceView{
        static_cast<const std::uint8_t*>(bytes),
        static_cast<std::size_t>(byte_count),
    };
}

}  // namespace rmt::platform
