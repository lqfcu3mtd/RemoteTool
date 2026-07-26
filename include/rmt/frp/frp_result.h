#pragma once

#include <string>
#include <variant>

namespace rmt::frp {

// Stable FRP runtime error codes. Keep the explicit values when extending this
// enum so errors can be persisted and compared across product versions.
enum class FrpRuntimeErrorCode : int {
    InvalidArgument = 1,
    UnsupportedCapability = 2,
    IoError = 3,
    ManifestInvalid = 4,
    ResourceMissing = 5,
    HashMismatch = 6,
    ArchitectureMismatch = 7,
    VersionMismatch = 8,
    ProcessStartFailed = 9,
    ProcessExited = 10,
    ProcessStopTimeout = 11,
    ProcessCircuitOpen = 12,
    HttpTimeout = 13,
    HttpProtocolError = 14,
    HttpUnauthorized = 15,
    HttpNotFound = 16,
    HttpConflict = 17,
    FrpRejected = 18,
    JsonInvalid = 19,
    StoreDisabled = 20,
    AuditUnavailable = 21,
    InternalError = 22,
};

struct FrpRuntimeError {
    FrpRuntimeErrorCode code = FrpRuntimeErrorCode::InternalError;
    std::string message;
    int native_code = 0;
    int http_status = 0;
};

struct FrpSuccess {};

template <typename T>
using FrpResult = std::variant<T, FrpRuntimeError>;

template <typename T>
T* frp_value(FrpResult<T>& result) noexcept {
    return std::get_if<T>(&result);
}

template <typename T>
const T* frp_value(const FrpResult<T>& result) noexcept {
    return std::get_if<T>(&result);
}

template <typename T>
T* frp_value(FrpResult<T>&&) = delete;

template <typename T>
const T* frp_value(const FrpResult<T>&&) = delete;

template <typename T>
FrpRuntimeError* frp_error(FrpResult<T>& result) noexcept {
    return std::get_if<FrpRuntimeError>(&result);
}

template <typename T>
const FrpRuntimeError* frp_error(const FrpResult<T>& result) noexcept {
    return std::get_if<FrpRuntimeError>(&result);
}

template <typename T>
FrpRuntimeError* frp_error(FrpResult<T>&&) = delete;

template <typename T>
const FrpRuntimeError* frp_error(const FrpResult<T>&&) = delete;

}  // namespace rmt::frp
