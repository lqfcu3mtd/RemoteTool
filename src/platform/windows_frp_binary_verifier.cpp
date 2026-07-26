#include "rmt/frp/frp_binary_verifier.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

#include "rmt/platform/pe_image_inspector.h"
#include "rmt/platform/sha256.h"

namespace rmt::frp {
namespace {

constexpr std::uint16_t kImageFileMachineAmd64 = 0x8664;
constexpr auto kDefaultVersionTimeout = std::chrono::seconds(5);

class UniqueHandle {
public:
    explicit UniqueHandle(HANDLE handle) noexcept : handle_(handle) {}

    ~UniqueHandle() {
        if (handle_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept {
        return handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

FrpRuntimeError make_error(FrpRuntimeErrorCode code, std::string message,
                           DWORD native_code = ERROR_SUCCESS) {
    return FrpRuntimeError{code, std::move(message),
                           static_cast<int>(native_code), 0};
}

bool is_missing_error(DWORD error) noexcept {
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

bool is_ascii_space(char ch) noexcept {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
           ch == '\f' || ch == '\v';
}

std::string trim_ascii(std::string_view text) {
    std::size_t first = 0;
    while (first < text.size() && is_ascii_space(text[first])) {
        ++first;
    }

    std::size_t last = text.size();
    while (last > first && is_ascii_space(text[last - 1])) {
        --last;
    }

    return std::string(text.substr(first, last - first));
}

}  // namespace

FrpBinaryVerifier::FrpBinaryVerifier(
    IExecutableVersionProbe& version_probe,
    std::chrono::milliseconds version_timeout) noexcept
    : version_probe_(version_probe),
      version_timeout_(version_timeout.count() > 0
                           ? version_timeout
                           : kDefaultVersionTimeout) {}

FrpResult<FrpSuccess> FrpBinaryVerifier::verify(
    const std::filesystem::path& path, const FrpManifestFile& entry,
    std::string_view expected_version) const {
    // FILE_SHARE_READ deliberately excludes write and delete sharing. Keeping
    // this handle alive through the version probe prevents a validated binary
    // from being modified, renamed, or replaced before execution completes.
    UniqueHandle guarded_file(::CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!guarded_file.valid()) {
        const DWORD native_code = ::GetLastError();
        if (is_missing_error(native_code)) {
            return make_error(FrpRuntimeErrorCode::ResourceMissing,
                              "FRP binary does not exist", native_code);
        }
        return make_error(FrpRuntimeErrorCode::IoError,
                          "failed to open FRP binary for verification",
                          native_code);
    }

    LARGE_INTEGER actual_size{};
    if (!::GetFileSizeEx(guarded_file.get(), &actual_size)) {
        const DWORD native_code = ::GetLastError();
        return make_error(FrpRuntimeErrorCode::IoError,
                          "failed to read FRP binary size", native_code);
    }
    if (actual_size.QuadPart < 0 ||
        static_cast<std::uint64_t>(actual_size.QuadPart) != entry.size) {
        return make_error(
            FrpRuntimeErrorCode::HashMismatch,
            "FRP binary size mismatch: expected " +
                std::to_string(entry.size) + ", got " +
                std::to_string(actual_size.QuadPart));
    }

    const auto digest_result = rmt::platform::sha256_file(path);
    const auto* digest = frp_value(digest_result);
    if (digest == nullptr) {
        return *frp_error(digest_result);
    }
    if (*digest != entry.sha256) {
        return make_error(FrpRuntimeErrorCode::HashMismatch,
                          "FRP binary SHA-256 mismatch");
    }

    const auto image_result = rmt::platform::PeImageInspector::inspect(path);
    const auto* image = frp_value(image_result);
    if (image == nullptr) {
        return *frp_error(image_result);
    }
    if (image->machine != kImageFileMachineAmd64) {
        return make_error(FrpRuntimeErrorCode::ArchitectureMismatch,
                          "FRP binary is not a Windows x64 PE image");
    }

    const auto version_result = version_probe_.probe(path, version_timeout_);
    const auto* version = frp_value(version_result);
    if (version == nullptr) {
        return *frp_error(version_result);
    }

    const std::string normalized_version = trim_ascii(*version);
    if (normalized_version != expected_version) {
        return make_error(FrpRuntimeErrorCode::VersionMismatch,
                          "FRP binary version mismatch: expected " +
                              std::string(expected_version) + ", got " +
                              normalized_version);
    }

    return FrpSuccess{};
}

}  // namespace rmt::frp
