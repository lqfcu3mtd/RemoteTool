#include "rmt/platform/sha256.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace rmt::platform {
namespace {

constexpr std::size_t kHashChunkBytes = 1024U * 1024U;

rmt::frp::FrpRuntimeError bcrypt_error(const char* operation,
                                        NTSTATUS status) {
    return {
        rmt::frp::FrpRuntimeErrorCode::IoError,
        std::string(operation) + " failed with NTSTATUS " +
            std::to_string(static_cast<long>(status)),
        static_cast<int>(status),
        0,
    };
}

rmt::frp::FrpRuntimeError win32_error(const char* operation,
                                      const std::filesystem::path& path,
                                      DWORD error) {
    return {
        rmt::frp::FrpRuntimeErrorCode::IoError,
        std::string(operation) + " failed for '" + path.string() +
            "' with Win32 error " + std::to_string(error),
        static_cast<int>(error),
        0,
    };
}

class UniqueFileHandle {
public:
    UniqueFileHandle() = default;
    explicit UniqueFileHandle(HANDLE handle) noexcept : handle_(handle) {}

    UniqueFileHandle(const UniqueFileHandle&) = delete;
    UniqueFileHandle& operator=(const UniqueFileHandle&) = delete;

    UniqueFileHandle(UniqueFileHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)) {}
    UniqueFileHandle& operator=(UniqueFileHandle&&) = delete;

    ~UniqueFileHandle() noexcept {
        if (handle_ != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

// Owns a BCrypt SHA-256 provider, its per-hash object storage, and hash handle.
// The handles deliberately remain internal so every early return is RAII-safe.
class Sha256Context {
public:
    Sha256Context() = default;
    Sha256Context(const Sha256Context&) = delete;
    Sha256Context& operator=(const Sha256Context&) = delete;

    Sha256Context(Sha256Context&& other) noexcept
        : algorithm_(std::exchange(other.algorithm_, nullptr)),
          hash_(std::exchange(other.hash_, nullptr)),
          hash_object_(std::move(other.hash_object_)) {}
    Sha256Context& operator=(Sha256Context&&) = delete;

    ~Sha256Context() noexcept {
        if (hash_ != nullptr) {
            ::BCryptDestroyHash(hash_);
        }
        if (algorithm_ != nullptr) {
            ::BCryptCloseAlgorithmProvider(algorithm_, 0);
        }
    }

    static rmt::frp::FrpResult<Sha256Context> create() {
        Sha256Context context;

        NTSTATUS status = ::BCryptOpenAlgorithmProvider(
            &context.algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        if (!BCRYPT_SUCCESS(status)) {
            return bcrypt_error("BCryptOpenAlgorithmProvider", status);
        }

        ULONG object_length = 0;
        ULONG bytes_written = 0;
        status = ::BCryptGetProperty(
            context.algorithm_, BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&object_length), sizeof(object_length),
            &bytes_written, 0);
        if (!BCRYPT_SUCCESS(status)) {
            return bcrypt_error("BCryptGetProperty(BCRYPT_OBJECT_LENGTH)",
                                status);
        }
        if (bytes_written != sizeof(object_length)) {
            return rmt::frp::FrpRuntimeError{
                rmt::frp::FrpRuntimeErrorCode::IoError,
                "BCrypt returned an invalid SHA-256 object length",
                0,
                0,
            };
        }

        ULONG digest_length = 0;
        bytes_written = 0;
        status = ::BCryptGetProperty(
            context.algorithm_, BCRYPT_HASH_LENGTH,
            reinterpret_cast<PUCHAR>(&digest_length), sizeof(digest_length),
            &bytes_written, 0);
        if (!BCRYPT_SUCCESS(status)) {
            return bcrypt_error("BCryptGetProperty(BCRYPT_HASH_LENGTH)",
                                status);
        }
        if (bytes_written != sizeof(digest_length) ||
            digest_length != Sha256Digest{}.size()) {
            return rmt::frp::FrpRuntimeError{
                rmt::frp::FrpRuntimeErrorCode::IoError,
                "BCrypt returned an invalid SHA-256 digest length",
                0,
                0,
            };
        }

        context.hash_object_.resize(object_length);
        PUCHAR object_data = context.hash_object_.empty()
                                 ? nullptr
                                 : context.hash_object_.data();
        status = ::BCryptCreateHash(
            context.algorithm_, &context.hash_, object_data, object_length,
            nullptr, 0, 0);
        if (!BCRYPT_SUCCESS(status)) {
            return bcrypt_error("BCryptCreateHash", status);
        }

        return rmt::frp::FrpResult<Sha256Context>{std::move(context)};
    }

    rmt::frp::FrpResult<rmt::frp::FrpSuccess> update(
        const std::uint8_t* data, std::size_t length) {
        std::size_t offset = 0;
        while (offset < length) {
            const std::size_t chunk =
                std::min(kHashChunkBytes, length - offset);
            // kHashChunkBytes is intentionally far below ULONG_MAX on both
            // 32-bit and 64-bit hosts, so this conversion is bounded.
            const ULONG chunk_length = static_cast<ULONG>(chunk);
            NTSTATUS status = ::BCryptHashData(
                hash_, const_cast<PUCHAR>(data + offset), chunk_length, 0);
            if (!BCRYPT_SUCCESS(status)) {
                return bcrypt_error("BCryptHashData", status);
            }
            offset += chunk;
        }
        return rmt::frp::FrpSuccess{};
    }

    rmt::frp::FrpResult<Sha256Digest> finish() {
        Sha256Digest digest{};
        NTSTATUS status = ::BCryptFinishHash(
            hash_, digest.data(), static_cast<ULONG>(digest.size()), 0);
        if (!BCRYPT_SUCCESS(status)) {
            return bcrypt_error("BCryptFinishHash", status);
        }
        return digest;
    }

private:
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    std::vector<UCHAR> hash_object_;
};

}  // namespace

rmt::frp::FrpResult<Sha256Digest> sha256_bytes(const std::uint8_t* data,
                                                std::size_t length) {
    if (data == nullptr && length != 0) {
        return rmt::frp::FrpRuntimeError{
            rmt::frp::FrpRuntimeErrorCode::InvalidArgument,
            "sha256_bytes received a null pointer with non-zero length",
            0,
            0,
        };
    }

    auto context_result = Sha256Context::create();
    Sha256Context* context = rmt::frp::frp_value(context_result);
    if (context == nullptr) {
        return *rmt::frp::frp_error(context_result);
    }

    if (length != 0) {
        auto update_result = context->update(data, length);
        if (const auto* error = rmt::frp::frp_error(update_result)) {
            return *error;
        }
    }
    return context->finish();
}

rmt::frp::FrpResult<Sha256Digest> sha256_bytes(std::string_view data) {
    return sha256_bytes(
        reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

rmt::frp::FrpResult<Sha256Digest> sha256_file(
    const std::filesystem::path& path) {
    HANDLE raw_file = ::CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (raw_file == INVALID_HANDLE_VALUE) {
        const DWORD error = ::GetLastError();
        return win32_error("CreateFileW", path, error);
    }
    UniqueFileHandle file(raw_file);

    auto context_result = Sha256Context::create();
    Sha256Context* context = rmt::frp::frp_value(context_result);
    if (context == nullptr) {
        return *rmt::frp::frp_error(context_result);
    }

    std::vector<std::uint8_t> buffer(kHashChunkBytes);
    while (true) {
        DWORD bytes_read = 0;
        if (!::ReadFile(file.get(), buffer.data(),
                        static_cast<DWORD>(buffer.size()), &bytes_read,
                        nullptr)) {
            const DWORD error = ::GetLastError();
            return win32_error("ReadFile", path, error);
        }
        if (bytes_read == 0) {
            break;
        }

        auto update_result = context->update(buffer.data(), bytes_read);
        if (const auto* error = rmt::frp::frp_error(update_result)) {
            return *error;
        }
    }

    return context->finish();
}

std::string sha256_hex(const Sha256Digest& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string result;
    result.resize(digest.size() * 2U);
    for (std::size_t i = 0; i < digest.size(); ++i) {
        result[i * 2U] = kHex[(digest[i] >> 4U) & 0x0fU];
        result[i * 2U + 1U] = kHex[digest[i] & 0x0fU];
    }
    return result;
}

}  // namespace rmt::platform
