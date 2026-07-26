#include "rmt/platform/pe_image_inspector.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace rmt::platform {
namespace {

constexpr std::uint64_t kDosHeaderSize = 64;
constexpr std::size_t kPeSignatureAndCoffHeaderSize = 4U + 20U;
constexpr std::uint32_t kMaximumPeOffset = 1024U * 1024U;
constexpr std::uint16_t kAmd64Machine = 0x8664;

rmt::frp::FrpRuntimeError io_error(const char* operation,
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

rmt::frp::FrpRuntimeError architecture_error(
    const std::filesystem::path& path, const std::string& reason) {
    return {
        rmt::frp::FrpRuntimeErrorCode::ArchitectureMismatch,
        "invalid Windows x64 PE image '" + path.string() + "': " + reason,
        0,
        0,
    };
}

rmt::frp::FrpRuntimeError embedded_architecture_error(
    const std::string& reason) {
    return {
        rmt::frp::FrpRuntimeErrorCode::ArchitectureMismatch,
        "invalid embedded Windows x64 PE image: " + reason,
        0,
        0,
    };
}

class UniqueFileHandle {
public:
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

std::uint16_t read_u16_le(const std::uint8_t* bytes) noexcept {
    return static_cast<std::uint16_t>(bytes[0]) |
           static_cast<std::uint16_t>(
               static_cast<std::uint16_t>(bytes[1]) << 8U);
}

std::uint32_t read_u32_le(const std::uint8_t* bytes) noexcept {
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[3]) << 24U);
}

}  // namespace

rmt::frp::FrpResult<PeImageInfo> PeImageInspector::inspect(
    const std::filesystem::path& path) {
    HANDLE raw_file = ::CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (raw_file == INVALID_HANDLE_VALUE) {
        const DWORD error = ::GetLastError();
        return io_error("CreateFileW", path, error);
    }
    UniqueFileHandle file(raw_file);

    LARGE_INTEGER raw_size{};
    if (!::GetFileSizeEx(file.get(), &raw_size)) {
        const DWORD error = ::GetLastError();
        return io_error("GetFileSizeEx", path, error);
    }
    if (raw_size.QuadPart < 0) {
        return io_error("GetFileSizeEx", path, ERROR_FILE_INVALID);
    }
    const std::uint64_t file_size =
        static_cast<std::uint64_t>(raw_size.QuadPart);
    if (file_size < kDosHeaderSize) {
        return architecture_error(path, "truncated DOS header");
    }

    std::array<std::uint8_t, kDosHeaderSize> dos_header{};
    DWORD bytes_read = 0;
    if (!::ReadFile(file.get(), dos_header.data(),
                    static_cast<DWORD>(dos_header.size()), &bytes_read,
                    nullptr)) {
        const DWORD error = ::GetLastError();
        return io_error("ReadFile(DOS header)", path, error);
    }
    if (bytes_read != dos_header.size()) {
        return architecture_error(path, "truncated DOS header");
    }
    if (dos_header[0] != 'M' || dos_header[1] != 'Z') {
        return architecture_error(path, "DOS magic is not MZ");
    }

    const std::uint32_t pe_offset = read_u32_le(dos_header.data() + 0x3cU);
    if (pe_offset < kDosHeaderSize) {
        return architecture_error(path, "e_lfanew points inside the DOS header");
    }
    if (pe_offset > kMaximumPeOffset) {
        return architecture_error(path, "e_lfanew exceeds the 1 MiB limit");
    }

    // Subtraction after proving pe_offset <= file_size avoids wrapping an
    // attacker-controlled offset when checking room for the PE/COFF headers.
    if (static_cast<std::uint64_t>(pe_offset) > file_size ||
        file_size - static_cast<std::uint64_t>(pe_offset) <
            kPeSignatureAndCoffHeaderSize) {
        return architecture_error(path, "truncated PE or COFF header");
    }

    LARGE_INTEGER seek_offset{};
    seek_offset.QuadPart = pe_offset;
    if (!::SetFilePointerEx(file.get(), seek_offset, nullptr, FILE_BEGIN)) {
        const DWORD error = ::GetLastError();
        return io_error("SetFilePointerEx(PE header)", path, error);
    }

    std::array<std::uint8_t, kPeSignatureAndCoffHeaderSize> pe_header{};
    bytes_read = 0;
    if (!::ReadFile(file.get(), pe_header.data(),
                    static_cast<DWORD>(pe_header.size()), &bytes_read,
                    nullptr)) {
        const DWORD error = ::GetLastError();
        return io_error("ReadFile(PE header)", path, error);
    }
    if (bytes_read != pe_header.size()) {
        return architecture_error(path, "truncated PE or COFF header");
    }
    if (pe_header[0] != 'P' || pe_header[1] != 'E' ||
        pe_header[2] != 0 || pe_header[3] != 0) {
        return architecture_error(path, "PE signature is invalid");
    }

    const std::uint16_t machine = read_u16_le(pe_header.data() + 4U);
    if (machine != kAmd64Machine) {
        return architecture_error(
            path, "COFF machine is not IMAGE_FILE_MACHINE_AMD64 (0x8664)");
    }

    return PeImageInfo{machine, pe_offset};
}

rmt::frp::FrpResult<PeImageInfo> PeImageInspector::inspect(
    const std::uint8_t* data, std::size_t size) {
    if (data == nullptr && size != 0) {
        return rmt::frp::FrpRuntimeError{
            rmt::frp::FrpRuntimeErrorCode::InvalidArgument,
            "embedded PE view has null data with a non-zero size", 0, 0};
    }
    if (size < kDosHeaderSize) {
        return embedded_architecture_error("truncated DOS header");
    }
    if (data[0] != 'M' || data[1] != 'Z') {
        return embedded_architecture_error("DOS magic is not MZ");
    }

    const std::uint32_t pe_offset = read_u32_le(data + 0x3cU);
    if (pe_offset < kDosHeaderSize) {
        return embedded_architecture_error(
            "e_lfanew points inside the DOS header");
    }
    if (pe_offset > kMaximumPeOffset) {
        return embedded_architecture_error(
            "e_lfanew exceeds the 1 MiB limit");
    }
    if (static_cast<std::uint64_t>(pe_offset) > size ||
        static_cast<std::uint64_t>(size) -
                static_cast<std::uint64_t>(pe_offset) <
            kPeSignatureAndCoffHeaderSize) {
        return embedded_architecture_error("truncated PE or COFF header");
    }

    const std::uint8_t* pe_header = data + pe_offset;
    if (pe_header[0] != 'P' || pe_header[1] != 'E' ||
        pe_header[2] != 0 || pe_header[3] != 0) {
        return embedded_architecture_error("PE signature is invalid");
    }
    const std::uint16_t machine = read_u16_le(pe_header + 4U);
    if (machine != kAmd64Machine) {
        return embedded_architecture_error(
            "COFF machine is not IMAGE_FILE_MACHINE_AMD64 (0x8664)");
    }
    return PeImageInfo{machine, pe_offset};
}

}  // namespace rmt::platform
