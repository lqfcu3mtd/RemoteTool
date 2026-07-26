#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "rmt/frp/frp_binary_verifier.h"
#include "rmt/frp/frp_manifest.h"
#include "rmt/frp/frp_result.h"
#include "rmt/platform/pe_image_inspector.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"

namespace fs = std::filesystem;

using rmt::frp::FrpBinaryKind;
using rmt::frp::FrpBinaryVerifier;
using rmt::frp::FrpManifestFile;
using rmt::frp::FrpResult;
using rmt::frp::FrpRuntimeError;
using rmt::frp::FrpRuntimeErrorCode;
using rmt::frp::IExecutableVersionProbe;
using rmt::frp::frp_error;
using rmt::frp::frp_value;
using rmt::platform::PeImageInfo;
using rmt::platform::PeImageInspector;
using rmt::platform::Sha256Digest;
using rmt::platform::sha256_bytes;
using rmt::platform::sha256_file;
using rmt::platform::sha256_hex;

namespace {

constexpr std::uint16_t kAmd64Machine = 0x8664;
constexpr std::uint16_t kI386Machine = 0x014c;
constexpr std::uint32_t kDefaultPeOffset = 0x80;
constexpr std::uint32_t kMaximumPeOffset = 1024U * 1024U;
constexpr char kAbcSha256[] =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
constexpr char kEmptySha256[] =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

class ScratchDirectory {
public:
    ScratchDirectory() {
        static std::uint64_t sequence = 0;
        const auto ticks = std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count();
        path_ = fs::temp_directory_path() /
                ("rmt_frp_binary_verifier_" + std::to_string(ticks) + "_" +
                 std::to_string(++sequence));

        std::error_code ec;
        fs::create_directories(path_, ec);
        RMT_CHECK_MSG(!ec, ec.message());
    }

    ~ScratchDirectory() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }

    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;

    [[nodiscard]] fs::path file(const std::string& name) const {
        return path_ / name;
    }

private:
    fs::path path_;
};

void write_u16_le(std::vector<std::uint8_t>& bytes, std::size_t offset,
                  std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xffU);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
}

void write_u32_le(std::vector<std::uint8_t>& bytes, std::size_t offset,
                  std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xffU);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    bytes[offset + 2] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    bytes[offset + 3] = static_cast<std::uint8_t>((value >> 24U) & 0xffU);
}

// The inspector needs only the DOS magic/e_lfanew, PE signature, and the
// machine field at the start of the COFF header. No optional header or section
// table is required for this architecture gate.
std::vector<std::uint8_t> make_minimal_pe(std::uint16_t machine,
                                         std::uint32_t pe_offset =
                                             kDefaultPeOffset) {
    constexpr std::size_t kDosHeaderSize = 64;
    constexpr std::size_t kPeAndCoffHeaderSize = 4 + 20;
    const auto image_size = std::max<std::size_t>(
        kDosHeaderSize,
        static_cast<std::size_t>(pe_offset) + kPeAndCoffHeaderSize);
    std::vector<std::uint8_t> bytes(image_size, 0);

    bytes[0] = 'M';
    bytes[1] = 'Z';
    write_u32_le(bytes, 0x3c, pe_offset);
    bytes[pe_offset] = 'P';
    bytes[pe_offset + 1] = 'E';
    bytes[pe_offset + 2] = 0;
    bytes[pe_offset + 3] = 0;
    write_u16_le(bytes, static_cast<std::size_t>(pe_offset) + 4, machine);
    return bytes;
}

bool write_bytes(const fs::path& path,
                 const std::vector<std::uint8_t>& bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        return false;
    }
    if (!bytes.empty()) {
        output.write(reinterpret_cast<const char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()));
    }
    return static_cast<bool>(output);
}

bool write_text(const fs::path& path, const std::string& text) {
    return write_bytes(path,
                       std::vector<std::uint8_t>(text.begin(), text.end()));
}

template <typename T>
const FrpRuntimeError* expect_error(const FrpResult<T>& result,
                                    FrpRuntimeErrorCode expected_code) {
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == expected_code);
        RMT_CHECK(!error->message.empty());
    }
    return error;
}

template <typename T>
void expect_rejected(const FrpResult<T>& result) {
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(!error->message.empty());
    }
}

Sha256Digest hash_file(const fs::path& path) {
    const auto result = sha256_file(path);
    const Sha256Digest* digest = frp_value(result);
    RMT_CHECK(digest != nullptr);
    return digest == nullptr ? Sha256Digest{} : *digest;
}

FrpManifestFile manifest_entry_for(const fs::path& path) {
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    RMT_CHECK_MSG(!ec, ec.message());

    FrpManifestFile entry;
    entry.kind = FrpBinaryKind::Frpc;
    entry.resource_id = 50110;
    entry.file_name = "frpc.exe";
    entry.size = static_cast<std::uint64_t>(size);
    entry.sha256 = hash_file(path);
    return entry;
}

class FakeExecutableVersionProbe final : public IExecutableVersionProbe {
public:
    explicit FakeExecutableVersionProbe(FrpResult<std::string> response)
        : response_(std::move(response)) {}

    FrpResult<std::string> probe(
        const fs::path& path,
        std::chrono::milliseconds timeout) override {
        ++calls;
        last_path = path;
        last_timeout = timeout;
        return response_;
    }

    int calls = 0;
    fs::path last_path;
    std::chrono::milliseconds last_timeout{0};

private:
    FrpResult<std::string> response_;
};

void run_sha256_tests(const ScratchDirectory& scratch) {
    const std::array<std::uint8_t, 3> abc = {'a', 'b', 'c'};

    const auto bytes_result = sha256_bytes(abc.data(), abc.size());
    const Sha256Digest* bytes_digest = frp_value(bytes_result);
    RMT_CHECK(bytes_digest != nullptr);
    if (bytes_digest != nullptr) {
        RMT_CHECK(sha256_hex(*bytes_digest) == kAbcSha256);
    }

    const auto view_result = sha256_bytes(std::string_view("abc"));
    const Sha256Digest* view_digest = frp_value(view_result);
    RMT_CHECK(view_digest != nullptr);
    if (view_digest != nullptr) {
        RMT_CHECK(sha256_hex(*view_digest) == kAbcSha256);
    }

    const fs::path abc_path = scratch.file("abc.bin");
    RMT_CHECK(write_text(abc_path, "abc"));
    const auto file_result = sha256_file(abc_path);
    const Sha256Digest* file_digest = frp_value(file_result);
    RMT_CHECK(file_digest != nullptr);
    if (file_digest != nullptr) {
        RMT_CHECK(sha256_hex(*file_digest) == kAbcSha256);
    }
    if (bytes_digest != nullptr && file_digest != nullptr) {
        RMT_CHECK(*bytes_digest == *file_digest);
    }

    const auto empty_result = sha256_bytes(std::string_view{});
    const Sha256Digest* empty_digest = frp_value(empty_result);
    RMT_CHECK(empty_digest != nullptr);
    if (empty_digest != nullptr) {
        RMT_CHECK(sha256_hex(*empty_digest) == kEmptySha256);
    }

    const auto null_result = sha256_bytes(nullptr, 1);
    expect_error(null_result, FrpRuntimeErrorCode::InvalidArgument);

    std::vector<std::uint8_t> multi_chunk((1024U * 1024U) + 17U, 0x5a);
    const fs::path multi_chunk_path = scratch.file("multi-chunk.bin");
    RMT_CHECK(write_bytes(multi_chunk_path, multi_chunk));
    const auto memory_hash =
        sha256_bytes(multi_chunk.data(), multi_chunk.size());
    const auto streamed_hash = sha256_file(multi_chunk_path);
    RMT_CHECK(frp_value(memory_hash) != nullptr);
    RMT_CHECK(frp_value(streamed_hash) != nullptr);
    if (frp_value(memory_hash) != nullptr &&
        frp_value(streamed_hash) != nullptr) {
        RMT_CHECK(*frp_value(memory_hash) == *frp_value(streamed_hash));
    }

    const auto missing_result = sha256_file(scratch.file("missing.bin"));
    const FrpRuntimeError* missing_error =
        expect_error(missing_result, FrpRuntimeErrorCode::IoError);
    if (missing_error != nullptr) {
        RMT_CHECK(missing_error->native_code != 0);
    }
}

void run_pe_inspector_tests(const ScratchDirectory& scratch) {
    const fs::path amd64_path = scratch.file("amd64.exe");
    RMT_CHECK(write_bytes(amd64_path, make_minimal_pe(kAmd64Machine)));
    const auto amd64_result = PeImageInspector::inspect(amd64_path);
    const PeImageInfo* amd64_info = frp_value(amd64_result);
    RMT_CHECK(amd64_info != nullptr);
    if (amd64_info != nullptr) {
        RMT_CHECK(amd64_info->machine == kAmd64Machine);
        RMT_CHECK(amd64_info->pe_header_offset == kDefaultPeOffset);
    }

    const fs::path i386_path = scratch.file("i386.exe");
    RMT_CHECK(write_bytes(i386_path, make_minimal_pe(kI386Machine)));
    expect_error(PeImageInspector::inspect(i386_path),
                 FrpRuntimeErrorCode::ArchitectureMismatch);

    auto bad_dos = make_minimal_pe(kAmd64Machine);
    bad_dos[0] = 'N';
    const fs::path bad_dos_path = scratch.file("bad-dos.exe");
    RMT_CHECK(write_bytes(bad_dos_path, bad_dos));
    expect_rejected(PeImageInspector::inspect(bad_dos_path));

    auto bad_pe = make_minimal_pe(kAmd64Machine);
    bad_pe[kDefaultPeOffset] = 'Q';
    const fs::path bad_pe_path = scratch.file("bad-pe.exe");
    RMT_CHECK(write_bytes(bad_pe_path, bad_pe));
    expect_rejected(PeImageInspector::inspect(bad_pe_path));

    const fs::path truncated_dos_path = scratch.file("truncated-dos.exe");
    RMT_CHECK(write_bytes(truncated_dos_path,
                          std::vector<std::uint8_t>{'M', 'Z'}));
    expect_rejected(PeImageInspector::inspect(truncated_dos_path));

    auto truncated_coff = make_minimal_pe(kAmd64Machine);
    truncated_coff.resize(kDefaultPeOffset + 5);
    const fs::path truncated_coff_path = scratch.file("truncated-coff.exe");
    RMT_CHECK(write_bytes(truncated_coff_path, truncated_coff));
    expect_rejected(PeImageInspector::inspect(truncated_coff_path));

    const fs::path low_offset_path = scratch.file("low-offset.exe");
    RMT_CHECK(write_bytes(low_offset_path,
                          make_minimal_pe(kAmd64Machine, 0x20)));
    expect_rejected(PeImageInspector::inspect(low_offset_path));

    // The documented maximum is inclusive: an e_lfanew of exactly 1 MiB is
    // accepted when the signature and COFF header fit in the file.
    const fs::path maximum_offset_path = scratch.file("maximum-offset.exe");
    RMT_CHECK(write_bytes(maximum_offset_path,
                          make_minimal_pe(kAmd64Machine, kMaximumPeOffset)));
    const auto maximum_offset_result =
        PeImageInspector::inspect(maximum_offset_path);
    const PeImageInfo* maximum_offset_info = frp_value(maximum_offset_result);
    RMT_CHECK(maximum_offset_info != nullptr);
    if (maximum_offset_info != nullptr) {
        RMT_CHECK(maximum_offset_info->machine == kAmd64Machine);
        RMT_CHECK(maximum_offset_info->pe_header_offset == kMaximumPeOffset);
    }

    const fs::path excessive_offset_path = scratch.file("excessive-offset.exe");
    RMT_CHECK(write_bytes(
        excessive_offset_path,
        make_minimal_pe(kAmd64Machine, kMaximumPeOffset + 1U)));
    expect_rejected(PeImageInspector::inspect(excessive_offset_path));

    std::vector<std::uint8_t> overflowing_offset(64, 0);
    overflowing_offset[0] = 'M';
    overflowing_offset[1] = 'Z';
    write_u32_le(overflowing_offset, 0x3c, 0xfffffff8U);
    const fs::path overflowing_offset_path = scratch.file("overflow-offset.exe");
    RMT_CHECK(write_bytes(overflowing_offset_path, overflowing_offset));
    expect_rejected(PeImageInspector::inspect(overflowing_offset_path));
}

void run_verifier_tests(const ScratchDirectory& scratch) {
    const fs::path amd64_path = scratch.file("verify-amd64.exe");
    RMT_CHECK(write_bytes(amd64_path, make_minimal_pe(kAmd64Machine)));
    const FrpManifestFile valid_entry = manifest_entry_for(amd64_path);

    // Missing files stop at the first stage and never reach --version.
    {
        FakeExecutableVersionProbe probe(std::string("0.69.1"));
        FrpBinaryVerifier verifier(probe);
        const auto result = verifier.verify(scratch.file("not-present.exe"),
                                            valid_entry, "0.69.1");
        expect_error(result, FrpRuntimeErrorCode::ResourceMissing);
        RMT_CHECK(probe.calls == 0);
    }

    // A size mismatch must win even when the hash, PE image, and version would
    // also fail. This makes the size -> SHA ordering observable.
    {
        const fs::path bad_everything_path = scratch.file("bad-size.exe");
        RMT_CHECK(write_bytes(bad_everything_path,
                              make_minimal_pe(kI386Machine)));
        FrpManifestFile entry = valid_entry;
        entry.size = static_cast<std::uint64_t>(
                         fs::file_size(bad_everything_path)) +
                     1U;
        entry.sha256 = Sha256Digest{};

        FakeExecutableVersionProbe probe(std::string("0.69.0"));
        FrpBinaryVerifier verifier(probe);
        const auto result =
            verifier.verify(bad_everything_path, entry, "0.69.1");
        const FrpRuntimeError* error =
            expect_error(result, FrpRuntimeErrorCode::HashMismatch);
        if (error != nullptr) {
            RMT_CHECK(error->message.find("size") != std::string::npos);
        }
        RMT_CHECK(probe.calls == 0);
    }

    // With size correct, a bad hash must be reported before the x86 PE is
    // inspected, and the version probe still must not run.
    {
        const fs::path bad_hash_path = scratch.file("bad-hash.exe");
        RMT_CHECK(write_bytes(bad_hash_path, make_minimal_pe(kI386Machine)));
        FrpManifestFile entry = manifest_entry_for(bad_hash_path);
        entry.sha256 = Sha256Digest{};

        FakeExecutableVersionProbe probe(std::string("0.69.0"));
        FrpBinaryVerifier verifier(probe);
        const auto result = verifier.verify(bad_hash_path, entry, "0.69.1");
        expect_error(result, FrpRuntimeErrorCode::HashMismatch);
        RMT_CHECK(probe.calls == 0);
    }

    // Once size and SHA match, PE architecture is checked before version.
    {
        const fs::path i386_path = scratch.file("verify-i386.exe");
        RMT_CHECK(write_bytes(i386_path, make_minimal_pe(kI386Machine)));
        const FrpManifestFile i386_entry = manifest_entry_for(i386_path);

        FakeExecutableVersionProbe probe(std::string("0.69.1"));
        FrpBinaryVerifier verifier(probe);
        const auto result = verifier.verify(i386_path, i386_entry, "0.69.1");
        expect_error(result, FrpRuntimeErrorCode::ArchitectureMismatch);
        RMT_CHECK(probe.calls == 0);
    }

    // A structurally invalid PE with a matching size and digest is also a PE
    // stage failure; it must not be handed to the executable version probe.
    {
        auto bad_pe = make_minimal_pe(kAmd64Machine);
        bad_pe[kDefaultPeOffset + 1] = 'X';
        const fs::path bad_pe_path = scratch.file("verify-bad-pe.exe");
        RMT_CHECK(write_bytes(bad_pe_path, bad_pe));
        const FrpManifestFile bad_pe_entry = manifest_entry_for(bad_pe_path);

        FakeExecutableVersionProbe probe(std::string("0.69.1"));
        FrpBinaryVerifier verifier(probe);
        const auto result =
            verifier.verify(bad_pe_path, bad_pe_entry, "0.69.1");
        expect_rejected(result);
        RMT_CHECK(probe.calls == 0);
    }

    // Version is the final gate after size, hash, and x64 PE all pass.
    {
        FakeExecutableVersionProbe probe(std::string("0.69.0"));
        FrpBinaryVerifier verifier(probe);
        const auto result =
            verifier.verify(amd64_path, valid_entry, "0.69.1");
        expect_error(result, FrpRuntimeErrorCode::VersionMismatch);
        RMT_CHECK(probe.calls == 1);
        RMT_CHECK(probe.last_path == amd64_path);
        RMT_CHECK(probe.last_timeout.count() > 0);
    }

    // The verifier owns output normalization: a real probe may return CRLF
    // from redirected Windows process output.
    {
        FakeExecutableVersionProbe probe(std::string("0.69.1\r\n"));
        FrpBinaryVerifier verifier(probe);
        const auto result =
            verifier.verify(amd64_path, valid_entry, "0.69.1");
        RMT_CHECK(frp_value(result) != nullptr);
        RMT_CHECK(frp_error(result) == nullptr);
        RMT_CHECK(probe.calls == 1);
        RMT_CHECK(probe.last_path == amd64_path);
        RMT_CHECK(probe.last_timeout.count() > 0);
    }

    {
        FakeExecutableVersionProbe probe(FrpRuntimeError{
            FrpRuntimeErrorCode::ProcessStartFailed,
            "version probe failed", 5, 0});
        FrpBinaryVerifier verifier(probe);
        const auto result =
            verifier.verify(amd64_path, valid_entry, "0.69.1");
        expect_error(result, FrpRuntimeErrorCode::ProcessStartFailed);
        RMT_CHECK(probe.calls == 1);
    }
}

}  // namespace

int main() {
    ScratchDirectory scratch;
    run_sha256_tests(scratch);
    run_pe_inspector_tests(scratch);
    run_verifier_tests(scratch);

    auto& context = rmt::test::ctx();
    std::printf("frp_binary_verifier_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
