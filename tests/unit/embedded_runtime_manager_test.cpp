#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "rmt/frp/embedded_resource_source.h"
#include "rmt/frp/embedded_runtime_manager.h"
#include "rmt/frp/frp_binary_verifier.h"
#include "rmt/frp/frp_manifest.h"
#include "rmt/frp/frp_resource_ids.h"
#include "rmt/frp/frp_result.h"
#include "rmt/frp/frp_types.h"
#include "rmt/platform/named_mutex.h"
#include "rmt/platform/sha256.h"
#include "rmt/test.h"
#include "tests/helpers/fake_runtime_file_ops.h"

namespace fs = std::filesystem;

using rmt::frp::EmbeddedResourceView;
using rmt::frp::EmbeddedRuntimeManager;
using rmt::frp::FrpBinaryKind;
using rmt::frp::FrpManifestFile;
using rmt::frp::FrpResult;
using rmt::frp::FrpRuntimeError;
using rmt::frp::FrpRuntimeErrorCode;
using rmt::frp::FrpSuccess;
using rmt::frp::IEmbeddedResourceSource;
using rmt::frp::IFrpBinaryVerifier;
using rmt::frp::PreparedRuntime;
using rmt::frp::ProductKind;
using rmt::frp::frp_error;
using rmt::frp::frp_value;
using rmt::platform::INamedMutex;
using rmt::platform::NamedMutexLease;
using rmt::test_support::FakeRuntimeEvent;
using rmt::test_support::FakeRuntimeEventKind;
using rmt::test_support::FakeRuntimeFailurePoint;
using rmt::test_support::FakeRuntimeFileOps;

namespace {

constexpr std::uint16_t kAmd64Machine = 0x8664;
constexpr std::uint32_t kPeOffset = 0x80;

FrpRuntimeError make_error(FrpRuntimeErrorCode code,
                           std::string message) {
    return {code, std::move(message), 0, 0};
}

template <typename T>
const FrpRuntimeError* expect_error(const FrpResult<T>& result,
                                    FrpRuntimeErrorCode code) {
    RMT_CHECK(frp_value(result) == nullptr);
    const FrpRuntimeError* error = frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == code);
        RMT_CHECK(!error->message.empty());
    }
    return error;
}

class ScratchDirectory {
public:
    ScratchDirectory() {
        static std::atomic<std::uint64_t> sequence{0};
        const auto ticks = std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count();
        path_ = fs::temp_directory_path() /
                ("rmt_embedded_runtime_manager_" + std::to_string(ticks) +
                 "_" + std::to_string(++sequence));
        std::error_code error;
        fs::create_directories(path_, error);
        RMT_CHECK_MSG(!error, error.message());
        path_ = fs::canonical(path_, error);
        RMT_CHECK_MSG(!error, error.message());
    }

    ~ScratchDirectory() {
        std::error_code error;
        fs::remove_all(path_, error);
    }

    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;

    [[nodiscard]] const fs::path& path() const noexcept { return path_; }

private:
    fs::path path_;
};

void write_u16_le(std::vector<std::uint8_t>& bytes, std::size_t offset,
                  std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xffU);
    bytes[offset + 1U] =
        static_cast<std::uint8_t>((value >> 8U) & 0xffU);
}

void write_u32_le(std::vector<std::uint8_t>& bytes, std::size_t offset,
                  std::uint32_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value & 0xffU);
    bytes[offset + 1U] =
        static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    bytes[offset + 2U] =
        static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    bytes[offset + 3U] =
        static_cast<std::uint8_t>((value >> 24U) & 0xffU);
}

std::vector<std::uint8_t> make_minimal_pe(std::uint8_t marker) {
    constexpr std::size_t kPeAndCoffHeaderSize = 4U + 20U;
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(kPeOffset) + kPeAndCoffHeaderSize + 1U, 0);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    write_u32_le(bytes, 0x3cU, kPeOffset);
    bytes[kPeOffset] = 'P';
    bytes[kPeOffset + 1U] = 'E';
    write_u16_le(bytes, static_cast<std::size_t>(kPeOffset) + 4U,
                 kAmd64Machine);
    bytes.back() = marker;
    return bytes;
}

std::uint32_t resource_id_for(FrpBinaryKind kind) {
    return kind == FrpBinaryKind::Frpc ? rmt::frp::kFrpcResourceId
                                       : rmt::frp::kFrpsResourceId;
}

std::string_view kind_name(FrpBinaryKind kind) {
    return kind == FrpBinaryKind::Frpc ? "frpc" : "frps";
}

std::string sha256_hex_for(const std::vector<std::uint8_t>& bytes) {
    const auto digest_result =
        rmt::platform::sha256_bytes(bytes.data(), bytes.size());
    const auto* digest = frp_value(digest_result);
    RMT_CHECK(digest != nullptr);
    return digest == nullptr ? std::string(64U, '0')
                             : rmt::platform::sha256_hex(*digest);
}

std::string make_manifest_json(
    ProductKind product,
    const std::map<FrpBinaryKind, std::vector<std::uint8_t>>& payloads) {
    const auto required = rmt::frp::required_binary_set(product);
    std::string bundle_input;
    for (const FrpBinaryKind kind : required) {
        const auto& bytes = payloads.at(kind);
        bundle_input += std::string(kind_name(kind));
        bundle_input.push_back(':');
        bundle_input += std::to_string(bytes.size());
        bundle_input.push_back(':');
        bundle_input += sha256_hex_for(bytes);
        bundle_input.push_back('\n');
    }
    const auto bundle_digest = rmt::platform::sha256_bytes(bundle_input);
    const auto* digest = frp_value(bundle_digest);
    RMT_CHECK(digest != nullptr);
    const std::string bundle_sha =
        digest == nullptr ? std::string(64U, '0')
                          : rmt::platform::sha256_hex(*digest);

    std::ostringstream json;
    json << "{\"schema_version\":1,"
         << "\"frp_version\":\"0.69.1\","
         << "\"upstream_commit\":"
            "\"8dd26c6961f2f4ca657dcd7fbfb3a4e8c3d48fbb\","
         << "\"target\":\"windows-amd64\","
         << "\"bundle_sha256\":\"" << bundle_sha << "\","
         << "\"files\":[";
    bool first = true;
    for (const FrpBinaryKind kind : required) {
        if (!first) {
            json << ',';
        }
        first = false;
        const auto& bytes = payloads.at(kind);
        json << "{\"kind\":\"" << kind_name(kind) << "\","
             << "\"resource_id\":" << resource_id_for(kind) << ','
             << "\"file_name\":\""
             << rmt::frp::binary_file_name(kind) << "\","
             << "\"size\":" << bytes.size() << ','
             << "\"sha256\":\"" << sha256_hex_for(bytes) << "\"}";
    }
    json << "]}";
    return json.str();
}

class FakeResourceSource final : public IEmbeddedResourceSource {
public:
    void set(std::uint32_t id, std::vector<std::uint8_t> bytes) {
        std::lock_guard<std::mutex> lock(mutex_);
        resources_[id] = std::move(bytes);
    }

    void set_text(std::uint32_t id, const std::string& text) {
        set(id, std::vector<std::uint8_t>(text.begin(), text.end()));
    }

    void corrupt(std::uint32_t id) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto& bytes = resources_.at(id);
        if (bytes.empty()) {
            bytes.push_back(0xffU);
        } else {
            bytes.back() ^= 0xffU;
        }
    }

    FrpResult<EmbeddedResourceView> load(std::uint32_t resource_id) override {
        std::lock_guard<std::mutex> lock(mutex_);
        requested_ids_.push_back(resource_id);
        const auto resource = resources_.find(resource_id);
        if (resource == resources_.end()) {
            return make_error(FrpRuntimeErrorCode::ResourceMissing,
                              "fake embedded resource is missing");
        }
        return EmbeddedResourceView{resource->second.data(),
                                    resource->second.size()};
    }

    [[nodiscard]] std::vector<std::uint32_t> requested_ids() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return requested_ids_;
    }

private:
    mutable std::mutex mutex_;
    std::map<std::uint32_t, std::vector<std::uint8_t>> resources_;
    std::vector<std::uint32_t> requested_ids_;
};

class TestBundle {
public:
    explicit TestBundle(ProductKind product) : product_(product) {
        payloads_.emplace(FrpBinaryKind::Frpc, make_minimal_pe(0x11U));
        payloads_.emplace(FrpBinaryKind::Frps, make_minimal_pe(0x22U));
        source_.set_text(rmt::frp::kFrpManifestResourceId,
                         make_manifest_json(product_, payloads_));
        for (const FrpBinaryKind kind :
             rmt::frp::required_binary_set(product_)) {
            source_.set(resource_id_for(kind), payloads_.at(kind));
        }
    }

    [[nodiscard]] FakeResourceSource& source() noexcept { return source_; }

    [[nodiscard]] const std::vector<std::uint8_t>& payload(
        FrpBinaryKind kind) const {
        return payloads_.at(kind);
    }

private:
    ProductKind product_;
    std::map<FrpBinaryKind, std::vector<std::uint8_t>> payloads_;
    FakeResourceSource source_;
};

class FakeBinaryVerifier final : public IFrpBinaryVerifier {
public:
    FrpResult<FrpSuccess> verify(
        const fs::path& path, const FrpManifestFile& entry,
        std::string_view expected_version) const override {
        std::lock_guard<std::mutex> lock(mutex_);
        calls_.push_back({path, entry.kind, std::string(expected_version)});
        if (next_error_.has_value()) {
            FrpRuntimeError error = *next_error_;
            next_error_.reset();
            return error;
        }
        return FrpSuccess{};
    }

    struct Call {
        fs::path path;
        FrpBinaryKind kind;
        std::string expected_version;
    };

    [[nodiscard]] std::vector<Call> calls() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return calls_;
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        calls_.clear();
        next_error_.reset();
    }

    void fail_next(FrpRuntimeError error) {
        std::lock_guard<std::mutex> lock(mutex_);
        next_error_ = std::move(error);
    }

private:
    mutable std::mutex mutex_;
    mutable std::vector<Call> calls_;
    mutable std::optional<FrpRuntimeError> next_error_;
};

class FakeNamedMutex final : public INamedMutex {
public:
    FrpResult<NamedMutexLease> acquire(
        ProductKind product, std::chrono::milliseconds timeout) override {
        std::timed_mutex* mutex = mutex_for(product);
        if (mutex == nullptr || timeout.count() <= 0) {
            return make_error(FrpRuntimeErrorCode::InvalidArgument,
                              "invalid fake named-mutex request");
        }
        if (!mutex->try_lock_for(timeout)) {
            return make_error(FrpRuntimeErrorCode::IoError,
                              "fake named-mutex timeout");
        }
        try {
            auto* token = new LeaseToken{mutex};
            bool abandoned = false;
            {
                std::lock_guard<std::mutex> lock(state_mutex_);
                ++acquire_count_;
                abandoned = abandon_next_;
                abandon_next_ = false;
            }
            return NamedMutexLease(token, &release, abandoned);
        } catch (...) {
            mutex->unlock();
            return make_error(FrpRuntimeErrorCode::InternalError,
                              "fake named-mutex allocation failed");
        }
    }

    [[nodiscard]] std::size_t acquire_count() const {
        std::lock_guard<std::mutex> lock(state_mutex_);
        return acquire_count_;
    }

    void abandon_next() {
        std::lock_guard<std::mutex> lock(state_mutex_);
        abandon_next_ = true;
    }

private:
    struct LeaseToken {
        std::timed_mutex* mutex;
    };

    static void release(void* state) noexcept {
        auto* token = static_cast<LeaseToken*>(state);
        token->mutex->unlock();
        delete token;
    }

    std::timed_mutex* mutex_for(ProductKind product) noexcept {
        switch (product) {
            case ProductKind::RemoteM:
                return &remote_m_;
            case ProductKind::RemoteS:
                return &remote_s_;
            case ProductKind::RemoteE:
                return &remote_e_;
        }
        return nullptr;
    }

    std::timed_mutex remote_m_;
    std::timed_mutex remote_s_;
    std::timed_mutex remote_e_;
    mutable std::mutex state_mutex_;
    std::size_t acquire_count_ = 0;
    bool abandon_next_ = false;
};

bool contains_subsequence(
    const std::vector<FakeRuntimeEvent>& events,
    const std::vector<FakeRuntimeEventKind>& expected) {
    std::size_t index = 0;
    for (const auto& event : events) {
        if (index < expected.size() && event.kind == expected[index]) {
            ++index;
        }
    }
    return index == expected.size();
}

std::size_t count_extracted(const PreparedRuntime& runtime) {
    return static_cast<std::size_t>(std::count_if(
        runtime.files.begin(), runtime.files.end(),
        [](const auto& file) { return file.extracted; }));
}

void test_resource_mismatch_has_no_disk_side_effect() {
    ScratchDirectory scratch;
    TestBundle bundle(ProductKind::RemoteM);
    bundle.source().corrupt(rmt::frp::kFrpcResourceId);
    FakeRuntimeFileOps file_ops;
    FakeNamedMutex mutex;
    FakeBinaryVerifier verifier;
    EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex, verifier,
                                   scratch.path());

    const auto result = manager.prepare(ProductKind::RemoteM);
    expect_error(result, FrpRuntimeErrorCode::HashMismatch);
    RMT_CHECK(file_ops.events().empty());
    RMT_CHECK(verifier.calls().empty());
    RMT_CHECK(!fs::exists(scratch.path() / "RemoteM"));
    RMT_CHECK(mutex.acquire_count() == 1U);
}

void test_first_prepare_and_idempotent_second_prepare() {
    ScratchDirectory scratch;
    TestBundle bundle(ProductKind::RemoteM);
    FakeRuntimeFileOps file_ops;
    FakeNamedMutex mutex;
    FakeBinaryVerifier verifier;
    EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex, verifier,
                                   scratch.path());

    const auto first_result = manager.prepare(ProductKind::RemoteM);
    const PreparedRuntime* first = frp_value(first_result);
    RMT_CHECK(first != nullptr);
    if (first == nullptr) {
        return;
    }
    RMT_CHECK(first->runtime_directory.is_absolute());
    RMT_CHECK(first->files.size() == 2U);
    RMT_CHECK(count_extracted(*first) == 2U);
    for (const auto& file : first->files) {
        RMT_CHECK(file.absolute_path.is_absolute());
        RMT_CHECK(file.extracted);
        RMT_CHECK(!file.repaired);
        RMT_CHECK(file.absolute_path.parent_path() ==
                  first->runtime_directory);
    }
    const fs::path runtime_root = first->runtime_directory.parent_path();
    const std::string version_name =
        first->runtime_directory.filename().string();
    RMT_CHECK(file_ops.file_count(runtime_root, version_name) == 2U);
    RMT_CHECK(file_ops.has_file(runtime_root, version_name, "frpc.exe"));
    RMT_CHECK(file_ops.has_file(runtime_root, version_name, "frps.exe"));
    RMT_CHECK(!file_ops.has_temporary_files());
    RMT_CHECK(file_ops.successful_write_count() == 2U);
    RMT_CHECK(verifier.calls().size() == 2U);
    for (const auto& call : verifier.calls()) {
        RMT_CHECK(call.path.parent_path() == first->runtime_directory);
        RMT_CHECK(call.path.filename().string().rfind(".rmt.tmp.", 0) != 0);
        RMT_CHECK(call.expected_version == "0.69.1");
    }

    const std::vector<FakeRuntimeEventKind> first_file_sequence = {
        FakeRuntimeEventKind::VerifyExisting,
        FakeRuntimeEventKind::CreateTemp,
        FakeRuntimeEventKind::WriteTemp,
        FakeRuntimeEventKind::FlushTemp,
        FakeRuntimeEventKind::ValidateTemp,
        FakeRuntimeEventKind::AtomicReplace,
    };
    RMT_CHECK(contains_subsequence(file_ops.events(), first_file_sequence));

    file_ops.clear_events();
    const auto second_result = manager.prepare(ProductKind::RemoteM);
    const PreparedRuntime* second = frp_value(second_result);
    RMT_CHECK(second != nullptr);
    if (second != nullptr) {
        RMT_CHECK(second->files.size() == 2U);
        for (const auto& file : second->files) {
            RMT_CHECK(!file.extracted);
            RMT_CHECK(!file.repaired);
        }
    }
    RMT_CHECK(file_ops.successful_write_count() == 2U);
    RMT_CHECK(verifier.calls().size() == 4U);
    RMT_CHECK(!file_ops.has_temporary_files());
    const auto second_events = file_ops.events();
    RMT_CHECK(std::none_of(
        second_events.begin(), second_events.end(), [](const auto& event) {
            return event.kind == FakeRuntimeEventKind::CreateTemp ||
                   event.kind == FakeRuntimeEventKind::AtomicReplace;
        }));
}

void test_tampered_file_is_repaired_before_full_verification() {
    ScratchDirectory scratch;
    TestBundle bundle(ProductKind::RemoteE);
    FakeRuntimeFileOps file_ops;
    FakeNamedMutex mutex;
    FakeBinaryVerifier verifier;
    EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex, verifier,
                                   scratch.path());

    const auto first_result = manager.prepare(ProductKind::RemoteE);
    const PreparedRuntime* first = frp_value(first_result);
    RMT_CHECK(first != nullptr);
    if (first == nullptr) {
        return;
    }
    const fs::path runtime_root = first->runtime_directory.parent_path();
    const std::string version_name =
        first->runtime_directory.filename().string();
    file_ops.tamper_file(runtime_root, version_name, "frpc.exe");
    file_ops.clear_events();
    verifier.clear();

    const auto repaired_result = manager.prepare(ProductKind::RemoteE);
    const PreparedRuntime* repaired = frp_value(repaired_result);
    RMT_CHECK(repaired != nullptr);
    if (repaired != nullptr) {
        RMT_CHECK(repaired->files.size() == 1U);
        RMT_CHECK(repaired->files[0].extracted);
        RMT_CHECK(repaired->files[0].repaired);
    }
    // The fake full verifier sees only the atomically repaired final file.
    RMT_CHECK(verifier.calls().size() == 1U);
    RMT_CHECK(file_ops.file_bytes(runtime_root, version_name, "frpc.exe") ==
              bundle.payload(FrpBinaryKind::Frpc));
    RMT_CHECK(file_ops.successful_write_count() == 2U);
    RMT_CHECK(!file_ops.has_temporary_files());
    const std::vector<FakeRuntimeEventKind> repair_sequence = {
        FakeRuntimeEventKind::VerifyExisting,
        FakeRuntimeEventKind::CreateTemp,
        FakeRuntimeEventKind::WriteTemp,
        FakeRuntimeEventKind::FlushTemp,
        FakeRuntimeEventKind::ValidateTemp,
        FakeRuntimeEventKind::AtomicReplace,
    };
    RMT_CHECK(contains_subsequence(file_ops.events(), repair_sequence));
}

void test_role_selection_is_exact() {
    const std::vector<ProductKind> products = {
        ProductKind::RemoteM, ProductKind::RemoteS, ProductKind::RemoteE};
    for (const ProductKind product : products) {
        ScratchDirectory scratch;
        TestBundle bundle(product);
        FakeRuntimeFileOps file_ops;
        FakeNamedMutex mutex;
        FakeBinaryVerifier verifier;
        EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex,
                                       verifier, scratch.path());

        const auto result = manager.prepare(product);
        const PreparedRuntime* runtime = frp_value(result);
        RMT_CHECK(runtime != nullptr);
        if (runtime == nullptr) {
            continue;
        }
        const auto required = rmt::frp::required_binary_set(product);
        RMT_CHECK(runtime->files.size() == required.size());
        for (const FrpBinaryKind kind : required) {
            RMT_CHECK(std::any_of(
                runtime->files.begin(), runtime->files.end(),
                [kind](const auto& file) { return file.kind == kind; }));
        }
        const auto ids = bundle.source().requested_ids();
        RMT_CHECK(std::find(ids.begin(), ids.end(),
                            rmt::frp::kFrpManifestResourceId) != ids.end());
        const bool requested_frpc =
            std::find(ids.begin(), ids.end(), rmt::frp::kFrpcResourceId) !=
            ids.end();
        const bool requested_frps =
            std::find(ids.begin(), ids.end(), rmt::frp::kFrpsResourceId) !=
            ids.end();
        RMT_CHECK(requested_frpc ==
                  (product == ProductKind::RemoteM ||
                   product == ProductKind::RemoteE));
        RMT_CHECK(requested_frps ==
                  (product == ProductKind::RemoteM ||
                   product == ProductKind::RemoteS));
    }
}

void test_two_concurrent_prepares_publish_once() {
    ScratchDirectory scratch;
    TestBundle bundle(ProductKind::RemoteM);
    FakeRuntimeFileOps file_ops;
    FakeNamedMutex mutex;
    FakeBinaryVerifier verifier;
    EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex, verifier,
                                   scratch.path());

    std::mutex gate_mutex;
    std::condition_variable gate;
    int ready = 0;
    bool start = false;
    std::optional<FrpResult<PreparedRuntime>> first_result;
    std::optional<FrpResult<PreparedRuntime>> second_result;

    auto run = [&](std::optional<FrpResult<PreparedRuntime>>& output) {
        {
            std::unique_lock<std::mutex> lock(gate_mutex);
            ++ready;
            gate.notify_all();
            gate.wait(lock, [&]() { return start; });
        }
        output = manager.prepare(ProductKind::RemoteM);
    };

    std::thread first_thread(run, std::ref(first_result));
    std::thread second_thread(run, std::ref(second_result));
    {
        std::unique_lock<std::mutex> lock(gate_mutex);
        gate.wait(lock, [&]() { return ready == 2; });
        start = true;
    }
    gate.notify_all();
    first_thread.join();
    second_thread.join();

    RMT_CHECK(first_result.has_value());
    RMT_CHECK(second_result.has_value());
    const PreparedRuntime* first =
        first_result.has_value() ? frp_value(*first_result) : nullptr;
    const PreparedRuntime* second =
        second_result.has_value() ? frp_value(*second_result) : nullptr;
    RMT_CHECK(first != nullptr);
    RMT_CHECK(second != nullptr);
    if (first != nullptr && second != nullptr) {
        RMT_CHECK(first->runtime_directory == second->runtime_directory);
        RMT_CHECK(count_extracted(*first) + count_extracted(*second) == 2U);
    }
    RMT_CHECK(file_ops.successful_write_count() == 2U);
    RMT_CHECK(!file_ops.has_temporary_files());
    RMT_CHECK(mutex.acquire_count() == 2U);
    RMT_CHECK(verifier.calls().size() == 4U);
}

void test_atomic_failure_removes_temporary_file() {
    const std::vector<FakeRuntimeFailurePoint> points = {
        FakeRuntimeFailurePoint::FlushTemp,
        FakeRuntimeFailurePoint::ValidateTemp,
        FakeRuntimeFailurePoint::AtomicReplace,
    };
    for (const auto point : points) {
        ScratchDirectory scratch;
        TestBundle bundle(ProductKind::RemoteE);
        FakeRuntimeFileOps file_ops;
        FakeNamedMutex mutex;
        FakeBinaryVerifier verifier;
        EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex,
                                       verifier, scratch.path());
        file_ops.fail_next(point);

        const auto result = manager.prepare(ProductKind::RemoteE);
        expect_error(result, FrpRuntimeErrorCode::IoError);
        RMT_CHECK(!file_ops.has_temporary_files());
        RMT_CHECK(verifier.calls().empty());
    }
}

void test_cleanup_retains_current_active_and_newest_inactive() {
    ScratchDirectory scratch;
    TestBundle bundle(ProductKind::RemoteE);
    FakeRuntimeFileOps file_ops;
    FakeNamedMutex mutex;
    FakeBinaryVerifier verifier;
    EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex, verifier,
                                   scratch.path());

    const auto prepared_result = manager.prepare(ProductKind::RemoteE);
    const PreparedRuntime* prepared = frp_value(prepared_result);
    RMT_CHECK(prepared != nullptr);
    if (prepared == nullptr) {
        return;
    }
    const fs::path root = prepared->runtime_directory.parent_path();
    const auto now = fs::file_time_type::clock::now();
    const fs::path active = file_ops.seed_version_directory(
        root, "active", now - std::chrono::hours(10));
    file_ops.seed_version_directory(root, "oldest",
                                    now - std::chrono::hours(9));
    file_ops.seed_version_directory(root, "older",
                                    now - std::chrono::hours(8));
    file_ops.seed_version_directory(root, "newer",
                                    now - std::chrono::hours(2));
    file_ops.seed_version_directory(root, "newest",
                                    now - std::chrono::hours(1));

    const auto cleanup = manager.cleanup_inactive_versions(
        ProductKind::RemoteE, prepared->runtime_directory, {active}, 2U);
    RMT_CHECK(frp_value(cleanup) != nullptr);
    RMT_CHECK(file_ops.directory_exists(
        root, prepared->runtime_directory.filename().string()));
    RMT_CHECK(file_ops.directory_exists(root, "active"));
    RMT_CHECK(file_ops.directory_exists(root, "newer"));
    RMT_CHECK(file_ops.directory_exists(root, "newest"));
    RMT_CHECK(!file_ops.directory_exists(root, "oldest"));
    RMT_CHECK(!file_ops.directory_exists(root, "older"));
}

void test_cleanup_rejects_reparse_escape_and_in_use() {
    // Reparse candidates stop cleanup before any removal.
    {
        ScratchDirectory scratch;
        TestBundle bundle(ProductKind::RemoteE);
        FakeRuntimeFileOps file_ops;
        FakeNamedMutex mutex;
        FakeBinaryVerifier verifier;
        EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex,
                                       verifier, scratch.path());
        const auto prepared_result = manager.prepare(ProductKind::RemoteE);
        const PreparedRuntime* prepared = frp_value(prepared_result);
        RMT_CHECK(prepared != nullptr);
        if (prepared != nullptr) {
            const fs::path root = prepared->runtime_directory.parent_path();
            file_ops.seed_version_directory(root, "reparse");
            file_ops.set_reparse_point(root, "reparse");
            const auto cleanup = manager.cleanup_inactive_versions(
                ProductKind::RemoteE, prepared->runtime_directory, {}, 0U);
            expect_error(cleanup, FrpRuntimeErrorCode::IoError);
            RMT_CHECK(file_ops.directory_exists(root, "reparse"));
            RMT_CHECK(file_ops.removed_directories().empty());
        }
    }

    // An enumerated candidate whose final path escapes the root is rejected.
    {
        ScratchDirectory scratch;
        TestBundle bundle(ProductKind::RemoteE);
        FakeRuntimeFileOps file_ops;
        FakeNamedMutex mutex;
        FakeBinaryVerifier verifier;
        EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex,
                                       verifier, scratch.path());
        const auto prepared_result = manager.prepare(ProductKind::RemoteE);
        const PreparedRuntime* prepared = frp_value(prepared_result);
        RMT_CHECK(prepared != nullptr);
        if (prepared != nullptr) {
            const fs::path root = prepared->runtime_directory.parent_path();
            file_ops.seed_version_directory(root, "escape");
            file_ops.set_enumerated_path_override(
                root, "escape", scratch.path() / "outside");
            const auto cleanup = manager.cleanup_inactive_versions(
                ProductKind::RemoteE, prepared->runtime_directory, {}, 0U);
            expect_error(cleanup, FrpRuntimeErrorCode::IoError);
            RMT_CHECK(file_ops.directory_exists(root, "escape"));
            RMT_CHECK(file_ops.removed_directories().empty());
        }
    }

    // Sharing/in-use deletion failure is surfaced and preserves the target.
    {
        ScratchDirectory scratch;
        TestBundle bundle(ProductKind::RemoteE);
        FakeRuntimeFileOps file_ops;
        FakeNamedMutex mutex;
        FakeBinaryVerifier verifier;
        EmbeddedRuntimeManager manager(bundle.source(), file_ops, mutex,
                                       verifier, scratch.path());
        const auto prepared_result = manager.prepare(ProductKind::RemoteE);
        const PreparedRuntime* prepared = frp_value(prepared_result);
        RMT_CHECK(prepared != nullptr);
        if (prepared != nullptr) {
            const fs::path root = prepared->runtime_directory.parent_path();
            file_ops.seed_version_directory(root, "busy");
            file_ops.set_in_use(root, "busy");
            const auto cleanup = manager.cleanup_inactive_versions(
                ProductKind::RemoteE, prepared->runtime_directory, {}, 0U);
            expect_error(cleanup, FrpRuntimeErrorCode::IoError);
            RMT_CHECK(file_ops.directory_exists(root, "busy"));
        }
    }
}

}  // namespace

int main() {
    test_resource_mismatch_has_no_disk_side_effect();
    test_first_prepare_and_idempotent_second_prepare();
    test_tampered_file_is_repaired_before_full_verification();
    test_role_selection_is_exact();
    test_two_concurrent_prepares_publish_once();
    test_atomic_failure_removes_temporary_file();
    test_cleanup_retains_current_active_and_newest_inactive();
    test_cleanup_rejects_reparse_escape_and_in_use();

    auto& context = rmt::test::ctx();
    std::printf("embedded_runtime_manager_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
