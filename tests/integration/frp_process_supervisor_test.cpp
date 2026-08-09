#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "rmt/frp/frp_process_supervisor.h"
#include "rmt/test.h"

using namespace rmt::frp;

namespace {

constexpr std::string_view kRegisteredSecret =
    "registered-secret-that-crosses-a-read-boundary";
constexpr std::string_view kGenericSecret =
    "generic-secret-that-must-not-be-captured";

std::string read_text_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

std::string setting(std::string_view text, std::string_view name) {
    const std::string prefix = std::string(name) + "=";
    const std::size_t position = text.find(prefix);
    if (position == std::string_view::npos) {
        return {};
    }
    const std::size_t begin = position + prefix.size();
    const std::size_t end = text.find_first_of("\r\n", begin);
    return std::string(text.substr(begin, end == std::string_view::npos
                                             ? text.size() - begin
                                             : end - begin));
}

int helper_main(int argc, char** argv) {
    const bool verify = argc == 5 && std::string_view(argv[1]) == "verify" &&
                        std::string_view(argv[2]) == "--config" &&
                        std::string_view(argv[4]) == "--strict_config=true";
    const bool runtime = argc == 4 &&
                         std::string_view(argv[1]) == "--config" &&
                         std::string_view(argv[3]) == "--strict_config=true";
    if (!verify && !runtime) {
        return 91;
    }
    const std::filesystem::path config(verify ? argv[3] : argv[2]);
    if (!config.is_absolute()) {
        return 92;
    }
    const std::string behavior = read_text_file(config);
    if (verify) {
        if (behavior.find("verify_fail") != std::string::npos) {
            return 42;
        }
        if (behavior.find("verify_hang") != std::string::npos) {
            (void)::WaitForSingleObject(::GetCurrentProcess(), INFINITE);
            return 43;
        }
        std::fputs("verify-ok\n", stdout);
        std::fflush(stdout);
        return 0;
    }

    std::fputs("runtime-ready\n", stdout);
    std::fflush(stdout);
    if (behavior.find("output_cross_chunk") != std::string::npos) {
        std::string first(4090, 'A');
        first += kRegisteredSecret;
        first.push_back('\n');
        DWORD written = 0;
        (void)::WriteFile(::GetStdHandle(STD_OUTPUT_HANDLE), first.data(),
                          static_cast<DWORD>(first.size()), &written, nullptr);
        std::string second(4086, 'B');
        second += "password=";
        second += kGenericSecret;
        second.push_back('\n');
        (void)::WriteFile(::GetStdHandle(STD_ERROR_HANDLE), second.data(),
                          static_cast<DWORD>(second.size()), &written, nullptr);
        const std::string oversized(20000, 'X');
        (void)::WriteFile(::GetStdHandle(STD_OUTPUT_HANDLE), oversized.data(),
                          static_cast<DWORD>(oversized.size()), &written,
                          nullptr);
        std::fputs("\n", stdout);
        std::fflush(stdout);
    }
    if (behavior.find("runtime_exit") != std::string::npos) {
        return 23;
    }
    const std::string event_name = setting(behavior, "grace_event");
    if (!event_name.empty()) {
        HANDLE event = ::OpenEventA(SYNCHRONIZE, FALSE, event_name.c_str());
        if (event == nullptr) {
            return 93;
        }
        const DWORD wait = ::WaitForSingleObject(event, INFINITE);
        ::CloseHandle(event);
        return wait == WAIT_OBJECT_0 ? 0 : 94;
    }
    (void)::WaitForSingleObject(::GetCurrentProcess(), INFINITE);
    return 95;
}

class EventAdminTransport final : public IFrpAdminTransport {
public:
    FrpResult<FrpAdminHttpResponse> request(
        const FrpAdminEndpoint&,
        const FrpAdminHttpRequest& request) override {
        ++calls;
        last_method = request.method;
        last_target = request.target;
        if (delay.count() > 0) {
            ::Sleep(static_cast<DWORD>(delay.count()));
        }
        if (event != nullptr) {
            (void)::SetEvent(event);
        }
        return FrpAdminHttpResponse{status, body};
    }

    HANDLE event = nullptr;
    int status = 200;
    std::string body;
    int calls = 0;
    std::string last_method;
    std::string last_target;
    std::chrono::milliseconds delay{0};
};

class RecordingVerifier final : public IFrpBinaryVerifier {
public:
    FrpResult<FrpSuccess> verify(
        const std::filesystem::path& path, const FrpManifestFile& entry,
        std::string_view version) const override {
        ++calls;
        verified_path = path;
        verified_kind = entry.kind;
        verified_version = std::string(version);
        if (!replacement.empty()) {
            replacement_attempted = true;
            replacement_succeeded = ::MoveFileExW(
                replacement.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) !=
                                    FALSE;
            replacement_error = static_cast<int>(::GetLastError());
        }
        if (!config_replacement.empty()) {
            config_replacement_attempted = true;
            config_replacement_succeeded = ::MoveFileExW(
                config_replacement.c_str(), guarded_config.c_str(),
                MOVEFILE_REPLACE_EXISTING) != FALSE;
            config_replacement_error = static_cast<int>(::GetLastError());
        }
        if (!credential_replacement.empty()) {
            credential_replacement_attempted = true;
            credential_replacement_succeeded = ::MoveFileExW(
                credential_replacement.c_str(), guarded_credential.c_str(),
                MOVEFILE_REPLACE_EXISTING) != FALSE;
            credential_replacement_error =
                static_cast<int>(::GetLastError());
        }
        if (failure.has_value()) {
            return *failure;
        }
        return FrpSuccess{};
    }

    mutable int calls = 0;
    mutable std::filesystem::path verified_path;
    mutable FrpBinaryKind verified_kind = FrpBinaryKind::Frpc;
    mutable std::string verified_version;
    mutable bool replacement_attempted = false;
    mutable bool replacement_succeeded = false;
    mutable int replacement_error = 0;
    std::filesystem::path replacement;
    mutable bool config_replacement_attempted = false;
    mutable bool config_replacement_succeeded = false;
    mutable int config_replacement_error = 0;
    std::filesystem::path guarded_config;
    std::filesystem::path config_replacement;
    mutable bool credential_replacement_attempted = false;
    mutable bool credential_replacement_succeeded = false;
    mutable int credential_replacement_error = 0;
    std::filesystem::path guarded_credential;
    std::filesystem::path credential_replacement;
    std::optional<FrpRuntimeError> failure;
};

class Fixture {
public:
    explicit Fixture(std::string_view behavior) {
        std::array<wchar_t, MAX_PATH + 1> module{};
        const DWORD size = ::GetModuleFileNameW(
            nullptr, module.data(), static_cast<DWORD>(module.size()));
        RMT_CHECK(size > 0 && size < module.size());
        std::array<wchar_t, MAX_PATH + 1> temporary{};
        const DWORD temp_size = ::GetTempPathW(
            static_cast<DWORD>(temporary.size()), temporary.data());
        RMT_CHECK(temp_size > 0 && temp_size < temporary.size());
        root = std::filesystem::path(temporary.data()) /
               (L"rmt-frp-supervisor-test-" +
                std::to_wstring(::GetCurrentProcessId()) + L"-" +
                std::to_wstring(++sequence));
        std::filesystem::create_directories(root);
        executable = root / L"frp-helper.exe";
        replacement = root / L"replacement.exe";
        config = root / L"config.toml";
        replacement_config = root / L"replacement.toml";
        std::filesystem::copy_file(module.data(), executable);
        std::filesystem::copy_file(module.data(), replacement);
        std::ofstream output(config, std::ios::binary);
        output << behavior;
        std::ofstream replacement_output(replacement_config,
                                         std::ios::binary);
        replacement_output << "runtime_exit\n";
        for (std::size_t index = 0; index < 4; ++index) {
            const auto suffix = std::to_wstring(index);
            credentials.push_back(root / (L"credential-" + suffix + L".pem"));
            replacement_credentials.push_back(
                root / (L"replacement-credential-" + suffix + L".pem"));
            std::ofstream credential_output(credentials.back(),
                                            std::ios::binary);
            credential_output << "credential-" << index << "\n";
            std::ofstream replacement_credential_output(
                replacement_credentials.back(), std::ios::binary);
            replacement_credential_output << "replacement-credential-"
                                          << index << "\n";
        }
    }

    ~Fixture() {
        std::error_code ignored;
        std::filesystem::remove_all(root, ignored);
    }

    FrpProcessOptions options(FrpProcessRole role,
                              FrpAdminClient* admin = nullptr) const {
        FrpProcessOptions result;
        result.role = role;
        result.executable = executable;
        result.config = config;
        result.working_directory = root;
        result.credential_inputs = credentials;
        result.manifest_entry.kind =
            role == FrpProcessRole::RemoteSServer ? FrpBinaryKind::Frps
                                                  : FrpBinaryKind::Frpc;
        result.manifest_entry.file_name =
            role == FrpProcessRole::RemoteSServer ? "frps.exe" : "frpc.exe";
        result.expected_version = "0.69.1";
        result.admin_client = admin;
        result.verify_timeout = std::chrono::milliseconds(500);
        result.termination_timeout = std::chrono::milliseconds(1500);
        result.server_drain_timeout = std::chrono::milliseconds(500);
        result.output_limit = 8192;
        result.redacted_values = {std::string(kRegisteredSecret)};
        return result;
    }

    std::filesystem::path root;
    std::filesystem::path executable;
    std::filesystem::path replacement;
    std::filesystem::path config;
    std::filesystem::path replacement_config;
    std::vector<std::filesystem::path> credentials;
    std::vector<std::filesystem::path> replacement_credentials;
    static int sequence;
};

int Fixture::sequence = 0;

FrpAdminClient make_admin(EventAdminTransport& transport) {
    auto created = FrpAdminClient::create(
        {"127.0.0.1", 7400, "admin", "password",
         std::chrono::milliseconds(500)},
        &transport);
    RMT_CHECK(frp_value(created) != nullptr);
    return std::move(*frp_value(created));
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

template <typename T>
void expect_success(FrpResult<T> result) {
    RMT_CHECK(frp_value(result) != nullptr);
}

template <typename Predicate>
bool wait_until(Predicate predicate,
                std::chrono::milliseconds timeout =
                    std::chrono::milliseconds(2000)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    do {
        if (predicate()) {
            return true;
        }
        ::Sleep(10);
    } while (std::chrono::steady_clock::now() < deadline);
    return predicate();
}

void invalid_options_test() {
    Fixture fixture("runtime_exit\n");
    RecordingVerifier verifier;
    FrpProcessSupervisor supervisor(verifier);
    auto options = fixture.options(FrpProcessRole::RemoteMClient, nullptr);
    expect_error(supervisor.start(options),
                 FrpRuntimeErrorCode::InvalidArgument);
    RMT_CHECK(verifier.calls == 0);
    options.admin_client = reinterpret_cast<FrpAdminClient*>(1);
    options.config = L"relative.toml";
    expect_error(supervisor.start(options),
                 FrpRuntimeErrorCode::InvalidArgument);
    RMT_CHECK(verifier.calls == 0);

    auto wrong_count = fixture.options(FrpProcessRole::RemoteSServer);
    wrong_count.credential_inputs.pop_back();
    expect_error(supervisor.start(wrong_count),
                 FrpRuntimeErrorCode::InvalidArgument);
    auto duplicate = fixture.options(FrpProcessRole::RemoteSServer);
    duplicate.credential_inputs[3] = duplicate.credential_inputs[0];
    expect_error(supervisor.start(duplicate),
                 FrpRuntimeErrorCode::InvalidArgument);
    auto missing = fixture.options(FrpProcessRole::RemoteSServer);
    missing.credential_inputs[2] = fixture.root / L"missing-credential.pem";
    expect_error(supervisor.start(missing),
                 FrpRuntimeErrorCode::InvalidArgument);
    RMT_CHECK(verifier.calls == 0);
}

void graceful_stop_and_executable_guard_test() {
    const std::string event_name =
        "rmt-frp-grace-" + std::to_string(::GetCurrentProcessId()) + "-" +
        std::to_string(Fixture::sequence + 1);
    HANDLE raw_event = ::CreateEventA(nullptr, TRUE, FALSE, event_name.c_str());
    RMT_CHECK(raw_event != nullptr);
    Fixture fixture("grace_event=" + event_name + "\n");
    EventAdminTransport transport;
    transport.event = raw_event;
    auto admin = make_admin(transport);
    RecordingVerifier verifier;
    verifier.replacement = fixture.replacement;
    verifier.guarded_config = fixture.config;
    verifier.config_replacement = fixture.replacement_config;
    verifier.guarded_credential = fixture.credentials[0];
    verifier.credential_replacement = fixture.replacement_credentials[0];
    FrpProcessSupervisor supervisor(verifier);
    auto started = supervisor.start(
        fixture.options(FrpProcessRole::RemoteMClient, &admin));
    const FrpRuntimeError* start_error = frp_error(started);
    RMT_CHECK_MSG(frp_value(started) != nullptr,
                  start_error == nullptr ? std::string_view{}
                                         : std::string_view(start_error->message));
    RMT_CHECK(verifier.calls == 1);
    RMT_CHECK(verifier.replacement_attempted);
    RMT_CHECK(!verifier.replacement_succeeded);
    RMT_CHECK(verifier.replacement_error == ERROR_SHARING_VIOLATION ||
              verifier.replacement_error == ERROR_ACCESS_DENIED);
    RMT_CHECK(verifier.config_replacement_attempted);
    RMT_CHECK(!verifier.config_replacement_succeeded);
    RMT_CHECK(verifier.config_replacement_error == ERROR_SHARING_VIOLATION ||
              verifier.config_replacement_error == ERROR_ACCESS_DENIED);
    RMT_CHECK(verifier.credential_replacement_attempted);
    RMT_CHECK(!verifier.credential_replacement_succeeded);
    RMT_CHECK(verifier.credential_replacement_error ==
                  ERROR_SHARING_VIOLATION ||
              verifier.credential_replacement_error == ERROR_ACCESS_DENIED);
    if (frp_value(started) == nullptr) {
        ::CloseHandle(raw_event);
        return;
    }
    RMT_CHECK(supervisor.process_id() != 0);
    RMT_CHECK(wait_until([&] {
        return supervisor.output().stdout_text.find("runtime-ready") !=
               std::string::npos;
    }));
    RMT_CHECK(::MoveFileExW(fixture.replacement_config.c_str(),
                            fixture.config.c_str(),
                            MOVEFILE_REPLACE_EXISTING) == FALSE);
    const DWORD runtime_replacement_error = ::GetLastError();
    RMT_CHECK(runtime_replacement_error == ERROR_SHARING_VIOLATION ||
              runtime_replacement_error == ERROR_ACCESS_DENIED);
    RMT_CHECK(::MoveFileExW(fixture.replacement_credentials[0].c_str(),
                            fixture.credentials[0].c_str(),
                            MOVEFILE_REPLACE_EXISTING) == FALSE);
    const DWORD runtime_credential_replacement_error = ::GetLastError();
    RMT_CHECK(runtime_credential_replacement_error ==
                  ERROR_SHARING_VIOLATION ||
              runtime_credential_replacement_error == ERROR_ACCESS_DENIED);
    const auto stopped = supervisor.stop();
    RMT_CHECK(frp_value(stopped) != nullptr);
    RMT_CHECK(transport.calls == 1);
    RMT_CHECK(transport.last_method == "POST");
    RMT_CHECK(transport.last_target == "/api/stop");
    RMT_CHECK(supervisor.state() == FrpProcessState::Stopped);
    RMT_CHECK(::MoveFileExW(fixture.replacement_config.c_str(),
                            fixture.config.c_str(),
                            MOVEFILE_REPLACE_EXISTING) != FALSE);
    RMT_CHECK(::MoveFileExW(fixture.replacement_credentials[0].c_str(),
                            fixture.credentials[0].c_str(),
                            MOVEFILE_REPLACE_EXISTING) != FALSE);
    RMT_CHECK(::DeleteFileW(fixture.executable.c_str()) != FALSE);
    ::CloseHandle(raw_event);
}

void verify_failure_and_timeout_test() {
    {
        Fixture fixture("verify_fail\n");
        EventAdminTransport transport;
        auto admin = make_admin(transport);
        RecordingVerifier verifier;
        FrpProcessSupervisor supervisor(verifier);
        auto result = supervisor.start(
            fixture.options(FrpProcessRole::RemoteEClient, &admin));
        const FrpRuntimeError* error =
            expect_error(result, FrpRuntimeErrorCode::ProcessExited);
        if (error != nullptr) {
            RMT_CHECK(error->native_code == 42);
        }
        RMT_CHECK(supervisor.state() == FrpProcessState::Faulted);
    }
    {
        Fixture fixture("verify_hang\n");
        EventAdminTransport transport;
        auto admin = make_admin(transport);
        RecordingVerifier verifier;
        FrpProcessSupervisor supervisor(verifier);
        auto options = fixture.options(FrpProcessRole::RemoteMClient, &admin);
        options.verify_timeout = std::chrono::milliseconds(100);
        const auto before = std::chrono::steady_clock::now();
        auto result = supervisor.start(std::move(options));
        const auto elapsed = std::chrono::steady_clock::now() - before;
        expect_error(result, FrpRuntimeErrorCode::ProcessStartFailed);
        RMT_CHECK(elapsed < std::chrono::milliseconds(2500));
    }
}

void unexpected_exit_test() {
    Fixture fixture("runtime_exit\n");
    EventAdminTransport transport;
    auto admin = make_admin(transport);
    RecordingVerifier verifier;
    FrpProcessSupervisor supervisor(verifier);
    auto started = supervisor.start(
        fixture.options(FrpProcessRole::RemoteMClient, &admin));
    RMT_CHECK(frp_value(started) != nullptr);
    RMT_CHECK(wait_until(
        [&] { return supervisor.state() == FrpProcessState::Faulted; }));
    const auto error = supervisor.last_error();
    RMT_CHECK(error.has_value());
    if (error.has_value()) {
        RMT_CHECK(error->code == FrpRuntimeErrorCode::ProcessExited);
        RMT_CHECK(error->native_code == 23);
    }
}

void client_force_stop_and_redaction_test() {
    Fixture fixture("output_cross_chunk\n");
    EventAdminTransport transport;
    transport.status = 500;
    transport.body = "password=server-response-secret";
    auto admin = make_admin(transport);
    RecordingVerifier verifier;
    FrpProcessSupervisor supervisor(verifier);
    auto started = supervisor.start(
        fixture.options(FrpProcessRole::RemoteEClient, &admin));
    RMT_CHECK(frp_value(started) != nullptr);
    RMT_CHECK(wait_until([&] {
        const auto output = supervisor.output();
        return output.stdout_text.find("[REDACTED]") != std::string::npos &&
               output.stderr_text.find("[REDACTED]") != std::string::npos;
    }));
    const auto output = supervisor.output();
    RMT_CHECK(output.stdout_text.find(kRegisteredSecret) == std::string::npos);
    RMT_CHECK(output.stderr_text.find(kGenericSecret) == std::string::npos);
    RMT_CHECK(output.stdout_text.find("[REDACTED]") != std::string::npos);
    RMT_CHECK(output.stderr_text.find("password=[REDACTED]") !=
              std::string::npos);
    RMT_CHECK(output.stdout_truncated);
    std::atomic<bool> keep_polling{true};
    std::thread observer([&] {
        while (keep_polling.load(std::memory_order_acquire)) {
            (void)supervisor.output();
            (void)supervisor.state();
        }
    });
    const auto before = std::chrono::steady_clock::now();
    auto stopped = supervisor.stop();
    const auto elapsed = std::chrono::steady_clock::now() - before;
    keep_polling.store(false, std::memory_order_release);
    observer.join();
    expect_error(stopped, FrpRuntimeErrorCode::FrpRejected);
    RMT_CHECK(elapsed >= std::chrono::milliseconds(80));
    RMT_CHECK(elapsed < std::chrono::seconds(3));
    RMT_CHECK(supervisor.state() == FrpProcessState::Stopped);
}

void cancellation_test() {
    for (FrpProcessRole role : {FrpProcessRole::RemoteMClient,
                                FrpProcessRole::RemoteEClient,
                                FrpProcessRole::RemoteSServer}) {
        Fixture fixture("runtime_hang\n");
        EventAdminTransport transport;
        auto admin = make_admin(transport);
        RecordingVerifier verifier;
        FrpProcessSupervisor supervisor(verifier);
        auto options = fixture.options(
            role, role == FrpProcessRole::RemoteSServer ? nullptr : &admin);
        expect_success(supervisor.start(options));
        if (role == FrpProcessRole::RemoteSServer) {
            expect_success(supervisor.update_active_connections(9));
        }
        const auto before = std::chrono::steady_clock::now();
        auto cancelled = supervisor.cancel();
        const auto elapsed = std::chrono::steady_clock::now() - before;
        RMT_CHECK(frp_value(cancelled) != nullptr);
        RMT_CHECK(elapsed < std::chrono::seconds(2));
        RMT_CHECK(supervisor.state() == FrpProcessState::Stopped);
        RMT_CHECK(transport.calls == 0);
    }
}

void concurrent_stop_cancel_deadline_test() {
    Fixture fixture("runtime_hang\n");
    EventAdminTransport transport;
    transport.status = 500;
    transport.delay = std::chrono::milliseconds(1000);
    auto admin = make_admin(transport);
    RecordingVerifier verifier;
    FrpProcessSupervisor supervisor(verifier);
    auto options = fixture.options(FrpProcessRole::RemoteMClient, &admin);
    options.termination_timeout = std::chrono::milliseconds(800);
    expect_success(supervisor.start(options));
    HANDLE process = ::OpenProcess(SYNCHRONIZE, FALSE,
                                   supervisor.process_id());
    RMT_CHECK(process != nullptr);

    const auto before = std::chrono::steady_clock::now();
    auto stopping = std::async(std::launch::async,
                               [&] { return supervisor.stop(); });
    RMT_CHECK(wait_until(
        [&] { return supervisor.state() == FrpProcessState::Stopping; }));
    auto cancelling = std::async(std::launch::async,
                                 [&] { return supervisor.cancel(); });
    if (process != nullptr) {
        RMT_CHECK(::WaitForSingleObject(process, 500) == WAIT_OBJECT_0);
        ::CloseHandle(process);
    }
    RMT_CHECK(stopping.wait_for(std::chrono::seconds(3)) ==
              std::future_status::ready);
    RMT_CHECK(cancelling.wait_for(std::chrono::seconds(3)) ==
              std::future_status::ready);
    expect_error(stopping.get(), FrpRuntimeErrorCode::FrpRejected);
    expect_success(cancelling.get());
    RMT_CHECK(std::chrono::steady_clock::now() - before <
              std::chrono::seconds(3));
    RMT_CHECK(supervisor.state() == FrpProcessState::Stopped);
}

void parent_reparse_rejection_test() {
    Fixture fixture("runtime_hang\n");
    const auto real_parent = fixture.root / L"real-parent";
    const auto linked_parent = fixture.root / L"linked-parent";
    std::filesystem::create_directories(real_parent);
    const auto real_config = real_parent / L"config.toml";
    std::filesystem::copy_file(fixture.config, real_config);
    constexpr DWORD kDirectoryLink = 0x1;
    constexpr DWORD kAllowUnprivilegedCreate = 0x2;
    if (::CreateSymbolicLinkW(linked_parent.c_str(), real_parent.c_str(),
                              kDirectoryLink |
                                  kAllowUnprivilegedCreate) == FALSE) {
        // Older Windows policy can forbid unprivileged symlink creation.
        const DWORD link_error = ::GetLastError();
        RMT_CHECK(link_error == ERROR_PRIVILEGE_NOT_HELD ||
                  link_error == ERROR_INVALID_PARAMETER ||
                  link_error == ERROR_ACCESS_DENIED);
        return;
    }
    EventAdminTransport transport;
    auto admin = make_admin(transport);
    RecordingVerifier verifier;
    FrpProcessSupervisor supervisor(verifier);
    auto options = fixture.options(FrpProcessRole::RemoteMClient, &admin);
    options.config = linked_parent / L"config.toml";
    expect_error(supervisor.start(options),
                 FrpRuntimeErrorCode::ProcessStartFailed);
    RMT_CHECK(verifier.calls == 0);
    RMT_CHECK(::RemoveDirectoryW(linked_parent.c_str()) != FALSE);
}

void credential_reparse_and_identity_rejection_test() {
    Fixture fixture("runtime_hang\n");
    EventAdminTransport transport;
    auto admin = make_admin(transport);

    const auto link = fixture.root / L"credential-link.pem";
    constexpr DWORD kAllowUnprivilegedCreate = 0x2;
    if (::CreateSymbolicLinkW(link.c_str(), fixture.credentials[0].c_str(),
                              kAllowUnprivilegedCreate) != FALSE) {
        RecordingVerifier verifier;
        FrpProcessSupervisor supervisor(verifier);
        auto options = fixture.options(FrpProcessRole::RemoteMClient, &admin);
        options.credential_inputs[0] = link;
        expect_error(supervisor.start(options),
                     FrpRuntimeErrorCode::InvalidArgument);
        RMT_CHECK(verifier.calls == 0);
        RMT_CHECK(::DeleteFileW(link.c_str()) != FALSE);
    } else {
        const DWORD link_error = ::GetLastError();
        RMT_CHECK(link_error == ERROR_PRIVILEGE_NOT_HELD ||
                  link_error == ERROR_INVALID_PARAMETER ||
                  link_error == ERROR_ACCESS_DENIED);
    }

    const auto hardlink = fixture.root / L"credential-hardlink.pem";
    RMT_CHECK(::CreateHardLinkW(hardlink.c_str(),
                                fixture.credentials[0].c_str(),
                                nullptr) != FALSE);
    if (std::filesystem::exists(hardlink)) {
        RecordingVerifier verifier;
        FrpProcessSupervisor supervisor(verifier);
        auto options = fixture.options(FrpProcessRole::RemoteMClient, &admin);
        options.credential_inputs[3] = hardlink;
        expect_error(supervisor.start(options),
                     FrpRuntimeErrorCode::ProcessStartFailed);
        RMT_CHECK(verifier.calls == 0);
    }
}

void server_drain_gate_test() {
    Fixture fixture("runtime_hang\n");
    RecordingVerifier verifier;
    FrpProcessSupervisor supervisor(verifier);
    auto options = fixture.options(FrpProcessRole::RemoteSServer);
    options.server_drain_timeout = std::chrono::milliseconds(150);
    expect_success(supervisor.start(options));
    expect_success(supervisor.update_active_connections(1));
    const DWORD process_id = supervisor.process_id();
    auto timed_out = supervisor.stop();
    expect_error(timed_out, FrpRuntimeErrorCode::ProcessStopTimeout);
    RMT_CHECK(supervisor.state() == FrpProcessState::Running);
    HANDLE process = ::OpenProcess(SYNCHRONIZE, FALSE, process_id);
    RMT_CHECK(process != nullptr);
    if (process != nullptr) {
        RMT_CHECK(::WaitForSingleObject(process, 0) == WAIT_TIMEOUT);
        ::CloseHandle(process);
    }

    options.server_drain_timeout = std::chrono::milliseconds(1000);
    auto stop_future = std::async(std::launch::async,
                                  [&] { return supervisor.stop(); });
    RMT_CHECK(wait_until(
        [&] { return supervisor.state() == FrpProcessState::Stopping; }));
    RMT_CHECK(stop_future.wait_for(std::chrono::milliseconds(100)) ==
              std::future_status::timeout);
    expect_success(supervisor.update_active_connections(0));
    auto stopped = stop_future.get();
    RMT_CHECK(frp_value(stopped) != nullptr);
    RMT_CHECK(supervisor.state() == FrpProcessState::Stopped);
}

void destructor_raii_test() {
    Fixture fixture("runtime_hang\n");
    RecordingVerifier verifier;
    DWORD process_id = 0;
    {
        FrpProcessSupervisor supervisor(verifier);
        auto started =
            supervisor.start(fixture.options(FrpProcessRole::RemoteSServer));
        RMT_CHECK(frp_value(started) != nullptr);
        process_id = supervisor.process_id();
    }
    HANDLE process = ::OpenProcess(SYNCHRONIZE, FALSE, process_id);
    if (process != nullptr) {
        RMT_CHECK(::WaitForSingleObject(process, 1000) == WAIT_OBJECT_0);
        ::CloseHandle(process);
    } else {
        RMT_CHECK(::GetLastError() == ERROR_INVALID_PARAMETER);
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc > 1) {
        return helper_main(argc, argv);
    }
    invalid_options_test();
    graceful_stop_and_executable_guard_test();
    verify_failure_and_timeout_test();
    unexpected_exit_test();
    client_force_stop_and_redaction_test();
    server_drain_gate_test();
    cancellation_test();
    concurrent_stop_cancel_deadline_test();
    parent_reparse_rejection_test();
    credential_reparse_and_identity_rejection_test();
    destructor_raii_test();
    std::printf("frp_process_supervisor_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
