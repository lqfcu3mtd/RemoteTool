#include <windows.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>

#include "rmt/frp/windows_executable_version_probe.h"
#include "rmt/test.h"

namespace {

using rmt::frp::FrpRuntimeErrorCode;
using rmt::frp::WindowsExecutableVersionProbe;

constexpr const char* kModeVariable = "RMT_VERSION_PROBE_TEST_MODE";

class ScopedMode {
public:
    explicit ScopedMode(const char* mode) {
        char buffer[256]{};
        const DWORD length = ::GetEnvironmentVariableA(
            kModeVariable, buffer, static_cast<DWORD>(sizeof(buffer)));
        if (length != 0 && length < sizeof(buffer)) {
            previous_.assign(buffer, length);
            had_previous_ = true;
        }
        (void)::_putenv_s(kModeVariable, mode);
    }

    ~ScopedMode() {
        (void)::_putenv_s(kModeVariable,
                          had_previous_ ? previous_.c_str() : "");
    }

    ScopedMode(const ScopedMode&) = delete;
    ScopedMode& operator=(const ScopedMode&) = delete;

private:
    std::string previous_;
    bool had_previous_ = false;
};

std::filesystem::path current_executable() {
    std::wstring buffer(32768, L'\0');
    const DWORD length = ::GetModuleFileNameW(
        nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    RMT_CHECK(length != 0 && length < buffer.size());
    buffer.resize(length);
    return std::filesystem::path(std::move(buffer));
}

template <typename T>
void expect_error(const rmt::frp::FrpResult<T>& result,
                  FrpRuntimeErrorCode code) {
    const auto* error = rmt::frp::frp_error(result);
    RMT_CHECK(error != nullptr);
    if (error != nullptr) {
        RMT_CHECK(error->code == code);
        RMT_CHECK(!error->message.empty());
    }
}

DWORD current_handle_count() {
    DWORD count = 0;
    RMT_CHECK(::GetProcessHandleCount(::GetCurrentProcess(), &count) != FALSE);
    return count;
}

void run_success_tests(const std::filesystem::path& executable) {
    WindowsExecutableVersionProbe probe;
    {
        ScopedMode mode("normal");
        const auto result = probe.probe(executable, std::chrono::seconds(2));
        const std::string* output = rmt::frp::frp_value(result);
        RMT_CHECK(output != nullptr);
        if (output != nullptr) {
            RMT_CHECK(*output == "0.69.1\r\n");
        }
    }
    {
        ScopedMode mode("stderr");
        const auto result = probe.probe(executable, std::chrono::seconds(2));
        const std::string* output = rmt::frp::frp_value(result);
        RMT_CHECK(output != nullptr);
        if (output != nullptr) {
            RMT_CHECK(*output == "0.69.1\r\n");
        }
    }
    {
        WindowsExecutableVersionProbe defaulted_limit(0);
        ScopedMode mode("normal");
        const auto result = defaulted_limit.probe(
            executable, std::chrono::seconds(2));
        RMT_CHECK(rmt::frp::frp_value(result) != nullptr);
    }
}

void run_rejection_tests(const std::filesystem::path& executable) {
    WindowsExecutableVersionProbe probe;
    expect_error(probe.probe("relative.exe", std::chrono::seconds(1)),
                 FrpRuntimeErrorCode::InvalidArgument);
    expect_error(probe.probe(executable, std::chrono::milliseconds(0)),
                 FrpRuntimeErrorCode::InvalidArgument);
    expect_error(
        probe.probe(std::filesystem::path(LR"(C:\bad"name.exe)"),
                    std::chrono::seconds(1)),
        FrpRuntimeErrorCode::InvalidArgument);
    expect_error(
        probe.probe(executable.parent_path() / "missing-version-probe.exe",
                    std::chrono::seconds(1)),
        FrpRuntimeErrorCode::ProcessStartFailed);

    {
        ScopedMode mode("exit");
        const auto result = probe.probe(executable, std::chrono::seconds(2));
        expect_error(result, FrpRuntimeErrorCode::ProcessExited);
        const auto* error = rmt::frp::frp_error(result);
        if (error != nullptr) {
            RMT_CHECK(error->native_code == 23);
        }
    }
    {
        WindowsExecutableVersionProbe small_probe(64);
        ScopedMode mode("large");
        const auto started = std::chrono::steady_clock::now();
        const auto result =
            small_probe.probe(executable, std::chrono::seconds(2));
        const auto elapsed = std::chrono::steady_clock::now() - started;
        expect_error(result, FrpRuntimeErrorCode::ProcessExited);
        RMT_CHECK(elapsed < std::chrono::seconds(2));
    }
    {
        ScopedMode mode("slow");
        const auto started = std::chrono::steady_clock::now();
        const auto result =
            probe.probe(executable, std::chrono::milliseconds(100));
        const auto elapsed = std::chrono::steady_clock::now() - started;
        expect_error(result, FrpRuntimeErrorCode::ProcessStopTimeout);
        RMT_CHECK(elapsed < std::chrono::seconds(2));
    }
}

void run_raii_repeat_test(const std::filesystem::path& executable) {
    const DWORD before = current_handle_count();
    WindowsExecutableVersionProbe probe;
    ScopedMode mode("normal");
    for (int round = 0; round < 10; ++round) {
        const auto result = probe.probe(executable, std::chrono::seconds(2));
        RMT_CHECK(rmt::frp::frp_value(result) != nullptr);
    }
    const DWORD after = current_handle_count();
    RMT_CHECK(after <= before + 1U);
}

int run_child_mode() {
    char mode[64]{};
    const DWORD length = ::GetEnvironmentVariableA(
        kModeVariable, mode, static_cast<DWORD>(sizeof(mode)));
    const std::string selected =
        length != 0 && length < sizeof(mode) ? std::string(mode, length)
                                             : "normal";
    if (selected == "slow") {
        ::Sleep(5000);
        return 0;
    }
    if (selected == "large") {
        std::string output(8192, 'V');
        (void)std::fwrite(output.data(), 1, output.size(), stdout);
        (void)std::fflush(stdout);
        return 0;
    }
    if (selected == "exit") {
        return 23;
    }
    if (selected == "stderr") {
        (void)std::fputs("0.69.1\n", stderr);
        (void)std::fflush(stderr);
        return 0;
    }
    (void)std::fputs("0.69.1\n", stdout);
    (void)std::fflush(stdout);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--version") {
        return run_child_mode();
    }

    const auto executable = current_executable();
    run_success_tests(executable);
    run_rejection_tests(executable);
    run_raii_repeat_test(executable);

    auto& context = rmt::test::ctx();
    std::printf("windows_executable_version_probe_test: %d passed, %d failed\n",
                context.passed, context.failed);
    return context.ok() ? 0 : 1;
}
