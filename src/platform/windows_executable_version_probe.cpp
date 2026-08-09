#include "rmt/frp/windows_executable_version_probe.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace rmt::frp {
namespace {

constexpr std::size_t kDefaultOutputLimit = 4U * 1024U;
constexpr std::size_t kMaximumOutputLimit = 64U * 1024U;
constexpr DWORD kPollIntervalMilliseconds = 20;
constexpr DWORD kTerminationWaitMilliseconds = 1000;

class UniqueHandle {
public:
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE handle) noexcept : handle_(handle) {}

    ~UniqueHandle() { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(other.release()) {}

    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

    [[nodiscard]] HANDLE release() noexcept {
        HANDLE result = handle_;
        handle_ = nullptr;
        return result;
    }

    void reset(HANDLE handle = nullptr) noexcept {
        if (valid()) {
            ::CloseHandle(handle_);
        }
        handle_ = handle;
    }

private:
    HANDLE handle_ = nullptr;
};

class AttributeList {
public:
    AttributeList() = default;
    AttributeList(const AttributeList&) = delete;
    AttributeList& operator=(const AttributeList&) = delete;

    ~AttributeList() {
        if (list_ != nullptr) {
            ::DeleteProcThreadAttributeList(list_);
        }
    }

    [[nodiscard]] bool initialize() {
        SIZE_T size = 0;
        (void)::InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        if (size == 0) {
            return false;
        }
        storage_.resize(size);
        list_ = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
            storage_.data());
        if (!::InitializeProcThreadAttributeList(list_, 1, 0, &size)) {
            list_ = nullptr;
            storage_.clear();
            return false;
        }
        return true;
    }

    [[nodiscard]] bool set_handle_list(HANDLE handle) {
        inherited_handle_ = handle;
        return ::UpdateProcThreadAttribute(
                   list_, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                   &inherited_handle_, sizeof(inherited_handle_), nullptr,
                   nullptr) != FALSE;
    }

    [[nodiscard]] LPPROC_THREAD_ATTRIBUTE_LIST get() const noexcept {
        return list_;
    }

private:
    std::vector<std::uint8_t> storage_;
    LPPROC_THREAD_ATTRIBUTE_LIST list_ = nullptr;
    HANDLE inherited_handle_ = nullptr;
};

FrpRuntimeError make_error(FrpRuntimeErrorCode code, std::string message,
                           DWORD native_code = ERROR_SUCCESS) {
    return {code, std::move(message), static_cast<int>(native_code), 0};
}

bool has_invalid_path_character(const std::wstring& value) noexcept {
    for (const wchar_t character : value) {
        if (character == L'"' || character < 0x20) {
            return true;
        }
    }
    return false;
}

std::wstring make_command_line(const std::wstring& path) {
    std::wstring result;
    result.reserve(path.size() + 14U);
    result.push_back(L'"');
    result.append(path);
    result.append(L"\" --version");
    return result;
}

bool configure_kill_job(HANDLE job) noexcept {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    return ::SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                     &limits, sizeof(limits)) != FALSE;
}

struct DrainResult {
    bool ok = true;
    bool exceeded_limit = false;
    DWORD native_code = ERROR_SUCCESS;
};

DrainResult drain_pipe(HANDLE pipe, std::string& output,
                       std::size_t output_limit) {
    std::array<char, 4096> buffer{};
    for (;;) {
        DWORD available = 0;
        if (!::PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED) {
                return {};
            }
            return {false, false, error};
        }
        if (available == 0) {
            return {};
        }
        const DWORD requested = static_cast<DWORD>(
            std::min<std::size_t>(buffer.size(), available));
        DWORD read = 0;
        if (!::ReadFile(pipe, buffer.data(), requested, &read, nullptr)) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_BROKEN_PIPE) {
                return {};
            }
            return {false, false, error};
        }
        if (read == 0) {
            return {};
        }
        if (output.size() > output_limit ||
            static_cast<std::size_t>(read) > output_limit - output.size()) {
            return {true, true, ERROR_MORE_DATA};
        }
        output.append(buffer.data(), read);
    }
}

void terminate_and_wait(HANDLE job, HANDLE process) noexcept {
    (void)::TerminateJobObject(job, ERROR_PROCESS_ABORTED);
    (void)::WaitForSingleObject(process, kTerminationWaitMilliseconds);
}

DWORD bounded_wait_slice(
    std::chrono::steady_clock::time_point deadline) noexcept {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto remaining = std::chrono::duration_cast<
        std::chrono::milliseconds>(deadline - now);
    const auto milliseconds = std::max<std::int64_t>(1, remaining.count());
    return static_cast<DWORD>(std::min<std::int64_t>(
        kPollIntervalMilliseconds, milliseconds));
}

}  // namespace

WindowsExecutableVersionProbe::WindowsExecutableVersionProbe(
    std::size_t output_limit) noexcept
    : output_limit_(output_limit == 0 || output_limit > kMaximumOutputLimit
                        ? kDefaultOutputLimit
                        : output_limit) {}

FrpResult<std::string> WindowsExecutableVersionProbe::probe(
    const std::filesystem::path& path,
    std::chrono::milliseconds timeout) {
    if (path.empty() || !path.is_absolute() || timeout.count() <= 0) {
        return make_error(
            FrpRuntimeErrorCode::InvalidArgument,
            "version probe requires an absolute path and positive timeout");
    }
    const std::wstring native_path = path.native();
    if (native_path.empty() || has_invalid_path_character(native_path)) {
        return make_error(FrpRuntimeErrorCode::InvalidArgument,
                          "version probe executable path is invalid");
    }

    SECURITY_ATTRIBUTES pipe_security{};
    pipe_security.nLength = sizeof(pipe_security);
    pipe_security.bInheritHandle = TRUE;
    HANDLE raw_read = nullptr;
    HANDLE raw_write = nullptr;
    if (!::CreatePipe(&raw_read, &raw_write, &pipe_security, 0)) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "version probe output pipe creation failed",
                          ::GetLastError());
    }
    UniqueHandle read_pipe(raw_read);
    UniqueHandle write_pipe(raw_write);
    if (!::SetHandleInformation(read_pipe.get(), HANDLE_FLAG_INHERIT, 0)) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "version probe pipe policy failed",
                          ::GetLastError());
    }

    UniqueHandle job(::CreateJobObjectW(nullptr, nullptr));
    if (!job.valid() || !configure_kill_job(job.get())) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "version probe Job creation failed",
                          ::GetLastError());
    }

    AttributeList attributes;
    if (!attributes.initialize() ||
        !attributes.set_handle_list(write_pipe.get())) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "version probe handle inheritance setup failed",
                          ::GetLastError());
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = nullptr;
    startup.StartupInfo.hStdOutput = write_pipe.get();
    startup.StartupInfo.hStdError = write_pipe.get();
    startup.lpAttributeList = attributes.get();
    PROCESS_INFORMATION process_info{};
    std::wstring command_line = make_command_line(native_path);
    const DWORD creation_flags = CREATE_NO_WINDOW | CREATE_SUSPENDED |
                                 EXTENDED_STARTUPINFO_PRESENT;
    if (!::CreateProcessW(native_path.c_str(), command_line.data(), nullptr,
                          nullptr, TRUE, creation_flags, nullptr, nullptr,
                          &startup.StartupInfo, &process_info)) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "version probe process creation failed",
                          ::GetLastError());
    }
    UniqueHandle process(process_info.hProcess);
    UniqueHandle thread(process_info.hThread);

    if (!::AssignProcessToJobObject(job.get(), process.get())) {
        const DWORD error = ::GetLastError();
        (void)::TerminateProcess(process.get(), ERROR_PROCESS_ABORTED);
        (void)::WaitForSingleObject(process.get(),
                                    kTerminationWaitMilliseconds);
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "version probe Job assignment failed", error);
    }
    if (::ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
        const DWORD error = ::GetLastError();
        terminate_and_wait(job.get(), process.get());
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "version probe process resume failed", error);
    }
    thread.reset();
    write_pipe.reset();

    std::string output;
    output.reserve(std::min<std::size_t>(output_limit_, 4096U));
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const DrainResult drain =
            drain_pipe(read_pipe.get(), output, output_limit_);
        if (!drain.ok) {
            terminate_and_wait(job.get(), process.get());
            return make_error(FrpRuntimeErrorCode::IoError,
                              "version probe output read failed",
                              drain.native_code);
        }
        if (drain.exceeded_limit) {
            terminate_and_wait(job.get(), process.get());
            return make_error(FrpRuntimeErrorCode::ProcessExited,
                              "version probe output exceeded limit",
                              drain.native_code);
        }

        const DWORD wait_slice = bounded_wait_slice(deadline);
        if (wait_slice == 0) {
            terminate_and_wait(job.get(), process.get());
            return make_error(FrpRuntimeErrorCode::ProcessStopTimeout,
                              "version probe timed out",
                              WAIT_TIMEOUT);
        }
        const DWORD wait_result =
            ::WaitForSingleObject(process.get(), wait_slice);
        if (wait_result == WAIT_OBJECT_0) {
            const DrainResult final_drain =
                drain_pipe(read_pipe.get(), output, output_limit_);
            if (!final_drain.ok) {
                return make_error(FrpRuntimeErrorCode::IoError,
                                  "version probe output read failed",
                                  final_drain.native_code);
            }
            if (final_drain.exceeded_limit) {
                return make_error(FrpRuntimeErrorCode::ProcessExited,
                                  "version probe output exceeded limit",
                                  final_drain.native_code);
            }
            break;
        }
        if (wait_result == WAIT_FAILED) {
            const DWORD error = ::GetLastError();
            terminate_and_wait(job.get(), process.get());
            return make_error(FrpRuntimeErrorCode::IoError,
                              "version probe process wait failed", error);
        }
    }

    DWORD exit_code = 0;
    if (!::GetExitCodeProcess(process.get(), &exit_code)) {
        return make_error(FrpRuntimeErrorCode::IoError,
                          "version probe exit code read failed",
                          ::GetLastError());
    }
    if (exit_code != 0) {
        return make_error(FrpRuntimeErrorCode::ProcessExited,
                          "version probe process exited non-zero",
                          exit_code);
    }
    return output;
}

}  // namespace rmt::frp
