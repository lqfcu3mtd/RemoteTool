#include "rmt/frp/frp_process_supervisor.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace rmt::frp {
namespace {

constexpr std::chrono::milliseconds kClientStopGrace{100};
constexpr std::chrono::milliseconds kMinimumReaderCleanup{1500};
constexpr std::size_t kMaximumOutputBytes = 1024U * 1024U;
constexpr std::chrono::milliseconds kMaximumOperationTimeout{30000};

FrpRuntimeError make_error(FrpRuntimeErrorCode code, std::string message,
                           int native_code = 0) {
    return {code, std::move(message), native_code, 0};
}

void erase_string(std::string& value) noexcept {
    volatile char* data = value.empty() ? nullptr : value.data();
    for (std::size_t index = 0; index < value.size(); ++index) {
        data[index] = 0;
    }
    value.clear();
}

class UniqueHandle {
public:
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE handle) noexcept : handle_(handle) {}
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.release()) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~UniqueHandle() noexcept { reset(); }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }
    [[nodiscard]] HANDLE release() noexcept {
        HANDLE result = handle_;
        handle_ = nullptr;
        return result;
    }
    void reset(HANDLE replacement = nullptr) noexcept {
        if (valid()) {
            ::CloseHandle(handle_);
        }
        handle_ = replacement;
    }

private:
    HANDLE handle_ = nullptr;
};

std::wstring quote_argument(std::wstring_view argument) {
    if (argument.empty()) {
        return L"\"\"";
    }
    bool needs_quotes = false;
    for (wchar_t character : argument) {
        if (character == L' ' || character == L'\t' || character == L'\"') {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes) {
        return std::wstring(argument);
    }

    std::wstring output;
    output.push_back(L'\"');
    std::size_t slashes = 0;
    for (wchar_t character : argument) {
        if (character == L'\\') {
            ++slashes;
            continue;
        }
        if (character == L'\"') {
            output.append(slashes * 2U + 1U, L'\\');
            output.push_back(L'\"');
        } else {
            output.append(slashes, L'\\');
            output.push_back(character);
        }
        slashes = 0;
    }
    output.append(slashes * 2U, L'\\');
    output.push_back(L'\"');
    return output;
}

std::wstring build_command_line(
    const std::filesystem::path& executable,
    const std::vector<std::wstring>& arguments) {
    std::wstring command = quote_argument(executable.native());
    for (const std::wstring& argument : arguments) {
        command.push_back(L' ');
        command += quote_argument(argument);
    }
    return command;
}

bool timeout_valid(std::chrono::milliseconds value) noexcept {
    return value.count() > 0 && value <= kMaximumOperationTimeout;
}

using OperationDeadline = std::chrono::steady_clock::time_point;

DWORD remaining_wait_milliseconds(OperationDeadline deadline) noexcept {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto remaining = deadline - now;
    auto milliseconds =
        std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
    if (milliseconds < remaining) {
        milliseconds += std::chrono::milliseconds(1);
    }
    return static_cast<DWORD>(std::min<std::int64_t>(
        milliseconds.count(), (std::numeric_limits<DWORD>::max)() - 1));
}

bool path_has_expected_kind(const std::filesystem::path& path,
                            bool directory) noexcept {
    const DWORD attributes = ::GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    const bool is_directory = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return is_directory == directory;
}

struct GuardedFile {
    std::filesystem::path path;
    std::vector<UniqueHandle> parent_handles;
    UniqueHandle file;
    DWORD volume_serial_number = 0;
    DWORD file_index_high = 0;
    DWORD file_index_low = 0;

    [[nodiscard]] bool same_identity(
        const GuardedFile& other) const noexcept {
        return volume_serial_number == other.volume_serial_number &&
               file_index_high == other.file_index_high &&
               file_index_low == other.file_index_low;
    }

    [[nodiscard]] bool matches_path() const noexcept {
        UniqueHandle current(::CreateFileW(
            path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!current.valid()) {
            return false;
        }
        BY_HANDLE_FILE_INFORMATION information{};
        return ::GetFileInformationByHandle(current.get(), &information) &&
               (information.dwFileAttributes &
                (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ==
                   0 &&
               information.dwVolumeSerialNumber == volume_serial_number &&
               information.nFileIndexHigh == file_index_high &&
               information.nFileIndexLow == file_index_low;
    }

    void reset() noexcept {
        file.reset();
        parent_handles.clear();
        path.clear();
        volume_serial_number = 0;
        file_index_high = 0;
        file_index_low = 0;
    }
};

FrpResult<GuardedFile> open_regular_file_guard(
    const std::filesystem::path& input_path, const char* description) {
    GuardedFile guard;
    guard.path = input_path.lexically_normal();
    std::vector<std::filesystem::path> parents;
    for (auto parent = guard.path.parent_path(); !parent.empty() &&
                                                   parent != parent.root_path();) {
        parents.push_back(parent);
        const auto next = parent.parent_path();
        if (next == parent) {
            break;
        }
        parent = next;
    }
    std::reverse(parents.begin(), parents.end());
    guard.parent_handles.reserve(parents.size());
    for (const auto& parent : parents) {
        UniqueHandle handle(::CreateFileW(
            parent.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        if (!handle.valid() ||
            !::GetFileInformationByHandleEx(handle.get(), FileAttributeTagInfo,
                                            &attributes,
                                            sizeof(attributes)) ||
            (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return make_error(
                FrpRuntimeErrorCode::ProcessStartFailed,
                std::string("FRP ") + description +
                    " parent path guard failed",
                static_cast<int>(::GetLastError()));
        }
        guard.parent_handles.push_back(std::move(handle));
    }

    guard.file.reset(::CreateFileW(
        guard.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION information{};
    if (!guard.file.valid() ||
        !::GetFileInformationByHandle(guard.file.get(), &information) ||
        (information.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          std::string("FRP ") + description +
                              " guard validation failed",
                          static_cast<int>(::GetLastError()));
    }
    guard.volume_serial_number = information.dwVolumeSerialNumber;
    guard.file_index_high = information.nFileIndexHigh;
    guard.file_index_low = information.nFileIndexLow;
    return guard;
}

bool options_valid(const FrpProcessOptions& options) {
    if (options.executable.empty() || !options.executable.is_absolute() ||
        options.config.empty() || !options.config.is_absolute() ||
        options.working_directory.empty() ||
        !options.working_directory.is_absolute() ||
        options.expected_version.empty() ||
        options.expected_version.size() > 64 || options.output_limit == 0 ||
        options.output_limit > kMaximumOutputBytes ||
        !timeout_valid(options.verify_timeout) ||
        !timeout_valid(options.termination_timeout) ||
        !timeout_valid(options.server_drain_timeout) ||
        !path_has_expected_kind(options.executable, false) ||
        !path_has_expected_kind(options.config, false) ||
        !path_has_expected_kind(options.working_directory, true)) {
        return false;
    }
    if (options.credential_inputs.size() != 4) {
        return false;
    }
    for (std::size_t index = 0;
         index < options.credential_inputs.size(); ++index) {
        const auto& input = options.credential_inputs[index];
        if (input.empty() || !input.is_absolute() ||
            !path_has_expected_kind(input, false)) {
            return false;
        }
        const std::wstring normalized = input.lexically_normal().native();
        if (::_wcsicmp(normalized.c_str(),
                       options.config.lexically_normal().c_str()) == 0 ||
            ::_wcsicmp(normalized.c_str(),
                       options.executable.lexically_normal().c_str()) == 0) {
            return false;
        }
        for (std::size_t previous = 0; previous < index; ++previous) {
            if (::_wcsicmp(
                    normalized.c_str(),
                    options.credential_inputs[previous]
                        .lexically_normal()
                        .c_str()) == 0) {
                return false;
            }
        }
    }
    if (options.redacted_values.size() > 64) {
        return false;
    }
    for (const std::string& value : options.redacted_values) {
        if (value.size() > 512) {
            return false;
        }
    }

    const bool server = options.role == FrpProcessRole::RemoteSServer;
    if (server) {
        return options.manifest_entry.kind == FrpBinaryKind::Frps &&
               options.admin_client == nullptr;
    }
    if (options.role != FrpProcessRole::RemoteMClient &&
        options.role != FrpProcessRole::RemoteEClient) {
        return false;
    }
    return options.manifest_entry.kind == FrpBinaryKind::Frpc &&
           options.admin_client != nullptr;
}

struct ChildProcess {
    UniqueHandle job;
    UniqueHandle process;
    UniqueHandle stdout_read;
    UniqueHandle stderr_read;
    DWORD process_id = 0;

    ChildProcess() = default;
    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;
    ChildProcess(ChildProcess&&) noexcept = default;
    ChildProcess& operator=(ChildProcess&&) noexcept = default;
};

struct PipePair {
    UniqueHandle read;
    UniqueHandle write;
};

FrpResult<PipePair> create_overlapped_pipe() {
    static std::atomic<std::uint64_t> sequence{0};
    std::array<wchar_t, 160> name{};
    const int written = std::swprintf(
        name.data(), name.size(), L"\\\\.\\pipe\\rmt-frp-%lu-%llu",
        static_cast<unsigned long>(::GetCurrentProcessId()),
        static_cast<unsigned long long>(
            sequence.fetch_add(1, std::memory_order_relaxed)));
    if (written <= 0 || static_cast<std::size_t>(written) >= name.size()) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP pipe name creation failed");
    }

    UniqueHandle read(::CreateNamedPipeW(
        name.data(), PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED |
                         FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0,
        nullptr));
    if (!read.valid()) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP output pipe creation failed",
                          static_cast<int>(::GetLastError()));
    }
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    UniqueHandle write(::CreateFileW(name.data(), GENERIC_WRITE, 0, &security,
                                     OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                     nullptr));
    if (!write.valid()) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP output pipe connection failed",
                          static_cast<int>(::GetLastError()));
    }
    if (!::ConnectNamedPipe(read.get(), nullptr) &&
        ::GetLastError() != ERROR_PIPE_CONNECTED) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP output pipe activation failed",
                          static_cast<int>(::GetLastError()));
    }
    return PipePair{std::move(read), std::move(write)};
}

FrpResult<ChildProcess> launch_child(
    const std::filesystem::path& executable,
    const std::filesystem::path& working_directory,
    const std::vector<std::wstring>& arguments) {
    auto stdout_result = create_overlapped_pipe();
    PipePair* stdout_pipe = frp_value(stdout_result);
    if (stdout_pipe == nullptr) {
        return *frp_error(stdout_result);
    }
    auto stderr_result = create_overlapped_pipe();
    PipePair* stderr_pipe = frp_value(stderr_result);
    if (stderr_pipe == nullptr) {
        return *frp_error(stderr_result);
    }
    PipePair stdout_pair = std::move(*stdout_pipe);
    PipePair stderr_pair = std::move(*stderr_pipe);

    UniqueHandle job(::CreateJobObjectW(nullptr, nullptr));
    if (!job.valid()) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP Job creation failed",
                          static_cast<int>(::GetLastError()));
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION job_limits{};
    job_limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!::SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation,
                                   &job_limits, sizeof(job_limits))) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP Job setup failed",
                          static_cast<int>(::GetLastError()));
    }

    SIZE_T attribute_size = 0;
    (void)::InitializeProcThreadAttributeList(nullptr, 1, 0,
                                              &attribute_size);
    std::vector<std::uint8_t> attribute_storage(attribute_size);
    auto* attribute_list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
        attribute_storage.data());
    if (attribute_size == 0 ||
        !::InitializeProcThreadAttributeList(attribute_list, 1, 0,
                                             &attribute_size)) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP process attribute setup failed",
                          static_cast<int>(::GetLastError()));
    }
    struct AttributeCleanup {
        LPPROC_THREAD_ATTRIBUTE_LIST list;
        ~AttributeCleanup() { ::DeleteProcThreadAttributeList(list); }
    } attribute_cleanup{attribute_list};

    std::array<HANDLE, 2> inherited = {stdout_pair.write.get(),
                                       stderr_pair.write.get()};
    if (!::UpdateProcThreadAttribute(
            attribute_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherited.data(), inherited.size() * sizeof(HANDLE), nullptr,
            nullptr)) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP inherited handle allowlist failed",
                          static_cast<int>(::GetLastError()));
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = nullptr;
    startup.StartupInfo.hStdOutput = stdout_pair.write.get();
    startup.StartupInfo.hStdError = stderr_pair.write.get();
    startup.lpAttributeList = attribute_list;

    std::wstring command_line = build_command_line(executable, arguments);
    std::vector<wchar_t> mutable_command(command_line.begin(),
                                         command_line.end());
    mutable_command.push_back(L'\0');
    PROCESS_INFORMATION process_info{};
    const DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED |
                        EXTENDED_STARTUPINFO_PRESENT;
    if (!::CreateProcessW(executable.c_str(), mutable_command.data(), nullptr,
                          nullptr, TRUE, flags, nullptr,
                          working_directory.c_str(), &startup.StartupInfo,
                          &process_info)) {
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP process creation failed",
                          static_cast<int>(::GetLastError()));
    }
    UniqueHandle process(process_info.hProcess);
    UniqueHandle thread(process_info.hThread);
    stdout_pair.write.reset();
    stderr_pair.write.reset();

    if (!::AssignProcessToJobObject(job.get(), process.get())) {
        const DWORD error = ::GetLastError();
        (void)::TerminateProcess(process.get(), 1);
        (void)::WaitForSingleObject(process.get(), 2000);
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP process Job assignment failed",
                          static_cast<int>(error));
    }
    if (::ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
        const DWORD error = ::GetLastError();
        (void)::TerminateJobObject(job.get(), 1);
        (void)::WaitForSingleObject(process.get(), 2000);
        return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                          "FRP process resume failed",
                          static_cast<int>(error));
    }

    ChildProcess child;
    child.job = std::move(job);
    child.process = std::move(process);
    child.stdout_read = std::move(stdout_pair.read);
    child.stderr_read = std::move(stderr_pair.read);
    child.process_id = process_info.dwProcessId;
    return child;
}

void replace_all(std::string& value, std::string_view secret) {
    if (secret.empty()) {
        return;
    }
    std::size_t position = 0;
    while ((position = value.find(secret, position)) != std::string::npos) {
        value.replace(position, secret.size(), "[REDACTED]");
        position += std::strlen("[REDACTED]");
    }
}

bool is_secret_key_at(std::string_view lower, std::size_t position,
                      std::size_t& end) {
    static constexpr std::array<std::string_view, 6> keys = {
        "password", "passwd", "token", "secretkey", "secret_key",
        "secret"};
    for (std::string_view key : keys) {
        if (lower.substr(position, key.size()) == key) {
            end = position + key.size();
            return true;
        }
    }
    return false;
}

void redact_key_values(std::string& value) {
    std::string lower = value;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char character) {
                       return static_cast<char>(std::tolower(character));
                   });
    for (std::size_t position = 0; position < lower.size(); ++position) {
        std::size_t key_end = 0;
        if (!is_secret_key_at(lower, position, key_end)) {
            continue;
        }
        std::size_t separator = key_end;
        while (separator < lower.size() &&
               (lower[separator] == ' ' || lower[separator] == '\t')) {
            ++separator;
        }
        if (separator >= lower.size() ||
            (lower[separator] != '=' && lower[separator] != ':')) {
            continue;
        }
        std::size_t begin = separator + 1;
        while (begin < value.size() &&
               (value[begin] == ' ' || value[begin] == '\t')) {
            ++begin;
        }
        char quote = 0;
        if (begin < value.size() &&
            (value[begin] == '\'' || value[begin] == '\"')) {
            quote = value[begin++];
        }
        std::size_t end = begin;
        while (end < value.size() &&
               (quote != 0 ? value[end] != quote
                           : !std::isspace(
                                 static_cast<unsigned char>(value[end])) &&
                                 value[end] != ',' && value[end] != ';')) {
            ++end;
        }
        value.replace(begin, end - begin, "[REDACTED]");
        lower = value;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char character) {
                           return static_cast<char>(std::tolower(character));
                       });
        position = begin + std::strlen("[REDACTED]");
    }
}

}  // namespace

class FrpProcessSupervisor::Impl {
public:
    explicit Impl(const IFrpBinaryVerifier& verifier)
        : verifier_(verifier),
          reader_stop_event_(
              ::CreateEventW(nullptr, TRUE, FALSE, nullptr)),
          stdout_done_event_(
              ::CreateEventW(nullptr, TRUE, TRUE, nullptr)),
          stderr_done_event_(
              ::CreateEventW(nullptr, TRUE, TRUE, nullptr)) {}

    ~Impl() noexcept {
        std::lock_guard<std::mutex> control(control_mutex_);
        terminate_for_destruction();
        std::lock_guard<std::mutex> lock(mutex_);
        wipe_sensitive_state_locked();
    }

    FrpResult<FrpSuccess> start(FrpProcessOptions options) noexcept {
        std::lock_guard<std::mutex> control(control_mutex_);
        try {
            if (!cleanup_completed_process()) {
                return make_error(FrpRuntimeErrorCode::ProcessStopTimeout,
                                  "Previous FRP process cleanup is incomplete");
            }
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (state_ == FrpProcessState::Running ||
                    state_ == FrpProcessState::Stopping ||
                    state_ == FrpProcessState::Starting ||
                    state_ == FrpProcessState::Verifying) {
                    return make_error(FrpRuntimeErrorCode::InvalidArgument,
                                      "FRP process is already active");
                }
            }
            if (!options_valid(options)) {
                return make_error(FrpRuntimeErrorCode::InvalidArgument,
                                  "FRP process options are invalid");
            }
            if (!reader_stop_event_.valid() || !stdout_done_event_.valid() ||
                !stderr_done_event_.valid()) {
                return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                                  "FRP output cancellation event is unavailable",
                                  static_cast<int>(::GetLastError()));
            }

            {
                std::lock_guard<std::mutex> lock(mutex_);
                wipe_sensitive_state_locked();
                options_ = std::move(options);
                options_.executable = options_.executable.lexically_normal();
                options_.config = options_.config.lexically_normal();
                options_.working_directory =
                    options_.working_directory.lexically_normal();
                for (auto& input : options_.credential_inputs) {
                    input = input.lexically_normal();
                }
                state_ = FrpProcessState::Verifying;
                last_error_.reset();
                expected_stop_ = false;
                active_connections_ = 0;
                stdout_raw_.clear();
                stderr_raw_.clear();
                stdout_truncated_ = false;
                stderr_truncated_ = false;
            }
            const auto start_deadline =
                std::chrono::steady_clock::now() +
                std::max({options_.verify_timeout,
                          options_.termination_timeout,
                          kMinimumReaderCleanup});

            auto executable_guard = open_regular_file_guard(
                options_.executable, "executable");
            GuardedFile* executable_guard_value =
                frp_value(executable_guard);
            if (executable_guard_value == nullptr) {
                return fail_start(*frp_error(executable_guard));
            }
            executable_guard_ = std::move(*executable_guard_value);

            auto config_guard = open_regular_file_guard(options_.config,
                                                        "config");
            GuardedFile* config_guard_value = frp_value(config_guard);
            if (config_guard_value == nullptr) {
                return fail_start(*frp_error(config_guard));
            }
            config_guard_ = std::move(*config_guard_value);

            credential_guards_.clear();
            credential_guards_.reserve(options_.credential_inputs.size());
            for (const auto& input : options_.credential_inputs) {
                auto credential_guard =
                    open_regular_file_guard(input, "credential input");
                GuardedFile* credential_guard_value =
                    frp_value(credential_guard);
                if (credential_guard_value == nullptr) {
                    return fail_start(*frp_error(credential_guard));
                }
                bool duplicate =
                    credential_guard_value->same_identity(
                        executable_guard_) ||
                    credential_guard_value->same_identity(config_guard_);
                for (const auto& existing : credential_guards_) {
                    duplicate = duplicate ||
                                credential_guard_value->same_identity(
                                    existing);
                }
                if (duplicate) {
                    return fail_start(make_error(
                        FrpRuntimeErrorCode::ProcessStartFailed,
                        "FRP immutable launch inputs are not distinct"));
                }
                credential_guards_.push_back(
                    std::move(*credential_guard_value));
            }

            auto verified = verifier_.verify(
                options_.executable, options_.manifest_entry,
                options_.expected_version);
            if (const FrpRuntimeError* error = frp_error(verified)) {
                return fail_start(*error);
            }
            if (std::chrono::steady_clock::now() >= start_deadline) {
                return fail_start(make_error(
                    FrpRuntimeErrorCode::ProcessStartFailed,
                    "FRP binary verification exceeded start deadline"));
            }
            if (!launch_input_guards_match()) {
                return fail_start(make_error(
                    FrpRuntimeErrorCode::ProcessStartFailed,
                    "FRP guarded launch input identity changed"));
            }

            auto strict_verified = run_strict_verification(start_deadline);
            if (const FrpRuntimeError* error = frp_error(strict_verified)) {
                return fail_start(*error);
            }
            if (!launch_input_guards_match()) {
                return fail_start(make_error(
                    FrpRuntimeErrorCode::ProcessStartFailed,
                    "FRP guarded launch input identity changed"));
            }
            if (std::chrono::steady_clock::now() >= start_deadline) {
                return fail_start(make_error(
                    FrpRuntimeErrorCode::ProcessStartFailed,
                    "FRP strict verification exhausted start deadline"));
            }

            {
                std::lock_guard<std::mutex> lock(mutex_);
                state_ = FrpProcessState::Starting;
            }
            auto launched = launch_child(
                options_.executable, options_.working_directory,
                {L"--config", options_.config.native(),
                 L"--strict_config=true"});
            ChildProcess* child = frp_value(launched);
            if (child == nullptr) {
                return fail_start(*frp_error(launched));
            }
            {
                std::lock_guard<std::mutex> lock(mutex_);
                child_ = std::move(*child);
            }
            start_reader_threads();
            {
                std::lock_guard<std::mutex> lock(mutex_);
                state_ = FrpProcessState::Running;
            }
            return FrpSuccess{};
        } catch (...) {
            return fail_start(make_error(FrpRuntimeErrorCode::InternalError,
                                         "FRP process start failed"));
        }
    }

    FrpResult<FrpSuccess> stop() noexcept {
        std::lock_guard<std::mutex> control(control_mutex_);
        try {
            refresh_exit_state();
            FrpProcessState current = FrpProcessState::Stopped;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                current = state_;
                if (current == FrpProcessState::Running) {
                    state_ = FrpProcessState::Stopping;
                    expected_stop_ = true;
                } else if (current != FrpProcessState::Stopped &&
                           current != FrpProcessState::Faulted) {
                    return make_error(FrpRuntimeErrorCode::InvalidArgument,
                                      "FRP process cannot stop in current state");
                }
            }
            if (current == FrpProcessState::Stopped ||
                current == FrpProcessState::Faulted) {
                const auto deadline =
                    std::chrono::steady_clock::now() +
                    std::max(options_.termination_timeout,
                             kMinimumReaderCleanup);
                return cleanup_completed_process_until(deadline)
                           ? FrpResult<FrpSuccess>(FrpSuccess{})
                           : FrpResult<FrpSuccess>(make_error(
                                 FrpRuntimeErrorCode::ProcessStopTimeout,
                                 "FRP process cleanup timed out"));
            }

            const auto stop_started = std::chrono::steady_clock::now();
            const auto termination_deadline =
                stop_started +
                std::max({options_.server_drain_timeout,
                          options_.termination_timeout,
                          kMinimumReaderCleanup});

            std::optional<FrpRuntimeError> admin_error;
            if (options_.role == FrpProcessRole::RemoteSServer) {
                std::unique_lock<std::mutex> lock(mutex_);
                const auto deadline = std::min(
                    termination_deadline,
                    stop_started + options_.server_drain_timeout);
                while (active_connections_ != 0 &&
                       state_ != FrpProcessState::Faulted) {
                    if (::WaitForSingleObject(child_.process.get(), 0) ==
                        WAIT_OBJECT_0) {
                        lock.unlock();
                        refresh_exit_state();
                        lock.lock();
                        break;
                    }
                    const auto now = std::chrono::steady_clock::now();
                    if (now >= deadline) {
                        break;
                    }
                    condition_.wait_for(
                        lock, std::min(std::chrono::milliseconds(100),
                                       std::chrono::duration_cast<
                                           std::chrono::milliseconds>(deadline -
                                                                       now)));
                }
                if (active_connections_ != 0 &&
                    state_ != FrpProcessState::Faulted) {
                    expected_stop_ = false;
                    state_ = FrpProcessState::Running;
                    last_error_ = make_error(
                        FrpRuntimeErrorCode::ProcessStopTimeout,
                        "FRP server connections did not drain before timeout");
                    return *last_error_;
                }
                if (state_ == FrpProcessState::Faulted) {
                    const FrpRuntimeError error = last_error_.value_or(
                        make_error(FrpRuntimeErrorCode::ProcessExited,
                                   "FRP process exited unexpectedly"));
                    lock.unlock();
                    (void)cleanup_completed_process_until(
                        termination_deadline);
                    return error;
                }
            } else {
                const auto remaining = remaining_wait_milliseconds(
                    termination_deadline);
                auto graceful = options_.admin_client->stop(
                    std::chrono::milliseconds(remaining));
                if (const FrpRuntimeError* error = frp_error(graceful)) {
                    admin_error = *error;
                }
            }
            if (options_.role != FrpProcessRole::RemoteSServer) {
                const DWORD grace_result = ::WaitForSingleObject(
                    child_.process.get(),
                    std::min(static_cast<DWORD>(kClientStopGrace.count()),
                             remaining_wait_milliseconds(
                                 termination_deadline)));
                if (grace_result != WAIT_OBJECT_0 &&
                    grace_result != WAIT_TIMEOUT) {
                    return stop_failed("FRP graceful-stop wait failed",
                                       static_cast<int>(::GetLastError()));
                }
            }

            if (::WaitForSingleObject(child_.process.get(), 0) !=
                WAIT_OBJECT_0) {
                if (!::TerminateJobObject(child_.job.get(), 1)) {
                    const DWORD error = ::GetLastError();
                    if (::WaitForSingleObject(child_.process.get(), 0) !=
                        WAIT_OBJECT_0) {
                        return stop_failed("FRP termination failed",
                                           static_cast<int>(error));
                    }
                }
            }
            const DWORD wait_result = ::WaitForSingleObject(
                child_.process.get(),
                remaining_wait_milliseconds(termination_deadline));
            if (wait_result != WAIT_OBJECT_0) {
                return stop_failed(
                    wait_result == WAIT_TIMEOUT
                        ? "FRP termination timed out"
                        : "FRP termination wait failed",
                    wait_result == WAIT_TIMEOUT
                        ? 0
                        : static_cast<int>(::GetLastError()));
            }
            refresh_exit_state();
            if (!cleanup_completed_process_until(termination_deadline)) {
                return stop_failed("FRP output cleanup timed out", 0);
            }
            if (admin_error.has_value()) {
                return *admin_error;
            }
            return FrpSuccess{};
        } catch (...) {
            return stop_failed("FRP process stop failed", 0);
        }
    }

    FrpResult<FrpSuccess> cancel() noexcept {
        // Cancellation is allowed to pre-empt a concurrent graceful stop.
        // Duplicate the Job handle while the child record is stable, then
        // signal it without waiting for control_mutex_. The stop path will
        // wake from its process wait and release the serialized cleanup path.
        UniqueHandle preempt_job;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if ((state_ == FrpProcessState::Running ||
                 state_ == FrpProcessState::Stopping) &&
                child_.job.valid()) {
                HANDLE duplicate = nullptr;
                if (::DuplicateHandle(
                        ::GetCurrentProcess(), child_.job.get(),
                        ::GetCurrentProcess(), &duplicate, 0, FALSE,
                        DUPLICATE_SAME_ACCESS)) {
                    preempt_job.reset(duplicate);
                    state_ = FrpProcessState::Stopping;
                    expected_stop_ = true;
                }
            }
        }
        if (preempt_job.valid()) {
            (void)::TerminateJobObject(preempt_job.get(), 2);
            (void)::SetEvent(reader_stop_event_.get());
        }
        std::lock_guard<std::mutex> control(control_mutex_);
        try {
            refresh_exit_state();
            FrpProcessState current = FrpProcessState::Stopped;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                current = state_;
                if (current != FrpProcessState::Running &&
                    current != FrpProcessState::Stopping &&
                    current != FrpProcessState::Stopped &&
                    current != FrpProcessState::Faulted) {
                    return make_error(
                        FrpRuntimeErrorCode::InvalidArgument,
                        "FRP process cannot cancel in current state");
                }
                if (current == FrpProcessState::Running) {
                    state_ = FrpProcessState::Stopping;
                    expected_stop_ = true;
                }
            }
            if (current == FrpProcessState::Stopped ||
                current == FrpProcessState::Faulted) {
                const auto deadline =
                    std::chrono::steady_clock::now() +
                    std::max(options_.termination_timeout,
                             kMinimumReaderCleanup);
                return cleanup_completed_process_until(deadline)
                           ? FrpResult<FrpSuccess>(FrpSuccess{})
                           : FrpResult<FrpSuccess>(make_error(
                                 FrpRuntimeErrorCode::ProcessStopTimeout,
                                 "FRP cancellation cleanup timed out"));
            }
            const auto termination_deadline =
                std::chrono::steady_clock::now() +
                std::max(options_.termination_timeout,
                         kMinimumReaderCleanup);
            if (child_.process.valid() &&
                ::WaitForSingleObject(child_.process.get(), 0) !=
                    WAIT_OBJECT_0) {
                if (!::TerminateJobObject(child_.job.get(), 2)) {
                    return stop_failed("FRP cancellation failed",
                                       static_cast<int>(::GetLastError()));
                }
            }
            const DWORD wait = ::WaitForSingleObject(
                child_.process.get(),
                remaining_wait_milliseconds(termination_deadline));
            if (wait != WAIT_OBJECT_0) {
                return stop_failed(
                    wait == WAIT_TIMEOUT ? "FRP cancellation timed out"
                                         : "FRP cancellation wait failed",
                    wait == WAIT_TIMEOUT ? 0
                                         : static_cast<int>(::GetLastError()));
            }
            refresh_exit_state();
            if (!cleanup_completed_process_until(termination_deadline)) {
                return stop_failed("FRP cancellation output timed out", 0);
            }
            return FrpSuccess{};
        } catch (...) {
            return stop_failed("FRP process cancellation failed", 0);
        }
    }

    FrpResult<FrpSuccess> update_active_connections(
        std::size_t count) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (options_.role != FrpProcessRole::RemoteSServer ||
            (state_ != FrpProcessState::Running &&
             state_ != FrpProcessState::Stopping)) {
            return make_error(FrpRuntimeErrorCode::InvalidArgument,
                              "FRP active connection update is invalid");
        }
        active_connections_ = count;
        condition_.notify_all();
        return FrpSuccess{};
    }

    FrpProcessState state() noexcept {
        refresh_exit_state();
        std::lock_guard<std::mutex> lock(mutex_);
        return state_;
    }

    std::optional<FrpRuntimeError> last_error() {
        refresh_exit_state();
        std::lock_guard<std::mutex> lock(mutex_);
        return last_error_;
    }

    FrpProcessOutput output() {
        refresh_exit_state();
        std::lock_guard<std::mutex> lock(mutex_);
        FrpProcessOutput result{stdout_raw_, stderr_raw_, stdout_truncated_,
                                stderr_truncated_};
        return result;
    }

    std::uint32_t process_id() noexcept {
        refresh_exit_state();
        std::lock_guard<std::mutex> lock(mutex_);
        return static_cast<std::uint32_t>(child_.process_id);
    }

private:
    [[nodiscard]] bool launch_input_guards_match() const noexcept {
        if (!executable_guard_.matches_path() ||
            !config_guard_.matches_path() ||
            credential_guards_.size() != 4) {
            return false;
        }
        for (const auto& guard : credential_guards_) {
            if (!guard.matches_path()) {
                return false;
            }
        }
        return true;
    }

    FrpResult<FrpSuccess> run_strict_verification(
        OperationDeadline operation_deadline) {
        if (!::ResetEvent(reader_stop_event_.get())) {
            return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                              "FRP output cancellation reset failed",
                              static_cast<int>(::GetLastError()));
        }
        auto launched = launch_child(
            options_.executable, options_.working_directory,
            {L"verify", L"--config", options_.config.native(),
             L"--strict_config=true"});
        ChildProcess* child = frp_value(launched);
        if (child == nullptr) {
            return *frp_error(launched);
        }
        ChildProcess verification = std::move(*child);
        (void)::ResetEvent(stdout_done_event_.get());
        (void)::ResetEvent(stderr_done_event_.get());
        stdout_thread_ =
            std::thread([this, handle = verification.stdout_read.get()] {
                read_output(handle, true);
                (void)::SetEvent(stdout_done_event_.get());
            });
        stderr_thread_ =
            std::thread([this, handle = verification.stderr_read.get()] {
                read_output(handle, false);
                (void)::SetEvent(stderr_done_event_.get());
            });

        const auto verify_deadline = std::min(
            operation_deadline,
            std::chrono::steady_clock::now() + options_.verify_timeout);
        const DWORD wait_result = ::WaitForSingleObject(
            verification.process.get(),
            remaining_wait_milliseconds(verify_deadline));
        DWORD termination_wait = WAIT_OBJECT_0;
        if (wait_result != WAIT_OBJECT_0) {
            (void)::TerminateJobObject(verification.job.get(), 1);
            termination_wait = ::WaitForSingleObject(
                verification.process.get(),
                remaining_wait_milliseconds(operation_deadline));
        }
        (void)::SetEvent(reader_stop_event_.get());
        (void)::CancelIoEx(verification.stdout_read.get(), nullptr);
        (void)::CancelIoEx(verification.stderr_read.get(), nullptr);
        if (!join_reader_threads_until(operation_deadline)) {
            return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                               "FRP strict verification output did not stop");
        }
        if (wait_result == WAIT_TIMEOUT) {
            return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                              "FRP strict config verification timed out");
        }
        if (wait_result != WAIT_OBJECT_0) {
            if (termination_wait != WAIT_OBJECT_0) {
                return make_error(
                    FrpRuntimeErrorCode::ProcessStartFailed,
                    "FRP strict config verification termination timed out");
            }
            return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                               "FRP strict config verification wait failed",
                              static_cast<int>(::GetLastError()));
        }
        DWORD exit_code = 0;
        if (!::GetExitCodeProcess(verification.process.get(), &exit_code)) {
            return make_error(FrpRuntimeErrorCode::ProcessStartFailed,
                              "FRP strict config verification result failed",
                              static_cast<int>(::GetLastError()));
        }
        if (exit_code != 0) {
            return make_error(FrpRuntimeErrorCode::ProcessExited,
                              "FRP strict config verification failed",
                              static_cast<int>(exit_code));
        }
        return FrpSuccess{};
    }

    void start_reader_threads() {
        (void)::ResetEvent(reader_stop_event_.get());
        (void)::ResetEvent(stdout_done_event_.get());
        (void)::ResetEvent(stderr_done_event_.get());
        stdout_thread_ = std::thread(
            [this] {
                read_output(child_.stdout_read.get(), true);
                (void)::SetEvent(stdout_done_event_.get());
            });
        stderr_thread_ = std::thread(
            [this] {
                read_output(child_.stderr_read.get(), false);
                (void)::SetEvent(stderr_done_event_.get());
            });
    }

    bool join_reader_threads_until(OperationDeadline deadline) noexcept {
        std::array<HANDLE, 2> events{};
        DWORD count = 0;
        if (stdout_thread_.joinable()) {
            events[count++] = stdout_done_event_.get();
        }
        if (stderr_thread_.joinable()) {
            events[count++] = stderr_done_event_.get();
        }
        if (count != 0) {
            const DWORD wait = ::WaitForMultipleObjects(
                count, events.data(), TRUE,
                remaining_wait_milliseconds(deadline));
            if (wait != WAIT_OBJECT_0) {
                if (stdout_thread_.joinable() &&
                    ::WaitForSingleObject(stdout_done_event_.get(), 0) ==
                        WAIT_OBJECT_0) {
                    stdout_thread_.join();
                }
                if (stderr_thread_.joinable() &&
                    ::WaitForSingleObject(stderr_done_event_.get(), 0) ==
                        WAIT_OBJECT_0) {
                    stderr_thread_.join();
                }
                return !stdout_thread_.joinable() &&
                       !stderr_thread_.joinable();
            }
        }
        if (stdout_thread_.joinable()) {
            stdout_thread_.join();
        }
        if (stderr_thread_.joinable()) {
            stderr_thread_.join();
        }
        return true;
    }

    void append_sanitized(std::string value, bool standard_output) noexcept {
        for (const std::string& secret : options_.redacted_values) {
            replace_all(value, secret);
        }
        redact_key_values(value);
        std::lock_guard<std::mutex> lock(mutex_);
        std::string& destination = standard_output ? stdout_raw_ : stderr_raw_;
        bool& truncated = standard_output ? stdout_truncated_
                                          : stderr_truncated_;
        const std::size_t available =
            options_.output_limit > destination.size()
                ? options_.output_limit - destination.size()
                : 0;
        const std::size_t append = std::min(available, value.size());
        destination.append(value.data(), append);
        if (append != value.size()) {
            truncated = true;
        }
        erase_string(value);
    }

    void mark_truncated(bool standard_output) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        (standard_output ? stdout_truncated_ : stderr_truncated_) = true;
    }

    void read_output(HANDLE handle, bool standard_output) noexcept {
        std::string pending;
        pending.reserve(std::min<std::size_t>(options_.output_limit, 8192));
        bool discard_line = false;
        struct PendingRead {
            std::array<char, 4096> buffer{};
            OVERLAPPED overlapped{};
            UniqueHandle event{::CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        };
        for (;;) {
            auto operation = std::make_unique<PendingRead>();
            if (!operation->event.valid()) {
                mark_truncated(standard_output);
                break;
            }
            operation->overlapped.hEvent = operation->event.get();
            DWORD read = 0;
            const BOOL immediate = ::ReadFile(
                handle, operation->buffer.data(),
                static_cast<DWORD>(operation->buffer.size()), &read,
                &operation->overlapped);
            if (!immediate) {
                const DWORD read_error = ::GetLastError();
                if (read_error == ERROR_BROKEN_PIPE) {
                    break;
                }
                if (read_error != ERROR_IO_PENDING) {
                    mark_truncated(standard_output);
                    break;
                }
                std::array<HANDLE, 2> waits = {operation->event.get(),
                                               reader_stop_event_.get()};
                const DWORD wait = ::WaitForMultipleObjects(
                    static_cast<DWORD>(waits.size()), waits.data(), FALSE,
                    INFINITE);
                if (wait == WAIT_OBJECT_0 + 1) {
                    (void)::CancelIoEx(handle, &operation->overlapped);
                    const DWORD cancelled =
                        ::WaitForSingleObject(operation->event.get(), 1000);
                    if (cancelled != WAIT_OBJECT_0) {
                        // Preserve the OVERLAPPED, event, and destination
                        // buffer if the kernel did not acknowledge named-pipe
                        // cancellation within the bounded interval.
                        (void)operation.release();
                        mark_truncated(standard_output);
                        break;
                    }
                    DWORD ignored = 0;
                    (void)::GetOverlappedResult(handle,
                                                &operation->overlapped,
                                                &ignored, FALSE);
                    break;
                }
                if (wait != WAIT_OBJECT_0 ||
                    !::GetOverlappedResult(handle, &operation->overlapped,
                                           &read, FALSE)) {
                    const DWORD result_error = ::GetLastError();
                    if (result_error != ERROR_BROKEN_PIPE &&
                        result_error != ERROR_OPERATION_ABORTED) {
                        mark_truncated(standard_output);
                    }
                    break;
                }
            }
            if (read == 0) {
                break;
            }
            for (std::size_t index = 0; index < read; ++index) {
                const char character = operation->buffer[index];
                if (discard_line) {
                    if (character == '\n') {
                        discard_line = false;
                    }
                    continue;
                }
                pending.push_back(character);
                if (pending.size() > options_.output_limit) {
                    erase_string(pending);
                    discard_line = true;
                    mark_truncated(standard_output);
                    continue;
                }
                if (character == '\n') {
                    append_sanitized(std::move(pending), standard_output);
                    pending.clear();
                }
            }
        }
        if (!pending.empty()) {
            append_sanitized(std::move(pending), standard_output);
        }
        erase_string(pending);
    }

    FrpResult<FrpSuccess> fail_start(FrpRuntimeError error) noexcept {
        terminate_for_destruction();
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = FrpProcessState::Faulted;
        last_error_ = error;
        return error;
    }

    FrpResult<FrpSuccess> stop_failed(std::string message,
                                      int native_code) noexcept {
        const FrpRuntimeError error = make_error(
            FrpRuntimeErrorCode::ProcessStopTimeout, std::move(message),
            native_code);
        std::lock_guard<std::mutex> lock(mutex_);
        state_ = FrpProcessState::Faulted;
        last_error_ = error;
        return error;
    }

    void refresh_exit_state() noexcept {
        UniqueHandle process;
        DWORD process_id = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!child_.process.valid() ||
                (state_ != FrpProcessState::Running &&
                 state_ != FrpProcessState::Stopping &&
                 state_ != FrpProcessState::Starting)) {
                return;
            }
            HANDLE duplicated = nullptr;
            if (!::DuplicateHandle(::GetCurrentProcess(), child_.process.get(),
                                   ::GetCurrentProcess(), &duplicated,
                                   SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                   FALSE, 0)) {
                return;
            }
            process.reset(duplicated);
            process_id = child_.process_id;
        }
        if (::WaitForSingleObject(process.get(), 0) != WAIT_OBJECT_0) {
            return;
        }
        DWORD exit_code = 0;
        (void)::GetExitCodeProcess(process.get(), &exit_code);
        std::lock_guard<std::mutex> lock(mutex_);
        if (child_.process_id != process_id) {
            return;
        }
        if (state_ != FrpProcessState::Running &&
            state_ != FrpProcessState::Stopping &&
            state_ != FrpProcessState::Starting) {
            return;
        }
        if (expected_stop_) {
            state_ = FrpProcessState::Stopped;
        } else {
            state_ = FrpProcessState::Faulted;
            last_error_ = make_error(
                FrpRuntimeErrorCode::ProcessExited,
                "FRP process exited unexpectedly",
                static_cast<int>(exit_code));
        }
        condition_.notify_all();
    }

    bool cleanup_completed_process_until(OperationDeadline deadline) noexcept {
        if (child_.process.valid() &&
            ::WaitForSingleObject(child_.process.get(), 0) != WAIT_OBJECT_0) {
            return false;
        }
        if (child_.job.valid()) {
            (void)::TerminateJobObject(child_.job.get(), 1);
        }
        (void)::SetEvent(reader_stop_event_.get());
        (void)::CancelIoEx(child_.stdout_read.get(), nullptr);
        (void)::CancelIoEx(child_.stderr_read.get(), nullptr);
        if (!join_reader_threads_until(deadline)) {
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            child_ = ChildProcess{};
        }
        executable_guard_.reset();
        config_guard_.reset();
        credential_guards_.clear();
        return true;
    }

    bool cleanup_completed_process() noexcept {
        const auto timeout = timeout_valid(options_.termination_timeout)
                                 ? options_.termination_timeout
                                 : std::chrono::milliseconds(2000);
        return cleanup_completed_process_until(
            std::chrono::steady_clock::now() +
            std::max(timeout, kMinimumReaderCleanup));
    }

    void terminate_for_destruction() noexcept {
        const auto destruction_deadline =
            std::chrono::steady_clock::now() +
            std::max(timeout_valid(options_.termination_timeout)
                         ? options_.termination_timeout
                         : std::chrono::milliseconds(2000),
                     kMinimumReaderCleanup);
        if (child_.process.valid() &&
            ::WaitForSingleObject(child_.process.get(), 0) != WAIT_OBJECT_0) {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                expected_stop_ = true;
            }
            (void)::TerminateJobObject(child_.job.get(), 1);
            DWORD wait = ::WaitForSingleObject(
                child_.process.get(),
                remaining_wait_milliseconds(destruction_deadline));
            if (wait != WAIT_OBJECT_0) {
                (void)::TerminateProcess(child_.process.get(), 1);
                (void)::WaitForSingleObject(
                    child_.process.get(),
                    remaining_wait_milliseconds(destruction_deadline));
            }
        }
        refresh_exit_state();
        (void)::SetEvent(reader_stop_event_.get());
        (void)::CancelIoEx(child_.stdout_read.get(), nullptr);
        (void)::CancelIoEx(child_.stderr_read.get(), nullptr);
        const bool cleaned =
            cleanup_completed_process_until(destruction_deadline);
        if (!cleaned) {
            // Named-pipe cancellation completes overlapped reads. This second
            // bounded wait handles a cancellation racing thread startup.
            (void)::SetEvent(reader_stop_event_.get());
            (void)join_reader_threads_until(
                std::chrono::steady_clock::now() +
                std::chrono::milliseconds(2000));
        }
        if (!stdout_thread_.joinable() && !stderr_thread_.joinable()) {
            child_ = ChildProcess{};
            executable_guard_.reset();
            config_guard_.reset();
            credential_guards_.clear();
        }
        std::lock_guard<std::mutex> lock(mutex_);
        if (state_ != FrpProcessState::Faulted) {
            state_ = FrpProcessState::Stopped;
        }
    }

    void wipe_sensitive_state_locked() noexcept {
        for (std::string& value : options_.redacted_values) {
            erase_string(value);
        }
        options_.redacted_values.clear();
        erase_string(stdout_raw_);
        erase_string(stderr_raw_);
    }

    const IFrpBinaryVerifier& verifier_;
    mutable std::mutex control_mutex_;
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    FrpProcessOptions options_;
    GuardedFile executable_guard_;
    GuardedFile config_guard_;
    std::vector<GuardedFile> credential_guards_;
    ChildProcess child_;
    UniqueHandle reader_stop_event_;
    UniqueHandle stdout_done_event_;
    UniqueHandle stderr_done_event_;
    std::thread stdout_thread_;
    std::thread stderr_thread_;
    FrpProcessState state_ = FrpProcessState::Stopped;
    std::optional<FrpRuntimeError> last_error_;
    std::size_t active_connections_ = 0;
    bool expected_stop_ = false;
    std::string stdout_raw_;
    std::string stderr_raw_;
    bool stdout_truncated_ = false;
    bool stderr_truncated_ = false;
};

FrpProcessSupervisor::FrpProcessSupervisor(
    const IFrpBinaryVerifier& verifier)
    : impl_(std::make_unique<Impl>(verifier)) {}

FrpProcessSupervisor::~FrpProcessSupervisor() noexcept = default;

FrpResult<FrpSuccess> FrpProcessSupervisor::start(
    FrpProcessOptions options) noexcept {
    return impl_->start(std::move(options));
}

FrpResult<FrpSuccess> FrpProcessSupervisor::stop() noexcept {
    return impl_->stop();
}

FrpResult<FrpSuccess> FrpProcessSupervisor::cancel() noexcept {
    return impl_->cancel();
}

FrpResult<FrpSuccess> FrpProcessSupervisor::update_active_connections(
    std::size_t count) noexcept {
    return impl_->update_active_connections(count);
}

FrpProcessState FrpProcessSupervisor::state() const noexcept {
    return impl_->state();
}

std::optional<FrpRuntimeError> FrpProcessSupervisor::last_error() const {
    return impl_->last_error();
}

FrpProcessOutput FrpProcessSupervisor::output() const {
    return impl_->output();
}

std::uint32_t FrpProcessSupervisor::process_id() const noexcept {
    return impl_->process_id();
}

}  // namespace rmt::frp
