#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <asio/executor_work_guard.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "rmt/frp/frp_admin_client.h"
#include "rmt/frp/frp_binary_verifier.h"
#include "rmt/frp/frp_config_generator.h"
#include "rmt/frp/frp_manifest.h"
#include "rmt/frp/frp_process_supervisor.h"
#include "rmt/frp/frp_store_models.h"
#include "rmt/frp/relay_secure_gateway.h"
#include "rmt/frp/windows_executable_version_probe.h"
#include "rmt/frp/windows_listener_audit.h"
#include "rmt/platform/sha256.h"
#include "rmt/security/windows_tls_identity.h"

namespace {

namespace fs = std::filesystem;
using namespace rmt::frp;

constexpr int kNotRun = 77;

struct Environment {
    fs::path frpc;
    fs::path frps;
    fs::path manifest;
    fs::path private_directory;
    fs::path ca_file;
    fs::path server_cert_file;
    fs::path server_key_file;
    fs::path client_cert_file;
    fs::path client_key_file;
    std::string server_name;
    std::string token;
    std::string admin_user;
    std::string admin_password;
    std::string stcp_secret;
};

std::optional<std::string> read_environment(const char* name) {
    const char* value = std::getenv(name);
    if (value == nullptr || *value == '\0') {
        return std::nullopt;
    }
    return std::string(value);
}

std::optional<Environment> load_environment(std::vector<std::string>& missing) {
    auto required = [&missing](const char* name) {
        auto value = read_environment(name);
        if (!value.has_value()) {
            missing.emplace_back(name);
        }
        return value.value_or(std::string{});
    };
    Environment result;
    result.frpc = fs::u8path(required("RMT_FRP_E2E_FRPC"));
    result.frps = fs::u8path(required("RMT_FRP_E2E_FRPS"));
    result.manifest = fs::u8path(required("RMT_FRP_E2E_MANIFEST"));
    result.private_directory =
        fs::u8path(required("RMT_FRP_E2E_PRIVATE_DIR"));
    result.ca_file = fs::u8path(required("RMT_FRP_E2E_CA_FILE"));
    result.server_cert_file =
        fs::u8path(required("RMT_FRP_E2E_SERVER_CERT_FILE"));
    result.server_key_file =
        fs::u8path(required("RMT_FRP_E2E_SERVER_KEY_FILE"));
    result.client_cert_file =
        fs::u8path(required("RMT_FRP_E2E_CLIENT_CERT_FILE"));
    result.client_key_file =
        fs::u8path(required("RMT_FRP_E2E_CLIENT_KEY_FILE"));
    result.server_name = required("RMT_FRP_E2E_SERVER_NAME");
    result.token = required("RMT_FRP_E2E_TOKEN");
    result.admin_user = required("RMT_FRP_E2E_ADMIN_USER");
    result.admin_password = required("RMT_FRP_E2E_ADMIN_PASSWORD");
    result.stcp_secret = required("RMT_FRP_E2E_STCP_SECRET");
    if (!missing.empty()) {
        return std::nullopt;
    }
    return result;
}

enum class InputPathStatus { Ok, Invalid, AccessDenied };

InputPathStatus input_path_status(const fs::path& path) {
    std::error_code error;
    if (!path.is_absolute()) {
        return InputPathStatus::Invalid;
    }
    const bool regular = fs::is_regular_file(path, error);
    if (error.value() == ERROR_ACCESS_DENIED ||
        error == std::errc::permission_denied) {
        return InputPathStatus::AccessDenied;
    }
    return regular && !error ? InputPathStatus::Ok
                             : InputPathStatus::Invalid;
}

std::optional<std::string> read_text_file(const fs::path& path) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        return std::nullopt;
    }
    const std::streampos end = stream.tellg();
    if (end <= 0 || end > static_cast<std::streampos>(1024U * 1024U)) {
        return std::nullopt;
    }
    std::string value(static_cast<std::size_t>(end), '\0');
    stream.seekg(0, std::ios::beg);
    stream.read(value.data(), static_cast<std::streamsize>(value.size()));
    if (stream.gcount() != static_cast<std::streamsize>(value.size())) {
        return std::nullopt;
    }
    return value;
}

bool is_access_denied(const FrpRuntimeError& error) {
    return error.native_code == ERROR_ACCESS_DENIED ||
           error.native_code == ERROR_VIRUS_INFECTED ||
           error.native_code == ERROR_VIRUS_DELETED;
}

bool looks_high_entropy(std::string_view value) {
    if (value.size() < 32 || value.size() > 256) {
        return false;
    }
    std::array<bool, 128> seen{};
    std::size_t distinct = 0;
    for (const unsigned char byte : value) {
        if (byte < 0x21 || byte > 0x7e) {
            return false;
        }
        if (!seen[byte]) {
            seen[byte] = true;
            ++distinct;
        }
    }
    // This is only a conservative input-policy check; generation must still
    // be performed by the external fixture with a CSPRNG.
    return distinct >= 12;
}

class WinsockScope {
public:
    WinsockScope() noexcept { status_ = ::WSAStartup(MAKEWORD(2, 2), &data_); }
    ~WinsockScope() {
        if (status_ == 0) {
            (void)::WSACleanup();
        }
    }
    [[nodiscard]] bool ready() const noexcept { return status_ == 0; }

private:
    WSADATA data_{};
    int status_ = -1;
};

class SocketHandle {
public:
    SocketHandle() = default;
    explicit SocketHandle(SOCKET socket) noexcept : socket_(socket) {}
    SocketHandle(const SocketHandle&) = delete;
    SocketHandle& operator=(const SocketHandle&) = delete;
    SocketHandle(SocketHandle&& other) noexcept : socket_(other.release()) {}
    SocketHandle& operator=(SocketHandle&& other) noexcept {
        reset(other.release());
        return *this;
    }
    ~SocketHandle() { reset(); }
    [[nodiscard]] SOCKET get() const noexcept { return socket_; }
    [[nodiscard]] SOCKET release() noexcept {
        const SOCKET value = socket_;
        socket_ = INVALID_SOCKET;
        return value;
    }
    void reset(SOCKET value = INVALID_SOCKET) noexcept {
        if (socket_ != INVALID_SOCKET) {
            (void)::closesocket(socket_);
        }
        socket_ = value;
    }

private:
    SOCKET socket_ = INVALID_SOCKET;
};

std::optional<std::uint16_t> reserve_loopback_port(
    const char* address = "127.0.0.1") {
    SocketHandle socket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (socket.get() == INVALID_SOCKET) {
        return std::nullopt;
    }
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = 0;
    if (::inet_pton(AF_INET, address, &endpoint.sin_addr) != 1 ||
        ::bind(socket.get(), reinterpret_cast<sockaddr*>(&endpoint),
               sizeof(endpoint)) != 0) {
        return std::nullopt;
    }
    int size = sizeof(endpoint);
    if (::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&endpoint),
                      &size) != 0) {
        return std::nullopt;
    }
    return ntohs(endpoint.sin_port);
}

bool write_private_file(const fs::path& path, std::string_view contents) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    stream.flush();
    return stream.good();
}

std::string unique_suffix() {
    std::array<unsigned char, 16> bytes{};
    if (::BCryptGenRandom(nullptr, bytes.data(),
                          static_cast<ULONG>(bytes.size()),
                          BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    constexpr char kHex[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2U);
    for (unsigned char byte : bytes) {
        result.push_back(kHex[byte >> 4U]);
        result.push_back(kHex[byte & 0x0fU]);
    }
    return result;
}

class EchoTarget {
public:
    EchoTarget() = default;
    EchoTarget(const EchoTarget&) = delete;
    EchoTarget& operator=(const EchoTarget&) = delete;
    ~EchoTarget() { stop(); }

    bool start(std::string address) {
        address_ = std::move(address);
        listener_.reset(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        if (listener_.get() == INVALID_SOCKET) {
            return false;
        }
        BOOL exclusive = TRUE;
        (void)::setsockopt(listener_.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                           reinterpret_cast<const char*>(&exclusive),
                           sizeof(exclusive));
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = 0;
        if (::inet_pton(AF_INET, address_.c_str(), &endpoint.sin_addr) != 1 ||
            ::bind(listener_.get(), reinterpret_cast<sockaddr*>(&endpoint),
                   sizeof(endpoint)) != 0 ||
            ::listen(listener_.get(), 4) != 0) {
            return false;
        }
        int size = sizeof(endpoint);
        if (::getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&endpoint),
                          &size) != 0) {
            return false;
        }
        port_ = ntohs(endpoint.sin_port);
        worker_ = std::thread([this] { run(); });
        return true;
    }

    void stop() noexcept {
        stopping_.store(true);
        if (listener_.get() != INVALID_SOCKET) {
            (void)::shutdown(listener_.get(), SD_BOTH);
            listener_.reset();
        }
        if (worker_.joinable()) {
            worker_.join();
        }
    }

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    [[nodiscard]] std::size_t completed() const noexcept {
        return completed_.load();
    }

private:
    void run() noexcept {
        while (!stopping_.load()) {
            SocketHandle client(::accept(listener_.get(), nullptr, nullptr));
            if (client.get() == INVALID_SOCKET) {
                break;
            }
            std::array<char, 64U * 1024U> buffer{};
            bool okay = true;
            for (;;) {
                const int count = ::recv(client.get(), buffer.data(),
                                         static_cast<int>(buffer.size()), 0);
                if (count == 0) {
                    break;
                }
                if (count < 0) {
                    okay = false;
                    break;
                }
                int sent = 0;
                while (sent < count) {
                    const int written = ::send(client.get(),
                                               buffer.data() + sent,
                                               count - sent, 0);
                    if (written <= 0) {
                        okay = false;
                        break;
                    }
                    sent += written;
                }
                if (!okay) {
                    break;
                }
            }
            (void)::shutdown(client.get(), SD_SEND);
            if (okay) {
                completed_.fetch_add(1);
            }
        }
    }

    std::string address_;
    SocketHandle listener_;
    std::thread worker_;
    std::atomic<bool> stopping_{false};
    std::atomic<std::size_t> completed_{0};
    std::uint16_t port_ = 0;
};

template <typename Predicate>
bool wait_until(Predicate predicate, std::chrono::seconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    do {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    } while (std::chrono::steady_clock::now() < deadline);
    return predicate();
}

bool status_has_running_store_proxy(const rmt::config::JsonValue& root,
                                    std::string_view expected_name) {
    const rmt::config::JsonObject* groups = root.try_as_object();
    if (groups == nullptr) {
        return false;
    }
    for (const auto& group : *groups) {
        const rmt::config::JsonArray* items = group.second.try_as_array();
        if (items == nullptr) {
            continue;
        }
        for (const auto& item : *items) {
            const auto* name = item.find("name");
            const auto* type = item.find("type");
            const auto* status = item.find("status");
            const auto* error = item.find("err");
            const auto* source = item.find("source");
            if (name != nullptr && type != nullptr && status != nullptr &&
                error != nullptr && source != nullptr &&
                name->try_as_string() != nullptr &&
                *name->try_as_string() == expected_name &&
                type->try_as_string() != nullptr &&
                *type->try_as_string() == "stcp" &&
                status->try_as_string() != nullptr &&
                *status->try_as_string() == "running" &&
                error->try_as_string() != nullptr &&
                error->try_as_string()->empty() &&
                source->try_as_string() != nullptr &&
                *source->try_as_string() == "store") {
                return true;
            }
        }
    }
    return false;
}

std::shared_ptr<rmt::security::WindowsTlsIdentity> create_identity() {
    auto result = rmt::security::WindowsTlsIdentity::create();
    auto* identity = rmt::security::windows_tls_identity_value(result);
    if (identity == nullptr) {
        return {};
    }
    return std::make_shared<rmt::security::WindowsTlsIdentity>(
        std::move(*identity));
}

bool start_gateway(const std::shared_ptr<RelaySecureGateway>& gateway,
                   std::uint16_t& port) {
    struct Result {
        std::promise<RelaySecureGatewayError> promise;
        std::uint16_t port = 0;
    };
    auto result = std::make_shared<Result>();
    auto future = result->promise.get_future();
    gateway->async_start(
        [result](RelaySecureGatewayError error, std::uint16_t local_port) {
            result->port = local_port;
            result->promise.set_value(std::move(error));
        });
    if (future.wait_for(std::chrono::seconds(10)) !=
        std::future_status::ready) {
        return false;
    }
    const RelaySecureGatewayError error = future.get();
    port = result->port;
    return !error && port != 0;
}

bool stop_gateway(const std::shared_ptr<RelaySecureGateway>& gateway) {
    auto promise = std::make_shared<std::promise<RelaySecureGatewayError>>();
    auto future = promise->get_future();
    gateway->async_stop([promise](RelaySecureGatewayError error) {
        promise->set_value(std::move(error));
    });
    return future.wait_for(std::chrono::seconds(10)) ==
               std::future_status::ready &&
           !future.get();
}

bool exchange_payload(std::uint16_t port, std::string_view payload,
                      std::vector<std::uint8_t>& response) {
    SocketHandle socket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (socket.get() == INVALID_SOCKET) {
        return false;
    }
    DWORD timeout = 30000;
    (void)::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO,
                       reinterpret_cast<const char*>(&timeout),
                       sizeof(timeout));
    (void)::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO,
                       reinterpret_cast<const char*>(&timeout),
                       sizeof(timeout));
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    endpoint.sin_port = htons(port);
    if (::connect(socket.get(), reinterpret_cast<sockaddr*>(&endpoint),
                  sizeof(endpoint)) != 0) {
        return false;
    }
    std::size_t sent = 0;
    while (sent < payload.size()) {
        const int result = ::send(
            socket.get(), payload.data() + sent,
            static_cast<int>(std::min<std::size_t>(64U * 1024U,
                                                   payload.size() - sent)),
            0);
        if (result <= 0) {
            return false;
        }
        sent += static_cast<std::size_t>(result);
    }
    if (::shutdown(socket.get(), SD_SEND) != 0) {
        return false;
    }
    std::array<std::uint8_t, 64U * 1024U> buffer{};
    for (;;) {
        const int result = ::recv(socket.get(),
                                  reinterpret_cast<char*>(buffer.data()),
                                  static_cast<int>(buffer.size()), 0);
        if (result == 0) {
            break;
        }
        if (result < 0 ||
            response.size() + static_cast<std::size_t>(result) >
                payload.size()) {
            return false;
        }
        response.insert(response.end(), buffer.begin(),
                        buffer.begin() + result);
    }
    return response.size() == payload.size();
}

bool contains_forbidden(std::string_view output,
                        const std::vector<std::string>& forbidden) {
    for (const auto& value : forbidden) {
        if (!value.empty() && output.find(value) != std::string_view::npos) {
            return true;
        }
    }
    return false;
}

int fail(std::string_view message) {
    std::fprintf(stderr, "FAIL: %.*s\n", static_cast<int>(message.size()),
                 message.data());
    return 1;
}

int not_run(std::string_view reason) {
    std::printf("NOT RUN: real FRP STCP relay E2E: %.*s\n",
                static_cast<int>(reason.size()), reason.data());
    return kNotRun;
}

class ScopeExit {
public:
    explicit ScopeExit(std::function<void()> callback)
        : callback_(std::move(callback)) {}
    ScopeExit(const ScopeExit&) = delete;
    ScopeExit& operator=(const ScopeExit&) = delete;
    ~ScopeExit() {
        if (callback_) {
            callback_();
        }
    }

private:
    std::function<void()> callback_;
};

bool observation_matches(const FrpProxyStoreMutationOutcome& outcome,
                         const StcpProxyStoreSpec& expected) {
    return !outcome.reconciliation_error.has_value() &&
           outcome.observation.has_value() &&
           outcome.observation->presence == FrpStorePresence::Present &&
           outcome.observation->value.name == expected.name &&
           outcome.observation->value.local_ip == expected.local_ip &&
           outcome.observation->value.local_port == expected.local_port &&
           outcome.observation->value.secret_key == expected.secret_key &&
           outcome.observation->value.allow_users == expected.allow_users &&
           outcome.observation->value.enabled == expected.enabled;
}

bool observation_matches(const FrpVisitorStoreMutationOutcome& outcome,
                         const StcpVisitorStoreSpec& expected) {
    return !outcome.reconciliation_error.has_value() &&
           outcome.observation.has_value() &&
           outcome.observation->presence == FrpStorePresence::Present &&
           outcome.observation->value.name == expected.name &&
           outcome.observation->value.server_user == expected.server_user &&
           outcome.observation->value.server_name == expected.server_name &&
           outcome.observation->value.secret_key == expected.secret_key &&
           outcome.observation->value.bind_addr == expected.bind_addr &&
           outcome.observation->value.bind_port == expected.bind_port &&
           outcome.observation->value.enabled == expected.enabled;
}

int run_live(const Environment& environment, const FrpManifest& manifest,
             const FrpBinaryVerifier& verifier) {
    WinsockScope winsock;
    if (!winsock.ready()) {
        return fail("Winsock initialization failed");
    }
    if (!looks_high_entropy(environment.token) ||
        !looks_high_entropy(environment.admin_password) ||
        !looks_high_entropy(environment.stcp_secret)) {
        return fail("a supplied token, Admin password, or STCP secret does "
                    "not satisfy the high-entropy fixture policy");
    }
    const std::string suffix = unique_suffix();
    if (suffix.empty()) {
        return fail("CNG failed to generate opaque live-test identifiers");
    }

    const fs::path runtime =
        environment.private_directory / fs::u8path("rmt-frp-e2e-" + suffix);
    std::error_code file_error;
    if (!fs::create_directory(runtime, file_error) || file_error) {
        return fail("could not create the isolated private FRP test directory");
    }
    ScopeExit remove_runtime([&runtime] {
        std::error_code ignored;
        (void)fs::remove_all(runtime, ignored);
    });

    const auto s_bind_port = reserve_loopback_port();
    const auto s_admin_port = reserve_loopback_port();
    const auto e_admin_port = reserve_loopback_port();
    const auto m_admin_port = reserve_loopback_port();
    const auto visitor_port = reserve_loopback_port();
    if (!s_bind_port || !s_admin_port || !e_admin_port || !m_admin_port ||
        !visitor_port) {
        return fail("could not allocate the bounded loopback port set");
    }

    auto s_admin_result = FrpAdminClient::create(
        {"127.0.0.1", *s_admin_port, environment.admin_user,
         environment.admin_password, std::chrono::milliseconds(2000)});
    auto e_admin_result = FrpAdminClient::create(
        {"127.0.0.1", *e_admin_port, environment.admin_user,
         environment.admin_password, std::chrono::milliseconds(2000)});
    auto m_admin_result = FrpAdminClient::create(
        {"127.0.0.1", *m_admin_port, environment.admin_user,
         environment.admin_password, std::chrono::milliseconds(2000)});
    if (!frp_value(s_admin_result) || !frp_value(e_admin_result) ||
        !frp_value(m_admin_result)) {
        return fail("strict loopback Admin client creation failed");
    }
    FrpAdminClient s_admin = std::move(*frp_value(s_admin_result));
    FrpAdminClient e_admin = std::move(*frp_value(e_admin_result));
    FrpAdminClient m_admin = std::move(*frp_value(m_admin_result));

    EchoTarget target;
    if (!target.start("127.0.0.2")) {
        return fail("could not bind the static authorized echo target");
    }

    asio::io_context io;
    auto work = asio::make_work_guard(io);
    std::thread io_thread([&io] { io.run(); });
    ScopeExit stop_io([&] {
        work.reset();
        io.stop();
        if (io_thread.joinable()) {
            io_thread.join();
        }
    });

    FrpProcessSupervisor s_process(verifier);
    FrpProcessSupervisor e_process(verifier);
    FrpProcessSupervisor m_process(verifier);
    ScopeExit stop_processes([&] {
        if (m_process.state() == FrpProcessState::Running) {
            (void)m_process.stop();
        } else {
            (void)m_process.cancel();
        }
        if (e_process.state() == FrpProcessState::Running) {
            (void)e_process.stop();
        } else {
            (void)e_process.cancel();
        }
        (void)s_process.update_active_connections(0);
        if (s_process.state() == FrpProcessState::Running) {
            (void)s_process.stop();
        } else {
            (void)s_process.cancel();
        }
    });

    auto remote_m_identity = create_identity();
    auto remote_e_identity = create_identity();
    if (!remote_m_identity || !remote_e_identity) {
        return fail("could not create the paired Schannel test identities");
    }
    RelayMappingId mapping{};
    for (std::size_t index = 0; index < mapping.size(); ++index) {
        mapping[index] = static_cast<std::uint8_t>(suffix[index]);
    }
    RelaySecureGatewayOptions e_gateway_options;
    e_gateway_options.role = RelaySecureGatewayRole::RemoteE;
    e_gateway_options.next_hop = asio::ip::tcp::endpoint(
        asio::ip::make_address_v4("127.0.0.2"), target.port());
    e_gateway_options.mapping_id = mapping;
    e_gateway_options.generation = 1;
    e_gateway_options.local_identity = remote_e_identity;
    e_gateway_options.expected_remote_spki_pin =
        remote_m_identity->spki_pin();
    e_gateway_options.open_timeout = std::chrono::seconds(10);
    e_gateway_options.close_timeout = std::chrono::seconds(10);
    auto e_gateway =
        RelaySecureGateway::create(io, std::move(e_gateway_options));
    std::uint16_t e_gateway_port = 0;
    if (!start_gateway(e_gateway, e_gateway_port)) {
        return fail("RemoteE SecureChannel gateway failed to start");
    }
    std::shared_ptr<RelaySecureGateway> m_gateway;
    ScopeExit stop_gateways([&] {
        if (m_gateway) {
            (void)stop_gateway(m_gateway);
        }
        if (e_gateway) {
            (void)stop_gateway(e_gateway);
        }
    });

    const fs::path token_file = runtime / L"token.txt";
    const fs::path s_config_file = runtime / L"frps.toml";
    const fs::path e_config_file = runtime / L"frpc-e.toml";
    const fs::path m_config_file = runtime / L"frpc-m.toml";
    const fs::path e_store_file = runtime / L"store-e.json";
    const fs::path m_store_file = runtime / L"store-m.json";
    if (!write_private_file(token_file, environment.token)) {
        return fail("could not write the private token source");
    }

    FrpsBaseConfig s_config;
    s_config.bind_addr = "127.0.0.1";
    s_config.bind_port = *s_bind_port;
    s_config.auth_token_file = token_file;
    s_config.admin_port = *s_admin_port;
    s_config.admin_user = environment.admin_user;
    s_config.admin_password = environment.admin_password;
    s_config.tls_files = {environment.ca_file,
                          environment.server_cert_file,
                          environment.server_key_file};
    auto s_toml = generate_frps_toml(s_config);

    const std::string m_user = "rmtm_" + suffix;
    const std::string e_user = "rmte_" + suffix;
    FrpcBaseConfig e_config;
    e_config.server_addr = "127.0.0.1";
    e_config.server_port = *s_bind_port;
    e_config.user = e_user;
    e_config.client_id = "e_" + suffix;
    e_config.auth_token_file = token_file;
    e_config.admin_port = *e_admin_port;
    e_config.admin_user = environment.admin_user;
    e_config.admin_password = environment.admin_password;
    e_config.store_file = e_store_file;
    e_config.tls_files = {environment.ca_file,
                          environment.client_cert_file,
                          environment.client_key_file,
                          environment.server_name};
    auto e_toml = generate_frpc_toml(e_config);
    FrpcBaseConfig m_config = e_config;
    m_config.user = m_user;
    m_config.client_id = "m_" + suffix;
    m_config.admin_port = *m_admin_port;
    m_config.store_file = m_store_file;
    auto m_toml = generate_frpc_toml(m_config);
    if (frp_value(s_toml) == nullptr || frp_value(e_toml) == nullptr ||
        frp_value(m_toml) == nullptr ||
        !write_private_file(s_config_file, *frp_value(s_toml)) ||
        !write_private_file(e_config_file, *frp_value(e_toml)) ||
        !write_private_file(m_config_file, *frp_value(m_toml))) {
        return fail("strict FRP configuration generation failed");
    }

    auto options_for = [&](FrpProcessRole role, const fs::path& executable,
                           const fs::path& config,
                           FrpAdminClient* admin) {
        FrpProcessOptions options;
        options.role = role;
        options.executable = executable;
        options.config = config;
        options.working_directory = runtime;
        if (role == FrpProcessRole::RemoteSServer) {
            options.credential_inputs = {
                environment.ca_file, environment.server_cert_file,
                environment.server_key_file, token_file};
        } else {
            options.credential_inputs = {
                environment.ca_file, environment.client_cert_file,
                environment.client_key_file, token_file};
        }
        options.manifest_entry =
            *manifest.find(role == FrpProcessRole::RemoteSServer
                               ? FrpBinaryKind::Frps
                               : FrpBinaryKind::Frpc);
        options.expected_version = manifest.frp_version;
        options.admin_client = admin;
        options.redacted_values = {environment.token,
                                   environment.admin_password,
                                   environment.stcp_secret};
        options.verify_timeout = std::chrono::seconds(10);
        options.termination_timeout = std::chrono::seconds(5);
        options.server_drain_timeout = std::chrono::seconds(5);
        return options;
    };
    auto s_options = options_for(FrpProcessRole::RemoteSServer,
                                 environment.frps, s_config_file, nullptr);
    auto e_options = options_for(FrpProcessRole::RemoteEClient,
                                 environment.frpc, e_config_file, &e_admin);
    auto m_options = options_for(FrpProcessRole::RemoteMClient,
                                 environment.frpc, m_config_file, &m_admin);
    auto s_started = s_process.start(s_options);
    auto e_started = e_process.start(e_options);
    auto m_started = m_process.start(m_options);
    if (frp_error(s_started) != nullptr || frp_error(e_started) != nullptr ||
        frp_error(m_started) != nullptr) {
        return fail("production supervisor could not verify and start the "
                    "real FRP process set");
    }
    if (!wait_until(
            [&] {
                auto s_health = s_admin.health();
                auto e_health = e_admin.health();
                auto m_health = m_admin.health();
                return frp_value(s_health) != nullptr &&
                       frp_value(e_health) != nullptr &&
                       frp_value(m_health) != nullptr;
            },
            std::chrono::seconds(20))) {
        return fail("FRP Admin endpoints did not become healthy in time");
    }

    const std::string proxy_name = "p_" + suffix;
    const std::string visitor_name = "v_" + suffix;
    StcpProxyStoreSpec proxy{proxy_name, "127.0.0.1", e_gateway_port,
                             environment.stcp_secret, {m_user}, true};
    StcpVisitorStoreSpec visitor{visitor_name, e_user, proxy_name,
                                 environment.stcp_secret, "127.0.0.1",
                                 *visitor_port, true};
    auto validated_pair = validate_stcp_store_pair(proxy, visitor);
    if (frp_error(validated_pair) != nullptr) {
        return fail("the generated STCP proxy/visitor pair was invalid");
    }
    if (!observation_matches(e_admin.create_proxy_reconciled(proxy), proxy) ||
        !observation_matches(m_admin.create_visitor_reconciled(visitor),
                             visitor)) {
        return fail("reconciled FRP Store creation did not reach the "
                    "authoritative expected state");
    }
    if (!wait_until(
            [&] {
                auto status = e_admin.status();
                return frp_value(status) != nullptr &&
                       status_has_running_store_proxy(*frp_value(status),
                                                      proxy_name);
            },
            std::chrono::seconds(30))) {
        return fail("RemoteE STCP Store proxy did not reach running state");
    }

    RelaySecureGatewayOptions m_gateway_options;
    m_gateway_options.role = RelaySecureGatewayRole::RemoteM;
    m_gateway_options.next_hop = asio::ip::tcp::endpoint(
        asio::ip::address_v4::loopback(), *visitor_port);
    m_gateway_options.mapping_id = mapping;
    m_gateway_options.generation = 1;
    m_gateway_options.local_identity = remote_m_identity;
    m_gateway_options.expected_remote_spki_pin =
        remote_e_identity->spki_pin();
    m_gateway_options.open_timeout = std::chrono::seconds(15);
    m_gateway_options.close_timeout = std::chrono::seconds(10);
    m_gateway = RelaySecureGateway::create(io, std::move(m_gateway_options));
    std::uint16_t m_gateway_port = 0;
    if (!start_gateway(m_gateway, m_gateway_port)) {
        return fail("RemoteM SecureChannel gateway failed to start");
    }

    const std::string sentinel = "RMT_BUSINESS_SENTINEL_" + suffix;
    const std::string display_name = "RMT_DISPLAY_" + suffix;
    const std::string request_reason = "RMT_REASON_" + suffix;
    const std::string target_descriptor =
        "127.0.0.2:" + std::to_string(target.port());
    std::string payload(1024U * 1024U, '\0');
    for (std::size_t index = 0; index < payload.size(); ++index) {
        payload[index] = static_cast<char>((index * 37U + 19U) & 0xffU);
    }
    std::copy(sentinel.begin(), sentinel.end(), payload.begin());
    std::copy(display_name.begin(), display_name.end(),
              payload.begin() + 4096);
    std::copy(request_reason.begin(), request_reason.end(),
              payload.begin() + 8192);
    std::copy(target_descriptor.begin(), target_descriptor.end(),
              payload.begin() + 12288);
    auto sent_hash = rmt::platform::sha256_bytes(payload);
    std::vector<std::uint8_t> response;
    if (frp_value(sent_hash) == nullptr ||
        !exchange_payload(m_gateway_port, payload, response)) {
        return fail("the 1 MiB STCP/SecureChannel half-close exchange failed");
    }
    auto received_hash =
        rmt::platform::sha256_bytes(response.data(), response.size());
    if (frp_value(received_hash) == nullptr ||
        *frp_value(sent_hash) != *frp_value(received_hash) ||
        !std::equal(payload.begin(), payload.end(), response.begin())) {
        return fail("the bidirectional 1 MiB SHA-256 evidence did not match");
    }

    std::vector<WindowsProcessListenerPolicy> policies{
        {s_process.process_id(),
         {{ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4,
           "127.0.0.1", *s_bind_port},
          {ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4,
           "127.0.0.1", *s_admin_port}}},
        {e_process.process_id(),
         {{ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4,
           "127.0.0.1", *e_admin_port}}},
        {m_process.process_id(),
         {{ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4,
           "127.0.0.1", *m_admin_port},
          {ListenerTransportProtocol::Tcp, ListenerIpFamily::Ipv4,
           "127.0.0.1", *visitor_port}}}};
    auto audit = audit_windows_listeners(policies);
    if (frp_value(audit) == nullptr || !frp_value(audit)->compliant) {
        return fail("the exact real-FRP TCP/UDP listener audit failed");
    }

    const FrpProcessOutput first_s_output = s_process.output();
    auto s_cancelled = s_process.cancel();
    auto s_restarted = s_process.start(s_options);
    if (frp_error(s_cancelled) != nullptr ||
        frp_error(s_restarted) != nullptr) {
        return fail("the controlled RemoteS restart failed");
    }
    if (!wait_until(
            [&] {
                auto proxy_status = e_admin.status();
                return frp_value(proxy_status) != nullptr &&
                       status_has_running_store_proxy(
                           *frp_value(proxy_status), proxy_name);
            },
            std::chrono::seconds(45))) {
        return fail("RemoteE did not reconnect and restore its Store proxy "
                    "after RemoteS restart");
    }
    policies[0].process_id = s_process.process_id();
    auto restart_audit = audit_windows_listeners(policies);
    if (frp_value(restart_audit) == nullptr ||
        !frp_value(restart_audit)->compliant) {
        return fail("the post-restart exact real-FRP TCP/UDP listener audit "
                    "failed");
    }
    auto proxy_observation = e_admin.observe_proxy(proxy_name);
    auto visitor_observation = m_admin.observe_visitor(visitor_name);
    if (frp_value(proxy_observation) == nullptr ||
        frp_value(visitor_observation) == nullptr ||
        frp_value(proxy_observation)->presence != FrpStorePresence::Present ||
        frp_value(visitor_observation)->presence != FrpStorePresence::Present) {
        return fail("FRP Store recovery reconciliation failed after restart");
    }
    response.clear();
    if (!exchange_payload(m_gateway_port, payload, response)) {
        return fail("the post-Restart STCP/SecureChannel readiness exchange "
                    "failed");
    }
    auto restart_hash =
        rmt::platform::sha256_bytes(response.data(), response.size());
    if (frp_value(restart_hash) == nullptr ||
        *frp_value(sent_hash) != *frp_value(restart_hash) ||
        !std::equal(payload.begin(), payload.end(), response.begin())) {
        return fail("the post-restart echo or SHA-256 evidence did not match");
    }

    const FrpProcessOutput second_s_output = s_process.output();
    const std::string server_output =
        first_s_output.stdout_text + first_s_output.stderr_text +
        second_s_output.stdout_text + second_s_output.stderr_text;
    if (contains_forbidden(
            server_output,
            {sentinel, "127.0.0.2", std::to_string(target.port()),
             display_name, request_reason})) {
        return fail("RemoteS diagnostics exposed a business sentinel, target, "
                    "display name, or request reason");
    }
    if (target.completed() < 2) {
        return fail("the static echo target did not observe both bounded "
                    "half-close exchanges");
    }

    std::printf("PASS: real FRP STCP relay E2E; bytes=1048576; "
                "exchanges=2; restart=1; listener_audit=exact\n");
    return 0;
}

}  // namespace

int main() {
    std::vector<std::string> missing;
    auto environment = load_environment(missing);
    if (!environment.has_value()) {
        std::string reason = "missing required environment variables:";
        for (const auto& name : missing) {
            reason.append(" ").append(name);
        }
        return not_run(reason);
    }

    const std::array<fs::path, 8> required_files{
        environment->frpc,          environment->frps,
        environment->manifest,      environment->ca_file,
        environment->server_cert_file, environment->server_key_file,
        environment->client_cert_file, environment->client_key_file};
    for (const auto& path : required_files) {
        const InputPathStatus status = input_path_status(path);
        if (status == InputPathStatus::AccessDenied) {
            return not_run(
                "Windows denied access to an explicitly supplied FRP E2E "
                "input (Defender/application control); no exclusion or "
                "elevation was requested");
        }
        if (status != InputPathStatus::Ok) {
            return fail("an explicitly supplied input is not an absolute "
                        "regular file");
        }
    }
    std::error_code directory_error;
    if (!environment->private_directory.is_absolute() ||
        !fs::is_directory(environment->private_directory, directory_error) ||
        directory_error) {
        return fail("RMT_FRP_E2E_PRIVATE_DIR is not an existing absolute "
                    "directory");
    }

    auto manifest_text = read_text_file(environment->manifest);
    if (!manifest_text.has_value()) {
        return fail("the supplied two-entry manifest could not be read");
    }
    auto manifest_result = parse_frp_manifest(
        *manifest_text, required_binary_set(ProductKind::RemoteM));
    const FrpManifest* manifest = frp_value(manifest_result);
    if (manifest == nullptr || manifest->find(FrpBinaryKind::Frpc) == nullptr ||
        manifest->find(FrpBinaryKind::Frps) == nullptr) {
        return fail("the supplied manifest is not the exact trusted frpc/frps "
                    "two-entry manifest");
    }

    WindowsExecutableVersionProbe probe;
    FrpBinaryVerifier verifier(probe, std::chrono::seconds(8));
    for (const auto kind : {FrpBinaryKind::Frpc, FrpBinaryKind::Frps}) {
        const fs::path& executable =
            kind == FrpBinaryKind::Frpc ? environment->frpc
                                        : environment->frps;
        const auto verified = verifier.verify(
            executable, *manifest->find(kind), manifest->frp_version);
        if (const FrpRuntimeError* error = frp_error(verified)) {
            if (is_access_denied(*error)) {
                return not_run(
                    "Windows denied execution of a manifest-verified FRP "
                    "binary (Defender/application control); no exclusion or "
                    "elevation was requested");
            }
            return fail("a supplied FRP binary failed production manifest, "
                        "PE, hash, or version verification");
        }
    }

    return run_live(*environment, *manifest, verifier);
}
