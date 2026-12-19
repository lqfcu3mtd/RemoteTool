#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace rmt::lite {

// All methods, including pump(), run on the owning window thread.
enum class Phase { Connecting, Compare, Waiting, Online };
enum class Stage { Pending, Starting, Active, Rejected, Stopped, Failed };

struct Target {
    int port = 0;
    int local = 0;  // 0 requests an ephemeral loopback port
};

struct Mapping {
    std::uint32_t id;
    Target target;
    std::wstring reason;
    Stage stage;
    std::wstring detail;
};

struct Site {
    std::uint32_t id;
    std::wstring name;
    std::wstring alias;
    Phase phase;
    std::wstring digits;
    std::vector<Mapping> rows;
};

struct View {
    bool running = false;
    int port = 0;
    std::wstring status;
    std::wstring name;
    bool reuse = true;
    std::vector<int> remembered;
    std::vector<Site> sites;
    bool approve_new = false;
};

// Errors are nonempty user-facing strings. IDs are local opaque handles.
class Model {
public:
    explicit Model(bool company);
    ~Model();
    bool pump();  // true when the window needs a new snapshot
    View view() const;
    std::wstring start(int port);
    void stop();
    std::wstring confirm(std::uint32_t site);
    void disconnect(std::uint32_t site);
    std::wstring rename(std::uint32_t site, const std::wstring& name);
    std::wstring submit(std::uint32_t site, const std::vector<Target>& targets,
                        const std::wstring& reason);
    std::wstring decide(std::uint32_t site, std::uint32_t row, bool approve, bool remember);
    void revoke(std::uint32_t site, std::uint32_t row);
    void set_reuse(bool enabled);
    std::wstring set_approve_new(std::uint32_t site, bool enabled);
    void forget(int port);
private:
    struct State;
    std::shared_ptr<State> state_;
    Model(const Model&) = delete;
    Model& operator=(const Model&) = delete;
};

}  // namespace rmt::lite
