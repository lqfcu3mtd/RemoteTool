#include <cstdio>
#include <string>
#include <variant>

#include "rmt/control/request_ledger.h"
#include "rmt/test.h"

using namespace rmt::control;

namespace {
const LedgerFailure* failure_of(const LedgerBeginResult& result) {
    return std::get_if<LedgerFailure>(&result);
}
}  // namespace

int main() {
    RequestLedger ledger(4, 2);
    auto begin = ledger.begin("m-spki-pin", "request-1", "mapping-1", 1, "sha256:a");
    RMT_CHECK(std::holds_alternative<LedgerExecute>(begin));
    auto competing = ledger.begin("m-spki-pin", "request-other", "mapping-1", 1, "sha256:z");
    RMT_CHECK(failure_of(competing) != nullptr && failure_of(competing)->code == LedgerError::RequestIdConflict);
    auto racing_next = ledger.begin("m-spki-pin", "request-next", "mapping-1", 2, "sha256:n");
    RMT_CHECK(failure_of(racing_next) != nullptr && failure_of(racing_next)->code == LedgerError::RequestIdConflict);
    auto parallel = ledger.begin("m-spki-pin", "request-1", "mapping-1", 1, "sha256:a");
    RMT_CHECK(failure_of(parallel) != nullptr && failure_of(parallel)->code == LedgerError::RequestIdConflict);
    auto committed = ledger.commit("m-spki-pin", "request-1", "approved");
    RMT_CHECK(std::holds_alternative<std::monostate>(committed));
    auto replay = ledger.begin("m-spki-pin", "request-1", "mapping-1", 1, "sha256:a");
    const auto* cached = std::get_if<LedgerReplay>(&replay);
    RMT_CHECK(cached != nullptr && cached->result == "approved");

    auto conflict = ledger.begin("m-spki-pin", "request-1", "mapping-1", 1, "sha256:b");
    RMT_CHECK(failure_of(conflict) != nullptr && failure_of(conflict)->code == LedgerError::RequestIdConflict);
    auto stale = ledger.begin("m-spki-pin", "request-2", "mapping-1", 1, "sha256:c");
    RMT_CHECK(failure_of(stale) != nullptr && failure_of(stale)->code == LedgerError::StaleGeneration);
    auto gap = ledger.begin("m-spki-pin", "request-2", "mapping-1", 3, "sha256:c");
    RMT_CHECK(failure_of(gap) != nullptr && failure_of(gap)->code == LedgerError::GenerationGap);
    auto next = ledger.begin("m-spki-pin", "request-2", "mapping-1", 2, "sha256:c");
    RMT_CHECK(std::holds_alternative<LedgerExecute>(next));
    ledger.abandon("m-spki-pin", "request-2");
    RMT_CHECK(std::holds_alternative<LedgerExecute>(
        ledger.begin("m-spki-pin", "request-2", "mapping-1", 2, "sha256:c")));
    RMT_CHECK(std::holds_alternative<std::monostate>(ledger.commit("m-spki-pin", "request-2", "ok")));

    auto unauthenticated = ledger.begin("", "request-x", "mapping-x", 1, "sha256:x");
    RMT_CHECK(failure_of(unauthenticated) != nullptr &&
              failure_of(unauthenticated)->code == LedgerError::UnauthenticatedPeer);

    // Same request_id and resource text under another authenticated key is isolated.
    RMT_CHECK(std::holds_alternative<LedgerExecute>(
        ledger.begin("other-m-pin", "request-1", "mapping-1", 1, "sha256:d")));
    RMT_CHECK(std::holds_alternative<std::monostate>(ledger.commit("other-m-pin", "request-1", "denied")));

    RequestLedger bounded(1, 1);
    RMT_CHECK(std::holds_alternative<LedgerExecute>(bounded.begin("p", "r1", "m1", 1, "a")));
    auto full = bounded.begin("p", "r2", "m2", 1, "b");
    RMT_CHECK(failure_of(full) != nullptr && failure_of(full)->code == LedgerError::CapacityExceeded);

    std::printf("control_request_ledger_test: %d passed, %d failed\n",
                rmt::test::ctx().passed, rmt::test::ctx().failed);
    return rmt::test::ctx().ok() ? 0 : 1;
}
