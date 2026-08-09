#include <cstdio>

#include "insecure_dev_startup.h"
#include "rmt/test.h"

int main() {
    using rmt::insecure_dev::is_acknowledgement_argument;

    RMT_CHECK(!is_acknowledgement_argument(nullptr));
    RMT_CHECK(!is_acknowledgement_argument(L""));
    RMT_CHECK(!is_acknowledgement_argument(
        L"prefix--i-understand-this-is-insecure-dev"));
    RMT_CHECK(!is_acknowledgement_argument(
        L"--i-understand-this-is-insecure-dev=sometimes"));
    RMT_CHECK(!is_acknowledgement_argument(
        L"--I-understand-this-is-insecure-dev"));
    RMT_CHECK(is_acknowledgement_argument(
        L"--i-understand-this-is-insecure-dev"));

    auto& context = rmt::test::ctx();
    std::printf("insecure_dev_startup_test: %d passed, %d failed\n",
                context.passed,
                context.failed);
    return context.ok() ? 0 : 1;
}
