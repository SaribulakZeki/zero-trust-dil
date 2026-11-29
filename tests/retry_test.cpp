#include "ztm/clock.hpp"

#include "ztm/in_memory_transport.hpp"
#include "ztm/joiner.hpp"
#include "ztm/node.hpp"
#include "ztm/retry.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <vector>

namespace {

// Drives the joiner through `steps` retry deadlines with no members answering
// and returns the timeout used for each deadline.
std::vector<std::uint64_t> drive_timeouts(const ztm::RetryPolicy& policy, int steps)
{
    ztm::ManualClock clock;
    ztm::InMemoryHub hub;
    auto keypair = ztm::generate_keypair();
    ztm::InMemoryTransport transport(hub, keypair.public_key);
    const std::set<ztm::PublicKey> members{keypair.public_key};

    ztm::Joiner joiner(
        ztm::Node(ztm::generate_keypair()), transport, members, 1, 1, clock, policy, 7);
    joiner.start();

    std::vector<std::uint64_t> timeouts;
    for (int i = 0; i < steps; ++i) {
        const auto deadline = joiner.next_deadline_ms();
        REQUIRE(deadline.has_value());
        const auto timeout = *deadline - clock.now_ms();
        timeouts.push_back(timeout);
        clock.advance(timeout);
        joiner.step();
    }
    return timeouts;
}

} // namespace

TEST_CASE("manual clock advances only when told", "[clock]")
{
    ztm::ManualClock clock;

    REQUIRE(clock.now_ms() == 0);
    clock.advance(25);
    REQUIRE(clock.now_ms() == 25);
    clock.advance(75);
    REQUIRE(clock.now_ms() == 100);
    REQUIRE(clock.now_ms() == 100);
}

TEST_CASE("manual clock can start at a nonzero value", "[clock]")
{
    ztm::ManualClock clock(500);

    REQUIRE(clock.now_ms() == 500);
    clock.advance(10);
    REQUIRE(clock.now_ms() == 510);
}

TEST_CASE("Clock exposes now_ms polymorphically", "[clock]")
{
    ztm::ManualClock clock(3);
    const ztm::Clock& base = clock;

    REQUIRE(base.now_ms() == 3);
    clock.advance(2);
    REQUIRE(base.now_ms() == 5);
}

TEST_CASE("jitter is reproducible for a seed and differs across seeds", "[retry]")
{
    ztm::JitterSource first(42);
    ztm::JitterSource second(42);
    ztm::JitterSource other(43);

    std::vector<std::uint64_t> a;
    std::vector<std::uint64_t> b;
    std::vector<std::uint64_t> c;
    for (int i = 0; i < 8; ++i) {
        a.push_back(first.next_inclusive(1000));
        b.push_back(second.next_inclusive(1000));
        c.push_back(other.next_inclusive(1000));
    }

    REQUIRE(a == b);
    REQUIRE(a != c);
}

TEST_CASE("zero-range jitter is zero", "[retry]")
{
    ztm::JitterSource jitter(1);

    REQUIRE(jitter.next_inclusive(0) == 0);
    REQUIRE(jitter.next_inclusive(5) <= 5);
}

TEST_CASE("retry backoff saturates instead of overflowing", "[retry]")
{
    const std::uint64_t cap = std::numeric_limits<std::uint64_t>::max() / 2;
    const ztm::RetryPolicy policy{
        1,
        cap,
        std::numeric_limits<std::uint32_t>::max(),
        std::numeric_limits<std::uint32_t>::max(),
        1000,
    };

    const auto timeouts = drive_timeouts(policy, 3);

    REQUIRE(timeouts.size() == 3);
    REQUIRE(timeouts[0] == 1);
    REQUIRE(timeouts[1] <= cap);
    REQUIRE(timeouts[2] == cap);
    for (std::size_t i = 1; i < timeouts.size(); ++i) {
        REQUIRE(timeouts[i] >= timeouts[i - 1]);
    }
}

TEST_CASE("retry timeout never exceeds max_timeout_ms", "[retry]")
{
    const ztm::RetryPolicy policy{1000, 5000, 10, 50, 1000};

    const auto timeouts = drive_timeouts(policy, 40);

    REQUIRE(timeouts.size() == 40);
    for (const auto timeout : timeouts) {
        REQUIRE(timeout <= policy.max_timeout_ms);
    }
}
