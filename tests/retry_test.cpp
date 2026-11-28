#include "ztm/clock.hpp"

#include "ztm/retry.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <vector>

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
