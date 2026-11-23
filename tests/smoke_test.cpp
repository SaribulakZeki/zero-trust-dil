#include <catch2/catch_test_macros.hpp>

#include <sodium.h>

TEST_CASE("libsodium initializes", "[smoke]")
{
    REQUIRE(sodium_init() >= 0);
}
