#include "ztm/node.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <utility>
#include <vector>

TEST_CASE("node identity matches its generated keypair", "[node]")
{
    auto keypair = ztm::generate_keypair();
    const auto expected_identity = keypair.public_key;
    ztm::Node node(std::move(keypair));

    REQUIRE(node.identity() == expected_identity);
}

TEST_CASE("node signs with its own key", "[node]")
{
    ztm::Node node(ztm::generate_keypair());
    const std::vector<std::uint8_t> message{0x01, 0x02, 0x03};

    const auto signed_message = node.sign(message);
    REQUIRE(signed_message.error == ztm::CryptoError::none);

    const auto verification =
        ztm::verify(node.identity(), message, signed_message.signature);
    REQUIRE(verification.verified);
    REQUIRE(verification.error == ztm::CryptoError::none);
}
