#include "ztm/crypto.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <type_traits>
#include <vector>

static_assert(!std::is_copy_constructible<ztm::SecretKey>::value,
              "SecretKey must not be copyable");
static_assert(std::is_move_constructible<ztm::SecretKey>::value,
              "SecretKey must be movable");

namespace {

std::vector<std::uint8_t> sample_message()
{
    return {0x68, 0x65, 0x6c, 0x6c, 0x6f};
}

} // namespace

TEST_CASE("keygen yields distinct keys", "[crypto]")
{
    const auto first = ztm::generate_keypair();
    const auto second = ztm::generate_keypair();

    REQUIRE(first.public_key != second.public_key);
    REQUIRE(first.secret_key.bytes() != second.secret_key.bytes());
}

TEST_CASE("sign and verify succeed", "[crypto]")
{
    const auto keypair = ztm::generate_keypair();
    const auto message = sample_message();

    const auto signed_message = ztm::sign(keypair.secret_key, message);
    REQUIRE(signed_message.error == ztm::CryptoError::none);

    const auto verification =
        ztm::verify(keypair.public_key, message, signed_message.signature);
    REQUIRE(verification.verified);
    REQUIRE(verification.error == ztm::CryptoError::none);
}

TEST_CASE("tampered message fails verification", "[crypto]")
{
    const auto keypair = ztm::generate_keypair();
    auto message = sample_message();

    const auto signed_message = ztm::sign(keypair.secret_key, message);
    REQUIRE(signed_message.error == ztm::CryptoError::none);

    message.front() ^= 0x01;
    const auto verification =
        ztm::verify(keypair.public_key, message, signed_message.signature);
    REQUIRE_FALSE(verification.verified);
    REQUIRE(verification.error == ztm::CryptoError::invalid_signature);
}

TEST_CASE("tampered signature fails verification", "[crypto]")
{
    const auto keypair = ztm::generate_keypair();
    const auto message = sample_message();

    const auto signed_message = ztm::sign(keypair.secret_key, message);
    REQUIRE(signed_message.error == ztm::CryptoError::none);

    auto tampered_signature = signed_message.signature;
    tampered_signature.front() ^= 0x01;

    const auto verification =
        ztm::verify(keypair.public_key, message, tampered_signature);
    REQUIRE_FALSE(verification.verified);
    REQUIRE(verification.error == ztm::CryptoError::invalid_signature);
}

TEST_CASE("wrong public key fails verification", "[crypto]")
{
    const auto signer = ztm::generate_keypair();
    const auto other = ztm::generate_keypair();
    const auto message = sample_message();

    const auto signed_message = ztm::sign(signer.secret_key, message);
    REQUIRE(signed_message.error == ztm::CryptoError::none);

    const auto verification =
        ztm::verify(other.public_key, message, signed_message.signature);
    REQUIRE_FALSE(verification.verified);
    REQUIRE(verification.error == ztm::CryptoError::invalid_signature);
}

TEST_CASE("empty message can be signed and verified", "[crypto]")
{
    const auto keypair = ztm::generate_keypair();
    const std::vector<std::uint8_t> message;

    const auto signed_message = ztm::sign(keypair.secret_key, message);
    REQUIRE(signed_message.error == ztm::CryptoError::none);

    const auto verification =
        ztm::verify(keypair.public_key, message, signed_message.signature);
    REQUIRE(verification.verified);
    REQUIRE(verification.error == ztm::CryptoError::none);
}
