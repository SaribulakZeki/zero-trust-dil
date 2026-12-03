#include "ztm/crypto.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <stdexcept>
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

TEST_CASE("a key pair can be rebuilt from its secret key", "[crypto]")
{
    const auto original = ztm::generate_keypair();
    const auto loaded = ztm::keypair_from_secret_key(original.secret_key.bytes());

    REQUIRE(loaded.public_key == original.public_key);
    REQUIRE(loaded.secret_key.bytes() == original.secret_key.bytes());

    const auto message = sample_message();
    const auto signed_message = ztm::sign(loaded.secret_key, message);
    REQUIRE(signed_message.error == ztm::CryptoError::none);
    REQUIRE(ztm::verify(loaded.public_key, message, signed_message.signature).verified);
}

TEST_CASE("a seed deterministically derives a key pair", "[crypto]")
{
    std::array<std::uint8_t, crypto_sign_SEEDBYTES> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<std::uint8_t>(i * 7 + 3);
    }

    const auto first = ztm::keypair_from_seed(seed);
    const auto second = ztm::keypair_from_seed(seed);
    REQUIRE(first.public_key == second.public_key);
    REQUIRE(first.secret_key.bytes() == second.secret_key.bytes());

    auto other_seed = seed;
    other_seed[0] ^= 0x01;
    const auto other = ztm::keypair_from_seed(other_seed);
    REQUIRE(other.public_key != first.public_key);

    const auto reloaded = ztm::keypair_from_secret_key(first.secret_key.bytes());
    REQUIRE(reloaded.public_key == first.public_key);

    const auto message = sample_message();
    const auto signed_message = ztm::sign(first.secret_key, message);
    REQUIRE(signed_message.error == ztm::CryptoError::none);
    REQUIRE(ztm::verify(first.public_key, message, signed_message.signature).verified);
}

TEST_CASE("an inconsistent secret key is rejected", "[crypto]")
{
    const auto original = ztm::generate_keypair();
    auto corrupted = original.secret_key.bytes();
    corrupted.back() ^= 0x01;

    REQUIRE_THROWS_AS(ztm::keypair_from_secret_key(corrupted), std::invalid_argument);
}

TEST_CASE("hex helpers round-trip and reject malformed input", "[crypto]")
{
    const std::array<std::uint8_t, 4> bytes{0x00, 0x0f, 0xa5, 0xff};
    const auto hex = ztm::to_hex(bytes.data(), bytes.size());
    REQUIRE(hex == "000fa5ff");

    std::array<std::uint8_t, 4> decoded{};
    REQUIRE(ztm::from_hex(hex, decoded.data(), decoded.size()));
    REQUIRE(decoded == bytes);

    std::array<std::uint8_t, 4> too_short{};
    REQUIRE_FALSE(ztm::from_hex("000f", too_short.data(), too_short.size()));

    std::array<std::uint8_t, 4> bad_character{};
    REQUIRE_FALSE(ztm::from_hex("000fa5fg", bad_character.data(), bad_character.size()));

    std::array<std::uint8_t, 4> trailing{};
    REQUIRE_FALSE(ztm::from_hex("000fa5ff00", trailing.data(), trailing.size()));
}
