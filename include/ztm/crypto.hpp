#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <sodium.h>

namespace ztm {

using PublicKey = std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES>;
using Signature = std::array<std::uint8_t, crypto_sign_BYTES>;

struct KeyPair;

class SecretKey {
public:
    SecretKey(const SecretKey&) = delete;
    SecretKey& operator=(const SecretKey&) = delete;
    SecretKey(SecretKey&& other) noexcept;
    SecretKey& operator=(SecretKey&& other) noexcept;
    ~SecretKey() noexcept;

    const std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES>& bytes() const noexcept;

private:
    friend struct KeyPair;
    friend KeyPair generate_keypair();
    friend KeyPair keypair_from_seed(
        const std::array<std::uint8_t, crypto_sign_SEEDBYTES>& seed);
    friend KeyPair keypair_from_secret_key(
        const std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES>& secret_key);

    SecretKey() = default;

    std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES> bytes_{};
};

struct KeyPair {
    PublicKey public_key{};
    SecretKey secret_key;
};

enum class CryptoError {
    none = 0,
    signing_failed,
    invalid_signature,
};

struct SignResult {
    Signature signature{};
    CryptoError error = CryptoError::none;

    explicit operator bool() const noexcept
    {
        return error == CryptoError::none;
    }
};

struct VerifyResult {
    bool verified = false;
    CryptoError error = CryptoError::none;

    explicit operator bool() const noexcept
    {
        return verified;
    }
};

KeyPair generate_keypair();

// Derives a key pair deterministically from a 32-byte Ed25519 seed. The seed
// is secret material: the caller owns it and should wipe it after use.
KeyPair keypair_from_seed(const std::array<std::uint8_t, crypto_sign_SEEDBYTES>& seed);

// Rebuilds a key pair from a 64-byte libsodium Ed25519 secret key
// (seed || public key). Throws std::invalid_argument when the two halves do
// not form a consistent key. The caller still owns and must wipe its input.
KeyPair keypair_from_secret_key(
    const std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES>& secret_key);

// Hex encoding/decoding through libsodium. `from_hex` returns false unless the
// whole input decodes to exactly `out_size` bytes.
std::string to_hex(const std::uint8_t* data, std::size_t size);
bool from_hex(const std::string& text, std::uint8_t* out, std::size_t out_size);

SignResult sign(const SecretKey& secret_key,
                const std::uint8_t* message,
                std::size_t message_size);

SignResult sign(const SecretKey& secret_key,
                const std::vector<std::uint8_t>& message);

VerifyResult verify(const PublicKey& public_key,
                    const std::uint8_t* message,
                    std::size_t message_size,
                    const Signature& signature);

VerifyResult verify(const PublicKey& public_key,
                    const std::vector<std::uint8_t>& message,
                    const Signature& signature);

} // namespace ztm
