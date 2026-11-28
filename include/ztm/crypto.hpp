#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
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
