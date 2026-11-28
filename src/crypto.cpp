#include "ztm/crypto.hpp"

#include <mutex>
#include <stdexcept>
#include <utility>

namespace ztm {
namespace {

void ensure_initialized()
{
    static std::once_flag init_flag;
    static bool initialized = false;

    std::call_once(init_flag, [] {
        initialized = sodium_init() >= 0;
    });

    if (!initialized) {
        throw std::runtime_error("libsodium initialization failed");
    }
}

const std::uint8_t* message_data(const std::uint8_t* message, std::size_t message_size)
{
    static const std::uint8_t empty_message = 0;
    return message_size == 0 ? &empty_message : message;
}

} // namespace

SecretKey::SecretKey(SecretKey&& other) noexcept
    : bytes_(other.bytes_)
{
    sodium_memzero(other.bytes_.data(), other.bytes_.size());
}

SecretKey& SecretKey::operator=(SecretKey&& other) noexcept
{
    if (this != &other) {
        sodium_memzero(bytes_.data(), bytes_.size());
        bytes_ = other.bytes_;
        sodium_memzero(other.bytes_.data(), other.bytes_.size());
    }
    return *this;
}

SecretKey::~SecretKey() noexcept
{
    sodium_memzero(bytes_.data(), bytes_.size());
}

const std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES>& SecretKey::bytes() const noexcept
{
    return bytes_;
}

KeyPair generate_keypair()
{
    ensure_initialized();

    KeyPair keypair;
    if (crypto_sign_keypair(keypair.public_key.data(), keypair.secret_key.bytes_.data()) != 0) {
        throw std::runtime_error("libsodium key pair generation failed");
    }
    return keypair;
}

SignResult sign(const SecretKey& secret_key,
                const std::uint8_t* message,
                std::size_t message_size)
{
    ensure_initialized();

    SignResult result;
    if (crypto_sign_detached(result.signature.data(),
                             nullptr,
                             message_data(message, message_size),
                             static_cast<unsigned long long>(message_size),
                             secret_key.bytes().data()) != 0) {
        result.signature = {};
        result.error = CryptoError::signing_failed;
    }
    return result;
}

SignResult sign(const SecretKey& secret_key,
                const std::vector<std::uint8_t>& message)
{
    return sign(secret_key, message.data(), message.size());
}

VerifyResult verify(const PublicKey& public_key,
                    const std::uint8_t* message,
                    std::size_t message_size,
                    const Signature& signature)
{
    ensure_initialized();

    const int result = crypto_sign_verify_detached(
        signature.data(),
        message_data(message, message_size),
        static_cast<unsigned long long>(message_size),
        public_key.data());

    if (result == 0) {
        return VerifyResult{true, CryptoError::none};
    }
    return VerifyResult{false, CryptoError::invalid_signature};
}

VerifyResult verify(const PublicKey& public_key,
                    const std::vector<std::uint8_t>& message,
                    const Signature& signature)
{
    return verify(public_key, message.data(), message.size(), signature);
}

} // namespace ztm
