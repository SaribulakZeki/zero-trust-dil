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

KeyPair keypair_from_seed(const std::array<std::uint8_t, crypto_sign_SEEDBYTES>& seed)
{
    ensure_initialized();

    KeyPair keypair;
    if (crypto_sign_seed_keypair(keypair.public_key.data(),
                                 keypair.secret_key.bytes_.data(),
                                 seed.data()) != 0) {
        throw std::runtime_error("libsodium key derivation failed");
    }
    return keypair;
}

KeyPair keypair_from_secret_key(
    const std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES>& secret_key)
{
    ensure_initialized();

    KeyPair keypair;
    if (crypto_sign_seed_keypair(keypair.public_key.data(),
                                 keypair.secret_key.bytes_.data(),
                                 secret_key.data()) != 0) {
        throw std::runtime_error("libsodium key derivation failed");
    }

    // The seed must reproduce both halves of the supplied secret key.
    if (sodium_memcmp(keypair.secret_key.bytes_.data(),
                      secret_key.data(),
                      secret_key.size()) != 0) {
        sodium_memzero(keypair.secret_key.bytes_.data(), keypair.secret_key.bytes_.size());
        throw std::invalid_argument("secret key is not a valid Ed25519 secret key");
    }
    return keypair;
}

std::string to_hex(const std::uint8_t* data, std::size_t size)
{
    ensure_initialized();

    std::vector<char> buffer(size * 2 + 1, '\0');
    sodium_bin2hex(buffer.data(), buffer.size(), data, size);
    std::string result(buffer.data(), size * 2);
    sodium_memzero(buffer.data(), buffer.size());
    return result;
}

bool from_hex(const std::string& text, std::uint8_t* out, std::size_t out_size)
{
    ensure_initialized();

    if (out == nullptr && out_size != 0) {
        return false;
    }

    std::size_t decoded = 0;
    const char* end = nullptr;
    if (sodium_hex2bin(out,
                       out_size,
                       text.c_str(),
                       text.size(),
                       nullptr,
                       &decoded,
                       &end) != 0) {
        return false;
    }
    return end == text.c_str() + text.size() && decoded == out_size;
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
