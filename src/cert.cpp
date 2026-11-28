#include "ztm/cert.hpp"

#include "ztm/node.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

namespace ztm {
namespace {

constexpr std::uint8_t kVersion = 1;
constexpr std::size_t kEpochSize = 8;
constexpr std::size_t kSigCountSize = 2;
constexpr std::size_t kHeaderSize =
    1 + crypto_sign_PUBLICKEYBYTES + kEpochSize + kSigCountSize;
constexpr std::size_t kSignerSigSize = crypto_sign_PUBLICKEYBYTES + crypto_sign_BYTES;
constexpr std::array<std::uint8_t, 11> kDomainTag = {
    'Z', 'T', 'M', '-', 'C', 'E', 'R', 'T', '-', 'v', '1',
};

void append_u16_be(std::vector<std::uint8_t>& out, std::uint16_t value)
{
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(value & 0xff));
}

void append_u64_be(std::vector<std::uint8_t>& out, std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xff));
    }
}

std::uint16_t read_u16_be(const std::vector<std::uint8_t>& bytes, std::size_t offset)
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8) |
        static_cast<std::uint16_t>(bytes[offset + 1]));
}

std::uint64_t read_u64_be(const std::vector<std::uint8_t>& bytes, std::size_t offset)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < kEpochSize; ++i) {
        value = (value << 8) | bytes[offset + i];
    }
    return value;
}

} // namespace

std::vector<std::uint8_t> signed_payload(const PublicKey& subject, std::uint64_t epoch)
{
    std::vector<std::uint8_t> payload;
    payload.reserve(kDomainTag.size() + subject.size() + kEpochSize);
    payload.insert(payload.end(), kDomainTag.begin(), kDomainTag.end());
    payload.insert(payload.end(), subject.begin(), subject.end());
    append_u64_be(payload, epoch);
    return payload;
}

std::vector<std::uint8_t> encode(const Certificate& certificate)
{
    if (certificate.sigs.size() > MAX_SIGS) {
        throw std::length_error("certificate has too many signatures");
    }

    std::vector<std::uint8_t> bytes;
    bytes.reserve(kHeaderSize + certificate.sigs.size() * kSignerSigSize);

    bytes.push_back(kVersion);
    bytes.insert(bytes.end(), certificate.subject.begin(), certificate.subject.end());
    append_u64_be(bytes, certificate.epoch);
    append_u16_be(bytes, static_cast<std::uint16_t>(certificate.sigs.size()));

    for (const auto& entry : certificate.sigs) {
        bytes.insert(bytes.end(), entry.signer.begin(), entry.signer.end());
        bytes.insert(bytes.end(), entry.sig.begin(), entry.sig.end());
    }

    return bytes;
}

DecodeResult decode(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.empty()) {
        return {Certificate{}, CertError::truncated};
    }
    if (bytes[0] != kVersion) {
        return {Certificate{}, CertError::invalid_version};
    }
    if (bytes.size() < kHeaderSize) {
        return {Certificate{}, CertError::truncated};
    }

    const std::uint16_t sig_count = read_u16_be(bytes, 1 + crypto_sign_PUBLICKEYBYTES + kEpochSize);
    if (sig_count > MAX_SIGS) {
        return {Certificate{}, CertError::too_many_signatures};
    }

    const std::size_t expected_size =
        kHeaderSize + static_cast<std::size_t>(sig_count) * kSignerSigSize;
    if (bytes.size() < expected_size) {
        return {Certificate{}, CertError::truncated};
    }
    if (bytes.size() > expected_size) {
        return {Certificate{}, CertError::trailing_bytes};
    }

    Certificate certificate;
    std::copy_n(bytes.begin() + 1, crypto_sign_PUBLICKEYBYTES, certificate.subject.begin());
    certificate.epoch = read_u64_be(bytes, 1 + crypto_sign_PUBLICKEYBYTES);
    certificate.sigs.resize(sig_count);

    std::size_t offset = kHeaderSize;
    for (auto& entry : certificate.sigs) {
        std::copy_n(bytes.begin() + offset, crypto_sign_PUBLICKEYBYTES, entry.signer.begin());
        offset += crypto_sign_PUBLICKEYBYTES;
        std::copy_n(bytes.begin() + offset, crypto_sign_BYTES, entry.sig.begin());
        offset += crypto_sign_BYTES;
    }

    return {std::move(certificate), CertError::none};
}

SignerSig make_share(Node& node, const PublicKey& subject, std::uint64_t epoch)
{
    const auto result = node.sign(signed_payload(subject, epoch));
    if (!result) {
        throw std::runtime_error("failed to sign certificate share");
    }

    SignerSig share;
    share.signer = node.identity();
    share.sig = result.signature;
    return share;
}

} // namespace ztm
