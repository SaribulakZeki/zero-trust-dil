#include "ztm/revocation.hpp"

#include "ztm/node.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

namespace ztm {
namespace {

constexpr std::uint8_t kVersion = 1;
constexpr std::size_t kSigCountSize = 2;
constexpr std::size_t kHeaderSize =
    1 + crypto_sign_PUBLICKEYBYTES + kSigCountSize;
constexpr std::size_t kSignerSigSize = crypto_sign_PUBLICKEYBYTES + crypto_sign_BYTES;
constexpr std::array<std::uint8_t, 13> kDomainTag = {
    'Z', 'T', 'M', '-', 'R', 'E', 'V', 'O', 'K', 'E', '-', 'v', '1',
};

void append_u16_be(std::vector<std::uint8_t>& out, std::uint16_t value)
{
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(value & 0xff));
}

std::uint16_t read_u16_be(const std::vector<std::uint8_t>& bytes, std::size_t offset)
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8) |
        static_cast<std::uint16_t>(bytes[offset + 1]));
}

} // namespace

std::vector<std::uint8_t> revocation_payload(const PublicKey& subject)
{
    std::vector<std::uint8_t> payload;
    payload.reserve(kDomainTag.size() + subject.size());
    payload.insert(payload.end(), kDomainTag.begin(), kDomainTag.end());
    payload.insert(payload.end(), subject.begin(), subject.end());
    return payload;
}

std::vector<std::uint8_t> encode_revocation(const Revocation& revocation)
{
    if (revocation.sigs.size() > MAX_SIGS) {
        throw std::length_error("revocation has too many signatures");
    }

    std::vector<std::uint8_t> bytes;
    bytes.reserve(kHeaderSize + revocation.sigs.size() * kSignerSigSize);

    bytes.push_back(kVersion);
    bytes.insert(bytes.end(), revocation.subject.begin(), revocation.subject.end());
    append_u16_be(bytes, static_cast<std::uint16_t>(revocation.sigs.size()));

    for (const auto& entry : revocation.sigs) {
        bytes.insert(bytes.end(), entry.signer.begin(), entry.signer.end());
        bytes.insert(bytes.end(), entry.sig.begin(), entry.sig.end());
    }

    return bytes;
}

RevocationDecodeResult decode_revocation(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.empty()) {
        return {Revocation{}, RevocationError::truncated};
    }
    if (bytes[0] != kVersion) {
        return {Revocation{}, RevocationError::invalid_version};
    }
    if (bytes.size() < kHeaderSize) {
        return {Revocation{}, RevocationError::truncated};
    }

    const std::uint16_t sig_count = read_u16_be(bytes, 1 + crypto_sign_PUBLICKEYBYTES);
    if (sig_count > MAX_SIGS) {
        return {Revocation{}, RevocationError::too_many_signatures};
    }

    const std::size_t expected_size =
        kHeaderSize + static_cast<std::size_t>(sig_count) * kSignerSigSize;
    if (bytes.size() < expected_size) {
        return {Revocation{}, RevocationError::truncated};
    }
    if (bytes.size() > expected_size) {
        return {Revocation{}, RevocationError::trailing_bytes};
    }

    Revocation revocation;
    std::copy_n(bytes.begin() + 1, crypto_sign_PUBLICKEYBYTES, revocation.subject.begin());
    revocation.sigs.resize(sig_count);

    std::size_t offset = kHeaderSize;
    for (auto& entry : revocation.sigs) {
        std::copy_n(bytes.begin() + offset, crypto_sign_PUBLICKEYBYTES, entry.signer.begin());
        offset += crypto_sign_PUBLICKEYBYTES;
        std::copy_n(bytes.begin() + offset, crypto_sign_BYTES, entry.sig.begin());
        offset += crypto_sign_BYTES;
    }

    return {std::move(revocation), RevocationError::none};
}

SignerSig make_revocation_share(Node& node, const PublicKey& subject)
{
    const auto result = node.sign(revocation_payload(subject));
    if (!result) {
        throw std::runtime_error("failed to sign revocation share");
    }

    SignerSig share;
    share.signer = node.identity();
    share.sig = result.signature;
    return share;
}

Revocation assemble_revocation(const PublicKey& subject,
                               std::vector<SignerSig> shares)
{
    Revocation revocation;
    revocation.subject = subject;
    revocation.sigs = std::move(shares);
    return revocation;
}

} // namespace ztm
