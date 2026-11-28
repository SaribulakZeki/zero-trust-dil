#pragma once

#include "ztm/crypto.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ztm {

inline constexpr std::size_t MAX_SIGS = 64;

struct SignerSig {
    PublicKey signer{};
    Signature sig{};
};

struct Certificate {
    PublicKey subject{};
    std::uint64_t epoch = 0;
    std::vector<SignerSig> sigs;
};

enum class CertError {
    none = 0,
    invalid_version,
    truncated,
    trailing_bytes,
    too_many_signatures,
};

struct DecodeResult {
    Certificate certificate{};
    CertError error = CertError::none;

    explicit operator bool() const noexcept
    {
        return error == CertError::none;
    }
};

std::vector<std::uint8_t> signed_payload(const PublicKey& subject, std::uint64_t epoch);

std::vector<std::uint8_t> encode(const Certificate& certificate);

DecodeResult decode(const std::vector<std::uint8_t>& bytes);

class Node;

SignerSig make_share(Node& node, const PublicKey& subject, std::uint64_t epoch);

} // namespace ztm
