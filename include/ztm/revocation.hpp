#pragma once

#include "ztm/cert.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ztm {

struct Revocation {
    PublicKey subject{};
    std::vector<SignerSig> sigs;
};

enum class RevocationError {
    none = 0,
    invalid_version,
    truncated,
    trailing_bytes,
    too_many_signatures,
};

struct RevocationDecodeResult {
    Revocation revocation{};
    RevocationError error = RevocationError::none;

    explicit operator bool() const noexcept
    {
        return error == RevocationError::none;
    }
};

// "ZTM-REVOKE-v1" (13 bytes) || subject (32 bytes).
std::vector<std::uint8_t> revocation_payload(const PublicKey& subject);

// version u8 || subject[32] || sig_count u16 BE || count * (signer[32] || sig[64]).
std::vector<std::uint8_t> encode_revocation(const Revocation& revocation);

RevocationDecodeResult decode_revocation(const std::vector<std::uint8_t>& bytes);

class Node;

SignerSig make_revocation_share(Node& node, const PublicKey& subject);

Revocation assemble_revocation(const PublicKey& subject,
                               std::vector<SignerSig> shares);

} // namespace ztm
