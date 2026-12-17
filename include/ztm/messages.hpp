#pragma once

#include "ztm/revocation.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <vector>

namespace ztm {

enum class MessageType : std::uint8_t {
    join_req = 1,
    share = 2,
    cert = 3,
    revoke_req = 4,
    revoke_share = 5,
    revocation = 6,
    sync_req = 7,
    ack = 8,
};

struct JoinReq {
    PublicKey subject{};
    std::uint64_t epoch = 0;
};

struct Share {
    PublicKey subject{};
    std::uint64_t epoch = 0;
    SignerSig signer_sig{};
};

struct CertMsg {
    Certificate certificate{};
};

struct RevokeReq {
    PublicKey subject{};
};

struct RevokeShare {
    PublicKey subject{};
    SignerSig signer_sig{};
};

struct RevocationMsg {
    Revocation revocation{};
};

struct SyncReq {
    std::array<std::uint8_t, crypto_generichash_BYTES> digest{};
};

enum class AckKind : std::uint8_t {
    cert = 1,
    revocation = 2,
};

struct Ack {
    AckKind kind = AckKind::cert;
    PublicKey subject{};
    std::uint64_t epoch = 0;
};

using Message = std::variant<JoinReq,
                             Share,
                             CertMsg,
                             RevokeReq,
                             RevokeShare,
                             RevocationMsg,
                             SyncReq,
                             Ack>;

enum class MessageError {
    none = 0,
    empty_input,
    unknown_type,
    truncated,
    trailing_bytes,
    invalid_certificate,
    invalid_revocation,
    unknown_ack_kind,
    invalid_ack_epoch,
};

struct MessageDecodeResult {
    Message message{};
    MessageError error = MessageError::none;

    explicit operator bool() const noexcept
    {
        return error == MessageError::none;
    }
};

// Throws std::length_error if a certificate or revocation message exceeds
// MAX_SIGS; the encoders cannot produce such a value from decoded input.
std::vector<std::uint8_t> encode_message(const Message& message);

MessageDecodeResult decode_message(const std::vector<std::uint8_t>& bytes);

} // namespace ztm
