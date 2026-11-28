#pragma once

#include "ztm/cert.hpp"

#include <cstddef>
#include <cstdint>
#include <variant>
#include <vector>

namespace ztm {

enum class MessageType : std::uint8_t {
    join_req = 1,
    share = 2,
    cert = 3,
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

using Message = std::variant<JoinReq, Share, CertMsg>;

enum class MessageError {
    none = 0,
    empty_input,
    unknown_type,
    truncated,
    trailing_bytes,
    invalid_certificate,
};

struct MessageDecodeResult {
    Message message{};
    MessageError error = MessageError::none;

    explicit operator bool() const noexcept
    {
        return error == MessageError::none;
    }
};

// Throws std::length_error if a certificate message exceeds MAX_SIGS; the
// certificate encoder cannot produce such a value from decoded input.
std::vector<std::uint8_t> encode_message(const Message& message);

MessageDecodeResult decode_message(const std::vector<std::uint8_t>& bytes);

} // namespace ztm
