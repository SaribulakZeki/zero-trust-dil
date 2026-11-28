#include "ztm/messages.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <utility>

namespace ztm {
namespace {

constexpr std::size_t kKeySize = crypto_sign_PUBLICKEYBYTES;
constexpr std::size_t kSigSize = crypto_sign_BYTES;

constexpr std::size_t kJoinReqPayloadSize = kKeySize + 8;
constexpr std::size_t kSharePayloadSize = kKeySize + 8 + kKeySize + kSigSize;

// Minimum CANONICAL certificate payload: version + subject + epoch + sig count.
constexpr std::size_t kMinCertSize = 1 + kKeySize + 8 + 2;

constexpr std::size_t kEpochOffsetInJoinReq = kKeySize;
constexpr std::size_t kSubjectOffsetInShare = 0;
constexpr std::size_t kEpochOffsetInShare = kKeySize;
constexpr std::size_t kSignerOffsetInShare = kKeySize + 8;
constexpr std::size_t kSigOffsetInShare = kKeySize + 8 + kKeySize;

std::uint8_t type_byte(MessageType type)
{
    return static_cast<std::uint8_t>(type);
}

void append_u64_be(std::vector<std::uint8_t>& out, std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xff));
    }
}

std::uint64_t read_u64_be(const std::vector<std::uint8_t>& bytes, std::size_t offset)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value = (value << 8) | bytes[offset + i];
    }
    return value;
}

std::vector<std::uint8_t> encode_join_req(const JoinReq& request)
{
    std::vector<std::uint8_t> bytes;
    bytes.reserve(1 + kJoinReqPayloadSize);
    bytes.push_back(type_byte(MessageType::join_req));
    bytes.insert(bytes.end(), request.subject.begin(), request.subject.end());
    append_u64_be(bytes, request.epoch);
    return bytes;
}

std::vector<std::uint8_t> encode_share(const Share& share)
{
    std::vector<std::uint8_t> bytes;
    bytes.reserve(1 + kSharePayloadSize);
    bytes.push_back(type_byte(MessageType::share));
    bytes.insert(bytes.end(), share.subject.begin(), share.subject.end());
    append_u64_be(bytes, share.epoch);
    bytes.insert(bytes.end(), share.signer_sig.signer.begin(), share.signer_sig.signer.end());
    bytes.insert(bytes.end(), share.signer_sig.sig.begin(), share.signer_sig.sig.end());
    return bytes;
}

std::vector<std::uint8_t> encode_cert_msg(const CertMsg& message)
{
    const auto payload = encode(message.certificate);
    std::vector<std::uint8_t> bytes;
    bytes.reserve(1 + payload.size());
    bytes.push_back(type_byte(MessageType::cert));
    bytes.insert(bytes.end(), payload.begin(), payload.end());
    return bytes;
}

MessageDecodeResult decode_join_req(const std::vector<std::uint8_t>& bytes)
{
    constexpr std::size_t kTotalSize = 1 + kJoinReqPayloadSize;
    if (bytes.size() < kTotalSize) {
        return {Message{}, MessageError::truncated};
    }
    if (bytes.size() > kTotalSize) {
        return {Message{}, MessageError::trailing_bytes};
    }

    JoinReq request;
    std::copy_n(bytes.begin() + 1, kKeySize, request.subject.begin());
    request.epoch = read_u64_be(bytes, 1 + kEpochOffsetInJoinReq);
    return {Message{request}, MessageError::none};
}

MessageDecodeResult decode_share(const std::vector<std::uint8_t>& bytes)
{
    constexpr std::size_t kTotalSize = 1 + kSharePayloadSize;
    if (bytes.size() < kTotalSize) {
        return {Message{}, MessageError::truncated};
    }
    if (bytes.size() > kTotalSize) {
        return {Message{}, MessageError::trailing_bytes};
    }

    Share share;
    std::copy_n(bytes.begin() + 1 + kSubjectOffsetInShare, kKeySize, share.subject.begin());
    share.epoch = read_u64_be(bytes, 1 + kEpochOffsetInShare);
    std::copy_n(bytes.begin() + 1 + kSignerOffsetInShare, kKeySize, share.signer_sig.signer.begin());
    std::copy_n(bytes.begin() + 1 + kSigOffsetInShare, kSigSize, share.signer_sig.sig.begin());
    return {Message{share}, MessageError::none};
}

MessageDecodeResult decode_cert_msg(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.size() < 1 + kMinCertSize) {
        return {Message{}, MessageError::truncated};
    }

    const std::vector<std::uint8_t> payload(bytes.begin() + 1, bytes.end());
    auto decoded = decode(payload);
    switch (decoded.error) {
    case CertError::none:
        return {Message{CertMsg{std::move(decoded.certificate)}}, MessageError::none};
    case CertError::truncated:
        return {Message{}, MessageError::truncated};
    case CertError::trailing_bytes:
        return {Message{}, MessageError::trailing_bytes};
    case CertError::invalid_version:
    case CertError::too_many_signatures:
        return {Message{}, MessageError::invalid_certificate};
    }

    return {Message{}, MessageError::invalid_certificate};
}

} // namespace

std::vector<std::uint8_t> encode_message(const Message& message)
{
    return std::visit(
        [](const auto& value) -> std::vector<std::uint8_t> {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, JoinReq>) {
                return encode_join_req(value);
            } else if constexpr (std::is_same_v<T, Share>) {
                return encode_share(value);
            } else {
                return encode_cert_msg(value);
            }
        },
        message);
}

MessageDecodeResult decode_message(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.empty()) {
        return {Message{}, MessageError::empty_input};
    }

    switch (static_cast<MessageType>(bytes[0])) {
    case MessageType::join_req:
        return decode_join_req(bytes);
    case MessageType::share:
        return decode_share(bytes);
    case MessageType::cert:
        return decode_cert_msg(bytes);
    }

    return {Message{}, MessageError::unknown_type};
}

} // namespace ztm
