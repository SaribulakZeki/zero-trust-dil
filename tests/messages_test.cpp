#include "ztm/messages.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <variant>
#include <vector>

namespace {

ztm::PublicKey patterned_key(std::uint8_t start)
{
    ztm::PublicKey key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(start + i);
    }
    return key;
}

ztm::Signature patterned_signature(std::uint8_t start)
{
    ztm::Signature signature{};
    for (std::size_t i = 0; i < signature.size(); ++i) {
        signature[i] = static_cast<std::uint8_t>(start + i);
    }
    return signature;
}

ztm::Certificate sample_certificate()
{
    ztm::Certificate certificate;
    certificate.subject = patterned_key(0x10);
    certificate.epoch = 0x1122334455667788ULL;
    certificate.sigs.push_back({patterned_key(0x20), patterned_signature(0x30)});
    certificate.sigs.push_back({patterned_key(0x40), patterned_signature(0x50)});
    return certificate;
}

ztm::Share sample_share()
{
    ztm::Share share;
    share.subject = patterned_key(0x00);
    share.epoch = 0x0102030405060708ULL;
    share.signer_sig.signer = patterned_key(0x40);
    share.signer_sig.sig = patterned_signature(0x60);
    return share;
}

ztm::Revocation sample_revocation()
{
    ztm::Revocation revocation;
    revocation.subject = patterned_key(0x00);
    revocation.sigs.push_back({patterned_key(0x40), patterned_signature(0x60)});
    return revocation;
}

} // namespace

TEST_CASE("JOIN_REQ has the documented byte layout", "[messages]")
{
    ztm::JoinReq request;
    request.subject = patterned_key(0x00);
    request.epoch = 0x0102030405060708ULL;

    const auto bytes = ztm::encode_message(request);

    REQUIRE(bytes.size() == 1 + 32 + 8);
    REQUIRE(bytes[0] == 1);

    for (std::size_t i = 0; i < request.subject.size(); ++i) {
        REQUIRE(bytes[1 + i] == request.subject[i]);
    }
    for (std::size_t i = 0; i < 8; ++i) {
        REQUIRE(bytes[33 + i] == static_cast<std::uint8_t>(i + 1));
    }
}

TEST_CASE("SHARE has the documented byte layout", "[messages]")
{
    const auto share = sample_share();
    const auto bytes = ztm::encode_message(share);

    REQUIRE(bytes.size() == 1 + 32 + 8 + 32 + 64);
    REQUIRE(bytes[0] == 2);

    for (std::size_t i = 0; i < share.subject.size(); ++i) {
        REQUIRE(bytes[1 + i] == share.subject[i]);
    }
    for (std::size_t i = 0; i < 8; ++i) {
        REQUIRE(bytes[33 + i] == static_cast<std::uint8_t>(i + 1));
    }
    for (std::size_t i = 0; i < share.signer_sig.signer.size(); ++i) {
        REQUIRE(bytes[41 + i] == share.signer_sig.signer[i]);
    }
    for (std::size_t i = 0; i < share.signer_sig.sig.size(); ++i) {
        REQUIRE(bytes[73 + i] == share.signer_sig.sig[i]);
    }
}

TEST_CASE("REVOKE_REQ has the documented byte layout", "[messages]")
{
    ztm::RevokeReq request;
    request.subject = patterned_key(0x00);

    const auto bytes = ztm::encode_message(request);

    REQUIRE(bytes.size() == 1 + 32);
    REQUIRE(bytes[0] == 4);
    for (std::size_t i = 0; i < request.subject.size(); ++i) {
        REQUIRE(bytes[1 + i] == request.subject[i]);
    }
}

TEST_CASE("REVOKE_SHARE has the documented byte layout", "[messages]")
{
    ztm::RevokeShare share;
    share.subject = patterned_key(0x00);
    share.signer_sig.signer = patterned_key(0x40);
    share.signer_sig.sig = patterned_signature(0x60);

    const auto bytes = ztm::encode_message(share);

    REQUIRE(bytes.size() == 1 + 32 + 32 + 64);
    REQUIRE(bytes[0] == 5);
    for (std::size_t i = 0; i < share.subject.size(); ++i) {
        REQUIRE(bytes[1 + i] == share.subject[i]);
    }
    for (std::size_t i = 0; i < share.signer_sig.signer.size(); ++i) {
        REQUIRE(bytes[33 + i] == share.signer_sig.signer[i]);
    }
    for (std::size_t i = 0; i < share.signer_sig.sig.size(); ++i) {
        REQUIRE(bytes[65 + i] == share.signer_sig.sig[i]);
    }
}

TEST_CASE("REVOCATION has the documented byte layout", "[messages]")
{
    const ztm::RevocationMsg message{sample_revocation()};

    std::vector<std::uint8_t> expected{6};
    const auto payload = ztm::encode_revocation(message.revocation);
    expected.insert(expected.end(), payload.begin(), payload.end());

    REQUIRE(ztm::encode_message(message) == expected);
    REQUIRE(expected.size() == 1 + 1 + 32 + 2 + 32 + 64);
    REQUIRE(expected[1] == 1);
    REQUIRE(expected[34] == 0);
    REQUIRE(expected[35] == 1);
}

TEST_CASE("SYNC_REQ has the documented byte layout", "[messages]")
{
    ztm::SyncReq request;
    request.digest = patterned_key(0x00);

    const auto bytes = ztm::encode_message(request);

    REQUIRE(bytes.size() == 1 + 32);
    REQUIRE(bytes[0] == 7);
    for (std::size_t i = 0; i < request.digest.size(); ++i) {
        REQUIRE(bytes[1 + i] == request.digest[i]);
    }
}

TEST_CASE("ACK has the documented byte layout", "[messages]")
{
    ztm::Ack ack;
    ack.kind = ztm::AckKind::cert;
    ack.subject = patterned_key(0x10);
    ack.epoch = 0x0102030405060708ULL;

    const auto bytes = ztm::encode_message(ack);

    REQUIRE(bytes.size() == 42);
    REQUIRE(bytes[0] == 8);
    REQUIRE(bytes[1] == 1);
    for (std::size_t i = 0; i < ack.subject.size(); ++i) {
        REQUIRE(bytes[2 + i] == ack.subject[i]);
    }
    for (std::size_t i = 0; i < 8; ++i) {
        REQUIRE(bytes[34 + i] == static_cast<std::uint8_t>(i + 1));
    }

    ztm::Ack revocation_ack;
    revocation_ack.kind = ztm::AckKind::revocation;
    revocation_ack.subject = patterned_key(0x20);
    revocation_ack.epoch = 0;
    const auto revocation_bytes = ztm::encode_message(revocation_ack);
    REQUIRE(revocation_bytes.size() == 42);
    REQUIRE(revocation_bytes[0] == 8);
    REQUIRE(revocation_bytes[1] == 2);
    for (std::size_t i = 0; i < revocation_ack.subject.size(); ++i) {
        REQUIRE(revocation_bytes[2 + i] == revocation_ack.subject[i]);
    }
    for (std::size_t i = 0; i < 8; ++i) {
        REQUIRE(revocation_bytes[34 + i] == 0);
    }
}

TEST_CASE("JOIN_REQ round trip", "[messages]")
{
    ztm::JoinReq request;
    request.subject = patterned_key(0x11);
    request.epoch = 0xaabbccddeeff0011ULL;

    const auto decoded = ztm::decode_message(ztm::encode_message(request));

    REQUIRE(decoded);
    const auto& value = std::get<ztm::JoinReq>(decoded.message);
    REQUIRE(value.subject == request.subject);
    REQUIRE(value.epoch == request.epoch);
}

TEST_CASE("SHARE round trip", "[messages]")
{
    const auto share = sample_share();

    const auto decoded = ztm::decode_message(ztm::encode_message(share));

    REQUIRE(decoded);
    const auto& value = std::get<ztm::Share>(decoded.message);
    REQUIRE(value.subject == share.subject);
    REQUIRE(value.epoch == share.epoch);
    REQUIRE(value.signer_sig.signer == share.signer_sig.signer);
    REQUIRE(value.signer_sig.sig == share.signer_sig.sig);
}

TEST_CASE("CERT round trip", "[messages]")
{
    const ztm::CertMsg message{sample_certificate()};

    const auto decoded = ztm::decode_message(ztm::encode_message(message));

    REQUIRE(decoded);
    const auto& value = std::get<ztm::CertMsg>(decoded.message);
    REQUIRE(value.certificate.subject == message.certificate.subject);
    REQUIRE(value.certificate.epoch == message.certificate.epoch);
    REQUIRE(value.certificate.sigs.size() == message.certificate.sigs.size());
    for (std::size_t i = 0; i < message.certificate.sigs.size(); ++i) {
        REQUIRE(value.certificate.sigs[i].signer == message.certificate.sigs[i].signer);
        REQUIRE(value.certificate.sigs[i].sig == message.certificate.sigs[i].sig);
    }
}

TEST_CASE("REVOKE_REQ round trip", "[messages]")
{
    ztm::RevokeReq request;
    request.subject = patterned_key(0x11);

    const auto decoded = ztm::decode_message(ztm::encode_message(request));

    REQUIRE(decoded);
    const auto& value = std::get<ztm::RevokeReq>(decoded.message);
    REQUIRE(value.subject == request.subject);
}

TEST_CASE("REVOKE_SHARE round trip", "[messages]")
{
    ztm::RevokeShare share;
    share.subject = patterned_key(0x11);
    share.signer_sig.signer = patterned_key(0x33);
    share.signer_sig.sig = patterned_signature(0x55);

    const auto decoded = ztm::decode_message(ztm::encode_message(share));

    REQUIRE(decoded);
    const auto& value = std::get<ztm::RevokeShare>(decoded.message);
    REQUIRE(value.subject == share.subject);
    REQUIRE(value.signer_sig.signer == share.signer_sig.signer);
    REQUIRE(value.signer_sig.sig == share.signer_sig.sig);
}

TEST_CASE("REVOCATION round trip", "[messages]")
{
    const ztm::RevocationMsg message{sample_revocation()};

    const auto decoded = ztm::decode_message(ztm::encode_message(message));

    REQUIRE(decoded);
    const auto& value = std::get<ztm::RevocationMsg>(decoded.message);
    REQUIRE(value.revocation.subject == message.revocation.subject);
    REQUIRE(value.revocation.sigs.size() == message.revocation.sigs.size());
    REQUIRE(value.revocation.sigs[0].signer == message.revocation.sigs[0].signer);
    REQUIRE(value.revocation.sigs[0].sig == message.revocation.sigs[0].sig);
}

TEST_CASE("SYNC_REQ round trip", "[messages]")
{
    ztm::SyncReq request;
    request.digest = patterned_key(0x91);

    const auto decoded = ztm::decode_message(ztm::encode_message(request));

    REQUIRE(decoded);
    const auto& value = std::get<ztm::SyncReq>(decoded.message);
    REQUIRE(value.digest == request.digest);
}

TEST_CASE("ACK round trip", "[messages]")
{
    ztm::Ack ack;
    ack.kind = ztm::AckKind::cert;
    ack.subject = patterned_key(0x31);
    ack.epoch = 0xaabbccddeeff0011ULL;

    const auto decoded = ztm::decode_message(ztm::encode_message(ack));
    REQUIRE(decoded);
    const auto& value = std::get<ztm::Ack>(decoded.message);
    REQUIRE(value.kind == ztm::AckKind::cert);
    REQUIRE(value.subject == ack.subject);
    REQUIRE(value.epoch == ack.epoch);

    ztm::Ack revocation_ack;
    revocation_ack.kind = ztm::AckKind::revocation;
    revocation_ack.subject = patterned_key(0x41);
    revocation_ack.epoch = 0;
    const auto revocation_decoded =
        ztm::decode_message(ztm::encode_message(revocation_ack));
    REQUIRE(revocation_decoded);
    const auto& revocation_value = std::get<ztm::Ack>(revocation_decoded.message);
    REQUIRE(revocation_value.kind == ztm::AckKind::revocation);
    REQUIRE(revocation_value.subject == revocation_ack.subject);
    REQUIRE(revocation_value.epoch == 0);
}

TEST_CASE("decode rejects empty input", "[messages]")
{
    const auto decoded = ztm::decode_message({});

    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::empty_input);
}

TEST_CASE("decode rejects an unknown type", "[messages]")
{
    for (const std::uint8_t type : {0, 9, 255}) {
        const auto decoded = ztm::decode_message({type});
        REQUIRE_FALSE(decoded);
        REQUIRE(decoded.error == ztm::MessageError::unknown_type);
    }
}

TEST_CASE("decode rejects a truncated JOIN_REQ", "[messages]")
{
    ztm::JoinReq request;
    request.subject = patterned_key(0x00);

    auto bytes = ztm::encode_message(request);
    bytes.pop_back();

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects trailing bytes on a JOIN_REQ", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::JoinReq{});
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::trailing_bytes);
}

TEST_CASE("decode rejects a truncated SHARE", "[messages]")
{
    auto bytes = ztm::encode_message(sample_share());
    bytes.pop_back();

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects trailing bytes on a SHARE", "[messages]")
{
    auto bytes = ztm::encode_message(sample_share());
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::trailing_bytes);
}

TEST_CASE("decode rejects a CERT with no payload", "[messages]")
{
    const auto decoded = ztm::decode_message({3});

    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects a truncated CERT", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::CertMsg{sample_certificate()});
    bytes.pop_back();

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects trailing bytes on a CERT", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::CertMsg{sample_certificate()});
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::trailing_bytes);
}

TEST_CASE("decode rejects a CERT with an unknown certificate version", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::CertMsg{sample_certificate()});
    bytes[1] = 2;

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::invalid_certificate);
}

TEST_CASE("decode refuses an oversized certificate signature count", "[messages]")
{
    std::vector<std::uint8_t> bytes(1 + 43, 0);
    bytes[0] = 3;
    bytes[1] = 1;
    bytes[42] = 0;
    bytes[43] = static_cast<std::uint8_t>(ztm::MAX_SIGS + 1);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::invalid_certificate);
}

TEST_CASE("decode rejects a truncated REVOKE_REQ", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::RevokeReq{patterned_key(0x00)});
    bytes.pop_back();

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects trailing bytes on a REVOKE_REQ", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::RevokeReq{});
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::trailing_bytes);
}

TEST_CASE("decode rejects a truncated REVOKE_SHARE", "[messages]")
{
    ztm::RevokeShare share;
    share.subject = patterned_key(0x00);
    auto bytes = ztm::encode_message(share);
    bytes.pop_back();

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects trailing bytes on a REVOKE_SHARE", "[messages]")
{
    ztm::RevokeShare share;
    share.subject = patterned_key(0x00);
    auto bytes = ztm::encode_message(share);
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::trailing_bytes);
}

TEST_CASE("decode rejects a REVOCATION with no payload", "[messages]")
{
    const auto decoded = ztm::decode_message({6});

    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects a truncated REVOCATION", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::RevocationMsg{sample_revocation()});
    bytes.pop_back();

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects trailing bytes on a REVOCATION", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::RevocationMsg{sample_revocation()});
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::trailing_bytes);
}

TEST_CASE("decode rejects a REVOCATION with an unknown version", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::RevocationMsg{sample_revocation()});
    bytes[1] = 2;

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::invalid_revocation);
}

TEST_CASE("decode rejects a truncated SYNC_REQ", "[messages]")
{
    ztm::SyncReq request;
    request.digest = patterned_key(0x00);
    auto bytes = ztm::encode_message(request);
    bytes.pop_back();

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects trailing bytes on a SYNC_REQ", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::SyncReq{});
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::trailing_bytes);
}

TEST_CASE("decode rejects an unknown ACK kind", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::Ack{});
    for (const std::uint8_t kind : {0, 3, 255}) {
        bytes[1] = kind;
        const auto decoded = ztm::decode_message(bytes);
        REQUIRE_FALSE(decoded);
        REQUIRE(decoded.error == ztm::MessageError::unknown_ack_kind);
    }
}

TEST_CASE("decode rejects a truncated ACK", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::Ack{});
    bytes.pop_back();

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::truncated);
}

TEST_CASE("decode rejects trailing bytes on an ACK", "[messages]")
{
    auto bytes = ztm::encode_message(ztm::Ack{});
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::trailing_bytes);
}

TEST_CASE("decode rejects a revocation ACK with a nonzero epoch", "[messages]")
{
    ztm::Ack ack;
    ack.kind = ztm::AckKind::revocation;
    ack.subject = patterned_key(0x00);
    ack.epoch = 1;
    auto bytes = ztm::encode_message(ack);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::invalid_ack_epoch);
}

TEST_CASE("decode refuses an oversized revocation signature count", "[messages]")
{
    std::vector<std::uint8_t> bytes(1 + 1 + 32 + 2, 0);
    bytes[0] = 6;
    bytes[1] = 1;
    bytes[34] = 0;
    bytes[35] = static_cast<std::uint8_t>(ztm::MAX_SIGS + 1);

    const auto decoded = ztm::decode_message(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::MessageError::invalid_revocation);
}
