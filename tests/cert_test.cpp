#include "ztm/cert.hpp"

#include "ztm/node.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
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

} // namespace

TEST_CASE("signed payload has the documented byte layout", "[cert]")
{
    const auto subject = patterned_key(0x00);
    constexpr std::uint64_t epoch = 0x0102030405060708ULL;

    const auto payload = ztm::signed_payload(subject, epoch);

    std::vector<std::uint8_t> expected{
        'Z', 'T', 'M', '-', 'C', 'E', 'R', 'T', '-', 'v', '1',
    };
    expected.insert(expected.end(), subject.begin(), subject.end());
    expected.insert(expected.end(), {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    });

    REQUIRE(payload.size() == expected.size());
    REQUIRE(payload == expected);
}

TEST_CASE("certificate encode/decode round trip", "[cert]")
{
    const auto certificate = sample_certificate();
    const auto bytes = ztm::encode(certificate);

    REQUIRE(bytes.size() == 43 + 2 * 96);
    REQUIRE(bytes[0] == 1);
    REQUIRE(bytes[33] == 0x11);
    REQUIRE(bytes[40] == 0x88);
    REQUIRE(bytes[41] == 0x00);
    REQUIRE(bytes[42] == 0x02);
    REQUIRE(bytes[43] == 0x20);
    REQUIRE(bytes[75] == 0x30);

    const auto decoded = ztm::decode(bytes);
    REQUIRE(decoded);
    REQUIRE(decoded.error == ztm::CertError::none);
    REQUIRE(decoded.certificate.subject == certificate.subject);
    REQUIRE(decoded.certificate.epoch == certificate.epoch);
    REQUIRE(decoded.certificate.sigs.size() == certificate.sigs.size());

    for (std::size_t i = 0; i < certificate.sigs.size(); ++i) {
        REQUIRE(decoded.certificate.sigs[i].signer == certificate.sigs[i].signer);
        REQUIRE(decoded.certificate.sigs[i].sig == certificate.sigs[i].sig);
    }
}

TEST_CASE("decode rejects truncated input", "[cert]")
{
    auto bytes = ztm::encode(sample_certificate());
    bytes.pop_back();

    const auto decoded = ztm::decode(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::CertError::truncated);
}

TEST_CASE("decode rejects empty input", "[cert]")
{
    const std::vector<std::uint8_t> bytes;

    const auto decoded = ztm::decode(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::CertError::truncated);
}

TEST_CASE("decode rejects trailing bytes", "[cert]")
{
    auto bytes = ztm::encode(sample_certificate());
    bytes.push_back(0x00);

    const auto decoded = ztm::decode(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::CertError::trailing_bytes);
}

TEST_CASE("decode rejects an unknown version", "[cert]")
{
    auto bytes = ztm::encode(sample_certificate());
    bytes[0] = 2;

    const auto decoded = ztm::decode(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::CertError::invalid_version);
}

TEST_CASE("decode rejects an oversized signature count before allocating", "[cert]")
{
    std::vector<std::uint8_t> bytes(43, 0);
    bytes[0] = 1;
    bytes[41] = 0;
    bytes[42] = ztm::MAX_SIGS + 1;

    const auto decoded = ztm::decode(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::CertError::too_many_signatures);
}

TEST_CASE("make_share signs the canonical certificate payload", "[cert]")
{
    ztm::Node node(ztm::generate_keypair());
    const auto subject = patterned_key(0x70);
    constexpr std::uint64_t epoch = 0x0102030405060708ULL;

    const auto share = ztm::make_share(node, subject, epoch);

    REQUIRE(share.signer == node.identity());
    const auto verification =
        ztm::verify(node.identity(), ztm::signed_payload(subject, epoch), share.sig);
    REQUIRE(verification.verified);
}
