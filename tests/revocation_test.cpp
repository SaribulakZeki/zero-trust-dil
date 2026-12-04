#include "ztm/revocation.hpp"

#include "ztm/node.hpp"
#include "ztm/verifier.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <set>
#include <stdexcept>
#include <utility>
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

ztm::Revocation sample_revocation()
{
    ztm::Revocation revocation;
    revocation.subject = patterned_key(0x10);
    revocation.sigs.push_back({patterned_key(0x20), patterned_signature(0x30)});
    revocation.sigs.push_back({patterned_key(0x40), patterned_signature(0x50)});
    return revocation;
}

struct TestMembers {
    std::vector<ztm::Node> nodes;
    std::set<ztm::PublicKey> keys;
};

TestMembers make_members(std::size_t count)
{
    TestMembers members;
    for (std::size_t i = 0; i < count; ++i) {
        auto keypair = ztm::generate_keypair();
        members.keys.insert(keypair.public_key);
        members.nodes.emplace_back(std::move(keypair));
    }
    return members;
}

ztm::Verifier make_verifier(TestMembers& members, std::size_t threshold)
{
    auto created = ztm::Verifier::create(members.keys, threshold, 0);
    REQUIRE(created);
    return std::move(*created.verifier);
}

ztm::PublicKey fresh_subject()
{
    return ztm::generate_keypair().public_key;
}

std::vector<ztm::SignerSig> shares_for(TestMembers& members,
                                       const ztm::PublicKey& subject,
                                       std::initializer_list<std::size_t> indexes)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(indexes.size());
    for (const auto index : indexes) {
        shares.push_back(ztm::make_revocation_share(members.nodes[index], subject));
    }
    return shares;
}

} // namespace

TEST_CASE("revocation payload has the documented byte layout", "[revocation]")
{
    const auto subject = patterned_key(0x00);

    const auto payload = ztm::revocation_payload(subject);

    std::vector<std::uint8_t> expected{
        'Z', 'T', 'M', '-', 'R', 'E', 'V', 'O', 'K', 'E', '-', 'v', '1',
    };
    expected.insert(expected.end(), subject.begin(), subject.end());

    REQUIRE(payload.size() == 45);
    REQUIRE(payload == expected);
}

TEST_CASE("revocation encode/decode round trip", "[revocation]")
{
    const auto revocation = sample_revocation();
    const auto bytes = ztm::encode_revocation(revocation);

    REQUIRE(bytes.size() == 35 + 2 * 96);
    REQUIRE(bytes[0] == 1);
    REQUIRE(bytes[33] == 0x00);
    REQUIRE(bytes[34] == 0x02);
    REQUIRE(bytes[35] == 0x20);
    REQUIRE(bytes[67] == 0x30);

    const auto decoded = ztm::decode_revocation(bytes);
    REQUIRE(decoded);
    REQUIRE(decoded.error == ztm::RevocationError::none);
    REQUIRE(decoded.revocation.subject == revocation.subject);
    REQUIRE(decoded.revocation.sigs.size() == revocation.sigs.size());

    for (std::size_t i = 0; i < revocation.sigs.size(); ++i) {
        REQUIRE(decoded.revocation.sigs[i].signer == revocation.sigs[i].signer);
        REQUIRE(decoded.revocation.sigs[i].sig == revocation.sigs[i].sig);
    }
}

TEST_CASE("decode_revocation rejects empty input", "[revocation]")
{
    const std::vector<std::uint8_t> bytes;

    const auto decoded = ztm::decode_revocation(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::RevocationError::truncated);
}

TEST_CASE("decode_revocation rejects truncated input", "[revocation]")
{
    auto bytes = ztm::encode_revocation(sample_revocation());
    bytes.pop_back();

    const auto decoded = ztm::decode_revocation(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::RevocationError::truncated);
}

TEST_CASE("decode_revocation rejects trailing bytes", "[revocation]")
{
    auto bytes = ztm::encode_revocation(sample_revocation());
    bytes.push_back(0x00);

    const auto decoded = ztm::decode_revocation(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::RevocationError::trailing_bytes);
}

TEST_CASE("decode_revocation rejects an unknown version", "[revocation]")
{
    auto bytes = ztm::encode_revocation(sample_revocation());
    bytes[0] = 2;

    const auto decoded = ztm::decode_revocation(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::RevocationError::invalid_version);
}

TEST_CASE("decode_revocation rejects an oversized signature count before allocating", "[revocation]")
{
    std::vector<std::uint8_t> bytes(35, 0);
    bytes[0] = 1;
    bytes[33] = 0;
    bytes[34] = static_cast<std::uint8_t>(ztm::MAX_SIGS + 1);

    const auto decoded = ztm::decode_revocation(bytes);
    REQUIRE_FALSE(decoded);
    REQUIRE(decoded.error == ztm::RevocationError::too_many_signatures);
}

TEST_CASE("encode_revocation rejects too many signatures", "[revocation]")
{
    ztm::Revocation revocation;
    revocation.subject = patterned_key(0x10);
    revocation.sigs.resize(ztm::MAX_SIGS + 1);

    REQUIRE_THROWS_AS(ztm::encode_revocation(revocation), std::length_error);
}

TEST_CASE("make_revocation_share signs the canonical revocation payload", "[revocation]")
{
    ztm::Node node(ztm::generate_keypair());
    const auto subject = patterned_key(0x70);

    const auto share = ztm::make_revocation_share(node, subject);

    REQUIRE(share.signer == node.identity());
    const auto verification =
        ztm::verify(node.identity(), ztm::revocation_payload(subject), share.sig);
    REQUIRE(verification.verified);
}

TEST_CASE("assemble_revocation preserves the subject and shares", "[revocation]")
{
    const auto subject = patterned_key(0x20);
    std::vector<ztm::SignerSig> shares{
        {patterned_key(0x30), patterned_signature(0x40)},
    };

    auto assembled = ztm::assemble_revocation(subject, std::move(shares));

    REQUIRE(assembled.subject == subject);
    REQUIRE(assembled.sigs.size() == 1);
    REQUIRE(assembled.sigs[0].signer == patterned_key(0x30));
    REQUIRE(assembled.sigs[0].sig == patterned_signature(0x40));
}

TEST_CASE("verify_revocation accepts exactly t valid signatures", "[revocation]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();

    const auto revocation =
        ztm::assemble_revocation(subject, shares_for(members, subject, {0, 1, 2}));
    const auto result = verifier.verify_revocation(revocation);

    REQUIRE(result);
    REQUIRE(result.error == ztm::VerificationError::none);
    REQUIRE(result.valid_signatures == 3);
    REQUIRE(result.valid_shares.size() == 3);
    REQUIRE(verifier.threshold() == 3);
}

TEST_CASE("verify_revocation rejects t-1 valid signatures", "[revocation]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();

    const auto revocation =
        ztm::assemble_revocation(subject, shares_for(members, subject, {0, 1}));
    const auto result = verifier.verify_revocation(revocation);

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 2);
}

TEST_CASE("verify_revocation does not count a duplicate signer twice", "[revocation]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();

    const auto revocation =
        ztm::assemble_revocation(subject, shares_for(members, subject, {0, 1, 1}));
    const auto result = verifier.verify_revocation(revocation);

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 2);
}

TEST_CASE("verify_revocation ignores unknown signers", "[revocation]")
{
    auto members = make_members(3);
    ztm::Node outsider(ztm::generate_keypair());
    auto verifier = make_verifier(members, 2);
    const auto subject = fresh_subject();

    std::vector<ztm::SignerSig> shares{
        ztm::make_revocation_share(members.nodes[0], subject),
        ztm::make_revocation_share(outsider, subject),
    };
    const auto result =
        verifier.verify_revocation(ztm::assemble_revocation(subject, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("verify_revocation ignores tampered signatures", "[revocation]")
{
    auto members = make_members(3);
    auto verifier = make_verifier(members, 2);
    const auto subject = fresh_subject();

    auto tampered = ztm::make_revocation_share(members.nodes[1], subject);
    tampered.sig.front() ^= 0x01;

    std::vector<ztm::SignerSig> shares{
        ztm::make_revocation_share(members.nodes[0], subject),
        tampered,
    };
    const auto result =
        verifier.verify_revocation(ztm::assemble_revocation(subject, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("verify_revocation excludes the subject's own signature", "[revocation]")
{
    auto members = make_members(3);
    auto verifier = make_verifier(members, 2);
    const auto subject = members.nodes[0].identity();

    const auto revocation =
        ztm::assemble_revocation(subject, shares_for(members, subject, {0, 1}));
    const auto result = verifier.verify_revocation(revocation);

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("verify_revocation ignores signatures over a different subject", "[revocation]")
{
    auto members = make_members(3);
    auto verifier = make_verifier(members, 2);
    const auto subject = fresh_subject();
    const auto other_subject = fresh_subject();

    std::vector<ztm::SignerSig> shares{
        ztm::make_revocation_share(members.nodes[0], subject),
        ztm::make_revocation_share(members.nodes[1], other_subject),
    };
    const auto result =
        verifier.verify_revocation(ztm::assemble_revocation(subject, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("oversized revocations are malformed", "[revocation]")
{
    auto members = make_members(1);
    auto verifier = make_verifier(members, 1);

    ztm::Revocation revocation;
    revocation.subject = fresh_subject();
    revocation.sigs.resize(ztm::MAX_SIGS + 1);

    const auto result = verifier.verify_revocation(revocation);

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::malformed_input);
    REQUIRE(result.valid_signatures == 0);
}

TEST_CASE("verifier rejects more than MAX_SIGS members", "[verifier]")
{
    std::set<ztm::PublicKey> members;
    for (std::size_t i = 0; i <= ztm::MAX_SIGS; ++i) {
        members.insert(patterned_key(static_cast<std::uint8_t>(i)));
    }

    const auto created = ztm::Verifier::create(members, 1, 0);

    REQUIRE_FALSE(created);
    REQUIRE(created.error == ztm::VerifierConfigError::too_many_members);
}

TEST_CASE("verifier accepts exactly MAX_SIGS members", "[verifier]")
{
    std::set<ztm::PublicKey> members;
    for (std::size_t i = 0; i < ztm::MAX_SIGS; ++i) {
        members.insert(patterned_key(static_cast<std::uint8_t>(i)));
    }

    const auto created = ztm::Verifier::create(members, ztm::MAX_SIGS, 0);

    REQUIRE(created);
    REQUIRE(created.verifier->threshold() == ztm::MAX_SIGS);
}
