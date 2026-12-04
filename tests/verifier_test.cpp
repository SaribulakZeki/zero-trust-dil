#include "ztm/verifier.hpp"

#include "ztm/node.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <set>
#include <utility>
#include <vector>

namespace {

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

ztm::Verifier make_verifier(const TestMembers& members,
                            std::size_t threshold,
                            std::uint64_t min_epoch)
{
    auto created = ztm::Verifier::create(members.keys, threshold, min_epoch);
    REQUIRE(created);
    return std::move(*created.verifier);
}

ztm::PublicKey fresh_subject()
{
    return ztm::generate_keypair().public_key;
}

} // namespace

TEST_CASE("verifier accepts exactly t valid signatures", "[verifier]")
{
    auto members = make_members(4);
    const auto subject = fresh_subject();
    constexpr std::uint64_t epoch = 10;

    std::vector<ztm::SignerSig> shares;
    for (std::size_t i = 0; i < 3; ++i) {
        shares.push_back(ztm::make_share(members.nodes[i], subject, epoch));
    }

    auto verifier = make_verifier(members, 3, epoch);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE(result);
    REQUIRE(result.error == ztm::VerificationError::none);
    REQUIRE(result.valid_signatures == 3);
}

TEST_CASE("verifier rejects t-1 valid signatures", "[verifier]")
{
    auto members = make_members(4);
    const auto subject = fresh_subject();
    constexpr std::uint64_t epoch = 10;

    std::vector<ztm::SignerSig> shares;
    for (std::size_t i = 0; i < 2; ++i) {
        shares.push_back(ztm::make_share(members.nodes[i], subject, epoch));
    }

    auto verifier = make_verifier(members, 3, 0);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 2);
}

TEST_CASE("duplicate signer entries do not inflate the count", "[verifier]")
{
    auto members = make_members(4);
    const auto subject = fresh_subject();
    constexpr std::uint64_t epoch = 10;

    const auto duplicate = ztm::make_share(members.nodes[1], subject, epoch);
    std::vector<ztm::SignerSig> shares{
        ztm::make_share(members.nodes[0], subject, epoch),
        duplicate,
        duplicate,
    };

    auto verifier = make_verifier(members, 3, 0);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 2);
}

TEST_CASE("unknown signers are ignored", "[verifier]")
{
    auto members = make_members(3);
    ztm::Node outsider(ztm::generate_keypair());
    const auto subject = fresh_subject();
    constexpr std::uint64_t epoch = 10;

    std::vector<ztm::SignerSig> shares{
        ztm::make_share(members.nodes[0], subject, epoch),
        ztm::make_share(outsider, subject, epoch),
    };

    auto verifier = make_verifier(members, 2, 0);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("tampered signatures are ignored", "[verifier]")
{
    auto members = make_members(3);
    const auto subject = fresh_subject();
    constexpr std::uint64_t epoch = 10;

    auto tampered = ztm::make_share(members.nodes[1], subject, epoch);
    tampered.sig.front() ^= 0x01;

    std::vector<ztm::SignerSig> shares{
        ztm::make_share(members.nodes[0], subject, epoch),
        tampered,
    };

    auto verifier = make_verifier(members, 2, 0);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("signatures over a different subject are ignored", "[verifier]")
{
    auto members = make_members(3);
    const auto subject = fresh_subject();
    const auto other_subject = fresh_subject();
    constexpr std::uint64_t epoch = 10;

    std::vector<ztm::SignerSig> shares{
        ztm::make_share(members.nodes[0], subject, epoch),
        ztm::make_share(members.nodes[1], other_subject, epoch),
    };

    auto verifier = make_verifier(members, 2, 0);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("signatures over a different epoch are ignored", "[verifier]")
{
    auto members = make_members(3);
    const auto subject = fresh_subject();
    constexpr std::uint64_t epoch = 10;

    std::vector<ztm::SignerSig> shares{
        ztm::make_share(members.nodes[0], subject, epoch),
        ztm::make_share(members.nodes[1], subject, epoch + 1),
    };

    auto verifier = make_verifier(members, 2, 0);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("subject self-signatures are not counted", "[verifier]")
{
    auto members = make_members(3);
    const auto subject = members.nodes[0].identity();
    constexpr std::uint64_t epoch = 10;

    std::vector<ztm::SignerSig> shares{
        ztm::make_share(members.nodes[0], subject, epoch),
        ztm::make_share(members.nodes[1], subject, epoch),
    };

    auto verifier = make_verifier(members, 2, 0);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE(result.valid_signatures == 1);
}

TEST_CASE("stale epochs are rejected", "[verifier]")
{
    auto members = make_members(3);
    const auto subject = fresh_subject();
    constexpr std::uint64_t epoch = 5;

    std::vector<ztm::SignerSig> shares{
        ztm::make_share(members.nodes[0], subject, epoch),
        ztm::make_share(members.nodes[1], subject, epoch),
    };

    auto verifier = make_verifier(members, 2, epoch + 1);
    const auto result =
        verifier.verify_certificate(ztm::assemble_certificate(subject, epoch, std::move(shares)));

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::stale_epoch);
    REQUIRE(result.valid_signatures == 0);
}

TEST_CASE("oversized certificates are malformed", "[verifier]")
{
    auto members = make_members(1);
    const auto subject = fresh_subject();

    ztm::Certificate certificate;
    certificate.subject = subject;
    certificate.epoch = 1;
    certificate.sigs.resize(ztm::MAX_SIGS + 1);

    auto verifier = make_verifier(members, 1, 0);
    const auto result = verifier.verify_certificate(certificate);

    REQUIRE_FALSE(result);
    REQUIRE(result.error == ztm::VerificationError::malformed_input);
    REQUIRE(result.valid_signatures == 0);
}

TEST_CASE("verifier rejects an invalid threshold at construction", "[verifier]")
{
    auto members = make_members(3);

    const auto zero_threshold = ztm::Verifier::create(members.keys, 0, 0);
    REQUIRE_FALSE(zero_threshold);
    REQUIRE(zero_threshold.error == ztm::VerifierConfigError::invalid_threshold);

    const auto too_high = ztm::Verifier::create(members.keys, members.keys.size() + 1, 0);
    REQUIRE_FALSE(too_high);
    REQUIRE(too_high.error == ztm::VerifierConfigError::invalid_threshold);
}

TEST_CASE("verifier exposes its configured minimum epoch", "[verifier]")
{
    auto members = make_members(2);
    auto verifier = make_verifier(members, 1, 42);

    REQUIRE(verifier.min_epoch() == 42);
}

TEST_CASE("verifier exposes the genesis member set read-only", "[verifier]")
{
    auto members = make_members(3);
    auto verifier = make_verifier(members, 2, 0);

    REQUIRE(verifier.members() == members.keys);
    REQUIRE(verifier.threshold() == 2);
}
