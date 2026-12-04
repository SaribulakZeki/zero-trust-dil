#include "ztm/membership.hpp"

#include "ztm/node.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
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

ztm::Certificate make_certificate(TestMembers& members,
                                  const ztm::PublicKey& subject,
                                  std::uint64_t epoch,
                                  std::initializer_list<std::size_t> indexes)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(indexes.size());
    for (const auto index : indexes) {
        shares.push_back(ztm::make_share(members.nodes[index], subject, epoch));
    }
    return ztm::assemble_certificate(subject, epoch, std::move(shares));
}

ztm::Revocation make_revocation(TestMembers& members,
                                const ztm::PublicKey& subject,
                                std::initializer_list<std::size_t> indexes)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(indexes.size());
    for (const auto index : indexes) {
        shares.push_back(ztm::make_revocation_share(members.nodes[index], subject));
    }
    return ztm::assemble_revocation(subject, std::move(shares));
}

struct InstallItem {
    enum class Kind {
        certificate,
        revocation,
    };

    Kind kind = Kind::certificate;
    ztm::Certificate certificate;
    ztm::Revocation revocation;
};

ztm::InstallResult install_item(ztm::MembershipView& view, const InstallItem& item)
{
    return item.kind == InstallItem::Kind::certificate
               ? view.install_certificate(item.certificate)
               : view.install_revocation(item.revocation);
}

} // namespace

TEST_CASE("revocation wins over a certificate in either install order", "[membership]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();
    const auto certificate = make_certificate(members, subject, 1, {0, 1, 2});
    const auto revocation = make_revocation(members, subject, {1, 2, 3});

    ztm::MembershipView certificate_first(verifier);
    REQUIRE(certificate_first.install_certificate(certificate).status ==
            ztm::InstallStatus::installed);
    REQUIRE(certificate_first.is_member(subject));
    REQUIRE_FALSE(certificate_first.is_revoked(subject));

    REQUIRE(certificate_first.install_revocation(revocation).status ==
            ztm::InstallStatus::installed);
    REQUIRE(certificate_first.is_revoked(subject));
    REQUIRE_FALSE(certificate_first.is_member(subject));
    REQUIRE(certificate_first.members().empty());

    ztm::MembershipView revocation_first(verifier);
    REQUIRE(revocation_first.install_revocation(revocation).status ==
            ztm::InstallStatus::installed);
    REQUIRE(revocation_first.install_certificate(certificate).status ==
            ztm::InstallStatus::installed);
    REQUIRE(revocation_first.is_revoked(subject));
    REQUIRE_FALSE(revocation_first.is_member(subject));

    REQUIRE(certificate_first.digest() == revocation_first.digest());
    REQUIRE(certificate_first.members() == revocation_first.members());
}

TEST_CASE("revoking a signer drops an exactly-t certificate and an extra signature restores it",
          "[membership]")
{
    auto members = make_members(5);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();
    const auto revoked_signer = members.nodes[0].identity();

    ztm::MembershipView view(verifier);
    REQUIRE(view.install_certificate(make_certificate(members, subject, 1, {0, 1, 2})).status ==
            ztm::InstallStatus::installed);
    REQUIRE(view.is_member(subject));

    REQUIRE(view.install_revocation(make_revocation(members, revoked_signer, {1, 2, 3})).status ==
            ztm::InstallStatus::installed);
    REQUIRE(view.is_revoked(revoked_signer));
    REQUIRE_FALSE(view.is_member(subject));

    REQUIRE(view.install_certificate(make_certificate(members, subject, 1, {1, 3, 4})).status ==
            ztm::InstallStatus::installed);
    REQUIRE(view.is_member(subject));
}

TEST_CASE("a revoked subject is not re-admitted by a new certificate", "[membership]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();
    const auto revocation = make_revocation(members, subject, {0, 1, 2});
    const auto certificate = make_certificate(members, subject, 2, {0, 1, 2});

    ztm::MembershipView view(verifier);
    REQUIRE(view.install_revocation(revocation).status == ztm::InstallStatus::installed);
    REQUIRE(view.install_certificate(certificate).status == ztm::InstallStatus::installed);

    REQUIRE(view.is_revoked(subject));
    REQUIRE_FALSE(view.is_member(subject));
    REQUIRE(view.members().empty());
}

TEST_CASE("installing the same item twice is a no-op", "[membership]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();
    const auto certificate = make_certificate(members, subject, 1, {0, 1, 2});

    ztm::MembershipView view(verifier);
    REQUIRE(view.install_certificate(certificate).status == ztm::InstallStatus::installed);

    const auto certificate_digest = view.digest();
    const auto certificate_members = view.members();

    REQUIRE(view.install_certificate(certificate).status == ztm::InstallStatus::unchanged);
    REQUIRE(view.digest() == certificate_digest);
    REQUIRE(view.members() == certificate_members);

    const auto revocation = make_revocation(members, subject, {0, 1, 2});
    REQUIRE(view.install_revocation(revocation).status == ztm::InstallStatus::installed);
    const auto revocation_digest = view.digest();

    REQUIRE(view.install_revocation(revocation).status == ztm::InstallStatus::unchanged);
    REQUIRE(view.digest() == revocation_digest);
    REQUIRE_FALSE(view.is_member(subject));
}

TEST_CASE("rejected items leave the view unchanged", "[membership]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();

    ztm::MembershipView view(verifier);
    const auto empty_digest = view.digest();

    const auto weak_certificate = make_certificate(members, subject, 1, {0, 1});
    const auto certificate_result = view.install_certificate(weak_certificate);
    REQUIRE_FALSE(certificate_result);
    REQUIRE(certificate_result.status == ztm::InstallStatus::rejected);
    REQUIRE(certificate_result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE_FALSE(view.is_member(subject));
    REQUIRE(view.digest() == empty_digest);

    const auto weak_revocation = make_revocation(members, subject, {0, 1});
    const auto revocation_result = view.install_revocation(weak_revocation);
    REQUIRE_FALSE(revocation_result);
    REQUIRE(revocation_result.status == ztm::InstallStatus::rejected);
    REQUIRE(revocation_result.error == ztm::VerificationError::insufficient_signatures);
    REQUIRE_FALSE(view.is_revoked(subject));
    REQUIRE(view.digest() == empty_digest);

    ztm::Certificate oversized_certificate;
    oversized_certificate.subject = subject;
    oversized_certificate.epoch = 1;
    oversized_certificate.sigs.resize(ztm::MAX_SIGS + 1);
    const auto oversized_certificate_result = view.install_certificate(oversized_certificate);
    REQUIRE_FALSE(oversized_certificate_result);
    REQUIRE(oversized_certificate_result.error == ztm::VerificationError::malformed_input);

    ztm::Revocation oversized_revocation;
    oversized_revocation.subject = subject;
    oversized_revocation.sigs.resize(ztm::MAX_SIGS + 1);
    const auto oversized_revocation_result = view.install_revocation(oversized_revocation);
    REQUIRE_FALSE(oversized_revocation_result);
    REQUIRE(oversized_revocation_result.error == ztm::VerificationError::malformed_input);

    REQUIRE(view.digest() == empty_digest);
}

TEST_CASE("installs merge only verified shares", "[membership]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto subject = fresh_subject();
    const auto other_subject = fresh_subject();
    ztm::Node outsider(ztm::generate_keypair());

    ztm::MembershipView view(verifier);

    auto revocation = make_revocation(members, subject, {0, 1, 2});
    revocation.sigs.push_back(ztm::make_revocation_share(outsider, subject));
    const auto duplicate_revocation = revocation.sigs.front();
    revocation.sigs.push_back(duplicate_revocation);

    REQUIRE(view.install_revocation(revocation).status == ztm::InstallStatus::installed);
    const auto stored_revocations = view.revocations();
    REQUIRE(stored_revocations.size() == 1);
    REQUIRE(stored_revocations[0].sigs.size() == 3);

    auto certificate = make_certificate(members, other_subject, 1, {0, 1, 2});
    certificate.sigs.push_back(ztm::make_share(outsider, other_subject, 1));
    const auto duplicate_certificate = certificate.sigs.front();
    certificate.sigs.push_back(duplicate_certificate);

    REQUIRE(view.install_certificate(certificate).status == ztm::InstallStatus::installed);
    const auto stored_certificates = view.certificates();
    REQUIRE(stored_certificates.size() == 1);
    REQUIRE(stored_certificates[0].sigs.size() == 3);
    REQUIRE(view.is_member(other_subject));
}

TEST_CASE("stored state is returned in deterministic order", "[membership]")
{
    auto members = make_members(4);
    auto verifier = make_verifier(members, 3);
    const auto first_subject = fresh_subject();
    const auto second_subject = fresh_subject();

    ztm::MembershipView view(verifier);
    REQUIRE(view.install_certificate(make_certificate(members, first_subject, 2, {0, 1, 2})).status ==
            ztm::InstallStatus::installed);
    REQUIRE(view.install_certificate(make_certificate(members, first_subject, 1, {0, 1, 2})).status ==
            ztm::InstallStatus::installed);
    REQUIRE(view.install_certificate(make_certificate(members, second_subject, 1, {1, 2, 3})).status ==
            ztm::InstallStatus::installed);

    const auto certificates = view.certificates();
    REQUIRE(certificates.size() == 3);
    for (std::size_t i = 1; i < certificates.size(); ++i) {
        const auto& previous = certificates[i - 1];
        const auto& current = certificates[i];
        REQUIRE((previous.subject < current.subject ||
                 (previous.subject == current.subject && previous.epoch <= current.epoch)));
    }
    for (const auto& certificate : certificates) {
        REQUIRE(std::is_sorted(certificate.sigs.begin(),
                               certificate.sigs.end(),
                               [](const auto& left, const auto& right) {
                                   return left.signer < right.signer;
                               }));
    }

    REQUIRE(view.install_revocation(make_revocation(members, second_subject, {0, 1, 2})).status ==
            ztm::InstallStatus::installed);
    REQUIRE(view.install_revocation(make_revocation(members, first_subject, {0, 1, 2})).status ==
            ztm::InstallStatus::installed);

    const auto revocations = view.revocations();
    REQUIRE(revocations.size() == 2);
    for (std::size_t i = 1; i < revocations.size(); ++i) {
        REQUIRE(revocations[i - 1].subject < revocations[i].subject);
    }
    for (const auto& revocation : revocations) {
        REQUIRE(std::is_sorted(revocation.sigs.begin(),
                               revocation.sigs.end(),
                               [](const auto& left, const auto& right) {
                                   return left.signer < right.signer;
                               }));
    }
}

TEST_CASE("all 120 install permutations produce the same view", "[membership]")
{
    auto members = make_members(5);
    auto verifier = make_verifier(members, 3);
    const auto subject_a = fresh_subject();
    const auto subject_b = fresh_subject();

    std::vector<InstallItem> items;
    items.push_back({InstallItem::Kind::certificate,
                     make_certificate(members, subject_a, 1, {0, 1, 2}),
                     {}});
    items.push_back({InstallItem::Kind::certificate,
                     make_certificate(members, subject_b, 1, {1, 2, 3}),
                     {}});
    items.push_back({InstallItem::Kind::revocation,
                     {},
                     make_revocation(members, subject_a, {2, 3, 4})});
    items.push_back({InstallItem::Kind::revocation,
                     {},
                     make_revocation(members, members.nodes[0].identity(), {1, 2, 3})});
    items.push_back({InstallItem::Kind::certificate,
                     make_certificate(members, subject_a, 1, {2, 3, 4}),
                     {}});

    std::vector<std::size_t> order{0, 1, 2, 3, 4};

    ztm::MembershipView baseline(verifier);
    for (const auto index : order) {
        REQUIRE(install_item(baseline, items[index]).status == ztm::InstallStatus::installed);
    }

    const auto expected_digest = baseline.digest();
    const auto expected_members = baseline.members();
    REQUIRE(expected_members.size() == 1);
    REQUIRE(expected_members[0] == subject_b);

    std::size_t permutations = 0;
    do {
        ztm::MembershipView view(verifier);
        for (const auto index : order) {
            REQUIRE(install_item(view, items[index]).status == ztm::InstallStatus::installed);
        }
        REQUIRE(view.digest() == expected_digest);
        REQUIRE(view.members() == expected_members);
        ++permutations;
    } while (std::next_permutation(order.begin(), order.end()));

    REQUIRE(permutations == 120);
}
