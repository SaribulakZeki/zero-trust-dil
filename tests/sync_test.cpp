#include "ztm/fault_network.hpp"
#include "ztm/faulty_transport.hpp"
#include "ztm/in_memory_transport.hpp"
#include "ztm/member_node.hpp"
#include "ztm/messages.hpp"
#include "ztm/node.hpp"

#include "dropping_transport.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <set>
#include <utility>
#include <vector>

namespace {

using MemberList = std::vector<std::unique_ptr<ztm::MemberNode>>;

std::vector<ztm::Node> make_nodes(std::size_t count)
{
    std::vector<ztm::Node> nodes;
    for (std::size_t i = 0; i < count; ++i) {
        nodes.emplace_back(ztm::generate_keypair());
    }
    return nodes;
}

std::set<ztm::PublicKey> node_keys(const std::vector<ztm::Node>& nodes)
{
    std::set<ztm::PublicKey> keys;
    for (const auto& node : nodes) {
        keys.insert(node.identity());
    }
    return keys;
}

ztm::Certificate make_certificate(std::vector<ztm::Node>& nodes,
                                  const ztm::PublicKey& subject,
                                  std::uint64_t epoch,
                                  std::initializer_list<std::size_t> indexes)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(indexes.size());
    for (const auto index : indexes) {
        shares.push_back(ztm::make_share(nodes[index], subject, epoch));
    }
    return ztm::assemble_certificate(subject, epoch, std::move(shares));
}

ztm::Revocation make_revocation(std::vector<ztm::Node>& nodes,
                                const ztm::PublicKey& subject,
                                std::initializer_list<std::size_t> indexes)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(indexes.size());
    for (const auto index : indexes) {
        shares.push_back(ztm::make_revocation_share(nodes[index], subject));
    }
    return ztm::assemble_revocation(subject, std::move(shares));
}

std::unique_ptr<ztm::MemberNode> make_member(ztm::Node node,
                                             ztm::Transport& transport,
                                             const std::set<ztm::PublicKey>& keys,
                                             std::size_t threshold,
                                             std::uint64_t min_epoch)
{
    auto verifier = ztm::Verifier::create(keys, threshold, min_epoch);
    REQUIRE(verifier);
    return std::make_unique<ztm::MemberNode>(
        std::move(node),
        transport,
        std::move(*verifier.verifier),
        std::set<ztm::PublicKey>{},
        std::set<ztm::PublicKey>{});
}

bool pump(const MemberList& members, std::size_t max_rounds = 100)
{
    for (std::size_t round = 0; round < max_rounds; ++round) {
        std::size_t processed = 0;
        for (const auto& member : members) {
            processed += member->step();
        }
        if (processed == 0) {
            return true;
        }
    }
    return false;
}

bool digests_equal(const MemberList& members)
{
    if (members.empty()) {
        return true;
    }
    const auto expected = members.front()->view().digest();
    return std::all_of(members.begin(), members.end(), [&](const auto& member) {
        return member->view().digest() == expected;
    });
}

std::size_t count_revoked(const MemberList& members, const ztm::PublicKey& subject)
{
    return static_cast<std::size_t>(
        std::count_if(members.begin(), members.end(), [&](const auto& member) {
            return member->view().is_revoked(subject);
        }));
}

} // namespace

TEST_CASE("two diverged members converge after an explicit sync", "[sync]")
{
    auto nodes = make_nodes(3);
    const auto keys = node_keys(nodes);
    constexpr std::uint64_t kEpoch = 1;

    const auto first_subject = ztm::generate_keypair().public_key;
    const auto second_subject = ztm::generate_keypair().public_key;
    const auto revoked_subject = ztm::generate_keypair().public_key;

    const auto first_certificate_a = make_certificate(nodes, first_subject, kEpoch, {0, 1});
    const auto first_certificate_b = make_certificate(nodes, first_subject, kEpoch, {1, 2});
    const auto second_certificate = make_certificate(nodes, second_subject, kEpoch, {0, 2});
    const auto revocation = make_revocation(nodes, revoked_subject, {0, 1});

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport first_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport second_transport(hub, nodes[1].identity());
    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);

    auto first = make_member(std::move(nodes[0]), first_transport, keys, 2, 0);
    auto second = make_member(std::move(nodes[1]), second_transport, keys, 2, 0);
    MemberList members;
    members.push_back(std::move(first));
    members.push_back(std::move(second));

    injector.send(members[0]->identity(),
                  ztm::encode_message(ztm::CertMsg{first_certificate_a}));
    injector.send(members[0]->identity(),
                  ztm::encode_message(ztm::RevocationMsg{revocation}));
    injector.send(members[1]->identity(),
                  ztm::encode_message(ztm::CertMsg{first_certificate_b}));
    injector.send(members[1]->identity(),
                  ztm::encode_message(ztm::CertMsg{second_certificate}));

    REQUIRE(members[0]->step() == 2);
    REQUIRE(members[1]->step() == 2);
    REQUIRE(members[0]->view().digest() != members[1]->view().digest());

    members[0]->request_sync();
    REQUIRE(pump(members));

    REQUIRE(members[0]->view().digest() == members[1]->view().digest());
    REQUIRE(members[0]->view().members() == members[1]->view().members());
    REQUIRE(members[0]->view().is_revoked(revoked_subject));
    REQUIRE(members[1]->view().is_revoked(revoked_subject));
    REQUIRE(members[0]->view().is_member(first_subject));
    REQUIRE(members[1]->view().is_member(first_subject));
    REQUIRE(members[0]->view().is_member(second_subject));
    REQUIRE(members[1]->view().is_member(second_subject));
}

TEST_CASE("equal digests produce no sync reply traffic", "[sync]")
{
    auto nodes = make_nodes(3);
    const auto keys = node_keys(nodes);

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport first_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport second_transport(hub, nodes[1].identity());

    auto first = make_member(std::move(nodes[0]), first_transport, keys, 2, 0);
    auto second = make_member(std::move(nodes[1]), second_transport, keys, 2, 0);
    MemberList members;
    members.push_back(std::move(first));
    members.push_back(std::move(second));

    REQUIRE(members[0]->view().digest() == members[1]->view().digest());

    members[0]->request_sync();
    REQUIRE(members[1]->step() == 1);

    REQUIRE_FALSE(first_transport.try_receive().has_value());
}

TEST_CASE("only the first SYNC_REQ from one sender in a batch is answered", "[sync]")
{
    auto nodes = make_nodes(3);
    const auto keys = node_keys(nodes);

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport member_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport sender_transport(hub, nodes[1].identity());

    auto member = make_member(std::move(nodes[0]), member_transport, keys, 2, 0);

    ztm::SyncReq request;
    request.digest.fill(0);
    const auto bytes = ztm::encode_message(request);
    for (std::size_t i = 0; i < 50; ++i) {
        sender_transport.send(member->identity(), bytes);
    }

    REQUIRE(member->step() == 50);

    std::size_t replies = 0;
    while (auto envelope = sender_transport.try_receive()) {
        const auto decoded = ztm::decode_message(envelope->bytes);
        REQUIRE(decoded);
        REQUIRE(std::holds_alternative<ztm::SyncReq>(decoded.message));
        ++replies;
    }
    REQUIRE(replies == 1);
}

TEST_CASE("a sync reply is capped at 64 items plus the responder digest", "[sync]")
{
    auto nodes = make_nodes(2);
    const auto keys = node_keys(nodes);
    constexpr std::uint64_t kEpoch = 1;

    std::vector<ztm::Revocation> revocations;
    revocations.reserve(65);
    for (std::size_t i = 0; i < 65; ++i) {
        revocations.push_back(make_revocation(
            nodes, ztm::generate_keypair().public_key, {1}));
    }

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport responder_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport requester_transport(hub, nodes[1].identity());
    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);

    auto responder = make_member(std::move(nodes[0]), responder_transport, keys, 1, kEpoch);

    for (const auto& revocation : revocations) {
        injector.send(responder->identity(),
                      ztm::encode_message(ztm::RevocationMsg{revocation}));
    }
    REQUIRE(responder->step() == 65);
    REQUIRE(responder->view().revocations().size() == 65);

    ztm::SyncReq request;
    request.digest.fill(0);
    requester_transport.send(responder->identity(), ztm::encode_message(request));
    REQUIRE(responder->step() == 1);

    std::size_t revocation_count = 0;
    std::size_t sync_count = 0;
    std::size_t total = 0;
    while (auto envelope = requester_transport.try_receive()) {
        const auto decoded = ztm::decode_message(envelope->bytes);
        REQUIRE(decoded);
        if (std::holds_alternative<ztm::RevocationMsg>(decoded.message)) {
            ++revocation_count;
        } else if (std::holds_alternative<ztm::SyncReq>(decoded.message)) {
            ++sync_count;
        }
        ++total;
    }

    REQUIRE(total == 65);
    REQUIRE(revocation_count == 64);
    REQUIRE(sync_count == 1);
}

TEST_CASE("sync replies put revocations before certificates", "[sync]")
{
    auto nodes = make_nodes(2);
    const auto keys = node_keys(nodes);
    constexpr std::uint64_t kEpoch = 1;
    const auto revoked_subject = ztm::generate_keypair().public_key;
    const auto first_subject = ztm::generate_keypair().public_key;
    const auto second_subject = ztm::generate_keypair().public_key;
    const auto revocation = make_revocation(nodes, revoked_subject, {0});
    const auto first_certificate = make_certificate(nodes, first_subject, kEpoch, {0});
    const auto second_certificate = make_certificate(nodes, second_subject, kEpoch, {0});

    std::vector<ztm::PublicKey> expected_subjects{first_subject, second_subject};
    std::sort(expected_subjects.begin(), expected_subjects.end());

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport responder_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport requester_transport(hub, nodes[1].identity());
    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);

    auto responder = make_member(std::move(nodes[0]), responder_transport, keys, 1, kEpoch);

    injector.send(responder->identity(),
                  ztm::encode_message(ztm::RevocationMsg{revocation}));
    injector.send(responder->identity(),
                  ztm::encode_message(ztm::CertMsg{first_certificate}));
    injector.send(responder->identity(),
                  ztm::encode_message(ztm::CertMsg{second_certificate}));
    REQUIRE(responder->step() == 3);

    ztm::SyncReq request;
    request.digest.fill(0);
    requester_transport.send(responder->identity(), ztm::encode_message(request));
    REQUIRE(responder->step() == 1);

    const auto first_reply = requester_transport.try_receive();
    REQUIRE(first_reply.has_value());
    const auto first_decoded = ztm::decode_message(first_reply->bytes);
    REQUIRE(first_decoded);
    REQUIRE(std::holds_alternative<ztm::RevocationMsg>(first_decoded.message));

    std::vector<ztm::PublicKey> reply_subjects;
    while (auto envelope = requester_transport.try_receive()) {
        const auto decoded = ztm::decode_message(envelope->bytes);
        REQUIRE(decoded);
        if (const auto* cert = std::get_if<ztm::CertMsg>(&decoded.message)) {
            reply_subjects.push_back(cert->certificate.subject);
        } else {
            REQUIRE(std::holds_alternative<ztm::SyncReq>(decoded.message));
        }
    }
    REQUIRE(reply_subjects == expected_subjects);
}

TEST_CASE("SYNC_REQ from a non-member is ignored", "[sync][security]")
{
    auto nodes = make_nodes(2);
    const auto keys = node_keys(nodes);

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport member_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);

    auto member = make_member(std::move(nodes[0]), member_transport, keys, 1, 0);

    ztm::SyncReq request;
    request.digest.fill(0);
    injector.send(member->identity(), ztm::encode_message(request));
    REQUIRE(member->step() == 1);

    REQUIRE_FALSE(injector.try_receive().has_value());
}

TEST_CASE("SYNC_REQ from a revoked sender is ignored", "[sync][security]")
{
    auto nodes = make_nodes(2);
    const auto keys = node_keys(nodes);
    const auto revocation = make_revocation(nodes, nodes[1].identity(), {0});

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport member_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport revoked_transport(hub, nodes[1].identity());
    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);

    auto member = make_member(std::move(nodes[0]), member_transport, keys, 1, 0);

    injector.send(member->identity(),
                  ztm::encode_message(ztm::RevocationMsg{revocation}));
    REQUIRE(member->step() == 1);
    REQUIRE(member->view().is_revoked(nodes[1].identity()));

    ztm::SyncReq request;
    request.digest.fill(0);
    revoked_transport.send(member->identity(), ztm::encode_message(request));
    REQUIRE(member->step() == 1);

    REQUIRE_FALSE(revoked_transport.try_receive().has_value());
}

TEST_CASE("a revocation known by two members reaches all five through sync", "[sync]")
{
    auto nodes = make_nodes(5);
    const auto keys = node_keys(nodes);
    const auto revoked_subject = ztm::generate_keypair().public_key;
    const auto revocation = make_revocation(nodes, revoked_subject, {0, 1, 2});

    ztm::InMemoryHub hub;
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> transports;
    MemberList members;
    for (auto& node : nodes) {
        transports.push_back(
            std::make_unique<ztm::InMemoryTransport>(hub, node.identity()));
    }
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        members.push_back(make_member(std::move(nodes[i]), *transports[i], keys, 3, 0));
    }

    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);
    ztm_test::DroppingTransport drop_fourth(injector, members[4]->identity(), 1);
    ztm_test::DroppingTransport drop_third(drop_fourth, members[3]->identity(), 1);
    ztm_test::DroppingTransport drop_second(drop_third, members[2]->identity(), 1);

    const auto bytes = ztm::encode_message(ztm::RevocationMsg{revocation});
    for (const auto& member : members) {
        drop_second.send(member->identity(), bytes);
    }

    for (const auto& member : members) {
        member->step();
    }
    REQUIRE(count_revoked(members, revoked_subject) == 2);

    bool converged = false;
    for (std::size_t round = 0; round < 50; ++round) {
        for (const auto& member : members) {
            member->request_sync();
        }
        for (const auto& member : members) {
            member->step();
        }
        if (count_revoked(members, revoked_subject) == members.size() &&
            digests_equal(members)) {
            converged = true;
            break;
        }
    }

    REQUIRE(converged);
    for (const auto& member : members) {
        REQUIRE(member->view().is_revoked(revoked_subject));
    }
    REQUIRE(digests_equal(members));
}

TEST_CASE("repeated sync converges five members under 30 percent loss", "[sync][fault]")
{
    auto nodes = make_nodes(5);
    const auto keys = node_keys(nodes);
    constexpr std::uint64_t kEpoch = 1;
    const auto certificate_subject = ztm::generate_keypair().public_key;
    const auto revoked_subject = ztm::generate_keypair().public_key;
    const auto certificate = make_certificate(nodes, certificate_subject, kEpoch, {0, 1, 2});
    const auto revocation = make_revocation(nodes, revoked_subject, {0, 1, 2});

    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{0x5eed1234ULL, 300, 0, 0});
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> inner;
    std::vector<std::unique_ptr<ztm::FaultyTransport>> faulty;
    MemberList members;
    for (auto& node : nodes) {
        const auto identity = node.identity();
        inner.push_back(std::make_unique<ztm::InMemoryTransport>(hub, identity));
        faulty.push_back(std::make_unique<ztm::FaultyTransport>(
            *inner.back(), net, identity, clock));
    }
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        members.push_back(make_member(std::move(nodes[i]), *faulty[i], keys, 3, 0));
    }

    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);
    injector.send(members[0]->identity(),
                  ztm::encode_message(ztm::RevocationMsg{revocation}));
    injector.send(members[1]->identity(),
                  ztm::encode_message(ztm::CertMsg{certificate}));
    for (const auto& member : members) {
        member->step();
    }
    REQUIRE(members[0]->view().is_revoked(revoked_subject));
    REQUIRE(members[1]->view().is_member(certificate_subject));
    REQUIRE_FALSE(digests_equal(members));

    bool converged = false;
    for (std::size_t tick = 0; tick < 2000; ++tick) {
        if (tick % 3 == 0) {
            for (const auto& member : members) {
                member->request_sync();
            }
        }
        for (const auto& member : members) {
            member->step();
        }
        if (digests_equal(members) &&
            count_revoked(members, revoked_subject) == members.size() &&
            std::all_of(members.begin(), members.end(), [&](const auto& member) {
                return member->view().is_member(certificate_subject);
            })) {
            converged = true;
            break;
        }
    }

    REQUIRE(converged);
    REQUIRE(digests_equal(members));
}
