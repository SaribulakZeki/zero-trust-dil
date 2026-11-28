#include "ztm/joiner.hpp"

#include "ztm/in_memory_transport.hpp"
#include "ztm/member_node.hpp"
#include "ztm/node.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

using MemberList = std::vector<std::unique_ptr<ztm::MemberNode>>;

bool pump(const MemberList& members, ztm::Joiner* joiner)
{
    constexpr std::size_t kMaxRounds = 100;
    for (std::size_t round = 0; round < kMaxRounds; ++round) {
        std::size_t processed = 0;
        if (joiner != nullptr) {
            processed += joiner->step();
        }
        for (const auto& member : members) {
            processed += member->step();
        }
        if (processed == 0) {
            return true;
        }
    }
    return false;
}

std::size_t distinct_signers(const ztm::Certificate& certificate)
{
    std::set<ztm::PublicKey> signers;
    for (const auto& entry : certificate.sigs) {
        signers.insert(entry.signer);
    }
    return signers.size();
}

struct TestNet {
    ztm::InMemoryHub hub;
    std::uint64_t epoch = 7;
    std::set<ztm::PublicKey> member_keys;
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_transports;
    MemberList members;
    std::unique_ptr<ztm::InMemoryTransport> joiner_transport;
    std::unique_ptr<ztm::Joiner> joiner;
    ztm::PublicKey subject{};

    TestNet(std::size_t member_count, std::size_t threshold, std::size_t responders, bool allow_subject)
    {
        std::vector<ztm::Node> member_nodes;
        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = ztm::generate_keypair();
            member_keys.insert(keypair.public_key);
            member_nodes.emplace_back(std::move(keypair));
        }

        for (auto& node : member_nodes) {
            member_transports.push_back(
                std::make_unique<ztm::InMemoryTransport>(hub, node.identity()));
        }

        ztm::Node joiner_node(ztm::generate_keypair());
        subject = joiner_node.identity();
        joiner_transport = std::make_unique<ztm::InMemoryTransport>(hub, subject);

        std::set<ztm::PublicKey> allowlist;
        if (allow_subject) {
            allowlist.insert(subject);
        }

        for (std::size_t i = 0; i < responders; ++i) {
            auto verifier = ztm::Verifier::create(member_keys, threshold, epoch);
            REQUIRE(verifier);
            members.push_back(std::make_unique<ztm::MemberNode>(
                std::move(member_nodes[i]),
                *member_transports[i],
                std::move(*verifier.verifier),
                allowlist));
        }

        joiner = std::make_unique<ztm::Joiner>(
            std::move(joiner_node), *joiner_transport, member_keys, threshold, epoch);
    }

    void send_join_req_to_responders()
    {
        const auto bytes = ztm::encode_message(ztm::JoinReq{subject, epoch});
        for (const auto& member : members) {
            joiner_transport->send(member->identity(), bytes);
        }
    }
};

struct JoinerFixture {
    ztm::InMemoryHub hub;
    std::vector<ztm::Node> members;
    std::set<ztm::PublicKey> member_keys;
    std::unique_ptr<ztm::InMemoryTransport> joiner_transport;
    std::unique_ptr<ztm::InMemoryTransport> injector;
    std::unique_ptr<ztm::Joiner> joiner;
    ztm::PublicKey subject{};
    std::uint64_t epoch = 0;

    JoinerFixture(std::size_t member_count, std::size_t threshold, std::uint64_t epoch_value)
        : epoch(epoch_value)
    {
        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = ztm::generate_keypair();
            member_keys.insert(keypair.public_key);
            members.emplace_back(std::move(keypair));
        }

        ztm::Node node(ztm::generate_keypair());
        subject = node.identity();
        joiner_transport = std::make_unique<ztm::InMemoryTransport>(hub, subject);
        injector = std::make_unique<ztm::InMemoryTransport>(hub, ztm::generate_keypair().public_key);
        joiner = std::make_unique<ztm::Joiner>(
            std::move(node), *joiner_transport, member_keys, threshold, epoch);
    }

    void send_share(const ztm::Share& share)
    {
        injector->send(subject, ztm::encode_message(share));
    }

    ztm::Share share_from(std::size_t index)
    {
        return ztm::Share{subject, epoch, ztm::make_share(members[index], subject, epoch)};
    }
};

} // namespace

TEST_CASE("a joiner collects t shares and every member admits the certificate", "[join]")
{
    TestNet net(5, 3, 5, true);
    net.joiner->start();
    REQUIRE(pump(net.members, net.joiner.get()));

    REQUIRE(net.joiner->joined());
    REQUIRE(net.joiner->certificate().has_value());
    const auto& certificate = *net.joiner->certificate();
    REQUIRE(certificate.subject == net.subject);
    REQUIRE(certificate.epoch == net.epoch);
    REQUIRE(certificate.sigs.size() >= 3);
    REQUIRE(distinct_signers(certificate) == certificate.sigs.size());

    auto verifier = ztm::Verifier::create(net.member_keys, 3, net.epoch);
    REQUIRE(verifier);
    REQUIRE(verifier.verifier->verify_certificate(certificate));

    for (const auto& member : net.members) {
        REQUIRE(member->admitted().count(net.subject) == 1);
        REQUIRE(member->admitted().at(net.subject).sigs.size() == certificate.sigs.size());
    }
}

TEST_CASE("a silent member does not prevent admission", "[join]")
{
    TestNet net(5, 3, 4, true);
    net.joiner->start();
    REQUIRE(pump(net.members, net.joiner.get()));

    REQUIRE(net.joiner->joined());
    REQUIRE(net.joiner->certificate().has_value());
    for (const auto& member : net.members) {
        REQUIRE(member->admitted().count(net.subject) == 1);
    }
}

TEST_CASE("t-1 responsive members cannot admit a subject", "[join]")
{
    TestNet net(5, 3, 2, true);
    net.joiner->start();
    REQUIRE(pump(net.members, net.joiner.get()));

    REQUIRE_FALSE(net.joiner->joined());
    REQUIRE_FALSE(net.joiner->certificate().has_value());
    for (const auto& member : net.members) {
        REQUIRE(member->admitted().empty());
    }
}

TEST_CASE("a subject outside the allowlist receives no shares", "[join]")
{
    TestNet net(5, 3, 5, false);
    net.joiner->start();
    REQUIRE(pump(net.members, net.joiner.get()));

    REQUIRE_FALSE(net.joiner->joined());
    for (const auto& member : net.members) {
        REQUIRE(member->admitted().empty());
    }
}

TEST_CASE("duplicate JOIN_REQ replies are harmless", "[join]")
{
    TestNet net(5, 3, 5, true);
    net.joiner->start();
    net.send_join_req_to_responders();
    REQUIRE(pump(net.members, net.joiner.get()));

    REQUIRE(net.joiner->joined());
    const auto& certificate = *net.joiner->certificate();
    REQUIRE(certificate.sigs.size() >= 3);
    REQUIRE(distinct_signers(certificate) == certificate.sigs.size());
}

TEST_CASE("a forged share is ignored", "[join]")
{
    JoinerFixture net(3, 2, 9);
    net.send_share(net.share_from(0));

    auto forged = net.share_from(1);
    forged.signer_sig.sig.front() ^= 0x01;
    net.send_share(forged);

    REQUIRE(net.joiner->step() == 2);
    REQUIRE_FALSE(net.joiner->joined());

    net.send_share(net.share_from(1));
    REQUIRE(net.joiner->step() == 1);
    REQUIRE(net.joiner->joined());
}

TEST_CASE("a share for a different epoch is ignored", "[join]")
{
    JoinerFixture net(3, 2, 9);

    net.send_share(ztm::Share{
        net.subject,
        net.epoch + 1,
        ztm::make_share(net.members[0], net.subject, net.epoch + 1),
    });
    net.send_share(net.share_from(1));

    REQUIRE(net.joiner->step() == 2);
    REQUIRE_FALSE(net.joiner->joined());

    net.send_share(net.share_from(2));
    REQUIRE(net.joiner->step() == 1);
    REQUIRE(net.joiner->joined());
}

TEST_CASE("a duplicate share does not count twice", "[join]")
{
    JoinerFixture net(3, 2, 9);

    const auto duplicate = net.share_from(0);
    net.send_share(duplicate);
    net.send_share(duplicate);

    REQUIRE(net.joiner->step() == 2);
    REQUIRE_FALSE(net.joiner->joined());

    net.send_share(net.share_from(1));
    REQUIRE(net.joiner->step() == 1);
    REQUIRE(net.joiner->joined());
    REQUIRE(net.joiner->certificate()->sigs.size() == 2);
}

TEST_CASE("members reject a certificate below the threshold", "[join]")
{
    ztm::InMemoryHub hub;
    std::vector<ztm::Node> nodes;
    std::set<ztm::PublicKey> keys;
    for (std::size_t i = 0; i < 3; ++i) {
        auto keypair = ztm::generate_keypair();
        keys.insert(keypair.public_key);
        nodes.emplace_back(std::move(keypair));
    }

    const auto subject = ztm::generate_keypair().public_key;
    constexpr std::uint64_t epoch = 9;

    ztm::InMemoryTransport member_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport injector(hub, nodes[1].identity());

    auto created = ztm::Verifier::create(keys, 2, epoch);
    REQUIRE(created);
    ztm::MemberNode member(
        std::move(nodes[0]), member_transport, std::move(*created.verifier), {});

    const auto weak = ztm::assemble_certificate(
        subject, epoch, {ztm::make_share(nodes[1], subject, epoch)});
    injector.send(member_transport.identity(), ztm::encode_message(ztm::CertMsg{weak}));

    REQUIRE(member.step() == 1);
    REQUIRE(member.admitted().empty());

    const auto strong = ztm::assemble_certificate(subject, epoch, {
        ztm::make_share(nodes[1], subject, epoch),
        ztm::make_share(nodes[2], subject, epoch),
    });
    injector.send(member_transport.identity(), ztm::encode_message(ztm::CertMsg{strong}));

    REQUIRE(member.step() == 1);
    REQUIRE(member.admitted().count(subject) == 1);
}

TEST_CASE("members sign only at or above their minimum epoch", "[join]")
{
    ztm::InMemoryHub hub;
    std::vector<ztm::Node> nodes;
    std::set<ztm::PublicKey> keys;
    for (std::size_t i = 0; i < 2; ++i) {
        auto keypair = ztm::generate_keypair();
        keys.insert(keypair.public_key);
        nodes.emplace_back(std::move(keypair));
    }

    ztm::InMemoryTransport member_transport(hub, nodes[0].identity());
    ztm::InMemoryTransport requester_transport(hub, nodes[1].identity());
    const auto requester = nodes[1].identity();

    auto created = ztm::Verifier::create(keys, 1, 10);
    REQUIRE(created);
    ztm::MemberNode member(
        std::move(nodes[0]), member_transport, std::move(*created.verifier), {requester});

    requester_transport.send(
        member_transport.identity(), ztm::encode_message(ztm::JoinReq{requester, 9}));
    REQUIRE(member.step() == 1);
    REQUIRE_FALSE(requester_transport.try_receive().has_value());

    requester_transport.send(
        member_transport.identity(), ztm::encode_message(ztm::JoinReq{requester, 10}));
    REQUIRE(member.step() == 1);

    const auto reply = requester_transport.try_receive();
    REQUIRE(reply.has_value());
    const auto decoded = ztm::decode_message(reply->bytes);
    REQUIRE(decoded);

    const auto& share = std::get<ztm::Share>(decoded.message);
    REQUIRE(share.subject == requester);
    REQUIRE(share.epoch == 10);
    REQUIRE(share.signer_sig.signer == member.identity());
    REQUIRE(ztm::verify(member.identity(), ztm::signed_payload(requester, 10), share.signer_sig.sig));
}

TEST_CASE("a joiner rejects an impossible threshold", "[join]")
{
    ztm::InMemoryHub hub;
    auto keypair = ztm::generate_keypair();
    ztm::InMemoryTransport transport(hub, keypair.public_key);
    const std::set<ztm::PublicKey> members{keypair.public_key};

    REQUIRE_THROWS_AS(
        (ztm::Joiner(ztm::Node(ztm::generate_keypair()), transport, members, 2, 1)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::Joiner(ztm::Node(ztm::generate_keypair()), transport, members, 0, 1)),
        std::invalid_argument);
}
