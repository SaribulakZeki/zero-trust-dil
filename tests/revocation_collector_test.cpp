#include "ztm/revocation_collector.hpp"

#include "ztm/fault_network.hpp"
#include "ztm/faulty_transport.hpp"
#include "ztm/in_memory_transport.hpp"
#include "ztm/joiner.hpp"
#include "ztm/member_node.hpp"
#include "ztm/node.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <set>
#include <stdexcept>
#include <utility>
#include <variant>
#include <vector>

namespace {

struct Signers {
    std::vector<ztm::Node> nodes;
    std::set<ztm::PublicKey> keys;
};

Signers make_signers(std::size_t count)
{
    Signers signers;
    for (std::size_t i = 0; i < count; ++i) {
        auto keypair = ztm::generate_keypair();
        signers.keys.insert(keypair.public_key);
        signers.nodes.emplace_back(std::move(keypair));
    }
    return signers;
}

ztm::Verifier make_verifier(const Signers& signers, std::size_t threshold)
{
    auto created = ztm::Verifier::create(signers.keys, threshold, 0);
    REQUIRE(created);
    return std::move(*created.verifier);
}

ztm::Revocation make_revocation(Signers& signers,
                                const ztm::PublicKey& subject,
                                std::size_t threshold)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(threshold);
    for (std::size_t i = 0; i < threshold; ++i) {
        shares.push_back(ztm::make_revocation_share(signers.nodes[i], subject));
    }
    return ztm::assemble_revocation(subject, std::move(shares));
}

ztm::Certificate make_certificate(Signers& signers,
                                  const ztm::PublicKey& subject,
                                  std::uint64_t epoch,
                                  std::size_t threshold)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(threshold);
    for (std::size_t i = 0; i < threshold; ++i) {
        shares.push_back(ztm::make_share(signers.nodes[i], subject, epoch));
    }
    return ztm::assemble_certificate(subject, epoch, std::move(shares));
}

struct RevocationNet {
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    std::uint64_t epoch = 1;
    std::set<ztm::PublicKey> member_keys;
    std::vector<ztm::Node> member_nodes;
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_transports;
    std::vector<std::unique_ptr<ztm::MemberNode>> members;
    ztm::PublicKey subject{};
    std::unique_ptr<ztm::InMemoryTransport> joiner_transport;
    std::unique_ptr<ztm::Joiner> joiner;

    RevocationNet(std::size_t member_count,
                  std::size_t threshold,
                  std::size_t distrust_count)
    {
        auto subject_keypair = ztm::generate_keypair();
        subject = subject_keypair.public_key;

        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = ztm::generate_keypair();
            member_keys.insert(keypair.public_key);
            member_nodes.emplace_back(std::move(keypair));
        }

        for (const auto& node : member_nodes) {
            member_transports.push_back(
                std::make_unique<ztm::InMemoryTransport>(hub, node.identity()));
        }

        const std::set<ztm::PublicKey> allowlist{subject};
        for (std::size_t i = 0; i < member_count; ++i) {
            std::set<ztm::PublicKey> distrust;
            if (i < distrust_count) {
                distrust.insert(subject);
            }

            auto verifier = ztm::Verifier::create(member_keys, threshold, epoch);
            REQUIRE(verifier);
            members.push_back(std::make_unique<ztm::MemberNode>(
                std::move(member_nodes[i]),
                *member_transports[i],
                std::move(*verifier.verifier),
                allowlist,
                distrust));
        }

        joiner_transport = std::make_unique<ztm::InMemoryTransport>(hub, subject);
        joiner = std::make_unique<ztm::Joiner>(ztm::Node(std::move(subject_keypair)),
                                               *joiner_transport,
                                               member_keys,
                                               threshold,
                                               epoch,
                                               clock,
                                               ztm::RetryPolicy{1000, 10000, 2, 3, 0},
                                               1);
    }

    std::size_t step_round(ztm::RevocationCollector* collector)
    {
        std::size_t processed = 0;
        if (joiner) {
            processed += joiner->step();
        }
        for (auto& member : members) {
            processed += member->step();
        }
        if (collector != nullptr) {
            processed += collector->step();
        }
        return processed;
    }

    bool pump(ztm::RevocationCollector* collector)
    {
        constexpr std::size_t kMaxRounds = 200;
        for (std::size_t round = 0; round < kMaxRounds; ++round) {
            if (step_round(collector) == 0) {
                return true;
            }
        }
        return false;
    }
};

struct FaultyCollectorNet {
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net;
    std::uint64_t epoch = 1;
    std::set<ztm::PublicKey> member_keys;
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_inner;
    std::vector<std::unique_ptr<ztm::FaultyTransport>> member_faulty;
    std::vector<std::unique_ptr<ztm::MemberNode>> members;
    ztm::PublicKey subject{};

    FaultyCollectorNet(std::uint64_t seed,
                       std::uint32_t loss_permille,
                       std::size_t member_count,
                       std::size_t threshold,
                       std::size_t distrust_count)
        : net(ztm::FaultConfig{seed, loss_permille, 0, 0})
    {
        subject = ztm::generate_keypair().public_key;

        std::vector<ztm::KeyPair> keypairs;
        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = ztm::generate_keypair();
            member_keys.insert(keypair.public_key);
            keypairs.push_back(std::move(keypair));
        }

        for (std::size_t i = 0; i < member_count; ++i) {
            const auto identity = keypairs[i].public_key;
            member_inner.push_back(std::make_unique<ztm::InMemoryTransport>(hub, identity));
            member_faulty.push_back(std::make_unique<ztm::FaultyTransport>(
                *member_inner.back(), net, identity, clock));

            std::set<ztm::PublicKey> distrust;
            if (i < distrust_count) {
                distrust.insert(subject);
            }

            auto verifier = ztm::Verifier::create(member_keys, threshold, epoch);
            REQUIRE(verifier);
            members.push_back(std::make_unique<ztm::MemberNode>(
                ztm::Node(std::move(keypairs[i])),
                *member_faulty.back(),
                std::move(*verifier.verifier),
                std::set<ztm::PublicKey>{},
                distrust));
        }
    }
};

} // namespace

TEST_CASE("a collector rejects an impossible threshold", "[revocation]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    auto member_keypair = ztm::generate_keypair();
    ztm::InMemoryTransport transport(hub, ztm::generate_keypair().public_key);
    const std::set<ztm::PublicKey> members{member_keypair.public_key};
    const auto subject = ztm::generate_keypair().public_key;
    const ztm::RetryPolicy policy{1000, 10000, 2, 0, 0};

    REQUIRE_THROWS_AS(
        (ztm::RevocationCollector(ztm::Node(ztm::generate_keypair()),
                                  transport,
                                  members,
                                  2,
                                  subject,
                                  clock,
                                  policy,
                                  0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::RevocationCollector(ztm::Node(ztm::generate_keypair()),
                                  transport,
                                  members,
                                  0,
                                  subject,
                                  clock,
                                  policy,
                                  0)),
        std::invalid_argument);
}

TEST_CASE("a collector rejects an invalid retry policy", "[revocation][retry]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    auto member_keypair = ztm::generate_keypair();
    ztm::InMemoryTransport transport(hub, ztm::generate_keypair().public_key);
    const std::set<ztm::PublicKey> members{member_keypair.public_key};
    const auto subject = ztm::generate_keypair().public_key;

    REQUIRE_THROWS_AS(
        (ztm::RevocationCollector(ztm::Node(ztm::generate_keypair()),
                                  transport,
                                  members,
                                  1,
                                  subject,
                                  clock,
                                  ztm::RetryPolicy{0, 10000, 2, 1, 0},
                                  0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::RevocationCollector(ztm::Node(ztm::generate_keypair()),
                                  transport,
                                  members,
                                  1,
                                  subject,
                                  clock,
                                  ztm::RetryPolicy{1000, 0, 2, 1, 0},
                                  0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::RevocationCollector(ztm::Node(ztm::generate_keypair()),
                                  transport,
                                  members,
                                  1,
                                  subject,
                                  clock,
                                  ztm::RetryPolicy{1000, 999, 2, 1, 0},
                                  0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::RevocationCollector(ztm::Node(ztm::generate_keypair()),
                                  transport,
                                  members,
                                  1,
                                  subject,
                                  clock,
                                  ztm::RetryPolicy{1000, 10000, 0, 1, 0},
                                  0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::RevocationCollector(ztm::Node(ztm::generate_keypair()),
                                  transport,
                                  members,
                                  1,
                                  subject,
                                  clock,
                                  ztm::RetryPolicy{1000, 10000, 2, 1, 1001},
                                  0)),
        std::invalid_argument);
}

TEST_CASE("only members that distrust the subject sign a revocation share", "[revocation]")
{
    const auto subject = ztm::generate_keypair().public_key;
    ztm::InMemoryHub hub;

    {
        auto member_keypair = ztm::generate_keypair();
        ztm::InMemoryTransport member_transport(hub, member_keypair.public_key);
        ztm::InMemoryTransport requester(hub, ztm::generate_keypair().public_key);

        auto verifier = ztm::Verifier::create({member_keypair.public_key}, 1, 0);
        REQUIRE(verifier);
        ztm::MemberNode member(ztm::Node(std::move(member_keypair)),
                               member_transport,
                               std::move(*verifier.verifier),
                               {subject},
                               {});

        requester.send(member_transport.identity(), ztm::encode_message(ztm::RevokeReq{subject}));
        REQUIRE(member.step() == 1);
        REQUIRE_FALSE(requester.try_receive().has_value());
    }

    {
        auto member_keypair = ztm::generate_keypair();
        const auto member_key = member_keypair.public_key;
        ztm::InMemoryTransport member_transport(hub, member_key);
        ztm::InMemoryTransport requester(hub, ztm::generate_keypair().public_key);

        auto verifier = ztm::Verifier::create({member_key}, 1, 0);
        REQUIRE(verifier);
        ztm::MemberNode member(ztm::Node(std::move(member_keypair)),
                               member_transport,
                               std::move(*verifier.verifier),
                               {subject},
                               {subject});

        requester.send(member_transport.identity(), ztm::encode_message(ztm::RevokeReq{subject}));
        REQUIRE(member.step() == 1);

        const auto reply = requester.try_receive();
        REQUIRE(reply.has_value());
        const auto decoded = ztm::decode_message(reply->bytes);
        REQUIRE(decoded);
        const auto& share = std::get<ztm::RevokeShare>(decoded.message);
        REQUIRE(share.subject == subject);
        REQUIRE(share.signer_sig.signer == member_key);
        REQUIRE(ztm::verify(member_key, ztm::revocation_payload(subject), share.signer_sig.sig));
    }
}

TEST_CASE("forged, duplicate, unknown, and wrong-subject shares are ignored", "[revocation]")
{
    auto signers = make_signers(3);
    const auto subject = ztm::generate_keypair().public_key;
    const auto other_subject = ztm::generate_keypair().public_key;

    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    auto collector_keypair = ztm::generate_keypair();
    const auto collector_key = collector_keypair.public_key;
    ztm::InMemoryTransport collector_transport(hub, collector_key);
    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);

    ztm::RevocationCollector collector(ztm::Node(std::move(collector_keypair)),
                                       collector_transport,
                                       signers.keys,
                                       2,
                                       subject,
                                       clock,
                                       ztm::RetryPolicy{1000, 10000, 2, 0, 0},
                                       0);
    collector.start();

    REQUIRE(collector.identity() == collector_key);
    REQUIRE(collector.subject() == subject);
    REQUIRE(collector.next_deadline_ms() == 1000);

    const auto first = ztm::make_revocation_share(signers.nodes[0], subject);

    auto forged = ztm::make_revocation_share(signers.nodes[1], subject);
    forged.sig.front() ^= 0x01;

    const auto other =
        ztm::make_revocation_share(signers.nodes[2], other_subject);
    ztm::Node unknown_node(ztm::generate_keypair());
    const auto unknown = ztm::make_revocation_share(unknown_node, subject);

    injector.send(collector_key, ztm::encode_message(ztm::RevokeShare{subject, first}));
    injector.send(collector_key, ztm::encode_message(ztm::RevokeShare{subject, forged}));
    injector.send(collector_key, ztm::encode_message(ztm::RevokeShare{subject, first}));
    injector.send(collector_key, ztm::encode_message(ztm::RevokeShare{other_subject, other}));
    injector.send(collector_key, ztm::encode_message(ztm::RevokeShare{subject, unknown}));

    REQUIRE(collector.step() == 5);
    REQUIRE(collector.state() == ztm::RevocationState::collecting);
    REQUIRE_FALSE(collector.revocation().has_value());

    const auto second = ztm::make_revocation_share(signers.nodes[1], subject);
    injector.send(collector_key, ztm::encode_message(ztm::RevokeShare{subject, second}));

    REQUIRE(collector.step() == 1);
    REQUIRE(collector.done());
    REQUIRE(collector.revocation().has_value());
    REQUIRE(collector.revocation()->subject == subject);
    REQUIRE(collector.revocation()->sigs.size() == 2);
}

TEST_CASE("a revoked subject's JOIN_REQ receives no SHARE", "[revocation][join]")
{
    auto signers = make_signers(2);
    const auto revoked = ztm::generate_keypair().public_key;
    const auto revocation = make_revocation(signers, revoked, 2);

    ztm::InMemoryHub hub;
    auto member_keypair = ztm::generate_keypair();
    const auto member_key = member_keypair.public_key;
    ztm::InMemoryTransport member_transport(hub, member_key);
    ztm::InMemoryTransport revoked_transport(hub, revoked);

    ztm::MemberNode member(ztm::Node(std::move(member_keypair)),
                           member_transport,
                           make_verifier(signers, 2),
                           {revoked},
                           {});

    revoked_transport.send(member_key, ztm::encode_message(ztm::RevocationMsg{revocation}));
    REQUIRE(member.step() == 1);
    REQUIRE(member.view().is_revoked(revoked));

    // The member acknowledges the verified revocation before it is known as
    // revoked; after that, a JOIN_REQ from the revoked subject gets no reply.
    const auto ack = revoked_transport.try_receive();
    REQUIRE(ack.has_value());
    const auto decoded_ack = ztm::decode_message(ack->bytes);
    REQUIRE(decoded_ack);
    REQUIRE(std::holds_alternative<ztm::Ack>(decoded_ack.message));

    revoked_transport.send(member_key, ztm::encode_message(ztm::JoinReq{revoked, 0}));
    REQUIRE(member.step() == 1);
    REQUIRE_FALSE(revoked_transport.try_receive().has_value());
}

TEST_CASE("messages from a revoked sender are ignored", "[revocation][security]")
{
    auto signers = make_signers(2);
    const auto bad = ztm::generate_keypair().public_key;
    const auto newcomer = ztm::generate_keypair().public_key;
    constexpr std::uint64_t kEpoch = 4;

    ztm::InMemoryHub hub;
    auto member_keypair = ztm::generate_keypair();
    const auto member_key = member_keypair.public_key;
    ztm::InMemoryTransport member_transport(hub, member_key);
    ztm::InMemoryTransport bad_transport(hub, bad);
    ztm::InMemoryTransport good_transport(hub, ztm::generate_keypair().public_key);

    ztm::MemberNode member(ztm::Node(std::move(member_keypair)),
                           member_transport,
                           make_verifier(signers, 2),
                           {},
                           {});

    bad_transport.send(
        member_key,
        ztm::encode_message(ztm::RevocationMsg{make_revocation(signers, bad, 2)}));
    REQUIRE(member.step() == 1);
    REQUIRE(member.view().is_revoked(bad));

    const auto certificate = make_certificate(signers, newcomer, kEpoch, 2);
    bad_transport.send(member_key, ztm::encode_message(ztm::CertMsg{certificate}));
    REQUIRE(member.step() == 1);
    REQUIRE(member.view().certificates().empty());
    REQUIRE_FALSE(member.view().is_member(newcomer));

    good_transport.send(member_key, ztm::encode_message(ztm::CertMsg{certificate}));
    REQUIRE(member.step() == 1);
    REQUIRE(member.view().is_member(newcomer));
}

TEST_CASE("CERT and REVOCATION install in either order with the same digest", "[revocation]")
{
    auto signers = make_signers(2);
    const auto subject = ztm::generate_keypair().public_key;
    constexpr std::uint64_t kEpoch = 5;

    const auto certificate = make_certificate(signers, subject, kEpoch, 2);
    const auto revocation = make_revocation(signers, subject, 2);

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport injector(hub, ztm::generate_keypair().public_key);

    auto first_keypair = ztm::generate_keypair();
    ztm::InMemoryTransport first_transport(hub, first_keypair.public_key);
    ztm::MemberNode first(ztm::Node(std::move(first_keypair)),
                          first_transport,
                          make_verifier(signers, 2),
                          {},
                          {});

    auto second_keypair = ztm::generate_keypair();
    ztm::InMemoryTransport second_transport(hub, second_keypair.public_key);
    ztm::MemberNode second(ztm::Node(std::move(second_keypair)),
                           second_transport,
                           make_verifier(signers, 2),
                           {},
                           {});

    injector.send(first_transport.identity(), ztm::encode_message(ztm::CertMsg{certificate}));
    injector.send(first_transport.identity(), ztm::encode_message(ztm::RevocationMsg{revocation}));

    injector.send(second_transport.identity(), ztm::encode_message(ztm::RevocationMsg{revocation}));
    injector.send(second_transport.identity(), ztm::encode_message(ztm::CertMsg{certificate}));

    REQUIRE(first.step() == 2);
    REQUIRE(second.step() == 2);

    REQUIRE(first.view().digest() == second.view().digest());
    REQUIRE(first.view().is_revoked(subject));
    REQUIRE_FALSE(first.view().is_member(subject));
    REQUIRE(second.view().is_revoked(subject));
    REQUIRE_FALSE(second.view().is_member(subject));
}

TEST_CASE("a collector revokes an admitted node on every member", "[revocation]")
{
    RevocationNet net(5, 3, 5);

    net.joiner->start();
    REQUIRE(net.pump(nullptr));
    REQUIRE(net.joiner->joined());
    for (const auto& member : net.members) {
        REQUIRE(member->view().is_member(net.subject));
    }

    auto collector_keypair = ztm::generate_keypair();
    ztm::InMemoryTransport collector_transport(net.hub, collector_keypair.public_key);
    ztm::RevocationCollector collector(ztm::Node(std::move(collector_keypair)),
                                       collector_transport,
                                       net.member_keys,
                                       3,
                                       net.subject,
                                       net.clock,
                                       ztm::RetryPolicy{1000, 10000, 2, 3, 0},
                                       2);

    collector.start();
    for (std::size_t round = 0; round < 50; ++round) {
        REQUIRE(net.pump(&collector));
        if (collector.state() != ztm::RevocationState::collecting) {
            break;
        }
        const auto deadline = collector.next_deadline_ms();
        REQUIRE(deadline.has_value());
        if (net.clock.now_ms() < *deadline) {
            net.clock.advance(*deadline - net.clock.now_ms());
        }
    }

    REQUIRE(collector.done());
    REQUIRE(collector.revocation().has_value());
    REQUIRE(collector.revocation()->subject == net.subject);
    REQUIRE(net.pump(nullptr));

    for (const auto& member : net.members) {
        REQUIRE(member->view().is_revoked(net.subject));
        REQUIRE_FALSE(member->view().is_member(net.subject));
    }
}

TEST_CASE("a collector fails and revokes nobody with only t-1 distrusting members", "[revocation]")
{
    RevocationNet net(5, 3, 2);

    net.joiner->start();
    REQUIRE(net.pump(nullptr));
    REQUIRE(net.joiner->joined());

    auto collector_keypair = ztm::generate_keypair();
    ztm::InMemoryTransport collector_transport(net.hub, collector_keypair.public_key);
    ztm::RevocationCollector collector(ztm::Node(std::move(collector_keypair)),
                                       collector_transport,
                                       net.member_keys,
                                       3,
                                       net.subject,
                                       net.clock,
                                       ztm::RetryPolicy{1000, 10000, 2, 2, 0},
                                       3);

    collector.start();
    for (std::size_t round = 0; round < 50; ++round) {
        REQUIRE(net.pump(&collector));
        if (collector.state() != ztm::RevocationState::collecting) {
            break;
        }
        const auto deadline = collector.next_deadline_ms();
        REQUIRE(deadline.has_value());
        if (net.clock.now_ms() < *deadline) {
            net.clock.advance(*deadline - net.clock.now_ms());
        }
    }

    REQUIRE(collector.state() == ztm::RevocationState::failed);
    REQUIRE(collector.retries() == 2);
    REQUIRE_FALSE(collector.revocation().has_value());

    REQUIRE(net.pump(nullptr));
    for (const auto& member : net.members) {
        REQUIRE_FALSE(member->view().is_revoked(net.subject));
        REQUIRE(member->view().is_member(net.subject));
    }
}

TEST_CASE("a collector succeeds under 30 percent loss", "[revocation][fault]")
{
    FaultyCollectorNet net(0x5eed1234ULL, 300, 5, 3, 5);

    auto collector_keypair = ztm::generate_keypair();
    ztm::InMemoryTransport collector_inner(net.hub, collector_keypair.public_key);
    ztm::FaultyTransport collector_faulty(
        collector_inner, net.net, collector_keypair.public_key, net.clock);

    ztm::RevocationCollector collector(ztm::Node(std::move(collector_keypair)),
                                       collector_faulty,
                                       net.member_keys,
                                       3,
                                       net.subject,
                                       net.clock,
                                       ztm::RetryPolicy{50, 1000, 2, 20, 0},
                                       7);

    collector.start();
    for (std::size_t round = 0; round < 500; ++round) {
        for (auto& member : net.members) {
            member->step();
        }
        collector.step();
        if (collector.state() != ztm::RevocationState::collecting) {
            break;
        }
        net.clock.advance(10);
    }

    REQUIRE(collector.done());
    REQUIRE(collector.revocation().has_value());

    auto verifier = ztm::Verifier::create(net.member_keys, 3, net.epoch);
    REQUIRE(verifier);
    REQUIRE(verifier.verifier->verify_revocation(*collector.revocation()));
}
