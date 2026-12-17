#include "ztm/joiner.hpp"

#include "ztm/in_memory_transport.hpp"
#include "ztm/member_node.hpp"
#include "ztm/node.hpp"

#include "dropping_transport.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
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
    ztm::ManualClock clock;
    std::uint64_t epoch = 7;
    std::set<ztm::PublicKey> member_keys;
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_transports;
    MemberList members;
    std::unique_ptr<ztm::InMemoryTransport> joiner_transport;
    std::unique_ptr<ztm_test::DroppingTransport> joiner_sender;
    std::unique_ptr<ztm::Joiner> joiner;
    ztm::PublicKey subject{};

    TestNet(std::size_t member_count,
            std::size_t threshold,
            std::size_t responders,
            bool allow_subject,
            std::size_t drop_index = 0,
            std::size_t drop_count = 0,
            ztm::RetryPolicy policy = {1000, 10000, 2, 0, 0},
            std::uint64_t jitter_seed = 0)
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

        ztm::PublicKey drop_target{};
        if (drop_count > 0) {
            REQUIRE(drop_index < member_nodes.size());
            drop_target = member_nodes[drop_index].identity();
        }

        ztm::Node joiner_node(ztm::generate_keypair());
        subject = joiner_node.identity();
        joiner_transport = std::make_unique<ztm::InMemoryTransport>(hub, subject);
        joiner_sender = std::make_unique<ztm_test::DroppingTransport>(
            *joiner_transport, drop_target, drop_count);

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
                allowlist,
                std::set<ztm::PublicKey>{}));
        }

        joiner = std::make_unique<ztm::Joiner>(
            std::move(joiner_node), *joiner_sender, member_keys, threshold, epoch,
            clock, policy, jitter_seed);
    }

    void send_join_req_to_responders()
    {
        const auto bytes = ztm::encode_message(ztm::JoinReq{subject, epoch});
        for (const auto& member : members) {
            joiner_transport->send(member->identity(), bytes);
        }
    }

    std::size_t sends_to(const ztm::PublicKey& key) const
    {
        const auto& sends = joiner_sender->sends();
        return static_cast<std::size_t>(std::count(sends.begin(), sends.end(), key));
    }
};

struct JoinerFixture {
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    std::vector<ztm::Node> members;
    std::set<ztm::PublicKey> member_keys;
    std::unique_ptr<ztm::InMemoryTransport> joiner_transport;
    std::unique_ptr<ztm::InMemoryTransport> injector;
    std::unique_ptr<ztm::Joiner> joiner;
    ztm::PublicKey subject{};
    std::uint64_t epoch = 0;

    JoinerFixture(std::size_t member_count,
                  std::size_t threshold,
                  std::uint64_t epoch_value,
                  ztm::RetryPolicy policy = {1000, 10000, 2, 0, 0},
                  std::uint64_t jitter_seed = 0)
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
            std::move(node), *joiner_transport, member_keys, threshold, epoch,
            clock, policy, jitter_seed);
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

// Advances the virtual clock to each deadline and records it. No member ever
// answers, so this traces the pure retry schedule.
std::vector<std::uint64_t> deadline_trace(std::uint64_t seed)
{
    ztm::ManualClock clock;
    ztm::InMemoryHub hub;
    auto keypair = ztm::generate_keypair();
    ztm::InMemoryTransport transport(hub, keypair.public_key);
    const std::set<ztm::PublicKey> members{keypair.public_key};

    ztm::Joiner joiner(
        ztm::Node(ztm::generate_keypair()), transport, members, 1, 7, clock,
        ztm::RetryPolicy{1000, 1000000, 2, 3, 500}, seed);
    joiner.start();

    std::vector<std::uint64_t> trace;
    for (int i = 0; i < 4; ++i) {
        const auto deadline = joiner.next_deadline_ms();
        REQUIRE(deadline.has_value());
        trace.push_back(*deadline);
        clock.advance(*deadline - clock.now_ms());
        joiner.step();
    }
    return trace;
}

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
        REQUIRE(member->view().is_member(net.subject));
        const auto stored = member->view().certificates();
        const auto entry = std::find_if(
            stored.begin(), stored.end(), [&](const ztm::Certificate& item) {
                return item.subject == net.subject;
            });
        REQUIRE(entry != stored.end());
        REQUIRE(entry->sigs.size() == certificate.sigs.size());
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
        REQUIRE(member->view().is_member(net.subject));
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
        REQUIRE(member->view().certificates().empty());
    }
}

TEST_CASE("a subject outside the allowlist receives no shares", "[join]")
{
    TestNet net(5, 3, 5, false);
    net.joiner->start();
    REQUIRE(pump(net.members, net.joiner.get()));

    REQUIRE_FALSE(net.joiner->joined());
    for (const auto& member : net.members) {
        REQUIRE(member->view().certificates().empty());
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
        std::move(nodes[0]), member_transport, std::move(*created.verifier), {}, {});

    const auto weak = ztm::assemble_certificate(
        subject, epoch, {ztm::make_share(nodes[1], subject, epoch)});
    injector.send(member_transport.identity(), ztm::encode_message(ztm::CertMsg{weak}));

    REQUIRE(member.step() == 1);
    REQUIRE(member.view().certificates().empty());

    const auto strong = ztm::assemble_certificate(subject, epoch, {
        ztm::make_share(nodes[1], subject, epoch),
        ztm::make_share(nodes[2], subject, epoch),
    });
    injector.send(member_transport.identity(), ztm::encode_message(ztm::CertMsg{strong}));

    REQUIRE(member.step() == 1);
    REQUIRE(member.view().is_member(subject));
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
        std::move(nodes[0]), member_transport, std::move(*created.verifier), {requester}, {});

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
    ztm::ManualClock clock;
    const ztm::RetryPolicy policy{1000, 10000, 2, 0, 0};
    auto keypair = ztm::generate_keypair();
    ztm::InMemoryTransport transport(hub, keypair.public_key);
    const std::set<ztm::PublicKey> members{keypair.public_key};

    REQUIRE_THROWS_AS(
        (ztm::Joiner(
            ztm::Node(ztm::generate_keypair()), transport, members, 2, 1, clock, policy, 0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::Joiner(
            ztm::Node(ztm::generate_keypair()), transport, members, 0, 1, clock, policy, 0)),
        std::invalid_argument);
}

TEST_CASE("a joiner rejects an invalid retry policy", "[retry]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    auto keypair = ztm::generate_keypair();
    ztm::InMemoryTransport transport(hub, keypair.public_key);
    const std::set<ztm::PublicKey> members{keypair.public_key};

    REQUIRE_THROWS_AS(
        (ztm::Joiner(
            ztm::Node(ztm::generate_keypair()), transport, members, 1, 1, clock,
            ztm::RetryPolicy{0, 10000, 2, 1, 0}, 0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::Joiner(
            ztm::Node(ztm::generate_keypair()), transport, members, 1, 1, clock,
            ztm::RetryPolicy{1000, 0, 2, 1, 0}, 0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::Joiner(
            ztm::Node(ztm::generate_keypair()), transport, members, 1, 1, clock,
            ztm::RetryPolicy{1000, 999, 2, 1, 0}, 0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::Joiner(
            ztm::Node(ztm::generate_keypair()), transport, members, 1, 1, clock,
            ztm::RetryPolicy{1000, 10000, 0, 1, 0}, 0)),
        std::invalid_argument);
    REQUIRE_THROWS_AS(
        (ztm::Joiner(
            ztm::Node(ztm::generate_keypair()), transport, members, 1, 1, clock,
            ztm::RetryPolicy{1000, 10000, 2, 1, 1001}, 0)),
        std::invalid_argument);
}

TEST_CASE("a joiner retries and succeeds after an initial drop", "[retry]")
{
    TestNet net(2, 2, 2, true, 0, 1, ztm::RetryPolicy{1000, 10000, 2, 1, 0}, 1);

    net.joiner->start();
    REQUIRE(pump(net.members, net.joiner.get()));
    REQUIRE_FALSE(net.joiner->joined());
    REQUIRE(net.joiner->retries() == 0);

    net.clock.advance(1000);
    REQUIRE(pump(net.members, net.joiner.get()));

    REQUIRE(net.joiner->joined());
    REQUIRE(net.joiner->certificate().has_value());
    REQUIRE(net.joiner->certificate()->sigs.size() == 2);
    REQUIRE(net.joiner->retries() == 1);
}

TEST_CASE("a joiner gives up after max_retries and reports failed", "[retry]")
{
    TestNet net(2, 2, 0, true, 0, 0, ztm::RetryPolicy{1000, 10000, 1, 2, 0}, 7);

    net.joiner->start();
    REQUIRE(net.joiner->state() == ztm::JoinState::joining);
    REQUIRE(net.joiner->next_deadline_ms() == 1000);

    net.clock.advance(1000);
    REQUIRE(net.joiner->step() == 0);
    REQUIRE(net.joiner->retries() == 1);
    REQUIRE(net.joiner->next_deadline_ms() == 2000);

    net.clock.advance(1000);
    REQUIRE(net.joiner->step() == 0);
    REQUIRE(net.joiner->retries() == 2);
    REQUIRE(net.joiner->next_deadline_ms() == 3000);

    net.clock.advance(1000);
    REQUIRE(net.joiner->step() == 0);
    REQUIRE(net.joiner->state() == ztm::JoinState::failed);
    REQUIRE_FALSE(net.joiner->joined());
    REQUIRE_FALSE(net.joiner->certificate().has_value());
    REQUIRE_FALSE(net.joiner->next_deadline_ms().has_value());
    REQUIRE(net.joiner->retries() == 2);

    const auto sends_at_failure = net.joiner_sender->sends().size();
    REQUIRE(sends_at_failure == 6);
    net.clock.advance(100'000);
    REQUIRE(net.joiner->step() == 0);
    REQUIRE(net.joiner_sender->sends().size() == sends_at_failure);
}

TEST_CASE("retries go only to members that have not answered", "[retry]")
{
    TestNet net(3, 3, 3, true, 0, 1, ztm::RetryPolicy{1000, 10000, 2, 1, 0}, 1);

    net.joiner->start();
    REQUIRE(pump(net.members, net.joiner.get()));
    REQUIRE_FALSE(net.joiner->joined());
    REQUIRE(net.joiner_sender->sends().size() == 3);

    const auto silent = net.members[0]->identity();
    REQUIRE(net.sends_to(silent) == 1);

    net.clock.advance(1000);
    REQUIRE(net.joiner->step() == 0);

    REQUIRE(net.joiner_sender->sends().size() == 4);
    REQUIRE(net.sends_to(silent) == 2);
    REQUIRE(net.sends_to(net.members[1]->identity()) == 1);
    REQUIRE(net.sends_to(net.members[2]->identity()) == 1);

    REQUIRE(pump(net.members, net.joiner.get()));
    REQUIRE(net.joiner->joined());
}

TEST_CASE("retry deadlines are deterministic per seed", "[retry]")
{
    const auto first = deadline_trace(12345);
    const auto repeated = deadline_trace(12345);
    const auto different = deadline_trace(54321);

    REQUIRE(first == repeated);
    REQUIRE(first != different);
    REQUIRE(first.front() == 1000);
    REQUIRE(first.size() == 4);
}

TEST_CASE("a joiner stops sending after delivery is complete", "[retry]")
{
    TestNet net(3, 2, 3, true, 0, 0, ztm::RetryPolicy{1000, 10000, 2, 3, 0}, 1);

    net.joiner->start();
    REQUIRE(pump(net.members, net.joiner.get()));
    REQUIRE(net.joiner->state() == ztm::JoinState::joined);
    REQUIRE(net.joiner->delivery_complete());
    REQUIRE_FALSE(net.joiner->delivery_exhausted());
    REQUIRE(net.joiner->acked_count() == 3);

    const auto sends_at_complete = net.joiner_sender->sends().size();
    REQUIRE_FALSE(net.joiner->next_deadline_ms().has_value());

    net.clock.advance(100'000);
    REQUIRE(net.joiner->step() == 0);
    REQUIRE(net.joiner_sender->sends().size() == sends_at_complete);
}

TEST_CASE("a JOIN_REQ whose source is not the subject gets no SHARE", "[join][security]")
{
    constexpr std::uint64_t epoch = 10;
    ztm::InMemoryHub hub;

    auto member_keypair = ztm::generate_keypair();
    const auto member_key = member_keypair.public_key;
    ztm::InMemoryTransport member_transport(hub, member_key);

    auto subject_keypair = ztm::generate_keypair();
    const auto subject = subject_keypair.public_key;
    ztm::InMemoryTransport subject_transport(hub, subject);

    auto injector_keypair = ztm::generate_keypair();
    const auto injector = injector_keypair.public_key;
    ztm::InMemoryTransport injector_transport(hub, injector);

    auto verifier = ztm::Verifier::create({member_key}, 1, epoch);
    REQUIRE(verifier);

    ztm::MemberNode member(
        ztm::Node(std::move(member_keypair)),
        member_transport,
        std::move(*verifier.verifier),
        std::set<ztm::PublicKey>{subject},
        {});

    const auto request = ztm::encode_message(ztm::JoinReq{subject, epoch});

    // A third party sends a request that names the allowlisted subject.
    REQUIRE(injector_transport.send(member_key, request));
    REQUIRE(member.step() == 1);

    // The share must not be delivered to the third party or to anyone else.
    REQUIRE_FALSE(injector_transport.try_receive().has_value());
    REQUIRE_FALSE(subject_transport.try_receive().has_value());

    // The real subject is still served.
    REQUIRE(subject_transport.send(member_key, request));
    REQUIRE(member.step() == 1);

    const auto reply = subject_transport.try_receive();
    REQUIRE(reply.has_value());
    const auto decoded = ztm::decode_message(reply->bytes);
    REQUIRE(decoded);
    const auto& share = std::get<ztm::Share>(decoded.message);
    REQUIRE(share.subject == subject);
    REQUIRE(share.epoch == epoch);
    REQUIRE(share.signer_sig.signer == member_key);
}
