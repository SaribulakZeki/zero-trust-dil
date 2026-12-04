#include "ztm/crypto.hpp"
#include "ztm/fault_network.hpp"
#include "ztm/faulty_transport.hpp"
#include "ztm/in_memory_transport.hpp"
#include "ztm/joiner.hpp"
#include "ztm/member_node.hpp"
#include "ztm/messages.hpp"
#include "ztm/node.hpp"
#include "ztm/revocation_collector.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <set>
#include <utility>
#include <vector>

namespace {

constexpr std::uint64_t kTickMs = 5;

using MemberList = std::vector<std::unique_ptr<ztm::MemberNode>>;

// Deterministic fixture keys: the seed is test input, not secret material, and
// libsodium still derives the key pair.
ztm::KeyPair keypair_for(std::uint64_t value)
{
    std::array<std::uint8_t, crypto_sign_SEEDBYTES> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<std::uint8_t>((value >> ((i % 8) * 8)) ^ (i * 37));
    }
    return ztm::keypair_from_seed(seed);
}

struct Endpoint {
    std::unique_ptr<ztm::InMemoryTransport> inner;
    std::unique_ptr<ztm::FaultyTransport> faulty;
};

Endpoint make_endpoint(ztm::InMemoryHub& hub,
                       ztm::FaultNetwork& net,
                       ztm::Clock& clock,
                       const ztm::PublicKey& identity)
{
    Endpoint endpoint;
    endpoint.inner = std::make_unique<ztm::InMemoryTransport>(hub, identity);
    endpoint.faulty =
        std::make_unique<ztm::FaultyTransport>(*endpoint.inner, net, identity, clock);
    return endpoint;
}

std::set<ztm::PublicKey> keys_of(const std::vector<ztm::PublicKey>& keys,
                                 std::size_t begin,
                                 std::size_t end)
{
    return std::set<ztm::PublicKey>(keys.begin() + static_cast<std::ptrdiff_t>(begin),
                                    keys.begin() + static_cast<std::ptrdiff_t>(end));
}

struct PartitionNet {
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net;
    std::vector<ztm::KeyPair> keypairs;
    std::set<ztm::PublicKey> member_keys;
    std::vector<ztm::PublicKey> member_ids;
    std::vector<Endpoint> endpoints;
    MemberList members;

    PartitionNet(std::uint64_t seed,
                 std::uint32_t loss_permille,
                 std::size_t member_count,
                 std::size_t threshold,
                 const std::vector<std::set<ztm::PublicKey>>& allowlists,
                 const std::vector<std::set<ztm::PublicKey>>& distrusts)
        : net(ztm::FaultConfig{seed, loss_permille, 0, 0})
    {
        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = keypair_for(seed ^ (0x9e37U + i));
            member_keys.insert(keypair.public_key);
            member_ids.push_back(keypair.public_key);
            keypairs.push_back(std::move(keypair));
        }

        for (std::size_t i = 0; i < member_count; ++i) {
            endpoints.push_back(
                make_endpoint(hub, net, clock, keypairs[i].public_key));

            auto verifier = ztm::Verifier::create(member_keys, threshold, 1);
            REQUIRE(verifier);
            members.push_back(std::make_unique<ztm::MemberNode>(
                ztm::Node(std::move(keypairs[i])),
                *endpoints.back().faulty,
                std::move(*verifier.verifier),
                allowlists[i],
                distrusts[i]));
        }
    }

    void flush_members()
    {
        for (auto& endpoint : endpoints) {
            endpoint.faulty->flush();
        }
    }

    void step_members()
    {
        for (auto& member : members) {
            member->step();
        }
    }
};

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

bool all_members_have(const MemberList& members, const ztm::PublicKey& subject)
{
    return std::all_of(members.begin(), members.end(), [&](const auto& member) {
        return member->view().is_member(subject);
    });
}

bool all_members_revoked(const MemberList& members, const ztm::PublicKey& subject)
{
    return std::all_of(members.begin(), members.end(), [&](const auto& member) {
        return member->view().is_revoked(subject);
    });
}

bool nobody_revoked(const MemberList& members)
{
    return std::all_of(members.begin(), members.end(), [](const auto& member) {
        return member->view().revocations().empty();
    });
}

// Runs one virtual tick: advance the clock, release delayed messages, then
// step every participant. The order is fixed so the test is deterministic.
struct TickLoop {
    PartitionNet& net;
    ztm::Joiner* first_joiner = nullptr;
    ztm::Joiner* second_joiner = nullptr;
    ztm::RevocationCollector* collector = nullptr;
    std::vector<Endpoint*> extra_endpoints;

    void tick()
    {
        net.clock.advance(kTickMs);
        net.flush_members();
        for (auto* endpoint : extra_endpoints) {
            endpoint->faulty->flush();
        }
        net.step_members();
        if (first_joiner != nullptr) {
            first_joiner->step();
        }
        if (second_joiner != nullptr) {
            second_joiner->step();
        }
        if (collector != nullptr) {
            collector->step();
        }
    }

    bool run_until_converged(std::size_t max_rounds)
    {
        for (std::size_t round = 0; round < max_rounds; ++round) {
            for (auto& member : net.members) {
                member->request_sync();
            }
            tick();
            if (digests_equal(net.members)) {
                return true;
            }
        }
        return false;
    }
};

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

} // namespace

TEST_CASE("a partitioned admission and revocation merge after heal", "[partition]")
{
    auto subject_keypair = keypair_for(0x1001);
    auto collector_keypair = keypair_for(0x1002);
    const auto subject = subject_keypair.public_key;
    const auto collector_identity = collector_keypair.public_key;

    std::vector<std::set<ztm::PublicKey>> allowlists(6);
    std::vector<std::set<ztm::PublicKey>> distrusts(6);
    for (std::size_t i = 0; i < 6; ++i) {
        if (i < 3) {
            allowlists[i] = {subject};
        } else {
            distrusts[i] = {subject};
        }
    }

    PartitionNet net(0x51de0001ULL, 0, 6, 3, allowlists, distrusts);

    Endpoint joiner_endpoint =
        make_endpoint(net.hub, net.net, net.clock, subject);
    Endpoint collector_endpoint =
        make_endpoint(net.hub, net.net, net.clock, collector_identity);

    const ztm::RetryPolicy policy{50, 1000, 2, 6, 0};
    ztm::Joiner joiner(ztm::Node(std::move(subject_keypair)),
                       *joiner_endpoint.faulty,
                       net.member_keys,
                       3,
                       1,
                       net.clock,
                       policy,
                       1);
    ztm::RevocationCollector collector(ztm::Node(std::move(collector_keypair)),
                                       *collector_endpoint.faulty,
                                       net.member_keys,
                                       3,
                                       subject,
                                       net.clock,
                                       policy,
                                       2);

    auto group_a = keys_of(net.member_ids, 0, 3);
    auto group_b = keys_of(net.member_ids, 3, 6);
    group_a.insert(subject);
    group_b.insert(collector_identity);
    net.net.set_partition({group_a, group_b});

    TickLoop loop{net, &joiner, nullptr, &collector,
                  {&joiner_endpoint, &collector_endpoint}};
    joiner.start();
    collector.start();

    bool setup_done = false;
    for (std::size_t round = 0; round < 400 && !setup_done; ++round) {
        loop.tick();
        setup_done = joiner.joined() && collector.done();
    }
    REQUIRE(setup_done);

    for (std::size_t round = 0; round < 20; ++round) {
        loop.tick();
    }

    for (std::size_t i = 0; i < 3; ++i) {
        REQUIRE(net.members[i]->view().is_member(subject));
        REQUIRE_FALSE(net.members[i]->view().is_revoked(subject));
    }
    for (std::size_t i = 3; i < 6; ++i) {
        REQUIRE(net.members[i]->view().is_revoked(subject));
        REQUIRE_FALSE(net.members[i]->view().is_member(subject));
    }

    net.net.heal();
    REQUIRE(loop.run_until_converged(500));
    REQUIRE(digests_equal(net.members));
    REQUIRE(all_members_revoked(net.members, subject));
    REQUIRE_FALSE(all_members_have(net.members, subject));
}

TEST_CASE("two partitioned admissions merge into one member set", "[partition]")
{
    auto first_keypair = keypair_for(0x2001);
    auto second_keypair = keypair_for(0x2002);
    const auto first_subject = first_keypair.public_key;
    const auto second_subject = second_keypair.public_key;

    std::vector<std::set<ztm::PublicKey>> allowlists(6);
    std::vector<std::set<ztm::PublicKey>> distrusts(6);
    for (std::size_t i = 0; i < 6; ++i) {
        allowlists[i] = {first_subject, second_subject};
    }

    PartitionNet net(0x51de0002ULL, 0, 6, 3, allowlists, distrusts);

    Endpoint first_endpoint =
        make_endpoint(net.hub, net.net, net.clock, first_subject);
    Endpoint second_endpoint =
        make_endpoint(net.hub, net.net, net.clock, second_subject);

    const ztm::RetryPolicy policy{50, 1000, 2, 6, 0};
    ztm::Joiner first_joiner(ztm::Node(std::move(first_keypair)),
                             *first_endpoint.faulty,
                             net.member_keys,
                             3,
                             1,
                             net.clock,
                             policy,
                             3);
    ztm::Joiner second_joiner(ztm::Node(std::move(second_keypair)),
                              *second_endpoint.faulty,
                              net.member_keys,
                              3,
                              1,
                              net.clock,
                              policy,
                              4);

    auto group_a = keys_of(net.member_ids, 0, 3);
    auto group_b = keys_of(net.member_ids, 3, 6);
    group_a.insert(first_subject);
    group_b.insert(second_subject);
    net.net.set_partition({group_a, group_b});

    TickLoop loop{net, &first_joiner, &second_joiner, nullptr,
                  {&first_endpoint, &second_endpoint}};
    first_joiner.start();
    second_joiner.start();

    bool setup_done = false;
    for (std::size_t round = 0; round < 400 && !setup_done; ++round) {
        loop.tick();
        setup_done = first_joiner.joined() && second_joiner.joined();
    }
    REQUIRE(setup_done);

    net.net.heal();
    REQUIRE(loop.run_until_converged(500));
    REQUIRE(digests_equal(net.members));
    REQUIRE(all_members_have(net.members, first_subject));
    REQUIRE(all_members_have(net.members, second_subject));
    REQUIRE(nobody_revoked(net.members));
}

TEST_CASE("a minority side cannot admit and fails after its retries", "[partition]")
{
    auto majority_keypair = keypair_for(0x3001);
    auto minority_keypair = keypair_for(0x3002);
    const auto majority_subject = majority_keypair.public_key;
    const auto minority_subject = minority_keypair.public_key;

    std::vector<std::set<ztm::PublicKey>> allowlists(5);
    std::vector<std::set<ztm::PublicKey>> distrusts(5);
    for (std::size_t i = 0; i < 5; ++i) {
        allowlists[i] = {majority_subject, minority_subject};
    }

    PartitionNet net(0x51de0003ULL, 0, 5, 3, allowlists, distrusts);

    Endpoint majority_endpoint =
        make_endpoint(net.hub, net.net, net.clock, majority_subject);
    Endpoint minority_endpoint =
        make_endpoint(net.hub, net.net, net.clock, minority_subject);

    constexpr std::uint32_t kMaxRetries = 3;
    const ztm::RetryPolicy policy{50, 1000, 2, kMaxRetries, 0};
    ztm::Joiner majority_joiner(ztm::Node(std::move(majority_keypair)),
                                *majority_endpoint.faulty,
                                net.member_keys,
                                3,
                                1,
                                net.clock,
                                policy,
                                5);
    ztm::Joiner minority_joiner(ztm::Node(std::move(minority_keypair)),
                                *minority_endpoint.faulty,
                                net.member_keys,
                                3,
                                1,
                                net.clock,
                                policy,
                                6);

    auto group_a = keys_of(net.member_ids, 0, 3);
    auto group_b = keys_of(net.member_ids, 3, 5);
    group_a.insert(majority_subject);
    group_b.insert(minority_subject);
    net.net.set_partition({group_a, group_b});

    TickLoop loop{net, &majority_joiner, &minority_joiner, nullptr,
                  {&majority_endpoint, &minority_endpoint}};
    majority_joiner.start();
    minority_joiner.start();

    bool finished = false;
    for (std::size_t round = 0; round < 500 && !finished; ++round) {
        loop.tick();
        finished = majority_joiner.state() != ztm::JoinState::joining &&
                   minority_joiner.state() != ztm::JoinState::joining;
    }

    REQUIRE(finished);
    REQUIRE(majority_joiner.joined());
    REQUIRE(minority_joiner.state() == ztm::JoinState::failed);
    REQUIRE(minority_joiner.retries() == kMaxRetries);
}

TEST_CASE("sync-only convergence survives thirty percent loss", "[partition][fault]")
{
    constexpr std::size_t kMembers = 3;
    constexpr std::size_t kThreshold = 2;
    constexpr std::uint64_t kEpoch = 1;

    std::vector<ztm::Node> nodes;
    std::set<ztm::PublicKey> keys;
    for (std::size_t i = 0; i < kMembers; ++i) {
        auto keypair = keypair_for(0x4001 + i);
        keys.insert(keypair.public_key);
        nodes.emplace_back(std::move(keypair));
    }

    const auto subject = keypair_for(0x4101).public_key;
    const auto revoked_subject = keypair_for(0x4102).public_key;
    const auto certificate =
        make_certificate(nodes, subject, kEpoch, {0, 1});
    const auto revocation =
        make_revocation(nodes, revoked_subject, {0, 1});

    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{0x51de0004ULL, 300, 0, 0});

    std::vector<Endpoint> endpoints;
    MemberList members;
    for (std::size_t i = 0; i < kMembers; ++i) {
        endpoints.push_back(
            make_endpoint(hub, net, clock, nodes[i].identity()));
        auto verifier = ztm::Verifier::create(keys, kThreshold, kEpoch);
        REQUIRE(verifier);
        members.push_back(std::make_unique<ztm::MemberNode>(
            ztm::Node(std::move(nodes[i])),
            *endpoints.back().faulty,
            std::move(*verifier.verifier),
            std::set<ztm::PublicKey>{},
            std::set<ztm::PublicKey>{}));
    }

    ztm::InMemoryTransport injector(hub, keypair_for(0x4103).public_key);
    injector.send(members[0]->identity(),
                  ztm::encode_message(ztm::CertMsg{certificate}));
    injector.send(members[0]->identity(),
                  ztm::encode_message(ztm::RevocationMsg{revocation}));
    REQUIRE(members[0]->step() == 2);

    bool converged = false;
    for (std::size_t round = 0; round < 1000 && !converged; ++round) {
        clock.advance(kTickMs);
        for (auto& endpoint : endpoints) {
            endpoint.faulty->flush();
        }
        for (auto& member : members) {
            member->request_sync();
        }
        for (auto& member : members) {
            member->step();
        }
        converged = digests_equal(members);
    }

    REQUIRE(converged);
    REQUIRE(digests_equal(members));
    REQUIRE(all_members_have(members, subject));
    REQUIRE(all_members_revoked(members, revoked_subject));
    REQUIRE_FALSE(all_members_have(members, revoked_subject));
}
