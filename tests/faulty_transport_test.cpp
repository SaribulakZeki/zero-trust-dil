#include "ztm/faulty_transport.hpp"

#include "ztm/in_memory_transport.hpp"
#include "ztm/joiner.hpp"
#include "ztm/member_node.hpp"
#include "ztm/node.hpp"
#include "ztm/verifier.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

ztm::PublicKey key_with(std::uint8_t tag)
{
    ztm::PublicKey key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(tag + i);
    }
    return key;
}

struct Endpoint {
    std::unique_ptr<ztm::InMemoryTransport> inner;
    std::unique_ptr<ztm::FaultyTransport> faulty;
};

Endpoint make_endpoint(ztm::InMemoryHub& hub,
                       ztm::FaultNetwork& net,
                       ztm::Clock& clock,
                       const ztm::PublicKey& key)
{
    Endpoint endpoint;
    endpoint.inner = std::make_unique<ztm::InMemoryTransport>(hub, key);
    endpoint.faulty = std::make_unique<ztm::FaultyTransport>(*endpoint.inner, net, key, clock);
    return endpoint;
}

// Builds five members, one joiner, and the fault-wrapped transports between
// them. Delay and jitter are zero so the join tests exercise loss/partition
// only; the clock still advances to drive retry deadlines.
class JoinFixture {
public:
    JoinFixture(std::uint64_t seed,
                std::uint32_t loss_permille,
                std::size_t member_count,
                std::size_t threshold,
                std::uint32_t max_retries,
                std::uint64_t initial_timeout_ms)
        : net_(ztm::FaultConfig{seed, loss_permille, 0, 0})
        , policy_{initial_timeout_ms, 1000, 2, max_retries, 0}
    {
        if (initial_timeout_ms == 0 || initial_timeout_ms > 1000) {
            throw std::runtime_error("test setup: initial timeout out of range");
        }

        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = ztm::generate_keypair();
            member_keys_.insert(keypair.public_key);
            member_keys_vec_.push_back(keypair.public_key);
            member_keypairs_.push_back(std::move(keypair));
        }

        auto joiner_keypair = ztm::generate_keypair();
        joiner_key_ = joiner_keypair.public_key;
        allowlist_.insert(joiner_key_);

        for (std::size_t i = 0; i < member_count; ++i) {
            const ztm::PublicKey identity = member_keypairs_[i].public_key;
            member_inner_.push_back(std::make_unique<ztm::InMemoryTransport>(hub_, identity));
            member_faulty_.push_back(std::make_unique<ztm::FaultyTransport>(
                *member_inner_.back(), net_, identity, clock_));

            auto verifier = ztm::Verifier::create(member_keys_, threshold, 1);
            if (!verifier) {
                throw std::runtime_error("test setup: invalid member verifier");
            }
            members_.push_back(std::make_unique<ztm::MemberNode>(
                ztm::Node(std::move(member_keypairs_[i])),
                *member_faulty_.back(),
                std::move(*verifier.verifier),
                allowlist_,
                std::set<ztm::PublicKey>{}));
        }

        joiner_inner_ = std::make_unique<ztm::InMemoryTransport>(hub_, joiner_key_);
        joiner_faulty_ = std::make_unique<ztm::FaultyTransport>(
            *joiner_inner_, net_, joiner_key_, clock_);
        joiner_ = std::make_unique<ztm::Joiner>(ztm::Node(std::move(joiner_keypair)),
                                                *joiner_faulty_,
                                                member_keys_,
                                                threshold,
                                                1,
                                                clock_,
                                                policy_,
                                                0);
    }

    ztm::FaultNetwork& net() noexcept { return net_; }
    const std::vector<ztm::PublicKey>& member_keys() const noexcept { return member_keys_vec_; }
    ztm::PublicKey joiner_key() const noexcept { return joiner_key_; }
    ztm::Joiner& joiner() noexcept { return *joiner_; }

    void start() { joiner_->start(); }

    void step_round(std::uint64_t step_ms)
    {
        joiner_->step();
        for (auto& member : members_) {
            member->step();
        }
        clock_.advance(step_ms);
    }

private:
    ztm::InMemoryHub hub_;
    ztm::ManualClock clock_;
    ztm::FaultNetwork net_;
    ztm::RetryPolicy policy_;
    std::vector<ztm::KeyPair> member_keypairs_;
    std::set<ztm::PublicKey> member_keys_;
    std::vector<ztm::PublicKey> member_keys_vec_;
    std::set<ztm::PublicKey> allowlist_;
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_inner_;
    std::vector<std::unique_ptr<ztm::FaultyTransport>> member_faulty_;
    std::vector<std::unique_ptr<ztm::MemberNode>> members_;
    ztm::PublicKey joiner_key_{};
    std::unique_ptr<ztm::InMemoryTransport> joiner_inner_;
    std::unique_ptr<ztm::FaultyTransport> joiner_faulty_;
    std::unique_ptr<ztm::Joiner> joiner_;
};

struct LossRun {
    std::size_t total = 0;
    std::size_t dropped = 0;
    std::string digest;
};

LossRun run_loss(std::uint64_t seed, std::uint32_t permille, int messages)
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{seed, permille, 0, 0});
    const auto sender_key = key_with(0x60);
    const auto receiver_key = key_with(0x70);

    auto sender = make_endpoint(hub, net, clock, sender_key);
    auto receiver = make_endpoint(hub, net, clock, receiver_key);

    for (int i = 0; i < messages; ++i) {
        sender.faulty->send(receiver_key, {static_cast<std::uint8_t>(i)});
    }

    LossRun run;
    run.total = net.events().size();
    for (const auto& event : net.events()) {
        if (event.kind == ztm::EventKind::dropped_loss) {
            ++run.dropped;
        }
    }
    run.digest = net.trace_digest();
    (void)receiver;
    return run;
}

std::string run_fault_trace(std::uint64_t seed)
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{seed, 300, 20, 10});
    const auto a = key_with(0x3c);
    const auto b = key_with(0x4d);

    auto ea = make_endpoint(hub, net, clock, a);
    auto eb = make_endpoint(hub, net, clock, b);

    for (int i = 0; i < 100; ++i) {
        ea.faulty->send(b, {static_cast<std::uint8_t>(i)});
        eb.faulty->send(a, {static_cast<std::uint8_t>(i)});
        clock.advance(3);
        ea.faulty->flush();
        eb.faulty->flush();
    }
    return net.trace_digest();
}

} // namespace

TEST_CASE("FaultNetwork rejects invalid configuration", "[fault]")
{
    REQUIRE_THROWS_AS(ztm::FaultNetwork(ztm::FaultConfig{0, 1001, 0, 0}),
                      std::invalid_argument);
    REQUIRE_THROWS_AS(
        ztm::FaultNetwork(
            ztm::FaultConfig{0, 0, 0, std::numeric_limits<std::uint64_t>::max()}),
        std::invalid_argument);

    ztm::FaultNetwork net(ztm::FaultConfig{0, 0, 0, 0});
    const auto key = key_with(0x55);
    REQUIRE_THROWS_AS(
        net.set_partition(
            {std::set<ztm::PublicKey>{key}, std::set<ztm::PublicKey>{key}}),
        std::invalid_argument);
}

TEST_CASE("FaultyTransport with zero loss and zero delay is a pass-through", "[fault]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{7, 0, 0, 0});
    const auto a = key_with(0x10);
    const auto b = key_with(0x20);
    const auto unknown = key_with(0x30);

    auto sender = make_endpoint(hub, net, clock, a);
    auto receiver = make_endpoint(hub, net, clock, b);

    REQUIRE(sender.faulty->identity() == a);
    REQUIRE(sender.faulty->send(b, {1, 2, 3}));
    const auto received = receiver.faulty->try_receive();
    REQUIRE(received.has_value());
    REQUIRE(received->from == a);
    REQUIRE(received->bytes == std::vector<std::uint8_t>{1, 2, 3});
    REQUIRE_FALSE(receiver.faulty->try_receive().has_value());

    REQUIRE(net.events().size() == 1);
    REQUIRE(net.events().front().kind == ztm::EventKind::delivered);
    REQUIRE(net.events().front().from == a);
    REQUIRE(net.events().front().to == b);
    REQUIRE(net.events().front().size == 3);
    REQUIRE(net.events().front().time_ms == 0);

    // An unknown destination keeps the inner transport's false result and is
    // not recorded as delivered.
    REQUIRE_FALSE(sender.faulty->send(unknown, {4}));
    REQUIRE(net.events().size() == 1);
}

TEST_CASE("1000 permille loss delivers nothing", "[fault]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{11, 1000, 0, 0});
    const auto a = key_with(0x40);
    const auto b = key_with(0x50);

    auto sender = make_endpoint(hub, net, clock, a);
    auto receiver = make_endpoint(hub, net, clock, b);

    for (int i = 0; i < 50; ++i) {
        REQUIRE(sender.faulty->send(b, {static_cast<std::uint8_t>(i)}));
    }
    REQUIRE_FALSE(receiver.faulty->try_receive().has_value());
    REQUIRE(net.events().size() == 50);
    for (const auto& event : net.events()) {
        REQUIRE(event.kind == ztm::EventKind::dropped_loss);
    }
}

TEST_CASE("loss rate is plausible and exactly reproducible", "[fault]")
{
    const auto first = run_loss(0x1234ULL, 300, 2000);
    const auto second = run_loss(0x1234ULL, 300, 2000);

    REQUIRE(first.total == 2000);
    REQUIRE(first.dropped == second.dropped);
    REQUIRE(first.digest == second.digest);

    const auto rate = static_cast<double>(first.dropped) / static_cast<double>(first.total);
    REQUIRE(rate > 0.25);
    REQUIRE(rate < 0.35);
}

TEST_CASE("fixed delay releases only after the clock advances", "[fault]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{3, 0, 100, 0});
    const auto a = key_with(0x80);
    const auto b = key_with(0x90);

    auto sender = make_endpoint(hub, net, clock, a);
    auto receiver = make_endpoint(hub, net, clock, b);

    REQUIRE(sender.faulty->send(b, {9}));
    REQUIRE_FALSE(receiver.faulty->try_receive().has_value());
    REQUIRE(net.events().size() == 1);
    REQUIRE(net.events().front().kind == ztm::EventKind::delayed);
    REQUIRE(net.events().front().time_ms == 0);

    clock.advance(99);
    sender.faulty->flush();
    REQUIRE_FALSE(receiver.faulty->try_receive().has_value());
    REQUIRE(net.events().size() == 1);

    clock.advance(1);
    sender.faulty->flush();
    const auto received = receiver.faulty->try_receive();
    REQUIRE(received.has_value());
    REQUIRE(received->from == a);
    REQUIRE(received->bytes == std::vector<std::uint8_t>{9});
    REQUIRE(net.events().size() == 2);
    REQUIRE(net.events().back().kind == ztm::EventKind::delivered);
    REQUIRE(net.events().back().time_ms == 100);
}

TEST_CASE("delay jitter stays within bounds", "[fault]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{99, 0, 100, 50});
    const auto a = key_with(0xa0);
    const auto b = key_with(0xb0);

    auto sender = make_endpoint(hub, net, clock, a);
    auto receiver = make_endpoint(hub, net, clock, b);

    constexpr int kMessages = 100;
    for (int i = 0; i < kMessages; ++i) {
        REQUIRE(sender.faulty->send(b, {static_cast<std::uint8_t>(i)}));
    }
    REQUIRE(net.events().size() == static_cast<std::size_t>(kMessages));

    clock.advance(99);
    sender.faulty->flush();
    REQUIRE(net.events().size() == static_cast<std::size_t>(kMessages));

    for (int step = 0; step < 52; ++step) {
        clock.advance(1);
        sender.faulty->flush();
    }

    std::size_t delivered = 0;
    for (const auto& event : net.events()) {
        if (event.kind != ztm::EventKind::delivered) {
            continue;
        }
        ++delivered;
        REQUIRE(event.time_ms >= 100);
        REQUIRE(event.time_ms <= 150);
    }
    REQUIRE(delivered == static_cast<std::size_t>(kMessages));
}

TEST_CASE("a partition blocks cross-group traffic and heal restores it", "[fault]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{5, 0, 0, 0});
    const auto a = key_with(0xc0);
    const auto b = key_with(0xd0);
    const auto c = key_with(0xe0);

    auto ea = make_endpoint(hub, net, clock, a);
    auto eb = make_endpoint(hub, net, clock, b);
    auto ec = make_endpoint(hub, net, clock, c);

    net.set_partition({std::set<ztm::PublicKey>{a}, std::set<ztm::PublicKey>{b, c}});

    REQUIRE(ea.faulty->send(b, {1}));
    REQUIRE_FALSE(eb.faulty->try_receive().has_value());
    REQUIRE(net.events().back().kind == ztm::EventKind::dropped_partition);

    REQUIRE(eb.faulty->send(c, {2}));
    const auto same_group = ec.faulty->try_receive();
    REQUIRE(same_group.has_value());
    REQUIRE(same_group->from == b);
    REQUIRE(same_group->bytes == std::vector<std::uint8_t>{2});

    net.heal();
    REQUIRE(ea.faulty->send(b, {3}));
    const auto healed = eb.faulty->try_receive();
    REQUIRE(healed.has_value());
    REQUIRE(healed->from == a);
}

TEST_CASE("nodes not listed in a partition form one implicit group", "[fault]")
{
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(ztm::FaultConfig{6, 0, 0, 0});
    const auto a = key_with(0xf0);
    const auto b = key_with(0x1a);
    const auto c = key_with(0x2b);

    auto ea = make_endpoint(hub, net, clock, a);
    auto eb = make_endpoint(hub, net, clock, b);
    auto ec = make_endpoint(hub, net, clock, c);

    net.set_partition({std::set<ztm::PublicKey>{a}});

    // b and c are both unlisted, so they share the implicit group.
    REQUIRE(eb.faulty->send(c, {1}));
    REQUIRE(ec.faulty->try_receive().has_value());

    // A listed node cannot talk to an unlisted node, in either direction.
    REQUIRE(ea.faulty->send(b, {2}));
    REQUIRE_FALSE(eb.faulty->try_receive().has_value());

    REQUIRE(eb.faulty->send(a, {3}));
    REQUIRE_FALSE(ea.faulty->try_receive().has_value());
}

TEST_CASE("same seed and config produce an identical trace digest", "[fault]")
{
    REQUIRE(run_fault_trace(0x424242ULL) == run_fault_trace(0x424242ULL));
    REQUIRE(run_fault_trace(0x424242ULL) != run_fault_trace(0x424243ULL));
}

TEST_CASE("a joiner completes t=3 under 30 percent loss", "[fault][join]")
{
    constexpr std::uint32_t kMaxRetries = 20;
    JoinFixture fixture(0x5eed1234ULL, 300, 5, 3, kMaxRetries, 50);

    fixture.start();
    for (int round = 0; round < 500 && !fixture.joiner().joined(); ++round) {
        fixture.step_round(10);
    }

    REQUIRE(fixture.joiner().joined());
    REQUIRE(fixture.joiner().certificate().has_value());
    REQUIRE(fixture.joiner().certificate()->sigs.size() >= 3);
}

TEST_CASE("1000 permille loss makes the joiner fail after max retries", "[fault][join]")
{
    constexpr std::uint32_t kMaxRetries = 3;
    JoinFixture fixture(0xdeadbeefULL, 1000, 5, 3, kMaxRetries, 50);

    fixture.start();
    for (int round = 0;
         round < 200 && fixture.joiner().state() != ztm::JoinState::failed;
         ++round) {
        fixture.step_round(10);
    }

    REQUIRE(fixture.joiner().state() == ztm::JoinState::failed);
    REQUIRE_FALSE(fixture.joiner().joined());
    REQUIRE(fixture.joiner().retries() == kMaxRetries);
}

TEST_CASE("a partition blocks a join until it is healed", "[fault][join]")
{
    constexpr std::uint32_t kMaxRetries = 20;
    JoinFixture fixture(0x33445566ULL, 0, 5, 3, kMaxRetries, 50);
    const auto& keys = fixture.member_keys();

    fixture.net().set_partition({
        std::set<ztm::PublicKey>{fixture.joiner_key(), keys[0], keys[1]},
        std::set<ztm::PublicKey>{keys[2], keys[3], keys[4]},
    });

    fixture.start();
    for (int round = 0; round < 30; ++round) {
        fixture.step_round(10);
    }
    REQUIRE_FALSE(fixture.joiner().joined());
    REQUIRE(fixture.joiner().state() == ztm::JoinState::joining);
    REQUIRE(fixture.joiner().retries() < kMaxRetries);

    fixture.net().heal();
    for (int round = 0; round < 300 && !fixture.joiner().joined(); ++round) {
        fixture.step_round(10);
    }
    REQUIRE(fixture.joiner().joined());
}
