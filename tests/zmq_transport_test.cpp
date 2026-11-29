#include "ztm/zmq_transport.hpp"

#include "ztm/joiner.hpp"
#include "ztm/member_node.hpp"
#include "ztm/node.hpp"
#include "ztm/verifier.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <thread>
#include <utility>
#include <vector>

namespace {

constexpr const char* kLoopback = "tcp://127.0.0.1:*";

ztm::PublicKey patterned_key(std::uint8_t start)
{
    ztm::PublicKey key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(start + i);
    }
    return key;
}

std::optional<ztm::Envelope> receive_for(ztm::Transport& transport, int max_ms)
{
    for (int elapsed = 0; elapsed < max_ms; ++elapsed) {
        if (auto envelope = transport.try_receive()) {
            return envelope;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return std::nullopt;
}

} // namespace

TEST_CASE("two ZeroMQ transports exchange messages in both directions", "[zmq]")
{
    const auto a_key = patterned_key(0x00);
    const auto b_key = patterned_key(0x40);

    ztm::ZmqTransport b(b_key, kLoopback, {});
    ztm::ZmqTransport a(a_key, kLoopback, {{b_key, b.bound_endpoint()}});

    REQUIRE(a.send(b_key, {0x01, 0x02}));
    const auto at_b = receive_for(b, 2000);
    REQUIRE(at_b.has_value());
    REQUIRE(at_b->from == a_key);
    REQUIRE(at_b->bytes == std::vector<std::uint8_t>{0x01, 0x02});

    // b has now seen a's identity on its ROUTER, so it can reply.
    REQUIRE(b.send(a_key, {0x03}));
    const auto at_a = receive_for(a, 2000);
    REQUIRE(at_a.has_value());
    REQUIRE(at_a->from == b_key);
    REQUIRE(at_a->bytes == std::vector<std::uint8_t>{0x03});
}

TEST_CASE("three ZeroMQ transports exchange messages on every pair", "[zmq]")
{
    const auto a_key = patterned_key(0x00);
    const auto b_key = patterned_key(0x40);
    const auto c_key = patterned_key(0x80);

    ztm::ZmqTransport c(c_key, kLoopback, {});
    ztm::ZmqTransport b(b_key, kLoopback, {{c_key, c.bound_endpoint()}});
    ztm::ZmqTransport a(
        a_key, kLoopback, {{b_key, b.bound_endpoint()}, {c_key, c.bound_endpoint()}});

    REQUIRE(a.send(b_key, {0x10}));
    auto received = receive_for(b, 2000);
    REQUIRE(received.has_value());
    REQUIRE(received->from == a_key);

    REQUIRE(b.send(a_key, {0x11}));
    received = receive_for(a, 2000);
    REQUIRE(received.has_value());
    REQUIRE(received->from == b_key);

    REQUIRE(a.send(c_key, {0x12}));
    received = receive_for(c, 2000);
    REQUIRE(received.has_value());
    REQUIRE(received->from == a_key);

    REQUIRE(c.send(a_key, {0x13}));
    received = receive_for(a, 2000);
    REQUIRE(received.has_value());
    REQUIRE(received->from == c_key);

    REQUIRE(b.send(c_key, {0x14}));
    received = receive_for(c, 2000);
    REQUIRE(received.has_value());
    REQUIRE(received->from == b_key);

    REQUIRE(c.send(b_key, {0x15}));
    received = receive_for(b, 2000);
    REQUIRE(received.has_value());
    REQUIRE(received->from == c_key);
}

TEST_CASE("sending to an unknown ZeroMQ destination is dropped and reported", "[zmq]")
{
    ztm::ZmqTransport transport(patterned_key(0x00), kLoopback, {});

    REQUIRE_FALSE(transport.send(patterned_key(0x80), {0x01}));
    REQUIRE_FALSE(transport.try_receive().has_value());
}

TEST_CASE("an oversized ZeroMQ message is dropped", "[zmq]")
{
    const auto receiver_key = patterned_key(0x40);
    const auto sender_key = patterned_key(0x00);

    ztm::ZmqTransport receiver(receiver_key, kLoopback, {});
    ztm::ZmqTransport sender(sender_key, kLoopback, {{receiver_key, receiver.bound_endpoint()}});

    std::vector<std::uint8_t> oversized(ztm::ZmqTransport::kMaxMessageBytes + 1, 0x5a);
    REQUIRE(sender.send(receiver_key, oversized));
    REQUIRE_FALSE(receive_for(receiver, 500).has_value());
}

TEST_CASE("a ZeroMQ identity that is not 32 bytes is dropped", "[zmq]")
{
    ztm::ZmqTransport receiver(patterned_key(0x40), kLoopback, {});

    zmq::context_t context(1);
    zmq::socket_t rogue(context, zmq::socket_type::dealer);
    rogue.set(zmq::sockopt::linger, 0);
    rogue.set(zmq::sockopt::routing_id, "abc");
    rogue.connect(receiver.bound_endpoint());

    zmq::message_t message("hello", 5);
    REQUIRE(rogue.send(message, zmq::send_flags::none).has_value());

    REQUIRE_FALSE(receive_for(receiver, 500).has_value());
}

TEST_CASE("a joiner and three members complete a join over ZeroMQ", "[zmq][join]")
{
    constexpr std::uint64_t epoch = 7;
    constexpr std::size_t threshold = 2;

    std::vector<ztm::Node> member_nodes;
    std::set<ztm::PublicKey> member_keys;
    for (std::size_t i = 0; i < 3; ++i) {
        auto keypair = ztm::generate_keypair();
        member_keys.insert(keypair.public_key);
        member_nodes.emplace_back(std::move(keypair));
    }

    std::vector<std::unique_ptr<ztm::ZmqTransport>> member_transports;
    for (const auto& node : member_nodes) {
        member_transports.push_back(std::make_unique<ztm::ZmqTransport>(
            node.identity(), kLoopback, ztm::ZmqTransport::PeerTable{}));
    }

    ztm::Node joiner_node(ztm::generate_keypair());
    const auto subject = joiner_node.identity();
    const std::set<ztm::PublicKey> allowlist{subject};

    std::vector<std::unique_ptr<ztm::MemberNode>> members;
    for (std::size_t i = 0; i < 3; ++i) {
        auto verifier = ztm::Verifier::create(member_keys, threshold, epoch);
        REQUIRE(verifier);
        members.push_back(std::make_unique<ztm::MemberNode>(
            std::move(member_nodes[i]),
            *member_transports[i],
            std::move(*verifier.verifier),
            allowlist));
    }

    ztm::ZmqTransport::PeerTable peers;
    for (const auto& transport : member_transports) {
        peers.emplace(transport->identity(), transport->bound_endpoint());
    }

    ztm::ZmqTransport joiner_transport(subject, kLoopback, peers);
    ztm::ManualClock clock;
    ztm::Joiner joiner(
        std::move(joiner_node), joiner_transport, member_keys, threshold, epoch, clock,
        ztm::RetryPolicy{1000, 10000, 2, 3, 0}, 1);

    joiner.start();

    bool admitted = false;
    for (int round = 0; round < 1000 && !admitted; ++round) {
        joiner.step();
        for (auto& member : members) {
            member->step();
        }

        admitted = joiner.joined();
        for (const auto& member : members) {
            admitted = admitted && member->admitted().count(subject) == 1;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(admitted);
    REQUIRE(joiner.joined());
    REQUIRE(joiner.certificate().has_value());
    REQUIRE(joiner.certificate()->sigs.size() >= threshold);
    for (const auto& member : members) {
        REQUIRE(member->admitted().count(subject) == 1);
    }
}
