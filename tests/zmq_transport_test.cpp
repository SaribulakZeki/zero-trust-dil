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
#include <string>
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

ztm::PublicKey indexed_key(std::size_t index)
{
    ztm::PublicKey key{};
    for (std::size_t byte = 0; byte < key.size(); ++byte) {
        key[byte] = static_cast<std::uint8_t>(0x5a + byte);
    }
    for (std::size_t byte = 0; byte < sizeof(index) && byte < key.size(); ++byte) {
        key[byte] = static_cast<std::uint8_t>((index >> (8 * byte)) & 0xff);
    }
    return key;
}

std::vector<ztm::Envelope> drain_for(ztm::Transport& transport, int max_ms)
{
    std::vector<ztm::Envelope> envelopes;
    for (int elapsed = 0; elapsed < max_ms; ++elapsed) {
        if (auto envelope = transport.try_receive()) {
            envelopes.push_back(std::move(*envelope));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return envelopes;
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

TEST_CASE("the router identity table is capped at 1024", "[zmq][slow]")
{
    const auto receiver_key = patterned_key(0x80);
    ztm::ZmqTransport receiver(receiver_key, kLoopback, {});

    zmq::context_t context(1);

    const auto send_identity = [&](const ztm::PublicKey& key) {
        zmq::socket_t dealer(context, zmq::socket_type::dealer);
        dealer.set(zmq::sockopt::linger, 0);
        dealer.set(zmq::sockopt::routing_id,
                   std::string(reinterpret_cast<const char*>(key.data()), key.size()));
        dealer.connect(receiver.bound_endpoint());

        zmq::message_t message("x", 1);
        REQUIRE(dealer.send(message, zmq::send_flags::none).has_value());

        for (int elapsed = 0; elapsed < 500; ++elapsed) {
            if (auto envelope = receiver.try_receive()) {
                REQUIRE(envelope->from == key);
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        FAIL("timed out waiting for an identity message");
    };

    for (std::size_t i = 0; i < ztm::ZmqTransport::kMaxSeenRouterIdentities; ++i) {
        send_identity(indexed_key(i));
    }

    // Every identity that fit in the table has a reply path.
    REQUIRE(receiver.send(indexed_key(0), {0x01}));
    REQUIRE(receiver.send(indexed_key(ztm::ZmqTransport::kMaxSeenRouterIdentities - 1),
                          {0x01}));

    // The 1025th identity is delivered but not stored.
    send_identity(indexed_key(ztm::ZmqTransport::kMaxSeenRouterIdentities));
    REQUIRE_FALSE(receiver.send(indexed_key(ztm::ZmqTransport::kMaxSeenRouterIdentities),
                                {0x01}));
}

TEST_CASE("multipart frames cannot forge the router identity", "[zmq]")
{
    const auto sender_key = patterned_key(0x00);
    const auto forged_key = patterned_key(0x40);
    const auto receiver_key = patterned_key(0x80);

    ztm::ZmqTransport receiver(receiver_key, kLoopback, {});

    zmq::context_t context(1);
    zmq::socket_t sender(context, zmq::socket_type::dealer);
    sender.set(zmq::sockopt::linger, 0);
    sender.set(zmq::sockopt::routing_id,
               std::string(reinterpret_cast<const char*>(sender_key.data()), sender_key.size()));
    sender.connect(receiver.bound_endpoint());

    // Three frames: the second frame is another node's 32-byte key.
    zmq::message_t first("one", 3);
    REQUIRE(sender.send(first, zmq::send_flags::sndmore).has_value());
    zmq::message_t forged(forged_key.data(), forged_key.size());
    REQUIRE(sender.send(forged, zmq::send_flags::sndmore).has_value());
    zmq::message_t last("three", 5);
    REQUIRE(sender.send(last, zmq::send_flags::none).has_value());

    // A well-formed message immediately after the malformed one.
    const std::vector<std::uint8_t> ok_bytes{0x6f, 0x6b};
    zmq::message_t valid(ok_bytes.data(), ok_bytes.size());
    REQUIRE(sender.send(valid, zmq::send_flags::none).has_value());

    const auto received = drain_for(receiver, 300);

    REQUIRE(received.size() == 1);
    REQUIRE(received[0].from == sender_key);
    REQUIRE(received[0].bytes == ok_bytes);
    for (const auto& envelope : received) {
        REQUIRE(envelope.from != forged_key);
    }
}

TEST_CASE("a malformed message does not hide the next valid message", "[zmq]")
{
    const auto good_key = patterned_key(0x00);
    const auto receiver_key = patterned_key(0x80);

    ztm::ZmqTransport receiver(receiver_key, kLoopback, {});

    zmq::context_t context(1);

    zmq::socket_t malformed(context, zmq::socket_type::dealer);
    malformed.set(zmq::sockopt::linger, 0);
    malformed.set(zmq::sockopt::routing_id, "abc");
    malformed.connect(receiver.bound_endpoint());
    zmq::message_t bad_first("bad", 3);
    REQUIRE(malformed.send(bad_first, zmq::send_flags::sndmore).has_value());
    zmq::message_t bad_last("last", 4);
    REQUIRE(malformed.send(bad_last, zmq::send_flags::none).has_value());

    zmq::socket_t good(context, zmq::socket_type::dealer);
    good.set(zmq::sockopt::linger, 0);
    good.set(zmq::sockopt::routing_id,
             std::string(reinterpret_cast<const char*>(good_key.data()), good_key.size()));
    good.connect(receiver.bound_endpoint());
    const std::vector<std::uint8_t> ok_bytes{0x6f, 0x6b};
    zmq::message_t valid(ok_bytes.data(), ok_bytes.size());
    REQUIRE(good.send(valid, zmq::send_flags::none).has_value());

    const auto received = drain_for(receiver, 300);

    REQUIRE(received.size() == 1);
    REQUIRE(received[0].from == good_key);
    REQUIRE(received[0].bytes == ok_bytes);
}

TEST_CASE("a multipart reply toward a DEALER is dropped without desynchronizing", "[zmq]")
{
    const auto local_key = patterned_key(0x00);
    const auto peer_key = patterned_key(0x40);

    zmq::context_t context(1);
    zmq::socket_t router(context, zmq::socket_type::router);
    router.set(zmq::sockopt::linger, 0);
    router.bind("tcp://127.0.0.1:*");
    const auto endpoint = router.get(zmq::sockopt::last_endpoint);

    ztm::ZmqTransport local(local_key, kLoopback, {{peer_key, endpoint}});

    // Wait until the ROUTER has seen the DEALER's identity.
    bool connected = false;
    for (int elapsed = 0; elapsed < 2000 && !connected; ++elapsed) {
        if (local.send(peer_key, {0x01})) {
            zmq::message_t identity;
            if (router.recv(identity, zmq::recv_flags::dontwait)) {
                zmq::message_t payload;
                REQUIRE(router.recv(payload, zmq::recv_flags::dontwait));
                connected = true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    REQUIRE(connected);

    // A multipart reply must be drained and dropped as a whole.
    zmq::message_t identity(local_key.data(), local_key.size());
    REQUIRE(router.send(identity, zmq::send_flags::sndmore).has_value());
    zmq::message_t first("first", 5);
    REQUIRE(router.send(first, zmq::send_flags::sndmore).has_value());
    zmq::message_t second("second", 6);
    REQUIRE(router.send(second, zmq::send_flags::none).has_value());

    // A well-formed reply immediately after it.
    zmq::message_t identity2(local_key.data(), local_key.size());
    REQUIRE(router.send(identity2, zmq::send_flags::sndmore).has_value());
    const std::vector<std::uint8_t> ok_bytes{0x6f, 0x6b};
    zmq::message_t valid(ok_bytes.data(), ok_bytes.size());
    REQUIRE(router.send(valid, zmq::send_flags::none).has_value());

    const auto received = drain_for(local, 300);

    REQUIRE(received.size() == 1);
    REQUIRE(received[0].from == peer_key);
    REQUIRE(received[0].bytes == ok_bytes);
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
            allowlist,
            std::set<ztm::PublicKey>{}));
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
            admitted = admitted && member->view().is_member(subject);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }

    REQUIRE(admitted);
    REQUIRE(joiner.joined());
    REQUIRE(joiner.certificate().has_value());
    REQUIRE(joiner.certificate()->sigs.size() >= threshold);
    for (const auto& member : members) {
        REQUIRE(member->view().is_member(subject));
    }
}
