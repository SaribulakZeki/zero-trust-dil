#include "ztm/in_memory_transport.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

ztm::PublicKey patterned_key(std::uint8_t start)
{
    ztm::PublicKey key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(start + i);
    }
    return key;
}

std::vector<std::uint8_t> bytes_of(std::uint8_t value)
{
    return std::vector<std::uint8_t>{value};
}

} // namespace

TEST_CASE("a delivered envelope carries the sender identity", "[transport]")
{
    ztm::InMemoryHub hub;
    ztm::InMemoryTransport sender(hub, patterned_key(0x00));
    ztm::InMemoryTransport receiver(hub, patterned_key(0x40));

    REQUIRE(sender.send(receiver.identity(), bytes_of(0xab)));

    const auto envelope = receiver.try_receive();
    REQUIRE(envelope.has_value());
    REQUIRE(envelope->from == sender.identity());
    REQUIRE(envelope->bytes == bytes_of(0xab));
}

TEST_CASE("messages are delivered in FIFO order", "[transport]")
{
    ztm::InMemoryHub hub;
    ztm::InMemoryTransport sender(hub, patterned_key(0x00));
    ztm::InMemoryTransport receiver(hub, patterned_key(0x40));

    REQUIRE(sender.send(receiver.identity(), bytes_of(0x01)));
    REQUIRE(sender.send(receiver.identity(), bytes_of(0x02)));
    REQUIRE(sender.send(receiver.identity(), bytes_of(0x03)));

    for (const std::uint8_t expected : {0x01, 0x02, 0x03}) {
        const auto envelope = receiver.try_receive();
        REQUIRE(envelope.has_value());
        REQUIRE(envelope->bytes == bytes_of(expected));
    }
    REQUIRE_FALSE(receiver.try_receive().has_value());
}

TEST_CASE("messages reach only the addressed node", "[transport]")
{
    ztm::InMemoryHub hub;
    ztm::InMemoryTransport sender(hub, patterned_key(0x00));
    ztm::InMemoryTransport first(hub, patterned_key(0x40));
    ztm::InMemoryTransport second(hub, patterned_key(0x80));

    REQUIRE(sender.send(first.identity(), bytes_of(0x99)));

    REQUIRE(first.try_receive().has_value());
    REQUIRE_FALSE(second.try_receive().has_value());
    REQUIRE_FALSE(sender.try_receive().has_value());
}

TEST_CASE("sending to an unknown node is dropped and reported", "[transport]")
{
    ztm::InMemoryHub hub;
    ztm::InMemoryTransport sender(hub, patterned_key(0x00));
    const auto absent = patterned_key(0x80);

    REQUIRE_FALSE(sender.send(absent, bytes_of(0x11)));
    REQUIRE_FALSE(hub.is_registered(absent));
    REQUIRE_FALSE(sender.try_receive().has_value());
}

TEST_CASE("a newly constructed transport registers its node", "[transport]")
{
    ztm::InMemoryHub hub;
    const auto key = patterned_key(0x40);

    REQUIRE_FALSE(hub.is_registered(key));
    ztm::InMemoryTransport transport(hub, key);
    REQUIRE(hub.is_registered(key));
    REQUIRE(transport.identity() == key);
}

TEST_CASE("an empty queue yields no envelope", "[transport]")
{
    ztm::InMemoryHub hub;
    ztm::InMemoryTransport transport(hub, patterned_key(0x00));

    REQUIRE_FALSE(transport.try_receive().has_value());
}
