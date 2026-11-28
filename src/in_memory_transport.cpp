#include "ztm/in_memory_transport.hpp"

#include <utility>

namespace ztm {

void InMemoryHub::register_node(const PublicKey& key)
{
    queues_.try_emplace(key);
}

void InMemoryHub::unregister_node(const PublicKey& key)
{
    queues_.erase(key);
}

bool InMemoryHub::is_registered(const PublicKey& key) const
{
    return queues_.find(key) != queues_.end();
}

bool InMemoryHub::enqueue(const PublicKey& to, Envelope envelope)
{
    const auto it = queues_.find(to);
    if (it == queues_.end()) {
        return false;
    }

    it->second.push_back(std::move(envelope));
    return true;
}

std::optional<Envelope> InMemoryHub::dequeue(const PublicKey& key)
{
    const auto it = queues_.find(key);
    if (it == queues_.end() || it->second.empty()) {
        return std::nullopt;
    }

    Envelope envelope = std::move(it->second.front());
    it->second.pop_front();
    return envelope;
}

InMemoryTransport::InMemoryTransport(InMemoryHub& hub, PublicKey self)
    : hub_(hub)
    , self_(std::move(self))
{
    hub_.register_node(self_);
}

InMemoryTransport::~InMemoryTransport()
{
    hub_.unregister_node(self_);
}

bool InMemoryTransport::send(const PublicKey& to, std::vector<std::uint8_t> bytes)
{
    return hub_.enqueue(to, Envelope{self_, std::move(bytes)});
}

std::optional<Envelope> InMemoryTransport::try_receive()
{
    return hub_.dequeue(self_);
}

const PublicKey& InMemoryTransport::identity() const noexcept
{
    return self_;
}

} // namespace ztm
