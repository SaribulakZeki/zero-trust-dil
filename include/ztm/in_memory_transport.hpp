#pragma once

#include "ztm/transport.hpp"

#include <deque>
#include <map>
#include <optional>

namespace ztm {

// Single-threaded, deterministic hub. Each registered node owns one FIFO queue.
// The hub must outlive every InMemoryTransport attached to it.
class InMemoryHub {
public:
    void register_node(const PublicKey& key);
    void unregister_node(const PublicKey& key);
    bool is_registered(const PublicKey& key) const;

private:
    friend class InMemoryTransport;

    bool enqueue(const PublicKey& to, Envelope envelope);
    std::optional<Envelope> dequeue(const PublicKey& key);

    std::map<PublicKey, std::deque<Envelope>> queues_;
};

// One node's endpoint on an InMemoryHub. Copying is disabled so a single
// endpoint owns the registration for its key.
class InMemoryTransport : public Transport {
public:
    InMemoryTransport(InMemoryHub& hub, PublicKey self);
    ~InMemoryTransport() override;

    InMemoryTransport(const InMemoryTransport&) = delete;
    InMemoryTransport& operator=(const InMemoryTransport&) = delete;

    bool send(const PublicKey& to, std::vector<std::uint8_t> bytes) override;
    std::optional<Envelope> try_receive() override;

    const PublicKey& identity() const noexcept;

private:
    InMemoryHub& hub_;
    PublicKey self_;
};

} // namespace ztm
