#pragma once

#include "ztm/clock.hpp"
#include "ztm/fault_network.hpp"
#include "ztm/transport.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <random>
#include <vector>

namespace ztm {

// Decorator that injects deterministic loss, delay, jitter, and partitions on
// top of another Transport. Decisions happen at send time in a fixed order:
// partition, then loss, then delay + jitter.
class FaultyTransport : public Transport {
public:
    // `inner` and `net` must outlive the decorator. `self` must be the
    // identity of the underlying endpoint.
    FaultyTransport(Transport& inner, FaultNetwork& net, PublicKey self, Clock& clock);

    FaultyTransport(const FaultyTransport&) = delete;
    FaultyTransport& operator=(const FaultyTransport&) = delete;

    // A message dropped by a fault, or delayed, is reported as accepted (true)
    // because the sender cannot tell. A zero-delay message returns the inner
    // transport's result, so unknown destinations keep the same contract.
    bool send(const PublicKey& to, std::vector<std::uint8_t> bytes) override;

    // Releases due messages, then delegates to the inner transport.
    std::optional<Envelope> try_receive() override;

    // Releases this endpoint's pending messages whose deliver_at is at or
    // before the current clock time, in (deliver_at, sequence) order.
    void flush();

    const PublicKey& identity() const noexcept;

private:
    struct Pending {
        std::uint64_t deliver_at = 0;
        std::uint64_t sequence = 0;
        PublicKey to{};
        std::vector<std::uint8_t> bytes;
    };

    std::mt19937_64& rng_for(const PublicKey& to);
    bool draw_loss(const PublicKey& to);
    std::uint64_t draw_jitter(const PublicKey& to);

    Transport& inner_;
    FaultNetwork& net_;
    PublicKey self_;
    Clock& clock_;
    std::map<PublicKey, std::mt19937_64> rngs_;
    std::vector<Pending> pending_;
};

} // namespace ztm
