#pragma once

#include "ztm/crypto.hpp"

#include <cstddef>
#include <cstdint>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace ztm {

// Fault-injection knobs. No default member values on purpose: experiments
// must state every knob explicitly (see PLAN.md decision log).
struct FaultConfig {
    std::uint64_t seed;
    std::uint32_t loss_permille;
    std::uint64_t delay_ms;
    std::uint64_t jitter_ms;
};

enum class EventKind {
    delivered = 0,
    dropped_loss,
    dropped_partition,
    delayed,
};

// One audit record, ordered by the time it was written. `size` is the payload
// size in bytes; the event log is for traces, not for protocol decisions.
struct Event {
    std::uint64_t time_ms = 0;
    PublicKey from{};
    PublicKey to{};
    std::size_t size = 0;
    EventKind kind = EventKind::delivered;
};

// Shared deterministic fault state for one run: the config, the current
// partition, the audit log, and a global send sequence used to release delayed
// messages in a stable order.
class FaultNetwork {
public:
    // Throws std::invalid_argument unless loss_permille <= 1000 and
    // jitter_ms < UINT64_MAX (so a jitter draw cannot overflow its range).
    explicit FaultNetwork(FaultConfig config);

    const FaultConfig& config() const noexcept;

    // A partition is a list of node groups. Nodes in different groups cannot
    // exchange messages; nodes not listed form one extra implicit group.
    // Throws std::invalid_argument if a key appears more than once.
    void set_partition(std::vector<std::set<PublicKey>> groups);

    // Removes the partition: every pair of nodes may exchange messages again.
    void heal();

    bool blocked(const PublicKey& from, const PublicKey& to) const;

    // Monotonic send sequence used to break ties between messages that become
    // due at the same time.
    std::uint64_t next_sequence();

    // Per directed link RNG derived by splitmix64 over
    // (global seed, from key, to key).
    std::mt19937_64 make_link_rng(const PublicKey& from, const PublicKey& to) const;

    void record(const Event& event);

    const std::vector<Event>& events() const noexcept;

    // BLAKE2b (libsodium crypto_generichash) over the canonical event log.
    // Equal digests mean two runs produced the same trace.
    std::string trace_digest() const;

private:
    FaultConfig config_;
    std::vector<std::set<PublicKey>> groups_;
    std::vector<Event> events_;
    std::uint64_t next_sequence_ = 0;
};

} // namespace ztm
