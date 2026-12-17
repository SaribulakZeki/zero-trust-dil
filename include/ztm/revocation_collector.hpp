#pragma once

#include "ztm/clock.hpp"
#include "ztm/messages.hpp"
#include "ztm/node.hpp"
#include "ztm/retry.hpp"
#include "ztm/transport.hpp"
#include "ztm/verifier.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>

namespace ztm {

enum class RevocationState {
    collecting = 0,
    done,
    failed,
};

// Drives the initiating side of the revocation exchange: sends REVOKE_REQ,
// retries on the injected clock, collects REVOKE_SHARE messages, and broadcasts
// a REVOCATION once the assembled record verifies. After that it retransmits
// the REVOCATION to members that have not ACKed, with its own bounded retry
// budget. Mirrors Joiner's retry schedule without sharing its implementation.
class RevocationCollector {
public:
    // Throws std::invalid_argument unless 1 <= threshold <= members.size() and
    // the retry policy is usable (positive timeouts, max >= initial, jitter
    // <= 1000 permille).
    RevocationCollector(Node node,
                        Transport& transport,
                        std::set<PublicKey> members,
                        std::size_t threshold,
                        PublicKey subject,
                        Clock& clock,
                        RetryPolicy policy,
                        std::uint64_t jitter_seed);

    RevocationCollector(const RevocationCollector&) = delete;
    RevocationCollector& operator=(const RevocationCollector&) = delete;

    // Sends the first REVOKE_REQ round and schedules the first deadline.
    // Calling start() again while collecting is a no-op.
    void start();

    // Processes the messages queued at entry to the call, then applies the
    // retry deadline. Returns how many envelopes were processed. Non-blocking
    // and deterministic.
    std::size_t step();

    RevocationState state() const noexcept;

    bool done() const noexcept;

    const std::optional<Revocation>& revocation() const noexcept;

    PublicKey identity() const noexcept;

    PublicKey subject() const noexcept;

    // std::nullopt when no retry is scheduled (failed, or delivery complete).
    std::optional<std::uint64_t> next_deadline_ms() const noexcept;

    std::uint32_t retries() const noexcept;

    std::size_t acked_count() const noexcept;

    // True once every member has ACKed the final REVOCATION, or after the
    // delivery retry budget is exhausted. False while collecting or failed.
    bool delivery_complete() const noexcept;

    bool delivery_exhausted() const noexcept;

private:
    void handle(const Envelope& envelope);
    void handle_share(const RevokeShare& share);
    void handle_ack(const PublicKey& from, const Ack& ack);
    void try_finalize();
    void send_revoke_requests(bool skip_answered);
    void send_revocation(bool skip_acked);
    void begin_delivery();
    void apply_deadline();
    void apply_delivery_deadline();

    Node node_;
    Transport& transport_;
    Verifier verifier_;
    std::size_t threshold_;
    PublicKey subject_;
    std::set<PublicKey> members_;
    std::map<PublicKey, SignerSig> shares_;
    std::optional<Revocation> revocation_;
    RevocationState state_ = RevocationState::collecting;
    Clock& clock_;
    RetryPolicy policy_;
    JitterSource jitter_;
    std::uint64_t timeout_ms_ = 0;
    std::uint32_t retries_ = 0;
    std::optional<std::uint64_t> deadline_ms_;
    std::set<PublicKey> acked_;
    bool delivery_complete_ = false;
    bool delivery_exhausted_ = false;
    std::uint32_t delivery_retries_ = 0;
};

} // namespace ztm
