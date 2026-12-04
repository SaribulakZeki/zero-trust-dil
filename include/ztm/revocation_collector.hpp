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
// a REVOCATION once the assembled record verifies. Mirrors Joiner's retry
// schedule without sharing its implementation.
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

    // std::nullopt when no retry is scheduled (done, failed, or complete).
    std::optional<std::uint64_t> next_deadline_ms() const noexcept;

    std::uint32_t retries() const noexcept;

private:
    void handle(const Envelope& envelope);
    void handle_share(const RevokeShare& share);
    void try_finalize();
    void send_revoke_requests(bool skip_answered);
    void apply_deadline();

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
};

} // namespace ztm
