#pragma once

#include "ztm/messages.hpp"
#include "ztm/node.hpp"
#include "ztm/transport.hpp"
#include "ztm/verifier.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>

namespace ztm {

// Drives the joining side of the M3 exchange: sends JOIN_REQ, collects SHARE
// messages, and broadcasts a CERT once the assembled certificate verifies.
class Joiner {
public:
    // Throws std::invalid_argument unless 1 <= threshold <= members.size().
    Joiner(Node node,
           Transport& transport,
           std::set<PublicKey> members,
           std::size_t threshold,
           std::uint64_t epoch);

    Joiner(const Joiner&) = delete;
    Joiner& operator=(const Joiner&) = delete;

    void start();

    // Processes the messages queued at entry to the call. Returns how many
    // envelopes were processed. Non-blocking and deterministic.
    std::size_t step();

    bool joined() const noexcept;

    const std::optional<Certificate>& certificate() const noexcept;

    PublicKey identity() const noexcept;

private:
    void handle(const Envelope& envelope);
    void handle_share(const Share& share);
    void try_finalize();

    Node node_;
    Transport& transport_;
    Verifier verifier_;
    std::size_t threshold_;
    std::uint64_t epoch_;
    std::set<PublicKey> members_;
    std::map<PublicKey, SignerSig> shares_;
    std::optional<Certificate> certificate_;
    bool joined_ = false;
};

} // namespace ztm
