#pragma once

#include "ztm/messages.hpp"
#include "ztm/node.hpp"
#include "ztm/transport.hpp"
#include "ztm/verifier.hpp"

#include <cstddef>
#include <map>
#include <set>

namespace ztm {

// A genesis member that answers JOIN_REQ messages and records verified
// certificates. Admitted subjects are recorded only; the signer set does not
// grow (see PLAN.md decision log).
class MemberNode {
public:
    MemberNode(Node node,
               Transport& transport,
               Verifier verifier,
               std::set<PublicKey> allowlist);

    MemberNode(const MemberNode&) = delete;
    MemberNode& operator=(const MemberNode&) = delete;

    // Processes the messages queued at entry to the call. Returns how many
    // envelopes were processed. Non-blocking and deterministic.
    std::size_t step();

    PublicKey identity() const noexcept;

    const std::map<PublicKey, Certificate>& admitted() const noexcept;

private:
    void handle(const Envelope& envelope);
    void handle_join_req(const Envelope& envelope, const JoinReq& request);
    void handle_cert(const CertMsg& message);

    Node node_;
    Transport& transport_;
    Verifier verifier_;
    std::set<PublicKey> allowlist_;
    std::map<PublicKey, Certificate> admitted_;
};

} // namespace ztm
