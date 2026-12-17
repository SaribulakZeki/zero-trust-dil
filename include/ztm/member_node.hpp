#pragma once

#include "ztm/membership.hpp"
#include "ztm/messages.hpp"
#include "ztm/node.hpp"
#include "ztm/transport.hpp"

#include <cstddef>
#include <set>

namespace ztm {

// A genesis member that answers JOIN_REQ and REVOKE_REQ messages and installs
// verified certificates and revocations into its MembershipView. Admitted
// subjects do not become signers (see PLAN.md decision log).
class MemberNode {
public:
    // `distrust` is the provisioned stand-in for compromise detection: the node
    // signs a revocation share only for subjects in that set.
    MemberNode(Node node,
               Transport& transport,
               Verifier verifier,
               std::set<PublicKey> allowlist,
               std::set<PublicKey> distrust);

    MemberNode(const MemberNode&) = delete;
    MemberNode& operator=(const MemberNode&) = delete;

    // Processes the messages queued at entry to the call. Returns how many
    // envelopes were processed. Non-blocking and deterministic.
    std::size_t step();

    // Sends SYNC_REQ with the current view digest to every other genesis
    // member. The caller drives anti-entropy; there are no sync timers.
    void request_sync();

    PublicKey identity() const noexcept;

    const MembershipView& view() const noexcept;

private:
    void handle(const Envelope& envelope);
    void handle_join_req(const Envelope& envelope, const JoinReq& request);
    void handle_cert(const PublicKey& from, const CertMsg& message);
    void handle_revocation(const PublicKey& from, const RevocationMsg& message);
    void handle_revoke_req(const Envelope& envelope, const RevokeReq& request);
    void handle_sync_req(const Envelope& envelope, const SyncReq& request);
    void send_sync_reply(const PublicKey& to);

    Node node_;
    Transport& transport_;
    Verifier verifier_;
    MembershipView view_;
    std::set<PublicKey> allowlist_;
    std::set<PublicKey> distrust_;
    std::set<PublicKey> sync_answered_;
};

} // namespace ztm
