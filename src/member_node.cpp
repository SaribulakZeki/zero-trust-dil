#include "ztm/member_node.hpp"

#include "ztm/revocation.hpp"

#include <utility>
#include <vector>

namespace ztm {

MemberNode::MemberNode(Node node,
                       Transport& transport,
                       Verifier verifier,
                       std::set<PublicKey> allowlist,
                       std::set<PublicKey> distrust)
    : node_(std::move(node))
    , transport_(transport)
    , verifier_(std::move(verifier))
    , view_(verifier_)
    , allowlist_(std::move(allowlist))
    , distrust_(std::move(distrust))
{
}

std::size_t MemberNode::step()
{
    std::vector<Envelope> batch;
    while (auto envelope = transport_.try_receive()) {
        batch.push_back(std::move(*envelope));
    }

    for (const auto& envelope : batch) {
        handle(envelope);
    }
    return batch.size();
}

PublicKey MemberNode::identity() const noexcept
{
    return node_.identity();
}

const MembershipView& MemberNode::view() const noexcept
{
    return view_;
}

void MemberNode::handle(const Envelope& envelope)
{
    // envelope.from is unauthenticated; this is hygiene, not a trust boundary.
    // Record contents are still judged only by their signatures.
    if (view_.is_revoked(envelope.from)) {
        return;
    }

    const auto decoded = decode_message(envelope.bytes);
    if (!decoded) {
        return;
    }

    if (const auto* request = std::get_if<JoinReq>(&decoded.message)) {
        handle_join_req(envelope, *request);
    } else if (const auto* cert = std::get_if<CertMsg>(&decoded.message)) {
        handle_cert(*cert);
    } else if (const auto* revocation = std::get_if<RevocationMsg>(&decoded.message)) {
        handle_revocation(*revocation);
    } else if (const auto* request = std::get_if<RevokeReq>(&decoded.message)) {
        handle_revoke_req(envelope, *request);
    }
    // SHARE messages are addressed to joiners; members ignore them.
}

void MemberNode::handle_join_req(const Envelope& envelope, const JoinReq& request)
{
    // Reply only to the key that is actually joining. Without this check a
    // sender could make us sign for an allowlisted subject and deliver the
    // share to a third party.
    if (envelope.from != request.subject) {
        return;
    }
    if (allowlist_.find(request.subject) == allowlist_.end()) {
        return;
    }
    if (view_.is_revoked(request.subject)) {
        return;
    }
    if (request.epoch < verifier_.min_epoch()) {
        return;
    }

    const auto share = make_share(node_, request.subject, request.epoch);
    transport_.send(envelope.from, encode_message(Share{request.subject, request.epoch, share}));
}

void MemberNode::handle_cert(const CertMsg& message)
{
    view_.install_certificate(message.certificate);
}

void MemberNode::handle_revocation(const RevocationMsg& message)
{
    view_.install_revocation(message.revocation);
}

void MemberNode::handle_revoke_req(const Envelope& envelope, const RevokeReq& request)
{
    if (distrust_.find(request.subject) == distrust_.end()) {
        return;
    }

    const auto share = make_revocation_share(node_, request.subject);
    transport_.send(envelope.from, encode_message(RevokeShare{request.subject, share}));
}

} // namespace ztm
