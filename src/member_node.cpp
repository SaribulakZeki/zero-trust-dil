#include "ztm/member_node.hpp"

#include "ztm/revocation.hpp"

#include <utility>
#include <vector>

namespace ztm {
namespace {

constexpr std::size_t kMaxSyncReplyItems = 64;

} // namespace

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

    sync_answered_.clear();
    for (const auto& envelope : batch) {
        handle(envelope);
    }
    return batch.size();
}

void MemberNode::request_sync()
{
    const auto bytes = encode_message(SyncReq{view_.digest()});
    for (const auto& member : verifier_.members()) {
        if (member == node_.identity()) {
            continue;
        }
        transport_.send(member, bytes);
    }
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
        handle_cert(envelope.from, *cert);
    } else if (const auto* revocation = std::get_if<RevocationMsg>(&decoded.message)) {
        handle_revocation(envelope.from, *revocation);
    } else if (const auto* request = std::get_if<RevokeReq>(&decoded.message)) {
        handle_revoke_req(envelope, *request);
    } else if (const auto* request = std::get_if<SyncReq>(&decoded.message)) {
        handle_sync_req(envelope, *request);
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

void MemberNode::handle_cert(const PublicKey& from, const CertMsg& message)
{
    const auto result = view_.install_certificate(message.certificate);
    if (result.status == InstallStatus::installed ||
        result.status == InstallStatus::unchanged) {
        transport_.send(from,
                        encode_message(Ack{AckKind::cert,
                                           message.certificate.subject,
                                           message.certificate.epoch}));
    }
}

void MemberNode::handle_revocation(const PublicKey& from, const RevocationMsg& message)
{
    const auto result = view_.install_revocation(message.revocation);
    if (result.status == InstallStatus::installed ||
        result.status == InstallStatus::unchanged) {
        transport_.send(from,
                        encode_message(Ack{AckKind::revocation,
                                           message.revocation.subject,
                                           0}));
    }
}

void MemberNode::handle_revoke_req(const Envelope& envelope, const RevokeReq& request)
{
    if (distrust_.find(request.subject) == distrust_.end()) {
        return;
    }

    const auto share = make_revocation_share(node_, request.subject);
    transport_.send(envelope.from, encode_message(RevokeShare{request.subject, share}));
}

void MemberNode::handle_sync_req(const Envelope& envelope, const SyncReq& request)
{
    if (verifier_.members().find(envelope.from) == verifier_.members().end()) {
        return;
    }
    if (view_.is_revoked(envelope.from)) {
        return;
    }

    // Only the first request from each sender in this step() batch is
    // considered, so a sender cannot amplify one batch into many replies.
    if (!sync_answered_.insert(envelope.from).second) {
        return;
    }
    if (request.digest == view_.digest()) {
        return;
    }

    send_sync_reply(envelope.from);
}

void MemberNode::send_sync_reply(const PublicKey& to)
{
    std::size_t items = 0;
    for (const auto& revocation : view_.revocations()) {
        if (items == kMaxSyncReplyItems) {
            break;
        }
        transport_.send(to, encode_message(RevocationMsg{revocation}));
        ++items;
    }
    if (items < kMaxSyncReplyItems) {
        for (const auto& certificate : view_.certificates()) {
            if (items == kMaxSyncReplyItems) {
                break;
            }
            transport_.send(to, encode_message(CertMsg{certificate}));
            ++items;
        }
    }

    // The responder's own digest lets the requester notice a remaining
    // mismatch (for example, state beyond the reply cap) and answer back.
    transport_.send(to, encode_message(SyncReq{view_.digest()}));
}

} // namespace ztm
