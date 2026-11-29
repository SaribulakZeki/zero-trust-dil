#include "ztm/member_node.hpp"

#include <utility>
#include <vector>

namespace ztm {

MemberNode::MemberNode(Node node,
                       Transport& transport,
                       Verifier verifier,
                       std::set<PublicKey> allowlist)
    : node_(std::move(node))
    , transport_(transport)
    , verifier_(std::move(verifier))
    , allowlist_(std::move(allowlist))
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

const std::map<PublicKey, Certificate>& MemberNode::admitted() const noexcept
{
    return admitted_;
}

void MemberNode::handle(const Envelope& envelope)
{
    const auto decoded = decode_message(envelope.bytes);
    if (!decoded) {
        return;
    }

    if (const auto* request = std::get_if<JoinReq>(&decoded.message)) {
        handle_join_req(envelope, *request);
    } else if (const auto* cert = std::get_if<CertMsg>(&decoded.message)) {
        handle_cert(*cert);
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
    if (request.epoch < verifier_.min_epoch()) {
        return;
    }

    const auto share = make_share(node_, request.subject, request.epoch);
    transport_.send(envelope.from, encode_message(Share{request.subject, request.epoch, share}));
}

void MemberNode::handle_cert(const CertMsg& message)
{
    const auto result = verifier_.verify_certificate(message.certificate);
    if (!result) {
        return;
    }

    admitted_[message.certificate.subject] = message.certificate;
}

} // namespace ztm
