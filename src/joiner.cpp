#include "ztm/joiner.hpp"

#include <stdexcept>
#include <utility>
#include <vector>

namespace ztm {
namespace {

Verifier make_joiner_verifier(const std::set<PublicKey>& members,
                              std::size_t threshold,
                              std::uint64_t min_epoch)
{
    auto created = Verifier::create(members, threshold, min_epoch);
    if (!created) {
        throw std::invalid_argument("joiner threshold must satisfy 1 <= t <= members");
    }
    return std::move(*created.verifier);
}

} // namespace

Joiner::Joiner(Node node,
               Transport& transport,
               std::set<PublicKey> members,
               std::size_t threshold,
               std::uint64_t epoch)
    : node_(std::move(node))
    , transport_(transport)
    , verifier_(make_joiner_verifier(members, threshold, epoch))
    , threshold_(threshold)
    , epoch_(epoch)
    , members_(std::move(members))
{
}

void Joiner::start()
{
    const auto request = encode_message(JoinReq{node_.identity(), epoch_});
    for (const auto& member : members_) {
        transport_.send(member, request);
    }
}

std::size_t Joiner::step()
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

bool Joiner::joined() const noexcept
{
    return joined_;
}

const std::optional<Certificate>& Joiner::certificate() const noexcept
{
    return certificate_;
}

PublicKey Joiner::identity() const noexcept
{
    return node_.identity();
}

void Joiner::handle(const Envelope& envelope)
{
    if (joined_) {
        return;
    }

    const auto decoded = decode_message(envelope.bytes);
    if (!decoded) {
        return;
    }

    if (const auto* share = std::get_if<Share>(&decoded.message)) {
        handle_share(*share);
    }
    // JOIN_REQ and CERT are addressed to members; a joiner ignores them.
}

void Joiner::handle_share(const Share& share)
{
    if (share.subject != node_.identity()) {
        return;
    }
    if (share.epoch != epoch_) {
        return;
    }
    if (members_.find(share.signer_sig.signer) == members_.end()) {
        return;
    }
    if (!verify(share.signer_sig.signer, signed_payload(share.subject, share.epoch), share.signer_sig.sig)) {
        return;
    }

    const auto inserted = shares_.emplace(share.signer_sig.signer, share.signer_sig);
    if (!inserted.second) {
        return;
    }

    if (shares_.size() >= threshold_) {
        try_finalize();
    }
}

void Joiner::try_finalize()
{
    std::vector<SignerSig> shares;
    shares.reserve(shares_.size());
    for (const auto& entry : shares_) {
        shares.push_back(entry.second);
    }

    auto certificate = assemble_certificate(node_.identity(), epoch_, std::move(shares));
    if (!verifier_.verify_certificate(certificate)) {
        return;
    }

    const auto bytes = encode_message(CertMsg{certificate});
    for (const auto& member : members_) {
        transport_.send(member, bytes);
    }

    certificate_ = std::move(certificate);
    joined_ = true;
}

} // namespace ztm
