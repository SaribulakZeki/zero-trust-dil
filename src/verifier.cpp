#include "ztm/verifier.hpp"

#include <utility>

namespace ztm {

Verifier::Verifier(std::set<PublicKey> members,
                   std::size_t threshold,
                   std::uint64_t min_epoch)
    : members_(std::move(members))
    , threshold_(threshold)
    , min_epoch_(min_epoch)
{
}

VerifierCreateResult Verifier::create(std::set<PublicKey> members,
                                      std::size_t threshold,
                                      std::uint64_t min_epoch)
{
    if (threshold == 0 || threshold > members.size()) {
        return {std::nullopt, VerifierConfigError::invalid_threshold};
    }

    return {
        Verifier(std::move(members), threshold, min_epoch),
        VerifierConfigError::none,
    };
}

std::uint64_t Verifier::min_epoch() const noexcept
{
    return min_epoch_;
}

CertificateVerifyResult Verifier::verify_certificate(const Certificate& certificate) const
{
    if (certificate.sigs.size() > MAX_SIGS) {
        return {VerificationError::malformed_input, 0};
    }
    if (certificate.epoch < min_epoch_) {
        return {VerificationError::stale_epoch, 0};
    }

    const auto payload = signed_payload(certificate.subject, certificate.epoch);
    std::set<PublicKey> valid_signers;

    for (const auto& entry : certificate.sigs) {
        if (entry.signer == certificate.subject) {
            continue;
        }
        if (members_.find(entry.signer) == members_.end()) {
            continue;
        }
        if (!verify(entry.signer, payload, entry.sig)) {
            continue;
        }
        valid_signers.insert(entry.signer);
    }

    const auto valid_count = valid_signers.size();
    if (valid_count < threshold_) {
        return {VerificationError::insufficient_signatures, valid_count};
    }

    return {VerificationError::none, valid_count};
}

Certificate assemble_certificate(const PublicKey& subject,
                                 std::uint64_t epoch,
                                 std::vector<SignerSig> shares)
{
    Certificate certificate;
    certificate.subject = subject;
    certificate.epoch = epoch;
    certificate.sigs = std::move(shares);
    return certificate;
}

} // namespace ztm
