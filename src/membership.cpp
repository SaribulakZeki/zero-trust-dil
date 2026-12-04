#include "ztm/membership.hpp"

#include <array>
#include <stdexcept>
#include <utility>

namespace ztm {
namespace {

constexpr std::array<std::uint8_t, 11> kDigestTag = {
    'Z', 'T', 'M', '-', 'V', 'I', 'E', 'W', '-', 'v', '1',
};

} // namespace

MembershipView::MembershipView(const Verifier& verifier)
    : verifier_(verifier)
{
}

InstallResult MembershipView::install_certificate(const Certificate& certificate)
{
    const auto verified = verifier_.verify_certificate(certificate);
    if (!verified) {
        return {InstallStatus::rejected, verified.error};
    }

    auto& signers = certificates_[certificate.subject][certificate.epoch];
    bool changed = false;
    for (const auto& share : verified.valid_shares) {
        if (signers.emplace(share.signer, share.sig).second) {
            changed = true;
        }
    }

    return {changed ? InstallStatus::installed : InstallStatus::unchanged,
            VerificationError::none};
}

InstallResult MembershipView::install_revocation(const Revocation& revocation)
{
    const auto verified = verifier_.verify_revocation(revocation);
    if (!verified) {
        return {InstallStatus::rejected, verified.error};
    }

    auto& signers = revocations_[revocation.subject];
    bool changed = false;
    for (const auto& share : verified.valid_shares) {
        if (signers.emplace(share.signer, share.sig).second) {
            changed = true;
        }
    }

    return {changed ? InstallStatus::installed : InstallStatus::unchanged,
            VerificationError::none};
}

bool MembershipView::is_revoked(const PublicKey& subject) const noexcept
{
    return revocations_.find(subject) != revocations_.end();
}

bool MembershipView::is_member(const PublicKey& subject) const
{
    if (is_revoked(subject)) {
        return false;
    }

    const auto epochs = certificates_.find(subject);
    if (epochs == certificates_.end()) {
        return false;
    }

    for (const auto& epoch : epochs->second) {
        std::size_t valid_signers = 0;
        for (const auto& signer : epoch.second) {
            if (!is_revoked(signer.first)) {
                ++valid_signers;
            }
        }
        if (valid_signers >= verifier_.threshold()) {
            return true;
        }
    }

    return false;
}

std::vector<Certificate> MembershipView::certificates() const
{
    std::vector<Certificate> result;
    for (const auto& subject : certificates_) {
        for (const auto& epoch : subject.second) {
            Certificate certificate;
            certificate.subject = subject.first;
            certificate.epoch = epoch.first;
            certificate.sigs.reserve(epoch.second.size());
            for (const auto& signer : epoch.second) {
                certificate.sigs.push_back({signer.first, signer.second});
            }
            result.push_back(std::move(certificate));
        }
    }
    return result;
}

std::vector<Revocation> MembershipView::revocations() const
{
    std::vector<Revocation> result;
    result.reserve(revocations_.size());
    for (const auto& subject : revocations_) {
        Revocation revocation;
        revocation.subject = subject.first;
        revocation.sigs.reserve(subject.second.size());
        for (const auto& signer : subject.second) {
            revocation.sigs.push_back({signer.first, signer.second});
        }
        result.push_back(std::move(revocation));
    }
    return result;
}

std::array<std::uint8_t, crypto_generichash_BYTES> MembershipView::digest() const
{
    std::vector<std::uint8_t> bytes(kDigestTag.begin(), kDigestTag.end());

    for (const auto& revocation : revocations()) {
        const auto encoded = encode_revocation(revocation);
        bytes.insert(bytes.end(), encoded.begin(), encoded.end());
    }
    for (const auto& certificate : certificates()) {
        const auto encoded = encode(certificate);
        bytes.insert(bytes.end(), encoded.begin(), encoded.end());
    }

    std::array<std::uint8_t, crypto_generichash_BYTES> output{};
    if (crypto_generichash(output.data(),
                           output.size(),
                           bytes.data(),
                           bytes.size(),
                           nullptr,
                           0) != 0) {
        throw std::runtime_error("failed to hash membership view");
    }
    return output;
}

std::vector<PublicKey> MembershipView::members() const
{
    std::vector<PublicKey> result;
    result.reserve(certificates_.size());
    for (const auto& subject : certificates_) {
        if (is_member(subject.first)) {
            result.push_back(subject.first);
        }
    }
    return result;
}

} // namespace ztm
