#pragma once

#include "ztm/cert.hpp"
#include "ztm/revocation.hpp"
#include "ztm/verifier.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <vector>

namespace ztm {

enum class InstallStatus {
    installed = 0,
    unchanged,
    rejected,
};

struct InstallResult {
    InstallStatus status = InstallStatus::installed;
    VerificationError error = VerificationError::none;

    explicit operator bool() const noexcept
    {
        return status != InstallStatus::rejected;
    }
};

// A deterministic, install-only view of verified certificates and revocations.
// The verifier is the trust root and must outlive the view. Install decisions
// depend only on the item's own signatures; revocations are applied when
// membership is computed, so the view is a pure function of the installed sets.
class MembershipView {
public:
    explicit MembershipView(const Verifier& verifier);

    InstallResult install_certificate(const Certificate& certificate);
    InstallResult install_revocation(const Revocation& revocation);

    bool is_revoked(const PublicKey& subject) const noexcept;
    bool is_member(const PublicKey& subject) const;

    std::vector<Certificate> certificates() const;
    std::vector<Revocation> revocations() const;

    std::array<std::uint8_t, crypto_generichash_BYTES> digest() const;

    std::vector<PublicKey> members() const;

private:
    using SignerMap = std::map<PublicKey, Signature>;
    using EpochMap = std::map<std::uint64_t, SignerMap>;

    const Verifier& verifier_;
    std::map<PublicKey, EpochMap> certificates_;
    std::map<PublicKey, SignerMap> revocations_;
};

} // namespace ztm
