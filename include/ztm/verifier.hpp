#pragma once

#include "ztm/cert.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>

namespace ztm {

enum class VerifierConfigError {
    none = 0,
    invalid_threshold,
};

enum class VerificationError {
    none = 0,
    insufficient_signatures,
    stale_epoch,
    malformed_input,
};

struct CertificateVerifyResult {
    VerificationError error = VerificationError::none;
    std::size_t valid_signatures = 0;

    explicit operator bool() const noexcept
    {
        return error == VerificationError::none;
    }
};

struct VerifierCreateResult;

class Verifier {
public:
    static VerifierCreateResult create(std::set<PublicKey> members,
                                       std::size_t threshold,
                                       std::uint64_t min_epoch);

    CertificateVerifyResult verify_certificate(const Certificate& certificate) const;

    std::uint64_t min_epoch() const noexcept;

private:
    Verifier(std::set<PublicKey> members,
             std::size_t threshold,
             std::uint64_t min_epoch);

    std::set<PublicKey> members_;
    std::size_t threshold_;
    std::uint64_t min_epoch_;
};

struct VerifierCreateResult {
    std::optional<Verifier> verifier;
    VerifierConfigError error = VerifierConfigError::none;

    explicit operator bool() const noexcept
    {
        return verifier.has_value();
    }
};

Certificate assemble_certificate(const PublicKey& subject,
                                 std::uint64_t epoch,
                                 std::vector<SignerSig> shares);

} // namespace ztm
