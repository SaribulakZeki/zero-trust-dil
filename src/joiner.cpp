#include "ztm/joiner.hpp"

#include <algorithm>
#include <limits>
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

void validate_retry_policy(const RetryPolicy& policy)
{
    if (policy.initial_timeout_ms == 0) {
        throw std::invalid_argument("retry initial_timeout_ms must be positive");
    }
    if (policy.max_timeout_ms == 0 || policy.max_timeout_ms < policy.initial_timeout_ms) {
        throw std::invalid_argument("retry max_timeout_ms must be at least initial_timeout_ms");
    }
    if (policy.backoff_factor == 0) {
        throw std::invalid_argument("retry backoff_factor must be positive");
    }
    if (policy.jitter_permille > 1000) {
        throw std::invalid_argument("retry jitter_permille must be at most 1000");
    }
}

std::uint64_t saturating_mul(std::uint64_t left, std::uint64_t right)
{
    constexpr std::uint64_t max = std::numeric_limits<std::uint64_t>::max();
    if (left == 0 || right == 0) {
        return 0;
    }
    if (left > max / right) {
        return max;
    }
    return left * right;
}

std::uint64_t saturating_add(std::uint64_t left, std::uint64_t right)
{
    constexpr std::uint64_t max = std::numeric_limits<std::uint64_t>::max();
    return left > max - right ? max : left + right;
}

} // namespace

Joiner::Joiner(Node node,
               Transport& transport,
               std::set<PublicKey> members,
               std::size_t threshold,
               std::uint64_t epoch,
               Clock& clock,
               RetryPolicy policy,
               std::uint64_t jitter_seed)
    : node_(std::move(node))
    , transport_(transport)
    , verifier_(make_joiner_verifier(members, threshold, epoch))
    , threshold_(threshold)
    , epoch_(epoch)
    , members_(std::move(members))
    , clock_(clock)
    , policy_(policy)
    , jitter_(jitter_seed)
{
    validate_retry_policy(policy_);
}

void Joiner::start()
{
    if (state_ != JoinState::joining || deadline_ms_.has_value()) {
        return;
    }

    send_join_requests(false);
    timeout_ms_ = policy_.initial_timeout_ms;
    deadline_ms_ = saturating_add(clock_.now_ms(), timeout_ms_);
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

    apply_deadline();
    return batch.size();
}

JoinState Joiner::state() const noexcept
{
    return state_;
}

bool Joiner::joined() const noexcept
{
    return state_ == JoinState::joined;
}

const std::optional<Certificate>& Joiner::certificate() const noexcept
{
    return certificate_;
}

PublicKey Joiner::identity() const noexcept
{
    return node_.identity();
}

std::optional<std::uint64_t> Joiner::next_deadline_ms() const noexcept
{
    return deadline_ms_;
}

std::uint32_t Joiner::retries() const noexcept
{
    return retries_;
}

std::size_t Joiner::acked_count() const noexcept
{
    return acked_.size();
}

bool Joiner::delivery_complete() const noexcept
{
    return state_ == JoinState::joined && delivery_complete_;
}

bool Joiner::delivery_exhausted() const noexcept
{
    return delivery_exhausted_;
}

void Joiner::handle(const Envelope& envelope)
{
    if (state_ != JoinState::joining && state_ != JoinState::joined) {
        return;
    }

    const auto decoded = decode_message(envelope.bytes);
    if (!decoded) {
        return;
    }

    if (state_ == JoinState::joining) {
        if (const auto* share = std::get_if<Share>(&decoded.message)) {
            handle_share(*share);
        }
        // JOIN_REQ and CERT are addressed to members; a joiner ignores them.
        return;
    }

    if (const auto* ack = std::get_if<Ack>(&decoded.message)) {
        handle_ack(envelope.from, *ack);
    }
}

void Joiner::handle_ack(const PublicKey& from, const Ack& ack)
{
    if (delivery_complete_) {
        return;
    }
    if (ack.kind != AckKind::cert) {
        return;
    }
    if (members_.find(from) == members_.end()) {
        return;
    }
    if (ack.subject != node_.identity() || ack.epoch != epoch_) {
        return;
    }

    acked_.insert(from);
    if (acked_.size() >= members_.size()) {
        delivery_complete_ = true;
        delivery_exhausted_ = false;
        deadline_ms_ = std::nullopt;
    }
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

void Joiner::send_join_requests(bool skip_answered)
{
    const auto request = encode_message(JoinReq{node_.identity(), epoch_});
    for (const auto& member : members_) {
        if (skip_answered && shares_.find(member) != shares_.end()) {
            continue;
        }
        transport_.send(member, request);
    }
}

void Joiner::send_certificate(bool skip_acked)
{
    if (!certificate_.has_value()) {
        return;
    }
    const auto bytes = encode_message(CertMsg{*certificate_});
    for (const auto& member : members_) {
        if (skip_acked && acked_.find(member) != acked_.end()) {
            continue;
        }
        transport_.send(member, bytes);
    }
}

void Joiner::begin_delivery()
{
    timeout_ms_ = policy_.initial_timeout_ms;
    delivery_retries_ = 0;
    delivery_complete_ = false;
    delivery_exhausted_ = false;
    deadline_ms_ = saturating_add(clock_.now_ms(), timeout_ms_);
}

void Joiner::apply_deadline()
{
    if (state_ == JoinState::joined) {
        apply_delivery_deadline();
        return;
    }
    if (state_ != JoinState::joining || !deadline_ms_.has_value()) {
        return;
    }
    if (clock_.now_ms() < *deadline_ms_) {
        return;
    }
    if (shares_.size() >= threshold_) {
        deadline_ms_ = std::nullopt;
        return;
    }
    if (retries_ >= policy_.max_retries) {
        state_ = JoinState::failed;
        deadline_ms_ = std::nullopt;
        return;
    }

    send_join_requests(true);
    ++retries_;

    const std::uint64_t base = saturating_mul(timeout_ms_, policy_.backoff_factor);
    const std::uint64_t capped = std::min(base, policy_.max_timeout_ms);
    const std::uint64_t max_jitter = saturating_mul(capped, policy_.jitter_permille) / 1000;
    timeout_ms_ = std::min(
        saturating_add(capped, jitter_.next_inclusive(max_jitter)),
        policy_.max_timeout_ms);
    deadline_ms_ = saturating_add(clock_.now_ms(), timeout_ms_);
}

void Joiner::apply_delivery_deadline()
{
    if (delivery_complete_ || !deadline_ms_.has_value()) {
        return;
    }
    if (clock_.now_ms() < *deadline_ms_) {
        return;
    }
    if (acked_.size() >= members_.size()) {
        delivery_complete_ = true;
        deadline_ms_ = std::nullopt;
        return;
    }
    if (delivery_retries_ >= policy_.max_retries) {
        delivery_complete_ = true;
        delivery_exhausted_ = true;
        deadline_ms_ = std::nullopt;
        return;
    }

    send_certificate(true);
    ++delivery_retries_;

    const std::uint64_t base = saturating_mul(timeout_ms_, policy_.backoff_factor);
    const std::uint64_t capped = std::min(base, policy_.max_timeout_ms);
    const std::uint64_t max_jitter = saturating_mul(capped, policy_.jitter_permille) / 1000;
    timeout_ms_ = std::min(
        saturating_add(capped, jitter_.next_inclusive(max_jitter)),
        policy_.max_timeout_ms);
    deadline_ms_ = saturating_add(clock_.now_ms(), timeout_ms_);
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

    certificate_ = std::move(certificate);
    send_certificate(false);
    state_ = JoinState::joined;
    begin_delivery();
}

} // namespace ztm
