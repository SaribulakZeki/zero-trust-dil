#include "ztm/faulty_transport.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace ztm {
namespace {

std::uint64_t saturating_add(std::uint64_t left, std::uint64_t right)
{
    constexpr std::uint64_t max = std::numeric_limits<std::uint64_t>::max();
    return left > max - right ? max : left + right;
}

} // namespace

FaultyTransport::FaultyTransport(Transport& inner,
                                 FaultNetwork& net,
                                 PublicKey self,
                                 Clock& clock)
    : inner_(inner)
    , net_(net)
    , self_(std::move(self))
    , clock_(clock)
{
}

bool FaultyTransport::send(const PublicKey& to, std::vector<std::uint8_t> bytes)
{
    const std::uint64_t now = clock_.now_ms();
    const std::size_t size = bytes.size();

    if (net_.blocked(self_, to)) {
        net_.record(Event{now, self_, to, size, EventKind::dropped_partition});
        return true;
    }

    // One loss draw per non-partitioned send, even when loss is zero, so the
    // per-link stream position does not depend on the loss setting.
    if (draw_loss(to)) {
        net_.record(Event{now, self_, to, size, EventKind::dropped_loss});
        return true;
    }

    const std::uint64_t delay = saturating_add(net_.config().delay_ms, draw_jitter(to));
    if (delay == 0) {
        const bool sent = inner_.send(to, std::move(bytes));
        if (sent) {
            net_.record(Event{now, self_, to, size, EventKind::delivered});
        }
        return sent;
    }

    net_.record(Event{now, self_, to, size, EventKind::delayed});
    pending_.push_back(
        Pending{saturating_add(now, delay), net_.next_sequence(), to, std::move(bytes)});
    return true;
}

std::optional<Envelope> FaultyTransport::try_receive()
{
    flush();
    return inner_.try_receive();
}

void FaultyTransport::flush()
{
    if (pending_.empty()) {
        return;
    }

    const std::uint64_t now = clock_.now_ms();
    std::vector<Pending> due;
    std::vector<Pending> waiting;
    due.reserve(pending_.size());
    waiting.reserve(pending_.size());
    for (auto& message : pending_) {
        if (message.deliver_at <= now) {
            due.push_back(std::move(message));
        } else {
            waiting.push_back(std::move(message));
        }
    }

    std::sort(due.begin(), due.end(), [](const Pending& left, const Pending& right) {
        if (left.deliver_at != right.deliver_at) {
            return left.deliver_at < right.deliver_at;
        }
        return left.sequence < right.sequence;
    });

    for (auto& message : due) {
        const std::size_t size = message.bytes.size();
        if (inner_.send(message.to, std::move(message.bytes))) {
            net_.record(Event{now, self_, message.to, size, EventKind::delivered});
        }
    }
    pending_ = std::move(waiting);
}

const PublicKey& FaultyTransport::identity() const noexcept
{
    return self_;
}

std::mt19937_64& FaultyTransport::rng_for(const PublicKey& to)
{
    auto it = rngs_.find(to);
    if (it == rngs_.end()) {
        it = rngs_.emplace(to, net_.make_link_rng(self_, to)).first;
    }
    return it->second;
}

bool FaultyTransport::draw_loss(const PublicKey& to)
{
    const std::uint64_t permille = rng_for(to)() % 1000;
    return permille < net_.config().loss_permille;
}

std::uint64_t FaultyTransport::draw_jitter(const PublicKey& to)
{
    const std::uint64_t jitter_ms = net_.config().jitter_ms;
    if (jitter_ms == 0) {
        return 0;
    }
    return rng_for(to)() % (jitter_ms + 1);
}

} // namespace ztm
