#pragma once

#include "ztm/transport.hpp"

#include <cstddef>
#include <optional>
#include <utility>
#include <vector>

namespace ztm_test {

// Test-only decorator: records every send and drops the first `drop_count`
// messages addressed to `target`. This is not FaultyTransport.
class DroppingTransport : public ztm::Transport {
public:
    DroppingTransport(ztm::Transport& inner, ztm::PublicKey target, std::size_t drop_count)
        : inner_(inner)
        , target_(std::move(target))
        , drop_count_(drop_count)
    {
    }

    bool send(const ztm::PublicKey& to, std::vector<std::uint8_t> bytes) override
    {
        sends_.push_back(to);
        if (to == target_ && dropped_ < drop_count_) {
            ++dropped_;
            return true;
        }
        return inner_.send(to, std::move(bytes));
    }

    std::optional<ztm::Envelope> try_receive() override
    {
        return inner_.try_receive();
    }

    const std::vector<ztm::PublicKey>& sends() const noexcept
    {
        return sends_;
    }

    std::size_t dropped() const noexcept
    {
        return dropped_;
    }

private:
    ztm::Transport& inner_;
    ztm::PublicKey target_;
    std::size_t drop_count_;
    std::size_t dropped_ = 0;
    std::vector<ztm::PublicKey> sends_;
};

} // namespace ztm_test
