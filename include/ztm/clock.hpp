#pragma once

#include <cstdint>

namespace ztm {

// Protocol code reads time only through this interface. Tests and the
// simulator drive a ManualClock; no wall-clock API is used anywhere.
class Clock {
public:
    virtual ~Clock() = default;

    virtual std::uint64_t now_ms() const = 0;
};

class ManualClock : public Clock {
public:
    explicit ManualClock(std::uint64_t start_ms = 0) noexcept;

    std::uint64_t now_ms() const override;

    void advance(std::uint64_t delta_ms) noexcept;

private:
    std::uint64_t now_ms_;
};

inline ManualClock::ManualClock(std::uint64_t start_ms) noexcept
    : now_ms_(start_ms)
{
}

inline std::uint64_t ManualClock::now_ms() const
{
    return now_ms_;
}

inline void ManualClock::advance(std::uint64_t delta_ms) noexcept
{
    now_ms_ += delta_ms;
}

} // namespace ztm
