#pragma once

#include "ztm/clock.hpp"

#include <chrono>
#include <cstdint>

namespace ztm {

// Real monotonic time for the process entry points only. Protocol code keeps
// using the injected Clock interface; src/ and include/ stay free of
// wall-clock calls (see PLAN.md decision log).
class SystemClock : public Clock {
public:
    std::uint64_t now_ms() const override
    {
        const auto now = std::chrono::steady_clock::now().time_since_epoch();
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
    }
};

} // namespace ztm
