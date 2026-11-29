#pragma once

#include <cstdint>
#include <random>

namespace ztm {

// No default member values on purpose: callers must choose their timing
// policy explicitly (see PLAN.md decision log). `max_timeout_ms` caps the
// backed-off timeout so growth cannot overflow.
struct RetryPolicy {
    std::uint64_t initial_timeout_ms;
    std::uint64_t max_timeout_ms;
    std::uint32_t backoff_factor;
    std::uint32_t max_retries;
    std::uint32_t jitter_permille;
};

// Deterministic jitter drawn from an explicitly seeded engine. Uses a modulo
// mapping so the drawn values do not depend on the standard library's
// distribution implementation; the same seed yields the same sequence.
class JitterSource {
public:
    explicit JitterSource(std::uint64_t seed);

    std::uint64_t next_inclusive(std::uint64_t max_inclusive);

private:
    std::mt19937_64 engine_;
};

} // namespace ztm
