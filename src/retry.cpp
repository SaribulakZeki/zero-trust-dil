#include "ztm/retry.hpp"

namespace ztm {

JitterSource::JitterSource(std::uint64_t seed)
    : engine_(seed)
{
}

std::uint64_t JitterSource::next_inclusive(std::uint64_t max_inclusive)
{
    if (max_inclusive == 0) {
        return 0;
    }
    return engine_() % (max_inclusive + 1);
}

} // namespace ztm
