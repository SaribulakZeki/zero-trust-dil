#pragma once

#include "ztm/crypto.hpp"

#include <optional>
#include <vector>

namespace ztm {

struct Envelope {
    PublicKey from{};
    std::vector<std::uint8_t> bytes;
};

class Transport {
public:
    virtual ~Transport() = default;

    // Returns false when the destination is unknown and the message is dropped.
    virtual bool send(const PublicKey& to, std::vector<std::uint8_t> bytes) = 0;

    // Non-blocking: returns std::nullopt when no message is queued.
    virtual std::optional<Envelope> try_receive() = 0;
};

} // namespace ztm
