#include "ztm/node.hpp"

#include <utility>

namespace ztm {

Node::Node(KeyPair keypair)
    : keypair_(std::move(keypair))
{
}

PublicKey Node::identity() const noexcept
{
    return keypair_.public_key;
}

SignResult Node::sign(const std::vector<std::uint8_t>& message) const
{
    return ztm::sign(keypair_.secret_key, message);
}

} // namespace ztm
