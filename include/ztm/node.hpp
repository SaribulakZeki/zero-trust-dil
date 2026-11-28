#pragma once

#include "ztm/crypto.hpp"

#include <vector>

namespace ztm {

class Node {
public:
    explicit Node(KeyPair keypair);

    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;
    Node(Node&&) noexcept = default;
    Node& operator=(Node&&) noexcept = default;

    PublicKey identity() const noexcept;
    SignResult sign(const std::vector<std::uint8_t>& message) const;

private:
    KeyPair keypair_;
};

} // namespace ztm
