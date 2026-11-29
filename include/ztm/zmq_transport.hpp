#pragma once

#include "ztm/transport.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <zmq.hpp>

namespace ztm {

// Local ZeroMQ transport: one ROUTER bound to `listen_endpoint`, plus one
// DEALER per configured peer. The DEALER identity is the node's PublicKey.
// Peers are unauthenticated; trust comes only from signatures in the payload.
class ZmqTransport : public Transport {
public:
    using PeerTable = std::map<PublicKey, std::string>;

    // Upper bound on a single inbound message. Larger messages are dropped by
    // libzmq and the peer is disconnected.
    static constexpr std::size_t kMaxMessageBytes = 64 * 1024;

    // Bounded memory: at most this many distinct ROUTER identities are
    // remembered for reply routing. A new identity beyond the cap can still
    // send, but this node cannot reply to it through the ROUTER.
    static constexpr std::size_t kMaxSeenRouterIdentities = 1024;

    // Throws std::runtime_error if a socket cannot be configured or bound.
    ZmqTransport(PublicKey self, std::string listen_endpoint, PeerTable peers);

    ~ZmqTransport() override;

    ZmqTransport(const ZmqTransport&) = delete;
    ZmqTransport& operator=(const ZmqTransport&) = delete;

    // Prefers a configured DEALER; falls back to the ROUTER for identities
    // already seen there; otherwise drops and returns false.
    bool send(const PublicKey& to, std::vector<std::uint8_t> bytes) override;

    // Non-blocking: polls the ROUTER and every DEALER once.
    std::optional<Envelope> try_receive() override;

    const PublicKey& identity() const noexcept;

    // Actual endpoint after binding (useful with tcp://127.0.0.1:*).
    const std::string& bound_endpoint() const noexcept;

private:
    bool send_via_dealer(zmq::socket_t& dealer, const std::vector<std::uint8_t>& bytes);
    bool send_via_router(const PublicKey& to, const std::vector<std::uint8_t>& bytes);
    std::optional<Envelope> receive_router();
    std::optional<Envelope> receive_dealer(const PublicKey& from, zmq::socket_t& dealer);

    PublicKey self_;
    PeerTable peers_;
    std::string bound_endpoint_;
    zmq::context_t context_;
    zmq::socket_t router_;
    std::map<PublicKey, zmq::socket_t> dealers_;
    std::set<PublicKey> seen_router_identities_;
};

} // namespace ztm
