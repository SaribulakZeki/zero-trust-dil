#include "ztm/zmq_transport.hpp"

#include <cstring>
#include <stdexcept>
#include <utility>

namespace ztm {
namespace {

std::vector<std::uint8_t> message_bytes(const zmq::message_t& message)
{
    const auto* begin = static_cast<const std::uint8_t*>(message.data());
    return std::vector<std::uint8_t>(begin, begin + message.size());
}

bool has_flag(short revents, short flag)
{
    return (revents & flag) != 0;
}

// Consumes frames until the current multipart message ends. `frame` holds the
// last frame read; returns false if the next frame could not be read.
bool drain_remaining(zmq::socket_t& socket, zmq::message_t& frame)
{
    while (frame.more()) {
        zmq::message_t next;
        if (!socket.recv(next, zmq::recv_flags::dontwait)) {
            return false;
        }
        frame = std::move(next);
    }
    return true;
}

} // namespace

ZmqTransport::ZmqTransport(PublicKey self, std::string listen_endpoint, PeerTable peers)
    : self_(std::move(self))
    , peers_(std::move(peers))
    , context_(1)
    , router_(context_, zmq::socket_type::router)
{
    try {
        router_.set(zmq::sockopt::linger, 0);
        router_.set(zmq::sockopt::maxmsgsize, static_cast<std::int64_t>(kMaxMessageBytes));
        router_.bind(listen_endpoint);
        bound_endpoint_ = router_.get(zmq::sockopt::last_endpoint);

        const std::string identity(
            reinterpret_cast<const char*>(self_.data()), self_.size());

        for (const auto& [key, endpoint] : peers_) {
            zmq::socket_t dealer(context_, zmq::socket_type::dealer);
            dealer.set(zmq::sockopt::linger, 0);
            dealer.set(zmq::sockopt::maxmsgsize, static_cast<std::int64_t>(kMaxMessageBytes));
            dealer.set(zmq::sockopt::routing_id, identity);
            dealer.connect(endpoint);
            dealers_.emplace(key, std::move(dealer));
        }
    } catch (const zmq::error_t& error) {
        throw std::runtime_error(std::string("ZmqTransport setup failed: ") + error.what());
    }
}

ZmqTransport::~ZmqTransport() = default;

const PublicKey& ZmqTransport::identity() const noexcept
{
    return self_;
}

const std::string& ZmqTransport::bound_endpoint() const noexcept
{
    return bound_endpoint_;
}

bool ZmqTransport::send(const PublicKey& to, std::vector<std::uint8_t> bytes)
{
    const auto dealer = dealers_.find(to);
    if (dealer != dealers_.end()) {
        return send_via_dealer(dealer->second, bytes);
    }
    if (seen_router_identities_.find(to) != seen_router_identities_.end()) {
        return send_via_router(to, bytes);
    }
    return false;
}

bool ZmqTransport::send_via_dealer(zmq::socket_t& dealer,
                                   const std::vector<std::uint8_t>& bytes)
{
    try {
        zmq::message_t message(bytes.data(), bytes.size());
        return dealer.send(message, zmq::send_flags::dontwait).has_value();
    } catch (const zmq::error_t&) {
        return false;
    }
}

bool ZmqTransport::send_via_router(const PublicKey& to,
                                   const std::vector<std::uint8_t>& bytes)
{
    try {
        zmq::message_t identity(to.data(), to.size());
        const auto more = zmq::send_flags::sndmore | zmq::send_flags::dontwait;
        if (!router_.send(identity, more)) {
            return false;
        }
        zmq::message_t message(bytes.data(), bytes.size());
        return router_.send(message, zmq::send_flags::dontwait).has_value();
    } catch (const zmq::error_t&) {
        return false;
    }
}

std::optional<Envelope> ZmqTransport::try_receive()
{
    constexpr int kMaxAttempts = 64;

    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        std::vector<zmq::pollitem_t> items;
        items.reserve(1 + dealers_.size());
        items.push_back(zmq::pollitem_t{router_.handle(), 0, ZMQ_POLLIN, 0});
        for (auto& entry : dealers_) {
            items.push_back(zmq::pollitem_t{entry.second.handle(), 0, ZMQ_POLLIN, 0});
        }

        const int ready = zmq_poll(items.data(), static_cast<int>(items.size()), 0);
        if (ready <= 0) {
            return std::nullopt;
        }

        if (has_flag(items[0].revents, ZMQ_POLLIN)) {
            if (auto envelope = receive_router()) {
                return envelope;
            }
            continue;
        }

        std::size_t index = 1;
        for (auto& entry : dealers_) {
            if (has_flag(items[index].revents, ZMQ_POLLIN)) {
                if (auto envelope = receive_dealer(entry.first, entry.second)) {
                    return envelope;
                }
                break;
            }
            ++index;
        }
    }
    return std::nullopt;
}

std::optional<Envelope> ZmqTransport::receive_router()
{
    try {
        zmq::message_t identity;
        if (!router_.recv(identity, zmq::recv_flags::dontwait)) {
            return std::nullopt;
        }

        // A ROUTER message is exactly [identity][data]. Without a continuation
        // on the identity frame there is no data frame to consume.
        if (!identity.more()) {
            return std::nullopt;
        }

        zmq::message_t message;
        if (!router_.recv(message, zmq::recv_flags::dontwait)) {
            return std::nullopt;
        }

        // Extra frames mean the peer sent a multipart payload. Drain the rest
        // so later frames cannot be mistaken for identity/data.
        if (message.more()) {
            drain_remaining(router_, message);
            return std::nullopt;
        }

        if (identity.size() != self_.size()) {
            return std::nullopt;
        }

        Envelope envelope;
        std::memcpy(envelope.from.data(), identity.data(), self_.size());
        envelope.bytes = message_bytes(message);
        if (seen_router_identities_.size() < kMaxSeenRouterIdentities) {
            seen_router_identities_.insert(envelope.from);
        }
        return envelope;
    } catch (const zmq::error_t&) {
        return std::nullopt;
    }
}

std::optional<Envelope> ZmqTransport::receive_dealer(const PublicKey& from,
                                                     zmq::socket_t& dealer)
{
    try {
        zmq::message_t message;
        if (!dealer.recv(message, zmq::recv_flags::dontwait)) {
            return std::nullopt;
        }

        // A DEALER message must be exactly one frame.
        if (message.more()) {
            drain_remaining(dealer, message);
            return std::nullopt;
        }

        Envelope envelope;
        envelope.from = from;
        envelope.bytes = message_bytes(message);
        return envelope;
    } catch (const zmq::error_t&) {
        return std::nullopt;
    }
}

} // namespace ztm
