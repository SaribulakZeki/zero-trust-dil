#include "ztm/fault_network.hpp"

#include <array>
#include <limits>
#include <stdexcept>
#include <utility>

#include <sodium.h>

namespace ztm {
namespace {

constexpr std::uint64_t kLossScale = 1000;

std::uint64_t splitmix64(std::uint64_t value)
{
    value += 0x9e3779b97f4a7c15ULL;
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31);
}

// Reads eight key bytes as an explicit little-endian word so the derived seed
// does not depend on the host byte order.
std::uint64_t key_word(const PublicKey& key, std::size_t index)
{
    std::uint64_t word = 0;
    for (std::size_t byte = 0; byte < 8; ++byte) {
        word |= static_cast<std::uint64_t>(key[index * 8 + byte]) << (8 * byte);
    }
    return word;
}

std::uint64_t link_seed(std::uint64_t seed, const PublicKey& from, const PublicKey& to)
{
    std::uint64_t state = splitmix64(seed);
    for (std::size_t word = 0; word < from.size() / 8; ++word) {
        state = splitmix64(state ^ key_word(from, word));
    }
    for (std::size_t word = 0; word < to.size() / 8; ++word) {
        state = splitmix64(state ^ key_word(to, word));
    }
    return state;
}

void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value)
{
    for (int shift = 0; shift < 64; shift += 8) {
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xff));
    }
}

void append_key(std::vector<std::uint8_t>& out, const PublicKey& key)
{
    out.insert(out.end(), key.begin(), key.end());
}

} // namespace

FaultNetwork::FaultNetwork(FaultConfig config)
    : config_(config)
{
    if (config_.loss_permille > kLossScale) {
        throw std::invalid_argument("loss_permille must be at most 1000");
    }
    if (config_.jitter_ms == std::numeric_limits<std::uint64_t>::max()) {
        throw std::invalid_argument("jitter_ms must be smaller than UINT64_MAX");
    }
}

const FaultConfig& FaultNetwork::config() const noexcept
{
    return config_;
}

void FaultNetwork::set_partition(std::vector<std::set<PublicKey>> groups)
{
    std::set<PublicKey> seen;
    for (const auto& group : groups) {
        for (const auto& key : group) {
            if (!seen.insert(key).second) {
                throw std::invalid_argument("a key appears in more than one partition group");
            }
        }
    }
    groups_ = std::move(groups);
}

void FaultNetwork::heal()
{
    groups_.clear();
}

bool FaultNetwork::blocked(const PublicKey& from, const PublicKey& to) const
{
    if (groups_.empty()) {
        return false;
    }

    // Nodes not listed in any explicit group share the implicit group whose
    // index is groups_.size().
    const std::size_t implicit_group = groups_.size();
    std::size_t from_group = implicit_group;
    std::size_t to_group = implicit_group;
    for (std::size_t index = 0; index < groups_.size(); ++index) {
        if (groups_[index].find(from) != groups_[index].end()) {
            from_group = index;
        }
        if (groups_[index].find(to) != groups_[index].end()) {
            to_group = index;
        }
    }
    return from_group != to_group;
}

std::uint64_t FaultNetwork::next_sequence()
{
    return next_sequence_++;
}

std::mt19937_64 FaultNetwork::make_link_rng(const PublicKey& from, const PublicKey& to) const
{
    return std::mt19937_64(link_seed(config_.seed, from, to));
}

void FaultNetwork::record(const Event& event)
{
    events_.push_back(event);
}

const std::vector<Event>& FaultNetwork::events() const noexcept
{
    return events_;
}

std::string FaultNetwork::trace_digest() const
{
    std::vector<std::uint8_t> bytes;
    bytes.reserve(events_.size() * (8 + 32 + 32 + 8 + 1));
    for (const auto& event : events_) {
        append_u64(bytes, event.time_ms);
        append_key(bytes, event.from);
        append_key(bytes, event.to);
        append_u64(bytes, static_cast<std::uint64_t>(event.size));
        bytes.push_back(static_cast<std::uint8_t>(event.kind));
    }

    if (sodium_init() < 0) {
        throw std::runtime_error("libsodium initialization failed");
    }

    std::array<std::uint8_t, crypto_generichash_BYTES> digest{};
    static const std::uint8_t empty = 0;
    const std::uint8_t* input = bytes.empty() ? &empty : bytes.data();
    if (crypto_generichash(digest.data(),
                           digest.size(),
                           input,
                           bytes.size(),
                           nullptr,
                           0) != 0) {
        throw std::runtime_error("BLAKE2b hashing failed");
    }

    const auto hex = to_hex(digest.data(), digest.size());
    sodium_memzero(digest.data(), digest.size());
    return hex;
}

} // namespace ztm
