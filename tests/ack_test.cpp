#include "ztm/crypto.hpp"
#include "ztm/fault_network.hpp"
#include "ztm/faulty_transport.hpp"
#include "ztm/in_memory_transport.hpp"
#include "ztm/joiner.hpp"
#include "ztm/member_node.hpp"
#include "ztm/messages.hpp"
#include "ztm/node.hpp"
#include "ztm/revocation_collector.hpp"

#include "dropping_transport.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <optional>
#include <set>
#include <utility>
#include <variant>
#include <vector>

namespace {

constexpr std::uint64_t kEpoch = 7;

ztm::KeyPair keypair_for(std::uint64_t value)
{
    std::array<std::uint8_t, crypto_sign_SEEDBYTES> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<std::uint8_t>((value >> ((i % 8) * 8)) ^ (i * 29));
    }
    return ztm::keypair_from_seed(seed);
}

struct Signers {
    std::vector<ztm::Node> nodes;
    std::set<ztm::PublicKey> keys;
};

Signers make_signers(std::size_t count, std::uint64_t seed, std::uint64_t threshold)
{
    Signers signers;
    for (std::size_t i = 0; i < count; ++i) {
        auto keypair = keypair_for(seed + i * 101);
        signers.keys.insert(keypair.public_key);
        signers.nodes.emplace_back(std::move(keypair));
    }
    REQUIRE(threshold <= count);
    return signers;
}

ztm::Verifier make_verifier(const Signers& signers,
                            std::size_t threshold,
                            std::uint64_t min_epoch)
{
    auto created = ztm::Verifier::create(signers.keys, threshold, min_epoch);
    REQUIRE(created);
    return std::move(*created.verifier);
}

ztm::Certificate make_certificate(Signers& signers,
                                  const ztm::PublicKey& subject,
                                  std::uint64_t epoch,
                                  std::size_t threshold)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(threshold);
    for (std::size_t i = 0; i < threshold; ++i) {
        shares.push_back(ztm::make_share(signers.nodes[i], subject, epoch));
    }
    return ztm::assemble_certificate(subject, epoch, std::move(shares));
}

ztm::Revocation make_revocation(Signers& signers,
                                const ztm::PublicKey& subject,
                                std::size_t threshold)
{
    std::vector<ztm::SignerSig> shares;
    shares.reserve(threshold);
    for (std::size_t i = 0; i < threshold; ++i) {
        shares.push_back(ztm::make_revocation_share(signers.nodes[i], subject));
    }
    return ztm::assemble_revocation(subject, std::move(shares));
}

// Test transport that records sends and drops the first `drop_count` messages
// of a chosen wire type addressed to one target.
class DroppingTypeTransport : public ztm::Transport {
public:
    DroppingTypeTransport(ztm::Transport& inner,
                          ztm::PublicKey target,
                          std::uint8_t type,
                          std::size_t drop_count)
        : inner_(inner)
        , target_(std::move(target))
        , type_(type)
        , drop_count_(drop_count)
    {
    }

    bool send(const ztm::PublicKey& to, std::vector<std::uint8_t> bytes) override
    {
        sends_.push_back(to);
        if (to == target_ && !bytes.empty() && bytes[0] == type_ &&
            dropped_ < drop_count_) {
            ++dropped_;
            return true;
        }
        return inner_.send(to, std::move(bytes));
    }

    std::optional<ztm::Envelope> try_receive() override
    {
        return inner_.try_receive();
    }

    std::size_t sends_to(const ztm::PublicKey& key) const
    {
        std::size_t count = 0;
        for (const auto& to : sends_) {
            if (to == key) {
                ++count;
            }
        }
        return count;
    }

    std::size_t total_sends() const noexcept { return sends_.size(); }
    std::size_t dropped() const noexcept { return dropped_; }

private:
    ztm::Transport& inner_;
    ztm::PublicKey target_;
    std::uint8_t type_;
    std::size_t drop_count_;
    std::size_t dropped_ = 0;
    std::vector<ztm::PublicKey> sends_;
};

struct JoinerHarness {
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    std::vector<ztm::Node> member_nodes;
    std::set<ztm::PublicKey> member_keys;
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_transports;
    std::unique_ptr<ztm::InMemoryTransport> joiner_inner;
    std::unique_ptr<ztm_test::DroppingTransport> joiner_sender;
    std::unique_ptr<ztm::InMemoryTransport> injector_transport;
    ztm::PublicKey subject{};
    std::unique_ptr<ztm::Joiner> joiner;

    JoinerHarness(std::size_t member_count,
                  std::size_t threshold,
                  ztm::RetryPolicy policy,
                  std::uint64_t seed)
    {
        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = keypair_for(0x6000 + seed * 17 + i * 7);
            member_keys.insert(keypair.public_key);
            member_nodes.emplace_back(std::move(keypair));
        }
        for (const auto& node : member_nodes) {
            member_transports.push_back(
                std::make_unique<ztm::InMemoryTransport>(hub, node.identity()));
        }

        auto subject_keypair = keypair_for(0x7000 + seed * 17);
        subject = subject_keypair.public_key;
        joiner_inner = std::make_unique<ztm::InMemoryTransport>(hub, subject);
        joiner_sender = std::make_unique<ztm_test::DroppingTransport>(
            *joiner_inner, ztm::PublicKey{}, 0);
        injector_transport = std::make_unique<ztm::InMemoryTransport>(
            hub, keypair_for(0x8000 + seed * 17).public_key);
        joiner = std::make_unique<ztm::Joiner>(ztm::Node(std::move(subject_keypair)),
                                               *joiner_sender,
                                               member_keys,
                                               threshold,
                                               kEpoch,
                                               clock,
                                               policy,
                                               seed);
    }

    void join(std::size_t threshold)
    {
        joiner->start();
        for (std::size_t i = 0; i < threshold; ++i) {
            injector_transport->send(
                subject,
                ztm::encode_message(ztm::Share{
                    subject, kEpoch,
                    ztm::make_share(member_nodes[i], subject, kEpoch)}));
        }
        joiner->step();
        REQUIRE(joiner->joined());
    }

    void ack_from_member(std::size_t index, const ztm::Ack& ack)
    {
        member_transports[index]->send(subject, ztm::encode_message(ack));
    }

    void send_ack_from_nonmember(const ztm::Ack& ack)
    {
        injector_transport->send(subject, ztm::encode_message(ack));
    }

    std::size_t sends_to(const ztm::PublicKey& key) const
    {
        const auto& sends = joiner_sender->sends();
        return static_cast<std::size_t>(
            std::count(sends.begin(), sends.end(), key));
    }
};

struct CollectorHarness {
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    std::vector<ztm::Node> signer_nodes;
    std::set<ztm::PublicKey> signer_keys;
    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_transports;
    std::unique_ptr<ztm::InMemoryTransport> collector_inner;
    std::unique_ptr<ztm_test::DroppingTransport> collector_sender;
    std::unique_ptr<ztm::InMemoryTransport> injector_transport;
    ztm::PublicKey subject{};
    std::unique_ptr<ztm::RevocationCollector> collector;

    CollectorHarness(std::size_t member_count,
                     std::size_t threshold,
                     ztm::RetryPolicy policy,
                     std::uint64_t seed)
    {
        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = keypair_for(0x9000 + seed * 19 + i * 11);
            signer_keys.insert(keypair.public_key);
            signer_nodes.emplace_back(std::move(keypair));
        }
        for (const auto& node : signer_nodes) {
            member_transports.push_back(
                std::make_unique<ztm::InMemoryTransport>(hub, node.identity()));
        }

        subject = keypair_for(0xa000 + seed * 19).public_key;
        auto collector_keypair = keypair_for(0xb000 + seed * 19);
        const auto collector_id = collector_keypair.public_key;
        collector_inner =
            std::make_unique<ztm::InMemoryTransport>(hub, collector_id);
        collector_sender = std::make_unique<ztm_test::DroppingTransport>(
            *collector_inner, ztm::PublicKey{}, 0);
        injector_transport = std::make_unique<ztm::InMemoryTransport>(
            hub, keypair_for(0xc000 + seed * 19).public_key);
        collector = std::make_unique<ztm::RevocationCollector>(
            ztm::Node(std::move(collector_keypair)),
            *collector_sender,
            signer_keys,
            threshold,
            subject,
            clock,
            policy,
            seed);
    }

    void revoke(std::size_t threshold)
    {
        collector->start();
        for (std::size_t i = 0; i < threshold; ++i) {
            injector_transport->send(
                collector->identity(),
                ztm::encode_message(ztm::RevokeShare{
                    subject,
                    ztm::make_revocation_share(signer_nodes[i], subject)}));
        }
        collector->step();
        REQUIRE(collector->done());
    }

    void ack_from_member(std::size_t index, const ztm::Ack& ack)
    {
        member_transports[index]->send(collector->identity(),
                                       ztm::encode_message(ack));
    }

    void send_ack_from_nonmember(const ztm::Ack& ack)
    {
        injector_transport->send(collector->identity(),
                                 ztm::encode_message(ack));
    }

    std::size_t sends_to(const ztm::PublicKey& key) const
    {
        const auto& sends = collector_sender->sends();
        return static_cast<std::size_t>(
            std::count(sends.begin(), sends.end(), key));
    }
};

struct FaultEndpoint {
    std::unique_ptr<ztm::InMemoryTransport> inner;
    std::unique_ptr<ztm::FaultyTransport> faulty;
};

FaultEndpoint make_fault_endpoint(ztm::InMemoryHub& hub,
                                  ztm::FaultNetwork& net,
                                  ztm::Clock& clock,
                                  const ztm::PublicKey& identity)
{
    FaultEndpoint endpoint;
    endpoint.inner = std::make_unique<ztm::InMemoryTransport>(hub, identity);
    endpoint.faulty =
        std::make_unique<ztm::FaultyTransport>(*endpoint.inner, net, identity, clock);
    return endpoint;
}

struct MemberSide {
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net;
    std::vector<ztm::KeyPair> keypairs;
    std::set<ztm::PublicKey> member_keys;
    std::vector<ztm::PublicKey> member_ids;
    std::vector<FaultEndpoint> endpoints;
    std::vector<std::unique_ptr<ztm::MemberNode>> members;

    MemberSide(std::uint64_t seed,
               std::uint32_t loss_permille,
               std::size_t member_count,
               std::size_t threshold,
               const std::vector<std::set<ztm::PublicKey>>& allowlists,
               const std::vector<std::set<ztm::PublicKey>>& distrusts)
        : net(ztm::FaultConfig{seed, loss_permille, 0, 0})
    {
        for (std::size_t i = 0; i < member_count; ++i) {
            auto keypair = keypair_for(0xd000 + seed * 23 + i * 13);
            member_keys.insert(keypair.public_key);
            member_ids.push_back(keypair.public_key);
            keypairs.push_back(std::move(keypair));
        }
        for (std::size_t i = 0; i < member_count; ++i) {
            endpoints.push_back(make_fault_endpoint(
                hub, net, clock, keypairs[i].public_key));
            auto verifier = ztm::Verifier::create(member_keys, threshold, kEpoch);
            REQUIRE(verifier);
            members.push_back(std::make_unique<ztm::MemberNode>(
                ztm::Node(std::move(keypairs[i])),
                *endpoints.back().faulty,
                std::move(*verifier.verifier),
                allowlists[i],
                distrusts[i]));
        }
    }

    void flush()
    {
        for (auto& endpoint : endpoints) {
            endpoint.faulty->flush();
        }
    }
};

std::optional<ztm::Ack> receive_ack(ztm::InMemoryTransport& transport)
{
    const auto envelope = transport.try_receive();
    if (!envelope.has_value()) {
        return std::nullopt;
    }
    const auto decoded = ztm::decode_message(envelope->bytes);
    REQUIRE(decoded);
    const auto* ack = std::get_if<ztm::Ack>(&decoded.message);
    REQUIRE(ack != nullptr);
    return *ack;
}

} // namespace

TEST_CASE("a member ACKs valid and duplicate records but not invalid ones", "[ack]")
{
    auto signers = make_signers(2, 0x11, 2);
    auto member_keypair = keypair_for(0x1201);
    const auto subject = keypair_for(0x1202).public_key;
    const auto revoked_subject = keypair_for(0x1203).public_key;

    ztm::InMemoryHub hub;
    ztm::InMemoryTransport member_transport(hub, member_keypair.public_key);
    ztm::InMemoryTransport sender_transport(hub, keypair_for(0x1204).public_key);
    ztm::MemberNode member(ztm::Node(std::move(member_keypair)),
                           member_transport,
                           make_verifier(signers, 2, kEpoch),
                           {},
                           {});

    const auto certificate = make_certificate(signers, subject, kEpoch, 2);
    auto invalid_certificate = certificate;
    invalid_certificate.sigs[0].sig[0] ^= 0x01;
    for (int repetition = 0; repetition < 2; ++repetition) {
        sender_transport.send(
            member.identity(),
            ztm::encode_message(ztm::CertMsg{certificate}));
        REQUIRE(member.step() == 1);
        const auto ack = receive_ack(sender_transport);
        REQUIRE(ack.has_value());
        REQUIRE(ack->kind == ztm::AckKind::cert);
        REQUIRE(ack->subject == subject);
        REQUIRE(ack->epoch == kEpoch);
    }
    sender_transport.send(
        member.identity(),
        ztm::encode_message(ztm::CertMsg{invalid_certificate}));
    REQUIRE(member.step() == 1);
    REQUIRE_FALSE(sender_transport.try_receive().has_value());

    const auto revocation = make_revocation(signers, revoked_subject, 2);
    auto invalid_revocation = revocation;
    invalid_revocation.sigs[0].sig[0] ^= 0x01;
    for (int repetition = 0; repetition < 2; ++repetition) {
        sender_transport.send(
            member.identity(),
            ztm::encode_message(ztm::RevocationMsg{revocation}));
        REQUIRE(member.step() == 1);
        const auto ack = receive_ack(sender_transport);
        REQUIRE(ack.has_value());
        REQUIRE(ack->kind == ztm::AckKind::revocation);
        REQUIRE(ack->subject == revoked_subject);
        REQUIRE(ack->epoch == 0);
    }
    sender_transport.send(
        member.identity(),
        ztm::encode_message(ztm::RevocationMsg{invalid_revocation}));
    REQUIRE(member.step() == 1);
    REQUIRE_FALSE(sender_transport.try_receive().has_value());
}

TEST_CASE("a joiner retransmits only to members without an ACK", "[ack][retry]")
{
    JoinerHarness harness(3, 3, ztm::RetryPolicy{100, 10000, 2, 2, 0}, 7);
    harness.join(3);

    REQUIRE(harness.joiner->acked_count() == 0);
    REQUIRE_FALSE(harness.joiner->delivery_complete());
    REQUIRE_FALSE(harness.joiner->delivery_exhausted());
    REQUIRE(harness.joiner->next_deadline_ms() == 100);
    for (const auto& key : harness.member_keys) {
        REQUIRE(harness.sends_to(key) == 2);
    }

    harness.send_ack_from_nonmember(
        ztm::Ack{ztm::AckKind::cert, harness.subject, kEpoch});
    harness.ack_from_member(
        0, ztm::Ack{ztm::AckKind::cert, keypair_for(0x9999).public_key, kEpoch});
    harness.ack_from_member(
        0, ztm::Ack{ztm::AckKind::cert, harness.subject, kEpoch + 1});
    harness.ack_from_member(
        0, ztm::Ack{ztm::AckKind::revocation, harness.subject, 0});
    harness.joiner->step();
    REQUIRE(harness.joiner->acked_count() == 0);

    harness.ack_from_member(
        0, ztm::Ack{ztm::AckKind::cert, harness.subject, kEpoch});
    harness.joiner->step();
    REQUIRE(harness.joiner->acked_count() == 1);
    REQUIRE_FALSE(harness.joiner->delivery_complete());

    harness.clock.advance(100);
    harness.joiner->step();
    REQUIRE(harness.sends_to(harness.member_nodes[0].identity()) == 2);
    REQUIRE(harness.sends_to(harness.member_nodes[1].identity()) == 3);
    REQUIRE(harness.sends_to(harness.member_nodes[2].identity()) == 3);
    REQUIRE_FALSE(harness.joiner->delivery_complete());

    harness.ack_from_member(
        1, ztm::Ack{ztm::AckKind::cert, harness.subject, kEpoch});
    harness.ack_from_member(
        2, ztm::Ack{ztm::AckKind::cert, harness.subject, kEpoch});
    harness.joiner->step();
    REQUIRE(harness.joiner->acked_count() == 3);
    REQUIRE(harness.joiner->delivery_complete());
    REQUIRE_FALSE(harness.joiner->delivery_exhausted());
    REQUIRE_FALSE(harness.joiner->next_deadline_ms().has_value());

    const auto sends_at_complete = harness.joiner_sender->sends().size();
    harness.clock.advance(100'000);
    harness.joiner->step();
    REQUIRE(harness.joiner_sender->sends().size() == sends_at_complete);
}

TEST_CASE("a joiner exhausts bounded delivery retries without failing the join",
          "[ack][retry]")
{
    JoinerHarness harness(3, 3, ztm::RetryPolicy{100, 150, 2, 2, 0}, 9);
    harness.join(3);
    REQUIRE(harness.joiner->retries() == 0);

    harness.clock.advance(100);
    harness.joiner->step();
    REQUIRE(harness.joiner_sender->sends().size() == 9);
    REQUIRE(harness.joiner->next_deadline_ms() == 250);

    harness.clock.advance(149);
    harness.joiner->step();
    REQUIRE(harness.joiner_sender->sends().size() == 9);

    harness.clock.advance(1);
    harness.joiner->step();
    REQUIRE(harness.joiner_sender->sends().size() == 12);
    REQUIRE(harness.joiner->next_deadline_ms() == 400);

    harness.clock.advance(150);
    harness.joiner->step();
    REQUIRE(harness.joiner->state() == ztm::JoinState::joined);
    REQUIRE(harness.joiner->acked_count() == 0);
    REQUIRE(harness.joiner->delivery_complete());
    REQUIRE(harness.joiner->delivery_exhausted());
    REQUIRE_FALSE(harness.joiner->next_deadline_ms().has_value());
    REQUIRE(harness.joiner->retries() == 0);

    const auto sends_at_complete = harness.joiner_sender->sends().size();
    harness.clock.advance(100'000);
    harness.joiner->step();
    REQUIRE(harness.joiner_sender->sends().size() == sends_at_complete);
}

TEST_CASE("a joiner repairs a dropped CERT by retransmission", "[ack][fault]")
{
    auto joiner_keypair = keypair_for(0xe102);
    const auto subject = joiner_keypair.public_key;
    std::vector<std::set<ztm::PublicKey>> allowlists(3, {subject});
    std::vector<std::set<ztm::PublicKey>> distrusts(3);

    MemberSide side(0x5eed0101ULL, 0, 3, 3, allowlists, distrusts);
    FaultEndpoint joiner_endpoint =
        make_fault_endpoint(side.hub, side.net, side.clock, joiner_keypair.public_key);
    DroppingTypeTransport dropping(*joiner_endpoint.faulty,
                                   side.member_ids[1],
                                   3,
                                   2);
    ztm::Joiner joiner(ztm::Node(std::move(joiner_keypair)),
                       dropping,
                       side.member_keys,
                       3,
                       kEpoch,
                       side.clock,
                       ztm::RetryPolicy{50, 1000, 2, 5, 0},
                       21);

    joiner.start();
    bool complete = false;
    for (std::size_t round = 0; round < 1000 && !complete; ++round) {
        side.clock.advance(5);
        side.flush();
        joiner_endpoint.faulty->flush();
        for (auto& member : side.members) {
            member->step();
        }
        joiner.step();
        complete = joiner.delivery_complete();
    }

    REQUIRE(complete);
    REQUIRE_FALSE(joiner.delivery_exhausted());
    REQUIRE(joiner.acked_count() == 3);
    REQUIRE(dropping.dropped() == 2);
    for (const auto& member : side.members) {
        REQUIRE(member->view().is_member(subject));
    }
}

TEST_CASE("a revocation collector retransmits only to members without an ACK",
          "[ack][retry]")
{
    CollectorHarness harness(3, 3, ztm::RetryPolicy{100, 10000, 2, 2, 0}, 11);
    harness.revoke(3);

    REQUIRE(harness.collector->acked_count() == 0);
    REQUIRE_FALSE(harness.collector->delivery_complete());
    REQUIRE_FALSE(harness.collector->delivery_exhausted());
    REQUIRE(harness.collector->next_deadline_ms() == 100);
    for (const auto& key : harness.signer_keys) {
        REQUIRE(harness.sends_to(key) == 2);
    }

    harness.send_ack_from_nonmember(
        ztm::Ack{ztm::AckKind::revocation, harness.subject, 0});
    harness.ack_from_member(
        0, ztm::Ack{ztm::AckKind::revocation, keypair_for(0x9998).public_key, 0});
    harness.ack_from_member(
        0, ztm::Ack{ztm::AckKind::cert, harness.subject, kEpoch});
    harness.ack_from_member(
        0, ztm::Ack{ztm::AckKind::revocation, harness.subject, 1});
    harness.collector->step();
    REQUIRE(harness.collector->acked_count() == 0);

    harness.ack_from_member(
        0, ztm::Ack{ztm::AckKind::revocation, harness.subject, 0});
    harness.collector->step();
    REQUIRE(harness.collector->acked_count() == 1);

    harness.clock.advance(100);
    harness.collector->step();
    REQUIRE(harness.sends_to(harness.signer_nodes[0].identity()) == 2);
    REQUIRE(harness.sends_to(harness.signer_nodes[1].identity()) == 3);
    REQUIRE(harness.sends_to(harness.signer_nodes[2].identity()) == 3);
    REQUIRE_FALSE(harness.collector->delivery_complete());

    harness.ack_from_member(
        1, ztm::Ack{ztm::AckKind::revocation, harness.subject, 0});
    harness.ack_from_member(
        2, ztm::Ack{ztm::AckKind::revocation, harness.subject, 0});
    harness.collector->step();
    REQUIRE(harness.collector->acked_count() == 3);
    REQUIRE(harness.collector->delivery_complete());
    REQUIRE_FALSE(harness.collector->delivery_exhausted());
    REQUIRE_FALSE(harness.collector->next_deadline_ms().has_value());

    const auto sends_at_complete = harness.collector_sender->sends().size();
    harness.clock.advance(100'000);
    harness.collector->step();
    REQUIRE(harness.collector_sender->sends().size() == sends_at_complete);
}

TEST_CASE("a revocation collector exhausts bounded delivery retries",
          "[ack][retry]")
{
    CollectorHarness harness(3, 3, ztm::RetryPolicy{100, 150, 2, 2, 0}, 13);
    harness.revoke(3);
    REQUIRE(harness.collector->retries() == 0);

    harness.clock.advance(100);
    harness.collector->step();
    REQUIRE(harness.collector_sender->sends().size() == 9);
    REQUIRE(harness.collector->next_deadline_ms() == 250);

    harness.clock.advance(150);
    harness.collector->step();
    REQUIRE(harness.collector_sender->sends().size() == 12);
    REQUIRE(harness.collector->next_deadline_ms() == 400);

    harness.clock.advance(150);
    harness.collector->step();
    REQUIRE(harness.collector->state() == ztm::RevocationState::done);
    REQUIRE(harness.collector->revocation().has_value());
    REQUIRE(harness.collector->acked_count() == 0);
    REQUIRE(harness.collector->delivery_complete());
    REQUIRE(harness.collector->delivery_exhausted());
    REQUIRE_FALSE(harness.collector->next_deadline_ms().has_value());
    REQUIRE(harness.collector->retries() == 0);

    const auto sends_at_complete = harness.collector_sender->sends().size();
    harness.clock.advance(100'000);
    harness.collector->step();
    REQUIRE(harness.collector_sender->sends().size() == sends_at_complete);
}

TEST_CASE("a revocation collector repairs a dropped REVOCATION by retransmission",
          "[ack][fault]")
{
    auto subject = keypair_for(0xe201);
    auto collector_keypair = keypair_for(0xe202);
    std::vector<std::set<ztm::PublicKey>> allowlists(3);
    std::vector<std::set<ztm::PublicKey>> distrusts(3, {subject.public_key});

    MemberSide side(0x5eed0102ULL, 0, 3, 3, allowlists, distrusts);
    FaultEndpoint collector_endpoint =
        make_fault_endpoint(side.hub, side.net, side.clock, collector_keypair.public_key);
    DroppingTypeTransport dropping(*collector_endpoint.faulty,
                                   side.member_ids[1],
                                   6,
                                   2);
    ztm::RevocationCollector collector(
        ztm::Node(std::move(collector_keypair)),
        dropping,
        side.member_keys,
        3,
        subject.public_key,
        side.clock,
        ztm::RetryPolicy{50, 1000, 2, 5, 0},
        23);

    collector.start();
    bool complete = false;
    for (std::size_t round = 0; round < 1000 && !complete; ++round) {
        side.clock.advance(5);
        side.flush();
        collector_endpoint.faulty->flush();
        for (auto& member : side.members) {
            member->step();
        }
        collector.step();
        complete = collector.delivery_complete();
    }

    REQUIRE(complete);
    REQUIRE_FALSE(collector.delivery_exhausted());
    REQUIRE(collector.acked_count() == 3);
    REQUIRE(dropping.dropped() == 2);
    for (const auto& member : side.members) {
        REQUIRE(member->view().is_revoked(subject.public_key));
    }
}

TEST_CASE("final CERT delivery completes under thirty percent loss", "[ack][fault]")
{
    auto joiner_keypair = keypair_for(0xe302);
    const auto subject = joiner_keypair.public_key;
    std::vector<std::set<ztm::PublicKey>> allowlists(3, {subject});
    std::vector<std::set<ztm::PublicKey>> distrusts(3);

    MemberSide side(0x5eed0103ULL, 300, 3, 3, allowlists, distrusts);
    FaultEndpoint joiner_endpoint =
        make_fault_endpoint(side.hub, side.net, side.clock, joiner_keypair.public_key);
    ztm::Joiner joiner(ztm::Node(std::move(joiner_keypair)),
                       *joiner_endpoint.faulty,
                       side.member_keys,
                       3,
                       kEpoch,
                       side.clock,
                       ztm::RetryPolicy{50, 1000, 2, 30, 0},
                       31);

    joiner.start();
    bool complete = false;
    for (std::size_t round = 0; round < 5000 && !complete; ++round) {
        side.clock.advance(10);
        side.flush();
        joiner_endpoint.faulty->flush();
        for (auto& member : side.members) {
            member->step();
        }
        joiner.step();
        complete = joiner.delivery_complete();
    }

    REQUIRE(complete);
    REQUIRE_FALSE(joiner.delivery_exhausted());
    REQUIRE(joiner.acked_count() == 3);
    for (const auto& member : side.members) {
        REQUIRE(member->view().is_member(subject));
    }
}

TEST_CASE("final REVOCATION delivery completes under thirty percent loss",
          "[ack][fault]")
{
    auto subject = keypair_for(0xe401);
    auto collector_keypair = keypair_for(0xe402);
    std::vector<std::set<ztm::PublicKey>> allowlists(3);
    std::vector<std::set<ztm::PublicKey>> distrusts(3, {subject.public_key});

    MemberSide side(0x5eed0104ULL, 300, 3, 3, allowlists, distrusts);
    FaultEndpoint collector_endpoint =
        make_fault_endpoint(side.hub, side.net, side.clock, collector_keypair.public_key);
    ztm::RevocationCollector collector(
        ztm::Node(std::move(collector_keypair)),
        *collector_endpoint.faulty,
        side.member_keys,
        3,
        subject.public_key,
        side.clock,
        ztm::RetryPolicy{50, 1000, 2, 30, 0},
        37);

    collector.start();
    bool complete = false;
    for (std::size_t round = 0; round < 5000 && !complete; ++round) {
        side.clock.advance(10);
        side.flush();
        collector_endpoint.faulty->flush();
        for (auto& member : side.members) {
            member->step();
        }
        collector.step();
        complete = collector.delivery_complete();
    }

    REQUIRE(complete);
    REQUIRE_FALSE(collector.delivery_exhausted());
    REQUIRE(collector.acked_count() == 3);
    for (const auto& member : side.members) {
        REQUIRE(member->view().is_revoked(subject.public_key));
    }
}
