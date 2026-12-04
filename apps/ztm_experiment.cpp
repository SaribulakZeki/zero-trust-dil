#include "ztm/crypto.hpp"
#include "ztm/fault_network.hpp"
#include "ztm/faulty_transport.hpp"
#include "ztm/in_memory_transport.hpp"
#include "ztm/joiner.hpp"
#include "ztm/member_node.hpp"
#include "ztm/node.hpp"
#include "ztm/verifier.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <ostream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sodium.h>

namespace {

constexpr std::array<std::uint32_t, 4> kLossSweep{0, 100, 300, 500};
constexpr std::uint64_t kMaxTrials = 1'000'000;
constexpr std::uint64_t kMaxHorizonMs = 1'000'000'000;
constexpr std::uint64_t kMaxMembers = 64;
constexpr std::string_view kExp1Tag = "ztm-exp1-node";
constexpr std::string_view kExp2Tag = "ztm-exp2-node";

enum class Experiment {
    exp1,
    exp2,
};

enum class NodeRole : std::uint8_t {
    member = 0,
    joiner = 1,
    attacker = 2,
    legitimate = 3,
};

enum class Exp2Subject {
    attacker,
    legitimate,
};

enum class Outcome {
    joined,
    failed,
    horizon,
};

struct Options {
    Experiment experiment = Experiment::exp1;
    std::uint64_t trials = 0;
    std::uint64_t seed = 0;
    bool have_seed = false;
    std::string commit;
    std::string out;
    std::uint64_t members = 5;
    std::uint64_t threshold = 3;
    bool have_threshold = false;
    std::uint32_t loss_permille = 0;
    bool have_loss_permille = false;
    std::uint64_t delay_ms = 20;
    std::uint64_t jitter_ms = 10;
    std::uint64_t timeout_ms = 200;
    std::uint32_t backoff = 2;
    std::uint32_t max_retries = 6;
    std::uint64_t max_timeout_ms = 3000;
    std::uint32_t jitter_permille = 100;
    std::uint64_t tick_ms = 5;
    std::uint64_t horizon_ms = 60000;
    bool help = false;
};

struct TrialResult {
    std::uint32_t loss_permille = 0;
    std::uint64_t trial = 0;
    std::uint64_t seed = 0;
    Outcome outcome = Outcome::horizon;
    std::optional<std::uint64_t> admission_ms;
    std::size_t messages_sent = 0;
    std::size_t messages_dropped = 0;
};

struct LossSummary {
    std::uint32_t loss_permille = 0;
    std::size_t trials = 0;
    std::size_t joined = 0;
    std::size_t failed = 0;
    std::size_t horizon = 0;
    std::optional<std::uint64_t> median_ms;
    std::optional<std::uint64_t> p95_ms;
    std::optional<std::uint64_t> mean_ms;
};

struct MatrixRow {
    std::uint64_t threshold = 0;
    std::uint64_t compromised = 0;
    std::uint64_t trials = 0;
    std::uint64_t attack_joined = 0;
    std::uint64_t legit_joined = 0;
};

// Counts protocol-level sends above the FaultyTransport, so injected drops are
// included in messages_sent. Release traffic from flush() stays below it.
class CountingTransport : public ztm::Transport {
public:
    explicit CountingTransport(ztm::Transport& inner)
        : inner_(inner)
    {
    }

    bool send(const ztm::PublicKey& to, std::vector<std::uint8_t> bytes) override
    {
        ++sends_;
        return inner_.send(to, std::move(bytes));
    }

    std::optional<ztm::Envelope> try_receive() override
    {
        return inner_.try_receive();
    }

    std::size_t sends() const noexcept
    {
        return sends_;
    }

private:
    ztm::Transport& inner_;
    std::size_t sends_ = 0;
};

void print_usage(std::ostream& out, const char* program)
{
    out << "usage: " << program
        << " exp1 --trials N --seed S --commit <string> --out <dir>\n"
        << "       [--members 5] [--threshold 3] [--delay-ms 20] [--jitter-ms 10]\n"
        << "       [--timeout-ms 200] [--backoff 2] [--max-retries 6]\n"
        << "       [--max-timeout-ms 3000] [--jitter-permille 100]\n"
        << "       [--tick-ms 5] [--horizon-ms 60000]\n"
        << "\n"
        << "       " << program
        << " exp2 --trials N --seed S --commit <string> --out <dir>\n"
        << "       [--members 5] [--loss-permille 0] [--delay-ms 20] [--jitter-ms 10]\n"
        << "       [--timeout-ms 200] [--backoff 2] [--max-retries 6]\n"
        << "       [--max-timeout-ms 3000] [--jitter-permille 100]\n"
        << "       [--tick-ms 5] [--horizon-ms 60000]\n"
        << "\n"
        << "  exp1 sweeps loss_permille over 0, 100, 300, 500 and writes\n"
        << "  exp1_trials.csv, exp1_summary.csv, and exp1.config to <dir>.\n"
        << "  exp2 sweeps t in 1..members and f in 0..members and writes\n"
        << "  exp2_matrix.csv and exp2.config to <dir>.\n";
}

bool parse_u64(const std::string& text, std::uint64_t& value)
{
    if (text.empty()) {
        return false;
    }
    std::uint64_t parsed = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size()) {
        return false;
    }
    value = parsed;
    return true;
}

bool parse_u32(const std::string& text, std::uint32_t& value)
{
    std::uint64_t parsed = 0;
    if (!parse_u64(text, parsed) ||
        parsed > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    value = static_cast<std::uint32_t>(parsed);
    return true;
}

bool validate_options(const Options& options, std::string& error)
{
    if (options.trials < 1 || options.trials > kMaxTrials) {
        error = "--trials must be in 1..1000000";
        return false;
    }
    if (!options.have_seed) {
        error = "--seed is required";
        return false;
    }
    if (options.commit.empty()) {
        error = "--commit is required";
        return false;
    }
    if (options.out.empty()) {
        error = "--out is required";
        return false;
    }
    if (options.members < 1 || options.members > kMaxMembers) {
        error = "--members must be in 1..64";
        return false;
    }
    if (options.experiment == Experiment::exp1) {
        if (options.have_loss_permille) {
            error = "--loss-permille is only valid for exp2";
            return false;
        }
        if (options.threshold < 1 || options.threshold > options.members) {
            error = "--threshold must be in 1..members";
            return false;
        }
    } else {
        if (options.have_threshold) {
            error = "--threshold is not used by exp2; t is swept 1..members";
            return false;
        }
        if (options.loss_permille > 1000) {
            error = "--loss-permille must be at most 1000";
            return false;
        }
    }
    if (options.jitter_ms == std::numeric_limits<std::uint64_t>::max()) {
        error = "--jitter-ms is too large";
        return false;
    }
    if (options.timeout_ms == 0) {
        error = "--timeout-ms must be positive";
        return false;
    }
    if (options.max_timeout_ms < options.timeout_ms) {
        error = "--max-timeout-ms must be at least --timeout-ms";
        return false;
    }
    if (options.backoff == 0) {
        error = "--backoff must be positive";
        return false;
    }
    if (options.jitter_permille > 1000) {
        error = "--jitter-permille must be at most 1000";
        return false;
    }
    if (options.horizon_ms < 1 || options.horizon_ms > kMaxHorizonMs) {
        error = "--horizon-ms must be in 1..1000000000";
        return false;
    }
    if (options.tick_ms < 1 || options.tick_ms > options.horizon_ms) {
        error = "--tick-ms must be in 1..horizon-ms";
        return false;
    }
    if (options.trials > 1 &&
        options.seed > std::numeric_limits<std::uint64_t>::max() - (options.trials - 1)) {
        error = "--seed leaves no room for per-trial seeds";
        return false;
    }
    return true;
}

bool parse_options(int argc, char** argv, Options& options, std::string& error)
{
    if (argc < 2) {
        error = "missing experiment name";
        return false;
    }

    const std::string experiment = argv[1];
    if (experiment == "--help" || experiment == "-h") {
        options.help = true;
        return true;
    }
    if (experiment == "exp1") {
        options.experiment = Experiment::exp1;
    } else if (experiment == "exp2") {
        options.experiment = Experiment::exp2;
    } else {
        error = "unknown experiment " + experiment;
        return false;
    }

    for (int i = 2; i < argc; ++i) {
        const std::string argument = argv[i];
        const auto next_value = [&](std::string& value) -> bool {
            if (i + 1 >= argc) {
                error = "missing value for " + argument;
                return false;
            }
            value = argv[++i];
            return true;
        };

        std::string text;
        if (argument == "--help" || argument == "-h") {
            options.help = true;
        } else if (argument == "--trials") {
            if (!next_value(text) || !parse_u64(text, options.trials)) {
                error = "invalid --trials";
                return false;
            }
        } else if (argument == "--seed") {
            if (!next_value(text) || !parse_u64(text, options.seed)) {
                error = "invalid --seed";
                return false;
            }
            options.have_seed = true;
        } else if (argument == "--commit") {
            if (!next_value(options.commit)) {
                return false;
            }
        } else if (argument == "--out") {
            if (!next_value(options.out)) {
                return false;
            }
        } else if (argument == "--members") {
            if (!next_value(text) || !parse_u64(text, options.members)) {
                error = "invalid --members";
                return false;
            }
        } else if (argument == "--threshold") {
            if (!next_value(text) || !parse_u64(text, options.threshold)) {
                error = "invalid --threshold";
                return false;
            }
            options.have_threshold = true;
        } else if (argument == "--loss-permille") {
            if (!next_value(text) || !parse_u32(text, options.loss_permille)) {
                error = "invalid --loss-permille";
                return false;
            }
            options.have_loss_permille = true;
        } else if (argument == "--delay-ms") {
            if (!next_value(text) || !parse_u64(text, options.delay_ms)) {
                error = "invalid --delay-ms";
                return false;
            }
        } else if (argument == "--jitter-ms") {
            if (!next_value(text) || !parse_u64(text, options.jitter_ms)) {
                error = "invalid --jitter-ms";
                return false;
            }
        } else if (argument == "--timeout-ms") {
            if (!next_value(text) || !parse_u64(text, options.timeout_ms)) {
                error = "invalid --timeout-ms";
                return false;
            }
        } else if (argument == "--backoff") {
            if (!next_value(text) || !parse_u32(text, options.backoff)) {
                error = "invalid --backoff";
                return false;
            }
        } else if (argument == "--max-retries") {
            if (!next_value(text) || !parse_u32(text, options.max_retries)) {
                error = "invalid --max-retries";
                return false;
            }
        } else if (argument == "--max-timeout-ms") {
            if (!next_value(text) || !parse_u64(text, options.max_timeout_ms)) {
                error = "invalid --max-timeout-ms";
                return false;
            }
        } else if (argument == "--jitter-permille") {
            if (!next_value(text) || !parse_u32(text, options.jitter_permille)) {
                error = "invalid --jitter-permille";
                return false;
            }
        } else if (argument == "--tick-ms") {
            if (!next_value(text) || !parse_u64(text, options.tick_ms)) {
                error = "invalid --tick-ms";
                return false;
            }
        } else if (argument == "--horizon-ms") {
            if (!next_value(text) || !parse_u64(text, options.horizon_ms)) {
                error = "invalid --horizon-ms";
                return false;
            }
        } else {
            error = "unknown option " + argument;
            return false;
        }
    }

    if (options.help) {
        return true;
    }
    return validate_options(options, error);
}

void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value)
{
    for (int shift = 0; shift < 64; shift += 8) {
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xff));
    }
}

std::array<std::uint8_t, crypto_sign_SEEDBYTES> derive_node_seed(
    std::string_view tag,
    std::uint64_t experiment_seed,
    std::uint64_t trial,
    NodeRole role,
    std::uint64_t index)
{
    std::vector<std::uint8_t> material;
    material.reserve(tag.size() + 8 + 8 + 1 + 8);
    material.insert(material.end(), tag.begin(), tag.end());
    append_u64(material, experiment_seed);
    append_u64(material, trial);
    material.push_back(static_cast<std::uint8_t>(role));
    append_u64(material, index);

    std::array<std::uint8_t, crypto_sign_SEEDBYTES> seed{};
    if (crypto_generichash(seed.data(),
                           seed.size(),
                           material.data(),
                           material.size(),
                           nullptr,
                           0) != 0) {
        throw std::runtime_error("seed derivation failed");
    }
    return seed;
}

ztm::KeyPair derive_keypair(std::string_view tag,
                            std::uint64_t experiment_seed,
                            std::uint64_t trial,
                            NodeRole role,
                            std::uint64_t index)
{
    auto seed = derive_node_seed(tag, experiment_seed, trial, role, index);
    auto keypair = ztm::keypair_from_seed(seed);
    sodium_memzero(seed.data(), seed.size());
    return keypair;
}

const char* outcome_name(Outcome outcome)
{
    switch (outcome) {
    case Outcome::joined:
        return "joined";
    case Outcome::failed:
        return "failed";
    case Outcome::horizon:
        return "horizon";
    }
    return "horizon";
}

TrialResult run_trial(const Options& options, std::uint32_t loss_permille, std::uint64_t trial)
{
    const std::uint64_t trial_seed = options.seed + trial;
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(
        ztm::FaultConfig{trial_seed, loss_permille, options.delay_ms, options.jitter_ms});

    std::vector<ztm::KeyPair> member_keypairs;
    std::set<ztm::PublicKey> member_keys;
    for (std::uint64_t index = 0; index < options.members; ++index) {
        auto keypair =
            derive_keypair(kExp1Tag, options.seed, trial, NodeRole::member, index);
        member_keys.insert(keypair.public_key);
        member_keypairs.push_back(std::move(keypair));
    }

    auto joiner_keypair =
        derive_keypair(kExp1Tag, options.seed, trial, NodeRole::joiner, 0);

    const std::set<ztm::PublicKey> allowlist{joiner_keypair.public_key};

    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_inner;
    std::vector<std::unique_ptr<ztm::FaultyTransport>> member_faulty;
    std::vector<std::unique_ptr<CountingTransport>> member_counting;
    std::vector<std::unique_ptr<ztm::MemberNode>> members;
    member_inner.reserve(static_cast<std::size_t>(options.members));
    member_faulty.reserve(static_cast<std::size_t>(options.members));
    member_counting.reserve(static_cast<std::size_t>(options.members));
    members.reserve(static_cast<std::size_t>(options.members));

    for (std::uint64_t index = 0; index < options.members; ++index) {
        const auto slot = static_cast<std::size_t>(index);
        const ztm::PublicKey identity = member_keypairs[slot].public_key;
        member_inner.push_back(std::make_unique<ztm::InMemoryTransport>(hub, identity));
        member_faulty.push_back(std::make_unique<ztm::FaultyTransport>(
            *member_inner.back(), net, identity, clock));
        member_counting.push_back(std::make_unique<CountingTransport>(*member_faulty.back()));

        auto verifier = ztm::Verifier::create(
            member_keys, static_cast<std::size_t>(options.threshold), 1);
        if (!verifier) {
            throw std::runtime_error("invalid verifier configuration");
        }
        members.push_back(std::make_unique<ztm::MemberNode>(
            ztm::Node(std::move(member_keypairs[slot])),
            *member_counting.back(),
            std::move(*verifier.verifier),
            allowlist,
            std::set<ztm::PublicKey>{}));
    }

    ztm::InMemoryTransport joiner_inner(hub, joiner_keypair.public_key);
    ztm::FaultyTransport joiner_faulty(joiner_inner, net, joiner_keypair.public_key, clock);
    CountingTransport joiner_counting(joiner_faulty);

    const ztm::RetryPolicy policy{options.timeout_ms,
                                  options.max_timeout_ms,
                                  options.backoff,
                                  options.max_retries,
                                  options.jitter_permille};

    ztm::Joiner joiner(ztm::Node(std::move(joiner_keypair)),
                       joiner_counting,
                       member_keys,
                       static_cast<std::size_t>(options.threshold),
                       1,
                       clock,
                       policy,
                       trial_seed);

    TrialResult result;
    result.loss_permille = loss_permille;
    result.trial = trial;
    result.seed = trial_seed;

    const std::uint64_t start_ms = clock.now_ms();
    joiner.start();

    for (;;) {
        clock.advance(options.tick_ms);
        joiner_faulty.flush();
        for (auto& faulty : member_faulty) {
            faulty->flush();
        }

        joiner.step();
        for (auto& member : members) {
            member->step();
        }

        if (joiner.joined()) {
            result.outcome = Outcome::joined;
            result.admission_ms = clock.now_ms() - start_ms;
            break;
        }
        if (joiner.state() == ztm::JoinState::failed) {
            result.outcome = Outcome::failed;
            break;
        }
        if (clock.now_ms() >= options.horizon_ms) {
            result.outcome = Outcome::horizon;
            break;
        }
    }

    result.messages_sent = joiner_counting.sends();
    for (const auto& counting : member_counting) {
        result.messages_sent += counting->sends();
    }
    for (const auto& event : net.events()) {
        if (event.kind == ztm::EventKind::dropped_loss ||
            event.kind == ztm::EventKind::dropped_partition) {
            ++result.messages_dropped;
        }
    }
    return result;
}

// One attacker or legitimate join attempt with the compromised/honest split
// described in the Experiment 2 decision row. Each call owns a fresh hub,
// network, and clock.
Outcome run_exp2_join(const Options& options,
                      std::uint64_t trial,
                      std::uint64_t threshold,
                      std::uint64_t compromised,
                      Exp2Subject subject)
{
    const std::uint64_t trial_seed = options.seed + trial;
    ztm::InMemoryHub hub;
    ztm::ManualClock clock;
    ztm::FaultNetwork net(
        ztm::FaultConfig{trial_seed, options.loss_permille, options.delay_ms, options.jitter_ms});

    std::vector<ztm::KeyPair> member_keypairs;
    std::set<ztm::PublicKey> member_keys;
    for (std::uint64_t index = 0; index < options.members; ++index) {
        auto keypair =
            derive_keypair(kExp2Tag, options.seed, trial, NodeRole::member, index);
        member_keys.insert(keypair.public_key);
        member_keypairs.push_back(std::move(keypair));
    }

    auto attacker_keypair =
        derive_keypair(kExp2Tag, options.seed, trial, NodeRole::attacker, 0);
    auto legitimate_keypair =
        derive_keypair(kExp2Tag, options.seed, trial, NodeRole::legitimate, 0);
    const ztm::PublicKey attacker_key = attacker_keypair.public_key;
    const ztm::PublicKey legitimate_key = legitimate_keypair.public_key;

    std::vector<std::unique_ptr<ztm::InMemoryTransport>> member_inner;
    std::vector<std::unique_ptr<ztm::FaultyTransport>> member_faulty;
    std::vector<std::unique_ptr<ztm::MemberNode>> members;
    member_inner.reserve(static_cast<std::size_t>(options.members));
    member_faulty.reserve(static_cast<std::size_t>(options.members));
    members.reserve(static_cast<std::size_t>(options.members));

    for (std::uint64_t index = 0; index < options.members; ++index) {
        const auto slot = static_cast<std::size_t>(index);
        const ztm::PublicKey identity = member_keypairs[slot].public_key;
        member_inner.push_back(std::make_unique<ztm::InMemoryTransport>(hub, identity));
        member_faulty.push_back(std::make_unique<ztm::FaultyTransport>(
            *member_inner.back(), net, identity, clock));

        const std::set<ztm::PublicKey> allowlist =
            index < compromised ? std::set<ztm::PublicKey>{attacker_key}
                                : std::set<ztm::PublicKey>{legitimate_key};

        auto verifier = ztm::Verifier::create(
            member_keys, static_cast<std::size_t>(threshold), 1);
        if (!verifier) {
            throw std::runtime_error("invalid verifier configuration");
        }
        members.push_back(std::make_unique<ztm::MemberNode>(
            ztm::Node(std::move(member_keypairs[slot])),
            *member_faulty.back(),
            std::move(*verifier.verifier),
            allowlist,
            std::set<ztm::PublicKey>{}));
    }

    ztm::KeyPair joiner_keypair = subject == Exp2Subject::attacker
                                      ? std::move(attacker_keypair)
                                      : std::move(legitimate_keypair);
    ztm::InMemoryTransport joiner_inner(hub, joiner_keypair.public_key);
    ztm::FaultyTransport joiner_faulty(joiner_inner, net, joiner_keypair.public_key, clock);

    const ztm::RetryPolicy policy{options.timeout_ms,
                                  options.max_timeout_ms,
                                  options.backoff,
                                  options.max_retries,
                                  options.jitter_permille};

    ztm::Joiner joiner(ztm::Node(std::move(joiner_keypair)),
                       joiner_faulty,
                       member_keys,
                       static_cast<std::size_t>(threshold),
                       1,
                       clock,
                       policy,
                       trial_seed);

    joiner.start();

    for (;;) {
        clock.advance(options.tick_ms);
        joiner_faulty.flush();
        for (auto& faulty : member_faulty) {
            faulty->flush();
        }

        joiner.step();
        for (auto& member : members) {
            member->step();
        }

        if (joiner.joined()) {
            return Outcome::joined;
        }
        if (joiner.state() == ztm::JoinState::failed) {
            return Outcome::failed;
        }
        if (clock.now_ms() >= options.horizon_ms) {
            return Outcome::horizon;
        }
    }
}

std::vector<MatrixRow> run_exp2_matrix(const Options& options)
{
    std::vector<MatrixRow> matrix;
    matrix.reserve(static_cast<std::size_t>(options.members * (options.members + 1)));
    for (std::uint64_t threshold = 1; threshold <= options.members; ++threshold) {
        for (std::uint64_t compromised = 0; compromised <= options.members;
             ++compromised) {
            MatrixRow row;
            row.threshold = threshold;
            row.compromised = compromised;
            row.trials = options.trials;
            for (std::uint64_t trial = 0; trial < options.trials; ++trial) {
                if (run_exp2_join(options,
                                  trial,
                                  threshold,
                                  compromised,
                                  Exp2Subject::attacker) == Outcome::joined) {
                    ++row.attack_joined;
                }
                if (run_exp2_join(options,
                                  trial,
                                  threshold,
                                  compromised,
                                  Exp2Subject::legitimate) == Outcome::joined) {
                    ++row.legit_joined;
                }
            }
            matrix.push_back(row);
        }
    }
    return matrix;
}

std::optional<std::uint64_t> median_of(std::vector<std::uint64_t> values)
{
    if (values.empty()) {
        return std::nullopt;
    }
    std::sort(values.begin(), values.end());
    const auto count = values.size();
    if (count % 2 == 1) {
        return values[count / 2];
    }
    return (values[count / 2 - 1] + values[count / 2]) / 2;
}

std::optional<std::uint64_t> p95_of(std::vector<std::uint64_t> values)
{
    if (values.empty()) {
        return std::nullopt;
    }
    std::sort(values.begin(), values.end());
    const auto count = values.size();
    const std::uint64_t rank =
        (95 * static_cast<std::uint64_t>(count) + 99) / 100;
    const std::size_t index =
        static_cast<std::size_t>(rank == 0 ? 0 : rank - 1);
    return values[std::min(index, count - 1)];
}

std::optional<std::uint64_t> mean_of(const std::vector<std::uint64_t>& values)
{
    if (values.empty()) {
        return std::nullopt;
    }
    std::uint64_t sum = 0;
    for (const auto value : values) {
        sum += value;
    }
    return sum / values.size();
}

std::vector<LossSummary> summarize(const std::vector<TrialResult>& results)
{
    std::vector<LossSummary> summaries;
    summaries.reserve(kLossSweep.size());
    for (const auto loss : kLossSweep) {
        LossSummary summary;
        summary.loss_permille = loss;
        std::vector<std::uint64_t> admissions;
        for (const auto& result : results) {
            if (result.loss_permille != loss) {
                continue;
            }
            ++summary.trials;
            switch (result.outcome) {
            case Outcome::joined:
                ++summary.joined;
                if (result.admission_ms.has_value()) {
                    admissions.push_back(*result.admission_ms);
                }
                break;
            case Outcome::failed:
                ++summary.failed;
                break;
            case Outcome::horizon:
                ++summary.horizon;
                break;
            }
        }
        summary.median_ms = median_of(admissions);
        summary.p95_ms = p95_of(admissions);
        summary.mean_ms = mean_of(admissions);
        summaries.push_back(summary);
    }
    return summaries;
}

bool write_trials_csv(const std::filesystem::path& path,
                      const std::vector<TrialResult>& results)
{
    std::ofstream out(path);
    if (!out) {
        return false;
    }
    out << "loss_permille,trial,seed,outcome,admission_ms,messages_sent,messages_dropped\n";
    for (const auto& result : results) {
        out << result.loss_permille << ',' << result.trial << ',' << result.seed << ','
            << outcome_name(result.outcome) << ',';
        if (result.admission_ms.has_value()) {
            out << *result.admission_ms;
        }
        out << ',' << result.messages_sent << ',' << result.messages_dropped << '\n';
    }
    return static_cast<bool>(out);
}

bool write_summary_csv(const std::filesystem::path& path,
                       const std::vector<LossSummary>& summaries)
{
    std::ofstream out(path);
    if (!out) {
        return false;
    }
    out << "loss_permille,trials,joined,failed,horizon,median_ms,p95_ms,mean_ms\n";
    for (const auto& summary : summaries) {
        out << summary.loss_permille << ',' << summary.trials << ',' << summary.joined
            << ',' << summary.failed << ',' << summary.horizon << ',';
        if (summary.median_ms.has_value()) {
            out << *summary.median_ms;
        }
        out << ',';
        if (summary.p95_ms.has_value()) {
            out << *summary.p95_ms;
        }
        out << ',';
        if (summary.mean_ms.has_value()) {
            out << *summary.mean_ms;
        }
        out << '\n';
    }
    return static_cast<bool>(out);
}

bool write_config(const std::filesystem::path& path, const Options& options)
{
    std::ofstream out(path);
    if (!out) {
        return false;
    }
    out << "experiment=exp1\n"
        << "commit=" << options.commit << '\n'
        << "seed=" << options.seed << '\n'
        << "trials=" << options.trials << '\n'
        << "members=" << options.members << '\n'
        << "threshold=" << options.threshold << '\n'
        << "delay_ms=" << options.delay_ms << '\n'
        << "jitter_ms=" << options.jitter_ms << '\n'
        << "timeout_ms=" << options.timeout_ms << '\n'
        << "backoff=" << options.backoff << '\n'
        << "max_retries=" << options.max_retries << '\n'
        << "max_timeout_ms=" << options.max_timeout_ms << '\n'
        << "jitter_permille=" << options.jitter_permille << '\n'
        << "tick_ms=" << options.tick_ms << '\n'
        << "horizon_ms=" << options.horizon_ms << '\n'
        << "loss_values=0,100,300,500\n";
    return static_cast<bool>(out);
}

bool write_exp2_matrix(const std::filesystem::path& path,
                       const std::vector<MatrixRow>& matrix)
{
    std::ofstream out(path);
    if (!out) {
        return false;
    }
    out << "t,f,trials,attack_joined,legit_joined\n";
    for (const auto& row : matrix) {
        out << row.threshold << ',' << row.compromised << ',' << row.trials << ','
            << row.attack_joined << ',' << row.legit_joined << '\n';
    }
    return static_cast<bool>(out);
}

bool write_exp2_config(const std::filesystem::path& path, const Options& options)
{
    std::ofstream out(path);
    if (!out) {
        return false;
    }
    out << "experiment=exp2\n"
        << "commit=" << options.commit << '\n'
        << "seed=" << options.seed << '\n'
        << "trials=" << options.trials << '\n'
        << "members=" << options.members << '\n'
        << "loss_permille=" << options.loss_permille << '\n'
        << "delay_ms=" << options.delay_ms << '\n'
        << "jitter_ms=" << options.jitter_ms << '\n'
        << "timeout_ms=" << options.timeout_ms << '\n'
        << "backoff=" << options.backoff << '\n'
        << "max_retries=" << options.max_retries << '\n'
        << "max_timeout_ms=" << options.max_timeout_ms << '\n'
        << "jitter_permille=" << options.jitter_permille << '\n'
        << "tick_ms=" << options.tick_ms << '\n'
        << "horizon_ms=" << options.horizon_ms << '\n'
        << "threshold_values=1.." << options.members << '\n'
        << "compromised_values=0.." << options.members << '\n';
    return static_cast<bool>(out);
}

bool run_exp1_experiment(const Options& options)
{
    std::vector<TrialResult> results;
    results.reserve(kLossSweep.size() * static_cast<std::size_t>(options.trials));
    for (const auto loss : kLossSweep) {
        for (std::uint64_t trial = 0; trial < options.trials; ++trial) {
            results.push_back(run_trial(options, loss, trial));
        }
    }

    const auto dir = std::filesystem::path(options.out);
    if (!write_trials_csv(dir / "exp1_trials.csv", results) ||
        !write_summary_csv(dir / "exp1_summary.csv", summarize(results)) ||
        !write_config(dir / "exp1.config", options)) {
        std::cerr << "error: cannot write output files in " << options.out << '\n';
        return false;
    }

    std::cout << "exp1: " << results.size() << " trials written to " << options.out
              << '\n';
    return true;
}

bool run_exp2_experiment(const Options& options)
{
    const auto matrix = run_exp2_matrix(options);
    const auto dir = std::filesystem::path(options.out);
    if (!write_exp2_matrix(dir / "exp2_matrix.csv", matrix) ||
        !write_exp2_config(dir / "exp2.config", options)) {
        std::cerr << "error: cannot write output files in " << options.out << '\n';
        return false;
    }

    std::cout << "exp2: " << matrix.size() << " cells written to " << options.out
              << '\n';
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    Options options;
    std::string error;
    if (!parse_options(argc, argv, options, error)) {
        std::cerr << "error: " << error << '\n';
        print_usage(std::cerr, argv[0]);
        return 1;
    }
    if (options.help) {
        print_usage(std::cout, argv[0]);
        return 0;
    }

    if (sodium_init() < 0) {
        std::cerr << "error: libsodium initialization failed\n";
        return 1;
    }

    std::error_code ec;
    std::filesystem::create_directories(options.out, ec);
    if (ec) {
        std::cerr << "error: cannot create " << options.out << ": " << ec.message() << '\n';
        return 1;
    }

    try {
        const bool ok = options.experiment == Experiment::exp1
                            ? run_exp1_experiment(options)
                            : run_exp2_experiment(options);
        return ok ? 0 : 1;
    } catch (const std::exception& exception) {
        std::cerr << "error: " << exception.what() << '\n';
        return 1;
    }
}
