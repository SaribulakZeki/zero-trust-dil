#include "system_clock.hpp"

#include "ztm/joiner.hpp"
#include "ztm/member_node.hpp"
#include "ztm/node.hpp"
#include "ztm/verifier.hpp"
#include "ztm/zmq_transport.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>

#include <sys/stat.h>

namespace {

volatile std::sig_atomic_t g_stop = 0;

void handle_signal(int)
{
    g_stop = 1;
}

constexpr std::uint64_t kDefaultTimeoutMs = 500;
constexpr std::uint64_t kDefaultMaxTimeoutMs = 3000;
constexpr std::uint32_t kDefaultBackoff = 2;
constexpr std::uint32_t kDefaultMaxRetries = 3;
constexpr std::uint32_t kJitterPermille = 100;
constexpr std::size_t kMaxKeyFileBytes = 4096;
constexpr std::size_t kMaxNetworkFileBytes = 64 * 1024;

struct Options {
    std::string role;
    std::string key_path;
    std::string network_path;
    std::optional<std::string> listen;
    std::uint64_t jitter_seed = 0;
    ztm::RetryPolicy policy{kDefaultTimeoutMs, kDefaultMaxTimeoutMs, kDefaultBackoff,
                            kDefaultMaxRetries, kJitterPermille};
    bool help = false;
};

struct NetworkConfig {
    std::size_t threshold = 0;
    std::uint64_t epoch = 0;
    std::map<ztm::PublicKey, std::string> members;
    std::set<ztm::PublicKey> allowlist;
};

void print_usage(std::ostream& out, const char* program)
{
    out << "usage: " << program
        << " --role member|joiner --key <file> --network <file> [--listen <endpoint>]\n"
        << "       [--timeout-ms N] [--max-retries N] [--backoff N]\n"
        << "       [--max-timeout-ms N] [--jitter-seed N]\n"
        << "\n"
        << "  --timeout-ms      initial retry timeout in ms (default "
        << kDefaultTimeoutMs << ")\n"
        << "  --max-timeout-ms  retry timeout cap in ms (default "
        << kDefaultMaxTimeoutMs << ")\n"
        << "  --backoff         timeout multiplier (default " << kDefaultBackoff << ")\n"
        << "  --max-retries     retries before giving up (default "
        << kDefaultMaxRetries << ")\n"
        << "  --jitter-seed     seed for " << kJitterPermille
        << "-permille jitter (default 0)\n"
        << "  --listen          member bind endpoint; joiners always bind "
           "tcp://127.0.0.1:*\n";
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

bool parse_options(int argc, char** argv, Options& options, std::string& error)
{
    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];
        const auto next_value = [&](std::string& value) -> bool {
            if (i + 1 >= argc) {
                error = "missing value for " + argument;
                return false;
            }
            value = argv[++i];
            return true;
        };

        if (argument == "--help" || argument == "-h") {
            options.help = true;
        } else if (argument == "--role") {
            if (!next_value(options.role)) {
                return false;
            }
        } else if (argument == "--key") {
            if (!next_value(options.key_path)) {
                return false;
            }
        } else if (argument == "--network") {
            if (!next_value(options.network_path)) {
                return false;
            }
        } else if (argument == "--listen") {
            std::string endpoint;
            if (!next_value(endpoint)) {
                return false;
            }
            options.listen = endpoint;
        } else if (argument == "--timeout-ms") {
            std::string text;
            if (!next_value(text) || !parse_u64(text, options.policy.initial_timeout_ms)) {
                error = "invalid --timeout-ms";
                return false;
            }
        } else if (argument == "--max-timeout-ms") {
            std::string text;
            if (!next_value(text) || !parse_u64(text, options.policy.max_timeout_ms)) {
                error = "invalid --max-timeout-ms";
                return false;
            }
        } else if (argument == "--backoff") {
            std::string text;
            std::uint64_t parsed = 0;
            if (!next_value(text) || !parse_u64(text, parsed) ||
                parsed > std::numeric_limits<std::uint32_t>::max()) {
                error = "invalid --backoff";
                return false;
            }
            options.policy.backoff_factor = static_cast<std::uint32_t>(parsed);
        } else if (argument == "--max-retries") {
            std::string text;
            std::uint64_t parsed = 0;
            if (!next_value(text) || !parse_u64(text, parsed) ||
                parsed > std::numeric_limits<std::uint32_t>::max()) {
                error = "invalid --max-retries";
                return false;
            }
            options.policy.max_retries = static_cast<std::uint32_t>(parsed);
        } else if (argument == "--jitter-seed") {
            std::string text;
            if (!next_value(text) || !parse_u64(text, options.jitter_seed)) {
                error = "invalid --jitter-seed";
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
    if (options.role != "member" && options.role != "joiner") {
        error = "--role must be member or joiner";
        return false;
    }
    if (options.key_path.empty()) {
        error = "--key is required";
        return false;
    }
    if (options.network_path.empty()) {
        error = "--network is required";
        return false;
    }
    if (options.role == "joiner" && options.listen.has_value()) {
        error = "--listen is only valid for members";
        return false;
    }
    if (options.policy.initial_timeout_ms == 0) {
        error = "--timeout-ms must be positive";
        return false;
    }
    if (options.policy.max_timeout_ms == 0 ||
        options.policy.max_timeout_ms < options.policy.initial_timeout_ms) {
        error = "--max-timeout-ms must be at least --timeout-ms";
        return false;
    }
    if (options.policy.backoff_factor == 0) {
        error = "--backoff must be positive";
        return false;
    }
    return true;
}

bool read_file(const std::string& path,
               std::size_t max_size,
               std::string& data,
               std::string& error)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        error = "cannot open " + path;
        return false;
    }

    data.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
    if (input.bad()) {
        sodium_memzero(data.data(), data.size());
        error = "cannot read " + path;
        return false;
    }
    if (data.size() > max_size) {
        sodium_memzero(data.data(), data.size());
        error = path + " is too large";
        return false;
    }
    return true;
}

bool key_file_permissions_ok(const std::string& path, std::string& error)
{
    struct stat status {};
    if (stat(path.c_str(), &status) != 0) {
        error = "cannot stat key file " + path + ": " + std::strerror(errno);
        return false;
    }
    if (!S_ISREG(status.st_mode)) {
        error = "key file " + path + " is not a regular file";
        return false;
    }

    const mode_t mode = status.st_mode & 0777;
    if ((mode & static_cast<mode_t>(0177)) != 0) {
        error = "key file " + path + " permissions must be 0600 or stricter";
        return false;
    }
    return true;
}

bool load_key_file(const std::string& path, ztm::KeyPair& keypair, std::string& error)
{
    std::string text;
    if (!read_file(path, kMaxKeyFileBytes, text, error)) {
        return false;
    }

    if (!text.empty() && text.back() == '\n') {
        text.pop_back();
        if (!text.empty() && text.back() == '\r') {
            text.pop_back();
        }
    }

    if (text.size() != crypto_sign_SECRETKEYBYTES * 2) {
        sodium_memzero(text.data(), text.size());
        error = "key file " + path + " must contain exactly 128 hex characters";
        return false;
    }

    std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES> secret{};
    if (!ztm::from_hex(text, secret.data(), secret.size())) {
        sodium_memzero(text.data(), text.size());
        sodium_memzero(secret.data(), secret.size());
        error = "key file " + path + " contains invalid hex";
        return false;
    }
    sodium_memzero(text.data(), text.size());

    try {
        keypair = ztm::keypair_from_secret_key(secret);
    } catch (const std::exception& exception) {
        sodium_memzero(secret.data(), secret.size());
        error = std::string("cannot load key file ") + path + ": " + exception.what();
        return false;
    }
    sodium_memzero(secret.data(), secret.size());
    return true;
}

bool parse_network(const std::string& path, NetworkConfig& config, std::string& error)
{
    std::string text;
    if (!read_file(path, kMaxNetworkFileBytes, text, error)) {
        return false;
    }

    std::istringstream lines(text);
    std::string line;
    std::size_t line_number = 0;
    bool have_threshold = false;
    bool have_epoch = false;

    while (std::getline(lines, line)) {
        ++line_number;
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        std::istringstream tokens(line);
        std::string directive;
        if (!(tokens >> directive)) {
            continue;
        }

        const auto line_error = [&](const std::string& message) {
            return path + ":" + std::to_string(line_number) + ": " + message;
        };

        if (directive == "threshold") {
            std::string value;
            std::string extra;
            if (!(tokens >> value) || (tokens >> extra)) {
                error = line_error("threshold expects one value");
                return false;
            }
            if (have_threshold) {
                error = line_error("duplicate threshold");
                return false;
            }
            std::uint64_t parsed = 0;
            if (!parse_u64(value, parsed) || parsed == 0 ||
                parsed > std::numeric_limits<std::size_t>::max()) {
                error = line_error("invalid threshold");
                return false;
            }
            config.threshold = static_cast<std::size_t>(parsed);
            have_threshold = true;
        } else if (directive == "epoch") {
            std::string value;
            std::string extra;
            if (!(tokens >> value) || (tokens >> extra)) {
                error = line_error("epoch expects one value");
                return false;
            }
            if (have_epoch) {
                error = line_error("duplicate epoch");
                return false;
            }
            if (!parse_u64(value, config.epoch)) {
                error = line_error("invalid epoch");
                return false;
            }
            have_epoch = true;
        } else if (directive == "member") {
            std::string key_hex;
            std::string endpoint;
            std::string extra;
            if (!(tokens >> key_hex >> endpoint) || (tokens >> extra)) {
                error = line_error("member expects <pubkey-hex> <endpoint>");
                return false;
            }
            ztm::PublicKey key{};
            if (!ztm::from_hex(key_hex, key.data(), key.size())) {
                error = line_error("invalid member public key");
                return false;
            }
            if (!config.members.emplace(key, endpoint).second) {
                error = line_error("duplicate member");
                return false;
            }
        } else if (directive == "allow") {
            std::string key_hex;
            std::string extra;
            if (!(tokens >> key_hex) || (tokens >> extra)) {
                error = line_error("allow expects <pubkey-hex>");
                return false;
            }
            ztm::PublicKey key{};
            if (!ztm::from_hex(key_hex, key.data(), key.size())) {
                error = line_error("invalid allow public key");
                return false;
            }
            if (!config.allowlist.insert(key).second) {
                error = line_error("duplicate allow entry");
                return false;
            }
        } else {
            error = line_error("unknown directive " + directive);
            return false;
        }
    }

    if (!have_threshold) {
        error = path + ": missing threshold";
        return false;
    }
    if (!have_epoch) {
        error = path + ": missing epoch";
        return false;
    }
    if (config.members.empty()) {
        error = path + ": no members";
        return false;
    }
    if (config.threshold > config.members.size()) {
        error = path + ": threshold exceeds the number of members";
        return false;
    }
    return true;
}

std::set<ztm::PublicKey> member_keys(const std::map<ztm::PublicKey, std::string>& members)
{
    std::set<ztm::PublicKey> keys;
    for (const auto& entry : members) {
        keys.insert(entry.first);
    }
    return keys;
}

std::string hex_prefix(const ztm::PublicKey& key)
{
    return ztm::to_hex(key.data(), key.size()).substr(0, 16);
}

bool install_signal_handlers(std::string& error)
{
    if (std::signal(SIGINT, handle_signal) == SIG_ERR) {
        error = "cannot install SIGINT handler";
        return false;
    }
    if (std::signal(SIGTERM, handle_signal) == SIG_ERR) {
        error = "cannot install SIGTERM handler";
        return false;
    }
    return true;
}

int run_member(const Options& options, ztm::KeyPair keypair, const NetworkConfig& network)
{
    const ztm::PublicKey identity = keypair.public_key;
    const auto member = network.members.find(identity);
    if (member == network.members.end()) {
        std::cerr << "error: key does not match any member in " << options.network_path
                  << "\n";
        return 1;
    }

    const std::string listen = options.listen.value_or(member->second);
    ztm::ZmqTransport::PeerTable peers;
    for (const auto& entry : network.members) {
        if (entry.first != identity) {
            peers.emplace(entry.first, entry.second);
        }
    }

    ztm::ZmqTransport transport(identity, listen, std::move(peers));

    auto verifier =
        ztm::Verifier::create(member_keys(network.members), network.threshold, network.epoch);
    if (!verifier) {
        std::cerr << "error: invalid threshold in " << options.network_path << "\n";
        return 1;
    }

    ztm::MemberNode node(ztm::Node(std::move(keypair)),
                         transport,
                         std::move(*verifier.verifier),
                         network.allowlist,
                         {});

    std::string error;
    if (!install_signal_handlers(error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }

    std::cout << "member " << hex_prefix(identity) << " listening "
              << transport.bound_endpoint() << std::endl;

    std::set<ztm::PublicKey> logged;
    while (!g_stop) {
        node.step();
        for (const auto& certificate : node.view().certificates()) {
            if (logged.insert(certificate.subject).second) {
                std::cout << "admitted " << hex_prefix(certificate.subject)
                          << " signers=" << certificate.sigs.size() << std::endl;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    std::cout << "member " << hex_prefix(identity) << " stopping" << std::endl;
    return 0;
}

int run_joiner(const Options& options, ztm::KeyPair keypair, const NetworkConfig& network)
{
    const ztm::PublicKey identity = keypair.public_key;
    if (network.allowlist.find(identity) == network.allowlist.end()) {
        std::cerr << "error: key is not allowed by " << options.network_path << "\n";
        return 1;
    }

    ztm::ZmqTransport::PeerTable peers;
    for (const auto& entry : network.members) {
        peers.emplace(entry.first, entry.second);
    }

    ztm::ZmqTransport transport(identity, "tcp://127.0.0.1:*", std::move(peers));
    ztm::SystemClock clock;

    ztm::Joiner joiner(ztm::Node(std::move(keypair)),
                       transport,
                       member_keys(network.members),
                       network.threshold,
                       network.epoch,
                       clock,
                       options.policy,
                       options.jitter_seed);

    joiner.start();
    std::cout << "joiner " << hex_prefix(identity) << " listening "
              << transport.bound_endpoint() << std::endl;

    while (true) {
        joiner.step();
        if (joiner.joined()) {
            const auto& certificate = joiner.certificate();
            std::cout << "joined shares=" << certificate->sigs.size() << std::endl;
            return 0;
        }
        if (joiner.state() == ztm::JoinState::failed) {
            std::cerr << "failed retries=" << joiner.retries() << std::endl;
            return 1;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

} // namespace

int main(int argc, char** argv)
{
    Options options;
    std::string error;
    if (!parse_options(argc, argv, options, error)) {
        std::cerr << "error: " << error << "\n";
        print_usage(std::cerr, argv[0]);
        return 1;
    }
    if (options.help) {
        print_usage(std::cout, argv[0]);
        return 0;
    }

    if (!key_file_permissions_ok(options.key_path, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }

    NetworkConfig network;
    if (!parse_network(options.network_path, network, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }

    ztm::KeyPair keypair;
    if (!load_key_file(options.key_path, keypair, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }

    try {
        if (options.role == "member") {
            return run_member(options, std::move(keypair), network);
        }
        return run_joiner(options, std::move(keypair), network);
    } catch (const std::exception& exception) {
        std::cerr << "error: " << exception.what() << "\n";
        return 1;
    }
}
