#include "ztm/crypto.hpp"

#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <iostream>
#include <ostream>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr std::uint64_t kMaxNodes = 256;

struct Options {
    std::string dir;
    std::uint64_t members = 0;
    std::uint64_t threshold = 0;
    std::uint64_t base_port = 0;
    std::uint64_t joiners = 0;
    bool help = false;
};

void print_usage(std::ostream& out, const char* program)
{
    out << "usage: " << program
        << " <dir> <n_members> <threshold> <base_port> <n_joiners>\n"
        << "  writes member_<i>.key, joiner_<j>.key (mode 0600) and network.conf\n"
        << "  n_members: 1..256, threshold: 1..n_members, n_joiners: 0..256\n";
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
    std::vector<std::string> positional;
    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--help" || argument == "-h") {
            options.help = true;
        } else if (!argument.empty() && argument.front() == '-') {
            error = "unknown option " + argument;
            return false;
        } else {
            positional.push_back(argument);
        }
    }

    if (options.help) {
        return true;
    }
    if (positional.size() != 5) {
        error = "expected 5 arguments";
        return false;
    }

    options.dir = positional[0];
    if (options.dir.empty()) {
        error = "dir must not be empty";
        return false;
    }
    if (!parse_u64(positional[1], options.members)) {
        error = "n_members must be an integer";
        return false;
    }
    if (!parse_u64(positional[2], options.threshold)) {
        error = "threshold must be an integer";
        return false;
    }
    if (!parse_u64(positional[3], options.base_port)) {
        error = "base_port must be an integer";
        return false;
    }
    if (!parse_u64(positional[4], options.joiners)) {
        error = "n_joiners must be an integer";
        return false;
    }

    if (options.members == 0 || options.members > kMaxNodes) {
        error = "n_members must be in 1..256";
        return false;
    }
    if (options.threshold == 0 || options.threshold > options.members) {
        error = "threshold must be in 1..n_members";
        return false;
    }
    if (options.base_port == 0 || options.base_port > 65535) {
        error = "base_port must be in 1..65535";
        return false;
    }
    if (options.members - 1 > 65535 - options.base_port) {
        error = "base_port + n_members - 1 exceeds 65535";
        return false;
    }
    if (options.joiners > kMaxNodes) {
        error = "n_joiners must be in 0..256";
        return false;
    }
    return true;
}

bool write_file_mode(const std::string& path,
                     const std::string& data,
                     mode_t mode,
                     std::string& error)
{
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        error = "cannot open " + path + ": " + std::strerror(errno);
        return false;
    }
    if (fchmod(fd, mode) != 0) {
        error = "cannot set permissions on " + path + ": " + std::strerror(errno);
        close(fd);
        return false;
    }

    const char* cursor = data.data();
    std::size_t remaining = data.size();
    while (remaining > 0) {
        const ssize_t written = write(fd, cursor, remaining);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            error = "cannot write " + path + ": " + std::strerror(errno);
            close(fd);
            return false;
        }
        cursor += written;
        remaining -= static_cast<std::size_t>(written);
    }

    if (close(fd) != 0) {
        error = "cannot close " + path + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

bool write_secret_key(const std::string& path,
                      const ztm::SecretKey& secret,
                      std::string& error)
{
    std::string hex = ztm::to_hex(secret.bytes().data(), secret.bytes().size());
    std::string contents = hex;
    contents.push_back('\n');
    sodium_memzero(hex.data(), hex.size());

    const bool ok = write_file_mode(path, contents, 0600, error);
    sodium_memzero(contents.data(), contents.size());
    return ok;
}

std::string endpoint_for(std::uint64_t base_port, std::uint64_t index)
{
    return "tcp://127.0.0.1:" + std::to_string(base_port + index);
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

    std::error_code ec;
    std::filesystem::create_directories(options.dir, ec);
    if (ec) {
        std::cerr << "error: cannot create " << options.dir << ": " << ec.message() << "\n";
        return 1;
    }

    const auto dir = std::filesystem::path(options.dir);
    std::ostringstream config;
    config << "threshold " << options.threshold << "\n";
    config << "epoch 1\n";

    try {
        for (std::uint64_t i = 0; i < options.members; ++i) {
            const auto keypair = ztm::generate_keypair();
            const auto key_path = (dir / ("member_" + std::to_string(i) + ".key")).string();
            if (!write_secret_key(key_path, keypair.secret_key, error)) {
                std::cerr << "error: " << error << "\n";
                return 1;
            }
            config << "member "
                   << ztm::to_hex(keypair.public_key.data(), keypair.public_key.size())
                   << " " << endpoint_for(options.base_port, i) << "\n";
        }

        for (std::uint64_t j = 0; j < options.joiners; ++j) {
            const auto keypair = ztm::generate_keypair();
            const auto key_path = (dir / ("joiner_" + std::to_string(j) + ".key")).string();
            if (!write_secret_key(key_path, keypair.secret_key, error)) {
                std::cerr << "error: " << error << "\n";
                return 1;
            }
            config << "allow "
                   << ztm::to_hex(keypair.public_key.data(), keypair.public_key.size())
                   << "\n";
        }
    } catch (const std::exception& exception) {
        std::cerr << "error: " << exception.what() << "\n";
        return 1;
    }

    const auto config_path = (dir / "network.conf").string();
    if (!write_file_mode(config_path, config.str(), 0644, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }

    std::cout << "provisioned " << options.members << " members and "
              << options.joiners << " joiners in " << options.dir << "\n";
    return 0;
}
