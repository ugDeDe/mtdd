// Manual large-node benchmark: the server-side memory and housekeeping CPU of
// many concurrent client connections. The runtime and a fake Middle-End
// (tests/support PoolMe) run in a forked child; the parent drives the clients
// over loopback, so client-side state never pollutes the measured process.
//
// Phases (each reported as heap in use over all arenas and VmRSS of the child):
//   base     runtime up, ME ready, no clients
//   hello    N sockets connected, no byte sent (Phase::tls_hello)
//   relay    the same N authenticated, one ME round trip each (Phase::relay)
//   idle CPU child CPU seconds while the N relay sessions stay silent
//
// Build against a Release tree (same flags for both sides of an A/B):
//   c++ -std=c++20 -O2 -DNDEBUG -Iinclude -Itests tools/bench_clients.cpp
//       build-rel/libmtdd_runtime.a build-rel/libmtdd_web.a build-rel/libmtdd_control.a
//       build-rel/libmtdd_protocol.a build-rel/libmtdd_io.a build-rel/libmtdd_config.a
//       -lgtest -lnghttp2 -levent -lcurl -lssl -lcrypto -pthread -o build-rel/bench_clients
// Run: build-rel/bench_clients [clients=10000] [workers=2] [idle_seconds=20]
// Production links mimalloc (tools/build-static.sh); to measure its RSS, run
// with LD_PRELOAD=<libmimalloc.so 2.1.7> MIMALLOC_PURGE_DELAY=0 (without the
// eager purge the RSS of freed pages depends on timing and varies ~2x). The
// heap figure is glibc-only (malloc_info) and reads 0 under mimalloc.
// BENCH_MALLOC_DEBUG=1 prints the arena totals; BENCH_MTRACE=file (with
// LD_PRELOAD=libc_malloc_debug.so) traces the allocations of the client phases.
// RLIMIT_NOFILE must allow 2 * clients descriptors.
#include "support/runtime_fixture.hpp"

#include <malloc.h>
#include <mcheck.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>

namespace {

struct Sample {
    std::uint64_t heap{0};
    std::uint64_t rss{0};
    double cpu{0};
};

std::uint64_t self_rss_bytes() {
    std::ifstream file("/proc/self/status");
    std::string line;
    while (std::getline(file, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            return std::stoull(line.substr(6)) * 1024U;
        }
    }
    return 0;
}

double self_cpu_seconds() {
    rusage usage{};
    ::getrusage(RUSAGE_SELF, &usage);
    return static_cast<double>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) +
           static_cast<double>(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
}

// Bytes in use across every malloc arena (mallinfo2 sees only the main one,
// and the reactors allocate from their own): the last, process-wide totals
// of malloc_info(), system "current" minus free "fast" and "rest" chunks.
std::uint64_t heap_in_use() {
    char* text = nullptr;
    std::size_t size = 0;
    FILE* stream = ::open_memstream(&text, &size);
    if (stream == nullptr) return 0;
    ::malloc_info(0, stream);
    std::fclose(stream);
    std::string xml(text, size);
    std::free(text);
    // Only the process-wide totals after the last per-arena section.
    const auto totals = xml.rfind("</heap>");
    if (totals != std::string::npos) xml.erase(0, totals);
    const auto last_size = [&](const std::string& tag) -> std::uint64_t {
        const auto at = xml.find(tag);
        if (at == std::string::npos) return 0;
        const auto key = xml.find("size=\"", at);
        return key == std::string::npos ? 0 : std::stoull(xml.substr(key + 6));
    };
    const std::uint64_t current = last_size("<system type=\"current\"");
    const std::uint64_t free_bytes = last_size("<total type=\"fast\"") + last_size("<total type=\"rest\"");
    const std::uint64_t mmapped = last_size("<total type=\"mmap\"");
    if (std::getenv("BENCH_MALLOC_DEBUG")) {
        std::fprintf(stderr, "arenas=%.1f MiB free=%.1f MiB mmap=%.1f MiB\n", static_cast<double>(current) / 1048576.0,
                     static_cast<double>(free_bytes) / 1048576.0, static_cast<double>(mmapped) / 1048576.0);
    }
    return current - std::min(current, free_bytes) + mmapped;
}

bool read_full(int fd, void* data, std::size_t size) {
    auto* out = static_cast<char*>(data);
    while (size > 0) {
        const ssize_t got = ::read(fd, out, size);
        if (got <= 0) return false;
        out += got;
        size -= static_cast<std::size_t>(got);
    }
    return true;
}

bool write_full(int fd, const void* data, std::size_t size) {
    const auto* in = static_cast<const char*>(data);
    while (size > 0) {
        const ssize_t put = ::write(fd, in, size);
        if (put <= 0) return false;
        in += put;
        size -= static_cast<std::size_t>(put);
    }
    return true;
}

[[noreturn]] void run_server(int commands, int replies, std::size_t clients, std::size_t workers) {
    PoolMe me(me_secret());
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        config.workers = static_cast<std::uint32_t>(workers);
        config.max_connections = static_cast<std::uint32_t>(clients + 64);
        config.max_handshakes = static_cast<std::uint32_t>(clients + 64);
        config.handshake_timeout = 600s;
        config.idle_timeout = 600s;
        config.global_buffer_bytes = 1024ULL * 1024ULL * 1024ULL;
        config.me_connections_per_dc = 2;
    });
    if (!daemon.services.add_user("alice", std::string(kSecretHex)) ||
        !wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 5s) ||
        !wait_for([&] { return daemon.services.stats.ready(); }, 5s)) {
        std::fprintf(stderr, "server did not become ready\n");
        std::_Exit(2);
    }
    // BENCH_MTRACE=file with LD_PRELOAD=libc_malloc_debug.so: trace every
    // allocation of the client phases (stopped by the 't' command).
    if (std::getenv("BENCH_MTRACE")) {
        ::setenv("MALLOC_TRACE", std::getenv("BENCH_MTRACE"), 1);
        ::mtrace();
    }
    const std::uint16_t port = daemon.port();
    write_full(replies, &port, sizeof(port));
    char command = 0;
    while (read_full(commands, &command, 1) && (command == 'm' || command == 'd' || command == 't')) {
        if (command == 't') {
            ::muntrace();
            continue;
        }
        if (command == 'd') {
            const auto snapshot = daemon.services.stats.snapshot();
            for (const auto& [reason, count] : snapshot.rejected_by_reason)
                std::fprintf(stderr, "rejected %s=%llu\n", reason.c_str(), static_cast<unsigned long long>(count));
            for (const auto& [result, count] : snapshot.handshakes_by_result)
                std::fprintf(stderr, "handshake %s=%llu\n", result.c_str(), static_cast<unsigned long long>(count));
            continue;
        }
        const double cpu = self_cpu_seconds();
        // No malloc_trim(): mtdd never calls it, so RSS is what a node keeps.
        Sample sample{heap_in_use(), self_rss_bytes(), cpu};
        write_full(replies, &sample, sizeof(sample));
    }
    daemon.stop();
    std::_Exit(0);
}

Sample measure(int commands, int replies) {
    const char command = 'm';
    Sample sample;
    if (!write_full(commands, &command, 1) || !read_full(replies, &sample, sizeof(sample))) {
        std::fprintf(stderr, "server is gone\n");
        std::exit(3);
    }
    return sample;
}

// A ClientHello with a distinct signed random per index: the fixture's
// 256 variants repeat the HMAC, which the replay cache refuses.
Bytes unique_hello(std::uint32_t index, std::uint32_t timestamp) {
    Bytes record = make_client_hello(secret_bytes(), timestamp, kDomain, 0);
    constexpr std::size_t kSessionId = 5 + 4 + 2 + 32 + 1;
    for (int i = 0; i < 4; ++i) record[kSessionId + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(index >> (8 * i));
    Bytes hmac_input;
    append(hmac_input, std::span<const std::uint8_t>(record).first(11));
    hmac_input.insert(hmac_input.end(), 32, 0);
    append(hmac_input, std::span<const std::uint8_t>(record).subspan(43));
    auto hmac = mtdd::protocol::crypto::hmac_sha256(secret_bytes(), hmac_input);
    for (int i = 0; i < 4; ++i) {
        hmac[28 + static_cast<std::size_t>(i)] ^= static_cast<std::uint8_t>(timestamp >> (8 * i));
    }
    std::copy(hmac.begin(), hmac.end(), record.begin() + 11);
    return record;
}

bool read_server_flight(int fd) {
    for (int record = 0; record < 4; ++record) {
        std::uint8_t header[5]{};
        if (!recv_exact(fd, header, sizeof(header), 5000)) return false;
        const std::size_t length = (static_cast<std::size_t>(header[3]) << 8) | header[4];
        Bytes body(length);
        if (length > 0 && !recv_exact(fd, body.data(), length, 5000)) return false;
        if (header[0] == 0x17) return true;
    }
    return false;
}

void report(const char* phase, const Sample& now, const Sample& base, std::size_t clients) {
    const double per = clients == 0 ? 0.0 : 1000.0 / static_cast<double>(clients);
    std::printf("%-6s heap=%9.2f MiB rss=%9.2f MiB  per-1000: heap=%8.1f KiB rss=%8.1f KiB\n",
                phase, static_cast<double>(now.heap) / 1048576.0,
                static_cast<double>(now.rss) / 1048576.0,
                (static_cast<double>(now.heap) - static_cast<double>(base.heap)) * per / 1024.0,
                (static_cast<double>(now.rss) - static_cast<double>(base.rss)) * per / 1024.0);
}

} // namespace

int main(int argc, char** argv) {
    const std::size_t clients = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 10000;
    const std::size_t workers = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 2;
    const int idle_seconds = argc > 3 ? std::atoi(argv[3]) : 20;

    rlimit files{};
    ::getrlimit(RLIMIT_NOFILE, &files);
    files.rlim_cur = files.rlim_max;
    ::setrlimit(RLIMIT_NOFILE, &files);
    if (files.rlim_cur < 2 * clients + 256) {
        std::fprintf(stderr, "RLIMIT_NOFILE %llu is too low\n",
                     static_cast<unsigned long long>(files.rlim_cur));
        return 1;
    }
    ::signal(SIGPIPE, SIG_IGN);

    int to_child[2];
    int to_parent[2];
    if (::pipe(to_child) != 0 || ::pipe(to_parent) != 0) return 1;
    const pid_t child = ::fork();
    if (child == 0) {
        ::close(to_child[1]);
        ::close(to_parent[0]);
        run_server(to_child[0], to_parent[1], clients, workers);
    }
    ::close(to_child[0]);
    ::close(to_parent[1]);
    const int commands = to_child[1];
    const int replies = to_parent[0];

    std::uint16_t port = 0;
    if (!read_full(replies, &port, sizeof(port))) return 2;
    std::this_thread::sleep_for(1s);
    const Sample base = measure(commands, replies);
    report("base", base, base, 0);

    std::vector<std::unique_ptr<TestClient>> sessions;
    sessions.reserve(clients);
    for (std::size_t i = 0; i < clients; ++i) {
        sessions.push_back(std::make_unique<TestClient>(port, secret_bytes()));
        if (!sessions.back()->valid()) {
            std::fprintf(stderr, "connect %zu failed\n", i);
            return 4;
        }
    }
    std::this_thread::sleep_for(2s);
    const Sample hello = measure(commands, replies);
    report("hello", hello, base, clients);

    const Bytes payload{0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    for (std::size_t i = 0; i < clients; ++i) {
        auto& client = *sessions[i];
        const auto now_seconds = static_cast<std::uint32_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());
        const int one = 1;
        ::setsockopt(client.fd(), IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        Bytes response;
        if (!client.send_hello_bytes(unique_hello(static_cast<std::uint32_t>(i), now_seconds)) ||
            !read_server_flight(client.fd()) ||
            !client.start_obfuscation(2) || !client.send_message(payload) ||
            !client.read_message(response, 5000)) {
            std::fprintf(stderr, "relay setup %zu failed\n", i);
            const char debug = 'd';
            write_full(commands, &debug, 1);
            std::this_thread::sleep_for(1s);
            return 5;
        }
    }
    std::this_thread::sleep_for(2s);
    const Sample relay = measure(commands, replies);
    report("relay", relay, base, clients);
    if (std::getenv("BENCH_MTRACE")) {
        const char stop = 't';
        write_full(commands, &stop, 1);
    }

    const Sample idle_start = measure(commands, replies);
    std::this_thread::sleep_for(std::chrono::seconds(idle_seconds));
    const Sample idle_end = measure(commands, replies);
    std::printf("idle   cpu=%.3f s over %d s with %zu relay sessions (%.2f ms/s)\n",
                idle_end.cpu - idle_start.cpu, idle_seconds, clients,
                (idle_end.cpu - idle_start.cpu) * 1000.0 / idle_seconds);

    ::close(commands);
    int status = 0;
    ::waitpid(child, &status, 0);
    return 0;
}
