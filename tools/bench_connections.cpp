// Per-connection cost benchmark: CPU time and syscalls one new client
// connection costs the proxy, by outcome, against a local runtime.
//
//   mtdd_bench_connections [--count N] [--concurrency C] [--users U] [--pq]
//       [--scenario ok|bad_secret|replay|skew|junk|silent|all]
//       [--masking 0|1] [--wrap "strace -f -c -o FILE"] [--profile FILE]
//
// The driver (this process) runs a fake Middle-End (tests/support PoolMe), a
// stand-in masking site and the clients. The proxy runs in a child process
// (`serve` mode, the same binary) with one reactor on its main thread, so its
// CPU time is measured apart from the clients': /proc/<pid>/task/*/schedstat
// (ns, user + kernel) before and after each scenario, minus the idle rate
// measured first. `--wrap` prefixes the child's command line (strace -c for
// syscall counts; run one scenario per invocation and subtract a --count 0
// run for the setup). `--profile FILE` samples the reactor thread's stack
// every 200 us of its CPU time (SIGPROF, backtrace) and writes raw addresses
// plus /proc/self/maps for tools/bench_profile.py.
//
// Outcomes (each connection from its own loopback source address, so the
// per-address hello throttle and hints behave as with real clients):
//   ok          FakeTLS hello, ServerHello flight, obfuscated2 init, one RPC
//               through the fake ME and its answer, client close.
//   bad_secret  hello signed with an unknown secret -> masking (or close).
//   replay      a hello already accepted once, sent again -> masking.
//   skew        valid secret, client clock 2000 s behind -> masking.
//   junk        an HTTP request -> masking.
//   silent      connect and send nothing -> hello_masking_timeout -> masking
//               (32x the concurrency: each waits ~0.5 s).
// The masking site reads what arrives, answers 4 KiB and waits for the close.
#include "../tests/support/runtime_fixture.hpp"

#include <execinfo.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>

#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <iostream>
#include <map>

namespace {

struct Options {
    std::string scenario{"all"};
    std::size_t count{2000};
    std::size_t concurrency{4};
    std::size_t users{6};
    bool pq{false};
    bool masking{true};
    std::string wrap;
    std::string profile;
    // serve mode
    std::uint16_t me_port{0};
    std::uint16_t site_port{0};
    int ready_fd{-1};
};

A16 user_secret(std::size_t user) {
    A16 out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(0xa0 + user * 7 + i);
    }
    return out;
}

std::string hex(const A16& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    for (const auto byte : bytes) {
        out.push_back(kHex[byte >> 4]);
        out.push_back(kHex[byte & 15]);
    }
    return out;
}

// ---------------------------------------------------------------------------
// serve: the proxy under test
// ---------------------------------------------------------------------------

constexpr std::size_t kMaxSamples = 400000;
constexpr int kMaxFrames = 40;
struct Sample {
    std::uint8_t depth;
    std::uint16_t weight;  // 1 + timer overruns: ticks this sample stands for
    void* frames[kMaxFrames];
};
Sample* g_samples = nullptr;
std::atomic<std::size_t> g_sample_count{0};

void on_sigprof(int, siginfo_t* info, void*) {
    const int saved = errno;
    const std::size_t index = g_sample_count.fetch_add(1, std::memory_order_relaxed);
    if (index < kMaxSamples) {
        auto& sample = g_samples[index];
        sample.depth = static_cast<std::uint8_t>(::backtrace(sample.frames, kMaxFrames));
        sample.weight = static_cast<std::uint16_t>(1 + std::clamp(info->si_overrun, 0, 1000));
    }
    errno = saved;
}

void start_profiler() {
    g_samples = static_cast<Sample*>(std::calloc(kMaxSamples, sizeof(Sample)));
    void* warm[4];
    (void)::backtrace(warm, 4);  // loads the unwinder outside the handler
    struct sigaction action {};
    action.sa_sigaction = on_sigprof;
    action.sa_flags = SA_SIGINFO | SA_RESTART;
    ::sigemptyset(&action.sa_mask);
    ::sigaction(SIGPROF, &action, nullptr);
    sigevent event{};
    event.sigev_notify = SIGEV_THREAD_ID;
    event.sigev_signo = SIGPROF;
    event._sigev_un._tid = static_cast<pid_t>(::syscall(SYS_gettid));
    timer_t timer{};
    if (::timer_create(CLOCK_THREAD_CPUTIME_ID, &event, &timer) != 0) {
        std::perror("timer_create");
        return;
    }
    itimerspec spec{};
    spec.it_interval.tv_nsec = 200000;
    spec.it_value.tv_nsec = 200000;
    ::timer_settime(timer, 0, &spec, nullptr);
}

void write_profile(const std::string& path) {
    const std::size_t total = std::min(g_sample_count.load(), kMaxSamples);
    std::FILE* out = std::fopen(path.c_str(), "w");
    if (out == nullptr) return;
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) std::fprintf(out, "map %s\n", line.c_str());
    for (std::size_t i = 0; i < total; ++i) {
        std::fprintf(out, "s%u", static_cast<unsigned>(g_samples[i].weight));
        // Frame 0 is the handler, frame 1 the signal trampoline.
        for (int f = 2; f < g_samples[i].depth; ++f) {
            std::fprintf(out, " %" PRIxPTR, reinterpret_cast<std::uintptr_t>(g_samples[i].frames[f]));
        }
        std::fprintf(out, "\n");
    }
    std::fclose(out);
}

int serve(const Options& options) {
    (void)&secret_bytes;
    sigset_t signals;
    ::sigemptyset(&signals);
    ::sigaddset(&signals, SIGINT);
    ::sigaddset(&signals, SIGTERM);
    ::pthread_sigmask(SIG_BLOCK, &signals, nullptr);
    if (options.masking) {
        mtdd::detail::set_masking_endpoint_override(
            mtdd::detail::DirectEndpointOverride{"127.0.0.1", options.site_port});
    }
    Services services(options.me_port, true, [&](mtdd::Config& config) {
        config.masking = options.masking;
        config.max_connections = 0;
        config.max_handshakes = 0;
        config.handshake_timeout = 15s;
        config.hello_masking_timeout = 300ms;
        config.idle_timeout = 1800s;
        config.s2c_padding_max_bytes = 15;
        config.global_buffer_bytes = 256U * 1024U * 1024U;
        config.me_connections_per_dc = 2;
    });
    const std::filesystem::path history = services.dir.path() / "ip-stats";
    services.stats.enable_ip_history(history.string());
    services.stats.pool().open(history);
    for (std::size_t user = 0; user < options.users; ++user) {
        if (!services.add_user("u" + std::to_string(user), hex(user_secret(user)))) {
            std::cerr << "cannot add user\n";
            return 1;
        }
    }
    mtdd::Runtime runtime(services.config, *services.store, services.stats, *services.metadata,
                          services.barrier);
    const pid_t pid = ::getpid();
    std::thread announcer([&] {
        if (!wait_for([&] { return services.stats.ready(); }, 20s)) {
            std::cerr << "proxy never became ready\n";
        }
        const std::string line = std::to_string(runtime.port()) + " " + std::to_string(pid) + "\n";
        (void)::write(options.ready_fd, line.data(), line.size());
        ::close(options.ready_fd);
    });
    if (!options.profile.empty()) start_profiler();
    runtime.run();
    if (!options.profile.empty()) {
        // Stop sampling before the dump.
        signal(SIGPROF, SIG_IGN);
        write_profile(options.profile);
    }
    announcer.join();
    return 0;
}

// ---------------------------------------------------------------------------
// drive: fake ME, masking site, clients
// ---------------------------------------------------------------------------

// A ClientHello the way make_client_hello() builds it, made unique by `nonce`
// (session id and key share) and padded to the 517-byte record browsers send.
Bytes build_hello(const A16& secret, std::uint32_t timestamp, std::uint64_t nonce, bool pq) {
    Bytes session(32);
    Bytes key(32);
    for (std::size_t i = 0; i < 32; ++i) {
        session[i] = static_cast<std::uint8_t>(nonce >> ((i % 8) * 8)) ^ static_cast<std::uint8_t>(i);
        key[i] = static_cast<std::uint8_t>(nonce >> (((i + 3) % 8) * 8)) ^ static_cast<std::uint8_t>(0x80 + i);
    }
    Bytes entry;
    if (pq) {
        entry = {0x11, 0xec};
        put16(entry, static_cast<std::uint16_t>(mtdd::protocol::kPqClientKeyShare));
        for (std::size_t i = 0; i < mtdd::protocol::kPqClientKeyShare; ++i) {
            entry.push_back(static_cast<std::uint8_t>(nonce + i));
        }
    }
    entry.insert(entry.end(), {0x00, 0x1d, 0x00, 0x20});
    append(entry, key);
    Bytes key_share;
    put16(key_share, static_cast<std::uint16_t>(entry.size()));
    append(key_share, entry);

    Bytes extensions{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04};
    extensions.push_back(0x00);
    extensions.push_back(0x33);
    put16(extensions, static_cast<std::uint16_t>(key_share.size()));
    append(extensions, key_share);
    Bytes name{0x00};
    put16(name, static_cast<std::uint16_t>(kDomain.size()));
    name.insert(name.end(), kDomain.begin(), kDomain.end());
    Bytes list;
    put16(list, static_cast<std::uint16_t>(name.size()));
    append(list, name);
    extensions.push_back(0x00);
    extensions.push_back(0x00);
    put16(extensions, static_cast<std::uint16_t>(list.size()));
    append(extensions, list);

    Bytes ciphers{0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f};
    const auto body_size = [&] {
        return 2 + 32 + 1 + session.size() + 2 + ciphers.size() + 2 + 2 + extensions.size();
    };
    // Padding extension up to a 512-byte handshake (517-byte record).
    if (body_size() + 4 + 4 < 512) {
        const std::size_t pad = 512 - 4 - 4 - body_size();
        extensions.insert(extensions.end(), {0x00, 0x15});
        put16(extensions, static_cast<std::uint16_t>(pad));
        extensions.insert(extensions.end(), pad, 0);
    }
    Bytes body{0x03, 0x03};
    body.insert(body.end(), 32, 0);
    body.push_back(0x20);
    append(body, session);
    put16(body, static_cast<std::uint16_t>(ciphers.size()));
    append(body, ciphers);
    body.push_back(0x01);
    body.push_back(0x00);
    put16(body, static_cast<std::uint16_t>(extensions.size()));
    append(body, extensions);

    Bytes handshake{0x01};
    handshake.push_back(static_cast<std::uint8_t>(body.size() >> 16));
    handshake.push_back(static_cast<std::uint8_t>(body.size() >> 8));
    handshake.push_back(static_cast<std::uint8_t>(body.size()));
    append(handshake, body);
    Bytes record{0x16, 0x03, 0x01};
    put16(record, static_cast<std::uint16_t>(handshake.size()));
    append(record, handshake);

    auto hmac = mtdd::protocol::crypto::hmac_sha256(secret, record);
    for (int i = 0; i < 4; ++i) {
        hmac[28 + i] = static_cast<std::uint8_t>(hmac[28 + i] ^
                                                 static_cast<std::uint8_t>(timestamp >> (8 * i)));
    }
    std::copy(hmac.begin(), hmac.end(), record.begin() + 11);
    return record;
}

// The masking site: reads what the proxy relays (waits up to 200 ms for it),
// answers 4 KiB and waits for the client to close.
class MaskSite {
public:
    MaskSite() {
        auto listener = mtdd::io::listen_tcp("127.0.0.1", 0);
        if (!listener.ok()) throw std::runtime_error("site cannot listen");
        listener_ = std::move(listener.fd);
        port_ = mtdd::io::local_endpoint(listener_.get())->port;
        thread_ = std::thread([this] { run(); });
    }
    ~MaskSite() {
        stop_.store(true);
        if (thread_.joinable()) thread_.join();
        for (auto& worker : workers_) worker.join();
    }
    std::uint16_t port() const { return port_; }

private:
    void run() {
        while (!stop_.load()) {
            pollfd entry{listener_.get(), POLLIN, 0};
            if (::poll(&entry, 1, 50) <= 0) continue;
            const int fd = ::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC);
            if (fd < 0) continue;
            workers_.emplace_back([fd] {
                std::array<std::uint8_t, 16384> buffer{};
                // The relay forwards what the client sent in one piece.
                if (wait_readable(fd, 200)) {
                    (void)::recv(fd, buffer.data(), buffer.size(), MSG_DONTWAIT);
                }
                Bytes answer(4096, 0x42);
                answer[0] = 0x16;
                (void)send_all(fd, answer);
                (void)wait_closed(fd, 5000);
                ::close(fd);
            });
            if (workers_.size() > 256) {
                for (auto& worker : workers_) worker.join();
                workers_.clear();
            }
        }
    }
    mtdd::io::UniqueFd listener_;
    std::uint16_t port_{0};
    std::thread thread_;
    std::vector<std::thread> workers_;
    std::atomic<bool> stop_{false};
};

struct CpuSample {
    std::uint64_t run_ns{0};
    std::map<std::string, std::uint64_t> threads;  // "tid comm" -> ns
    std::uint64_t utime{0};
    std::uint64_t stime{0};
    std::uint64_t minflt{0};
};

CpuSample read_cpu(pid_t pid) {
    CpuSample out;
    const std::string base = "/proc/" + std::to_string(pid) + "/task";
    if (DIR* dir = ::opendir(base.c_str())) {
        while (const dirent* entry = ::readdir(dir)) {
            if (entry->d_name[0] == '.') continue;
            std::ifstream file(base + "/" + entry->d_name + "/schedstat");
            std::ifstream comm_file(base + "/" + entry->d_name + "/comm");
            std::string comm;
            std::getline(comm_file, comm);
            std::uint64_t ns = 0;
            if (file >> ns) {
                out.run_ns += ns;
                out.threads[std::string(entry->d_name) + " " + comm] = ns;
            }
        }
        ::closedir(dir);
    }
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    std::getline(stat, line);
    const auto close = line.rfind(')');
    std::istringstream fields(line.substr(close + 2));
    std::string token;
    for (int index = 0; index < 13 && (fields >> token); ++index) {
        if (index == 7) out.minflt = std::stoull(token);
        if (index == 11) out.utime = std::stoull(token);
        if (index == 12) out.stime = std::stoull(token);
    }
    return out;
}

int connect_from(std::uint16_t port, std::uint32_t source) {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    const int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(source);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0 ||
        ::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        return -1;
    }
    // Like a real client: no Nagle wait between the obfuscated2 init and the
    // first request.
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    timeval timeout{};
    timeout.tv_sec = 5;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    return fd;
}

bool read_flight(int fd) {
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

// Reads the masking site's 4 KiB answer (or a close).
bool read_masked(int fd) {
    Bytes answer(4096);
    return recv_exact(fd, answer.data(), answer.size(), 5000) && answer[0] == 0x16;
}

struct Driver {
    const Options& options;
    std::uint16_t port;
    std::atomic<std::uint64_t> nonce{1};
    std::atomic<std::uint32_t> next_source{0};
    Bytes replay_hello;

    // ~500 client addresses for valid users (hints repeat, as for real
    // clients), a fresh address per failure (scanners, mis-clocked phones).
    std::uint32_t user_source(std::size_t index) const {
        return (127U << 24) | (1U << 16) | static_cast<std::uint32_t>(index % 500 + 1);
    }
    std::uint32_t fresh_source() {
        const std::uint32_t n = next_source.fetch_add(1);
        return (127U << 24) | ((2U + (n >> 16)) << 16) | ((n >> 8 & 0xff) << 8) | ((n & 0xff) | 1U);
    }

    bool one(const std::string& scenario, std::size_t index) {
        const bool ok_path = scenario == "ok" || scenario == "replay_seed";
        const std::size_t user = index % options.users;
        const int fd = connect_from(port, ok_path ? user_source(index) : fresh_source());
        if (fd < 0) return false;
        TestClient client(TestClient::Adopt{}, fd, user_secret(user));
        const std::uint32_t now = current_timestamp();
        bool result = false;
        if (scenario == "ok") {
            const Bytes hello = build_hello(user_secret(user), now, nonce.fetch_add(1), options.pq);
            if (client.send_hello_bytes(hello) && read_flight(fd) && client.start_obfuscation(2)) {
                const Bytes payload{0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
                Bytes response;
                result = client.send_message(payload) && client.read_message(response, 5000);
            }
        } else if (scenario == "bad_secret") {
            A16 wrong{};
            wrong.fill(0x5a);
            const Bytes hello = build_hello(wrong, now, nonce.fetch_add(1), options.pq);
            result = client.send_hello_bytes(hello) &&
                     (options.masking ? read_masked(fd) : wait_closed(fd, 5000));
        } else if (scenario == "replay") {
            result = client.send_hello_bytes(replay_hello) &&
                     (options.masking ? read_masked(fd) : wait_closed(fd, 5000));
        } else if (scenario == "skew") {
            const Bytes hello = build_hello(user_secret(user), now - 2000, nonce.fetch_add(1), options.pq);
            result = client.send_hello_bytes(hello) &&
                     (options.masking ? read_masked(fd) : wait_closed(fd, 5000));
        } else if (scenario == "junk") {
            const std::string request = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n";
            result = send_all(fd, std::span<const std::uint8_t>(
                                      reinterpret_cast<const std::uint8_t*>(request.data()), request.size())) &&
                     (options.masking ? read_masked(fd) : wait_closed(fd, 5000));
        } else if (scenario == "silent") {
            result = options.masking ? read_masked(fd) : wait_closed(fd, 20000);
        } else if (scenario == "replay_seed") {
            replay_hello = build_hello(user_secret(0), now, nonce.fetch_add(1), options.pq);
            result = client.send_hello_bytes(replay_hello) && read_flight(fd);
        }
        client.close();
        return result;
    }

    std::size_t run(const std::string& scenario, std::size_t count) {
        std::atomic<std::size_t> failures{0};
        std::atomic<std::size_t> next{0};
        std::vector<std::thread> threads;
        // A silent client waits out hello_masking_timeout: run many at once.
        const std::size_t width = scenario == "silent" ? options.concurrency * 32 : options.concurrency;
        for (std::size_t t = 0; t < width; ++t) {
            threads.emplace_back([&] {
                for (std::size_t i = next.fetch_add(1); i < count; i = next.fetch_add(1)) {
                    if (!one(scenario, i)) failures.fetch_add(1);
                }
            });
        }
        for (auto& thread : threads) thread.join();
        return failures.load();
    }
};

int drive(const Options& options, const char* self) {
    // Silence the fixture's pool: it is the proxy's ME.
    PoolMe me(me_secret());
    MaskSite site;
    int pipe_fds[2];
    if (::pipe(pipe_fds) != 0) return 1;
    std::vector<std::string> args;
    if (!options.wrap.empty()) {
        std::istringstream words(options.wrap);
        for (std::string word; words >> word;) args.push_back(word);
    }
    args.push_back(self);
    args.push_back("serve");
    args.push_back("--me-port=" + std::to_string(me.port()));
    args.push_back("--site-port=" + std::to_string(site.port()));
    args.push_back("--ready-fd=" + std::to_string(pipe_fds[1]));
    args.push_back("--users=" + std::to_string(options.users));
    args.push_back("--masking=" + std::string(options.masking ? "1" : "0"));
    if (!options.profile.empty()) args.push_back("--profile=" + options.profile);
    const pid_t child = ::fork();
    if (child == 0) {
        ::close(pipe_fds[0]);
        std::vector<char*> argv;
        for (auto& arg : args) argv.push_back(arg.data());
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        std::_Exit(127);
    }
    ::close(pipe_fds[1]);
    char buffer[128]{};
    std::size_t have = 0;
    while (have < sizeof(buffer) - 1) {
        const ssize_t got = ::read(pipe_fds[0], buffer + have, sizeof(buffer) - 1 - have);
        if (got <= 0) break;
        have += static_cast<std::size_t>(got);
        // A wrapper (strace) keeps its copy of the write end open: stop at
        // the line, not at EOF.
        if (std::memchr(buffer, '\n', have) != nullptr) break;
    }
    ::close(pipe_fds[0]);
    unsigned port = 0;
    int pid = 0;
    if (std::sscanf(buffer, "%u %d", &port, &pid) != 2) {
        std::cerr << "proxy did not start\n";
        ::kill(child, SIGTERM);
        ::waitpid(child, nullptr, 0);
        return 1;
    }
    Driver driver{options, static_cast<std::uint16_t>(port), {}, {}, {}};
    // Warm the ME pool and the per-process caches.
    driver.run("ok", 50);
    if (!driver.one("replay_seed", 0)) std::cerr << "replay seed failed\n";

    const auto idle_before = read_cpu(pid);
    const auto idle_start = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(2s);
    const auto idle_after = read_cpu(pid);
    const double idle_ns_per_s =
        static_cast<double>(idle_after.run_ns - idle_before.run_ns) /
        std::chrono::duration<double>(std::chrono::steady_clock::now() - idle_start).count();
    const long ticks = ::sysconf(_SC_CLK_TCK);
    std::printf("idle: %.1f us CPU per second\n", idle_ns_per_s / 1000.0);
    std::printf("%-11s %7s %6s %9s %10s %9s %9s %8s %8s\n", "scenario", "conns", "fail", "wall_s",
                "cpu_us/c", "net_us/c", "user_us/c", "sys_us/c", "faults/c");
    std::vector<std::string> scenarios;
    if (options.scenario == "all") {
        scenarios = {"ok", "bad_secret", "replay", "skew", "junk", "silent"};
    } else {
        scenarios = {options.scenario};
    }
    for (const auto& scenario : scenarios) {
        const auto before = read_cpu(pid);
        const auto start = std::chrono::steady_clock::now();
        const std::size_t failures = driver.run(scenario, options.count);
        // Let the last closes and fallback relays finish on the proxy.
        std::this_thread::sleep_for(scenario == "silent" ? 600ms : 300ms);
        const double wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        const auto after = read_cpu(pid);
        const double n = static_cast<double>(std::max<std::size_t>(options.count, 1));
        const double cpu_us = static_cast<double>(after.run_ns - before.run_ns) / 1000.0 / n;
        const double net_us = cpu_us - idle_ns_per_s * wall / 1000.0 / n;
        const double user_us = static_cast<double>(after.utime - before.utime) * 1e6 /
                               static_cast<double>(ticks) / n;
        const double sys_us = static_cast<double>(after.stime - before.stime) * 1e6 /
                              static_cast<double>(ticks) / n;
        const double faults = static_cast<double>(after.minflt - before.minflt) / n;
        std::printf("%-11s %7zu %6zu %9.2f %10.1f %9.1f %9.1f %8.1f %8.2f\n", scenario.c_str(),
                    options.count, failures, wall, cpu_us, net_us, user_us, sys_us, faults);
        // Where the time went: threads with at least 2% of it.
        const double spent = static_cast<double>(after.run_ns - before.run_ns);
        for (const auto& [thread, ns] : after.threads) {
            const auto old = before.threads.find(thread);
            const double delta = static_cast<double>(ns - (old == before.threads.end() ? 0 : old->second));
            if (spent > 0 && delta / spent >= 0.02) {
                std::printf("    thread %-24s %5.1f%%  %8.1f us/c\n", thread.c_str(), 100.0 * delta / spent,
                            delta / 1000.0 / n);
            }
        }
        std::fflush(stdout);
    }
    ::kill(pid, SIGTERM);
    int status = 0;
    ::waitpid(child, &status, 0);
    return 0;
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.substr(0, prefix.size()) == prefix;
}

}  // namespace

int main(int argc, char** argv) {
    Options options;
    bool serve_mode = false;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        const auto value = [&](std::string_view name) -> std::optional<std::string> {
            if (starts_with(arg, std::string(name) + "=")) return std::string(arg.substr(name.size() + 1));
            if (arg == name && i + 1 < argc) return std::string(argv[++i]);
            return std::nullopt;
        };
        if (arg == "serve") {
            serve_mode = true;
        } else if (arg == "--pq") {
            options.pq = true;
        } else if (auto v = value("--scenario")) {
            options.scenario = *v;
        } else if (auto v2 = value("--count")) {
            options.count = std::stoul(*v2);
        } else if (auto v3 = value("--concurrency")) {
            options.concurrency = std::max<std::size_t>(1, std::stoul(*v3));
        } else if (auto v4 = value("--users")) {
            options.users = std::max<std::size_t>(1, std::stoul(*v4));
        } else if (auto v5 = value("--masking")) {
            options.masking = *v5 != "0";
        } else if (auto v6 = value("--wrap")) {
            options.wrap = *v6;
        } else if (auto v7 = value("--profile")) {
            options.profile = *v7;
        } else if (auto v8 = value("--me-port")) {
            options.me_port = static_cast<std::uint16_t>(std::stoul(*v8));
        } else if (auto v9 = value("--site-port")) {
            options.site_port = static_cast<std::uint16_t>(std::stoul(*v9));
        } else if (auto v10 = value("--ready-fd")) {
            options.ready_fd = std::stoi(*v10);
        } else {
            std::cerr << "unknown argument: " << arg << "\n";
            return 2;
        }
    }
    try {
        if (serve_mode) return serve(options);
        char self[4096]{};
        const ssize_t length = ::readlink("/proc/self/exe", self, sizeof(self) - 1);
        if (length <= 0) return 1;
        return drive(options, self);
    } catch (const std::exception& error) {
        std::cerr << "bench: " << error.what() << "\n";
        return 1;
    }
}
