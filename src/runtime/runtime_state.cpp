#include "internal.hpp"
#include "accept_steering.hpp"
#include "cpu_limits.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <array>
#include <cerrno>
#include <cstring>
#include <exception>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <string>
#include <utility>

#ifndef SO_ATTACH_REUSEPORT_CBPF
#define SO_ATTACH_REUSEPORT_CBPF 51  // Linux 4.5+
#endif

namespace mtdd {

namespace {

// CPUs the process may run on, in ascending order (empty when unknown).
std::vector<int> allowed_cpus() {
    cpu_set_t set;
    CPU_ZERO(&set);
    if (::sched_getaffinity(0, sizeof(set), &set) != 0) return {};
    std::vector<int> cpus;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(cpu, &set)) cpus.push_back(cpu);
    }
    return cpus;
}

std::size_t detect_workers() {
    std::ifstream groups("/proc/self/cgroup");
    std::string group;
    for (std::string line; std::getline(groups, line);) {
        if (line.starts_with("0::/")) {
            group = line.substr(3);
            break;
        }
    }
    return detail::auto_workers(std::thread::hardware_concurrency(), allowed_cpus().size(),
                                group, [](const std::string& path) {
        std::ifstream file("/sys/fs/cgroup" + path + "/cpu.max");
        std::string line;
        std::getline(file, line);
        return line;
    });
}

// Thread name for top -H and /proc (15 characters at most).
void name_current_thread(const std::string& name) noexcept {
    (void)::pthread_setname_np(::pthread_self(), name.substr(0, 15).c_str());
}

void pin_current_thread(int cpu, bool required) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (::pthread_setaffinity_np(::pthread_self(), sizeof(set), &set) != 0 && required)
        throw std::runtime_error("cannot pin reactor to CPU " + std::to_string(cpu));
}

std::vector<int> read_cpu_list(const std::string& path) {
    std::ifstream file(path);
    std::string line;
    std::getline(file, line);
    return detail::parse_cpu_list(line);
}

// The program for Config::accept_steering, or none when it would change nothing.
std::vector<sock_filter> steering_program(AcceptSteering mode, const std::vector<int>& reactor_cpus) {
    const std::string root = "/sys/devices/system/";
    std::vector<std::vector<int>> nodes;
    for (const int node : read_cpu_list(root + "node/online")) {
        nodes.push_back(read_cpu_list(root + "node/node" + std::to_string(node) + "/cpulist"));
    }
    std::vector<detail::CpuTargets> targets;
    // Every online CPU: the NIC may interrupt CPUs outside this process's mask.
    for (const int cpu : read_cpu_list(root + "cpu/online")) {
        std::vector<std::vector<int>> levels;
        if (mode == AcceptSteering::cpu) {
            const std::string dir = root + "cpu/cpu" + std::to_string(cpu);
            levels.push_back({cpu});
            levels.push_back(read_cpu_list(dir + "/topology/thread_siblings_list"));
            levels.push_back(read_cpu_list(dir + "/cache/index3/shared_cpu_list"));
        }
        for (const auto& node : nodes) {
            if (std::find(node.begin(), node.end(), cpu) != node.end()) levels.push_back(node);
        }
        targets.push_back({cpu, detail::nearest_reactors(reactor_cpus, levels)});
    }
    return detail::accept_program(targets, reactor_cpus.size());
}

}  // namespace

Runtime::RuntimeState::RuntimeState(const Config& config,
                                   control::UserStore& users,
                                   control::Statistics& statistics,
                                   MetadataProvider& metadata,
                                   RevisionBarrier& barrier) {
    std::size_t requested = config.workers == 0
                                ? detect_workers()
                                : static_cast<std::size_t>(config.workers);
    if (requested == 0) requested = 1;
    if (requested > detail::kMaxWorkers) requested = detail::kMaxWorkers;

    const std::size_t minimum_per_worker =
        2U * config.max_frame_bytes + 2U * config.connection_queue_bytes +
        64U * 1024U;
    const std::size_t available =
        config.global_buffer_bytes > 0 ? config.global_buffer_bytes : minimum_per_worker;
    if (requested > 1) {
        if (config.global_buffer_bytes / requested < minimum_per_worker) {
            if (config.workers != 0) {
                throw std::invalid_argument(
                    "global_buffer_bytes is too small for the configured workers: "
                    "each reactor needs at least 2*max_frame_bytes + "
                    "2*connection_queue_bytes + 64 KiB; reduce workers or raise "
                    "global_buffer_bytes");
            }
            // Auto-detected worker count: shrink until the budget fits, but
            // never silently accept an impossible single-reactor budget.
            while (requested > 1 &&
                   available / requested < minimum_per_worker) {
                --requested;
            }
        }
    }
    workers = requested;
    cpu_affinity = config.cpu_affinity;
    worker_cpus = config.worker_cpu_ids();
    accept_steering = config.accept_steering;
    if (!worker_cpus.empty()) {
        const auto allowed = allowed_cpus();
        for (const int cpu : worker_cpus) {
            if (std::find(allowed.begin(), allowed.end(), cpu) == allowed.end())
                throw std::invalid_argument("worker_cpus outside process affinity: " + std::to_string(cpu));
        }
    }
    // A corrupt usage file throws here (fail closed): silently starting from
    // zero would hand every user a fresh quota.
    usage_keeper = std::make_unique<control::UsageStateKeeper>(
        config.usage_state_path, statistics, users);
    usage_keeper->load();
    const std::size_t per_worker_budget = available / requested;
    shared = std::make_shared<detail::SharedState>(workers, per_worker_budget);
    shared->me_clients_per_writer.store(config.me_clients_per_writer, std::memory_order_relaxed);
    shared->me_connections_per_dc.store(config.me_connections_per_dc, std::memory_order_relaxed);
    set_me_writer_cap(config.me_connections_per_dc_total);
    set_shaping(config.shaping);

    // Prime the process CSPRNG on the constructing thread before any reactor
    // thread exists. OpenSSL 3 performs a one-time DRBG setup on the first
    // RAND_bytes() call; running that setup concurrently from N reactors is
    // both a TSan-visible race inside libcrypto and wasted latency on the first
    // handshake of every reactor. Later draws (session nonces, transport
    // padding) stay lock-protected inside OpenSSL and never take a proxy lock.
    {
        std::array<std::uint8_t, 32> warm{};
        protocol::system_random()(warm);
        protocol::crypto::secure_zero(warm);
    }

    // Native TLS front: certificate loaded and the kernel can take the keys.
    if (config.web.enabled && !config.web.tls_cert_path.empty()) {
        if (!detail::ktls_supported()) {
            std::cerr << "mtdd: web: kernel TLS is unavailable (load the \"tls\" module: "
                         "modprobe tls); the TLS front behind masking keeps serving WEB\n";
        } else {
            auto front = std::make_unique<detail::WebTlsFront>();
            front->contexts = std::make_unique<detail::TlsContextHolder>(config.web.tls_cert_path,
                                                                         config.web.tls_key_path,
                                                                         config.web.http2,
                                                                         config.web.tls_session_tickets);
            if (!front->contexts->loaded()) {
                throw std::invalid_argument(front->contexts->last_error());
            }
            front->hosts = config.web.hosts;
            shared->web_tls = std::move(front);
            std::cerr << "mtdd: web: native TLS with kernel TLS for " << config.web.hosts.size()
                      << " host(s)\n";
        }
    }
    // own_tls: mtdd is the site of tls_domain. Without kernel TLS it cannot
    // be, and masking would dial tls_domain, that is, this server: refuse.
    if (config.own_tls.enabled()) {
        if (!detail::ktls_supported()) {
            throw std::invalid_argument(
                "own_tls needs kernel TLS: load the \"tls\" module (modprobe tls)");
        }
        auto front = std::make_unique<detail::OwnTlsFront>();
        front->contexts = std::make_unique<detail::TlsContextHolder>(config.own_tls.cert_path,
                                                                     config.own_tls.key_path);
        if (!front->contexts->loaded()) {
            throw std::invalid_argument(front->contexts->last_error());
        }
        shared->own_tls = std::move(front);
        std::cerr << "mtdd: own_tls: own TLS for " << config.tls_domain << ", site "
                  << config.own_tls.site_host << ":" << config.own_tls.site_port << "\n";
    }
    // FakeTLS answers with one encrypted record after the ServerHello (the
    // Telegram apps verify exactly that). mtdd's own TLS front packs its
    // flight the same way, but an external front of a WEB host (Caddy/Go)
    // sends one record per handshake message: on a shared name an active
    // check tells the two apart.
    if (config.web.enabled && !config.tls_domain.empty() && !shared->web_tls && !shared->own_tls) {
        std::string domain = config.tls_domain;
        std::transform(domain.begin(), domain.end(), domain.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (std::find(config.web.hosts.begin(), config.web.hosts.end(), domain) != config.web.hosts.end()) {
            std::cerr << "mtdd: web: tls_domain " << domain
                      << " is also a WEB host served by an external TLS front: FakeTLS (ee) links "
                         "there answer with one encrypted record, the front with several, and an "
                         "active check tells them apart. Serve the host with mtdd's own TLS "
                         "(web.tls_cert_path, web.tls_key_path), or give FakeTLS another tls_domain "
                         "(a site whose server sends its flight in one record)\n";
        }
    }
    masking_dns = std::make_unique<detail::MaskingResolver>(config, users);
    Config reactor_config = config;
    reactor_config.global_buffer_bytes = per_worker_budget;
    reactors.reserve(workers);
    reactors.push_back(std::make_unique<Impl>(
        reactor_config, users, statistics, metadata, barrier, shared, 0,
        workers > 1, true));
    reactors.back()->masking_dns_ = masking_dns.get();
    const std::uint16_t bound = reactors.front()->port();
    if (config.proxy_port == 0) reactor_config.proxy_port = bound;
    for (std::size_t index = 1; index < workers; ++index) {
        reactors.push_back(std::make_unique<Impl>(
            reactor_config, users, statistics, metadata, barrier, shared, index,
            true, false));
        reactors.back()->masking_dns_ = masking_dns.get();
    }
    // The native TLS front's hosts: FakeTLS mirrors the server this process
    // itself runs for them, measured on loopback.
    {
        std::vector<std::string> self;
        if (shared->web_tls) self = config.web.hosts;
        if (shared->own_tls) self.push_back(config.tls_domain);
        if (!self.empty()) masking_dns->set_self_probe(std::move(self), bound);
    }
    // Only publish the worker layout once every reactor exists: a listener-bind
    // failure above must not leave Statistics/RevisionBarrier configured for
    // reactors that were never created (their ack would never arrive).
    statistics.configure_workers(workers);
    barrier.configure_workers(workers);
    statistics_ = &statistics;
    statistics.set_device_lister(
        [weak = std::weak_ptr<detail::SharedState>(shared),
         window = config.device_window](const std::string& user) {
            std::vector<control::Statistics::DeviceInfo> out;
            if (const auto state = weak.lock()) {
                out = state->devices.list(user, std::chrono::steady_clock::now(), window);
            }
            return out;
        });
    if (config.suspects) {
        statistics.set_suspect_lister(
            [weak = std::weak_ptr<detail::SharedState>(shared),
             watch = static_cast<double>(config.suspect_watch_score),
             ban = static_cast<double>(config.suspect_ban_score)]() {
                std::vector<control::Statistics::SuspectInfo> out;
                if (const auto state = weak.lock()) {
                    out = state->suspects.list(
                        std::chrono::steady_clock::now(),
                        std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count(),
                        watch, ban);
                }
                return out;
            });
    }
    statistics.set_client_extra_fd_counter([weak = std::weak_ptr<detail::SharedState>(shared)] {
        const auto state = weak.lock();
        return state ? state->client_extra_fds.total() : std::uint64_t{0};
    });
    // Register the raw resolver last. If construction throws, RuntimeState's
    // destructor does not clear callbacks. Every lister above uses weak ownership.
    statistics.set_server_timing_lister([resolver = masking_dns.get()]() {
        std::vector<control::Statistics::ServerTimingInfo> out;
        for (const auto& [domain, profile] : resolver->server_profiles()) {
            control::Statistics::ServerTimingInfo info;
            info.domain = domain;
            if (const auto& timing = profile.timing) {
                info.low_us = static_cast<std::uint64_t>(timing->low.count());
                info.median_us = static_cast<std::uint64_t>(timing->median.count());
                info.high_us = static_cast<std::uint64_t>(timing->high.count());
                info.samples = static_cast<std::uint64_t>(timing->samples);
            }
            info.flight_records = static_cast<std::uint64_t>(profile.flight_records);
            out.push_back(std::move(info));
        }
        return out;
    });
}

Runtime::RuntimeState::~RuntimeState() {
    if (statistics_) {
        statistics_->set_device_lister({});
        statistics_->set_suspect_lister({});
        statistics_->set_server_timing_lister({});
    }
    request_stop();
    {
        std::unique_lock lock{run_mutex_};
        run_done_.wait(lock, [this] { return !started_ || finished_; });
    }
    for (auto& thread : threads) {
        if (thread.joinable()) thread.join();
    }
    threads.clear();
    reactors.clear();
    if (usage_keeper) {
        usage_keeper->stop();
        // run() already flushed, but the management API outlives it and may
        // have reset a quota since; main() stops the API before this runs.
        usage_keeper->flush();
    }
}

void Runtime::RuntimeState::finish_run() noexcept {
    // Same reasoning as mark_exited(): notify under the mutex so a concurrent
    // destructor cannot destroy the condition variable mid-notification.
    const std::lock_guard lock{run_mutex_};
    finished_ = true;
    run_done_.notify_all();
}

void Runtime::RuntimeState::run() {
    {
        const std::lock_guard lock{run_mutex_};
        if (started_) return;
        started_ = true;
    }
    try {
        run_impl();
    } catch (...) {
        finish_run();
        throw;
    }
    finish_run();
}

int Runtime::Impl::attach_accept_program(std::span<const sock_filter> program) const noexcept {
    const sock_fprog filter{static_cast<unsigned short>(program.size()),
                            const_cast<sock_filter*>(program.data())};
    return ::setsockopt(listener_.get(), SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &filter,
                        sizeof(filter)) == 0 ? 0 : errno;
}

// The listeners joined their SO_REUSEPORT group in reactor order, so a
// program's result is a reactor index. Any failure leaves the kernel's hash.
void Runtime::RuntimeState::steer_accepts(const std::vector<int>& cpus) {
    const char* reason = nullptr;
    if (cpus.size() < workers) {
        reason = "reactors are not pinned (fewer CPUs than workers)";
    } else {
        const auto program =
            steering_program(accept_steering, {cpus.begin(), cpus.begin() + static_cast<std::ptrdiff_t>(workers)});
        if (program.empty()) {
            reason = "it changes nothing on this CPU topology";
        } else if (const int error = reactors.front()->attach_accept_program(program)) {
            reason = std::strerror(error);
        }
    }
    if (reason) {
        std::cerr << "mtdd: accept_steering is off: " << reason << "\n";
        return;
    }
    shared->accept_steered.store(true, std::memory_order_relaxed);
}

void Runtime::RuntimeState::run_impl() {
    std::mutex failure_mutex;
    std::exception_ptr failure;
    const auto record = [&](std::exception_ptr error) {
        const std::lock_guard lock{failure_mutex};
        if (!failure) failure = std::move(error);
    };
    if (usage_keeper) usage_keeper->start();
    masking_dns->start();
    // Prefer distinct physical cores, only with one reactor per CPU at
    // most. Every helper thread already exists, so pinning the calling thread
    // (reactor 0) below cannot leak into threads created later.
    auto cpus = worker_cpus;
    if (cpus.empty() && cpu_affinity && workers > 1) {
        cpus = allowed_cpus();
        if (cpus.size() < workers) cpus.clear();
        if (cpus.size() > workers) {
            cpus = detail::core_first(cpus, [](int cpu) {
                std::ifstream topology("/sys/devices/system/cpu/cpu" + std::to_string(cpu) +
                                       "/topology/thread_siblings_list");
                std::string siblings;
                std::getline(topology, siblings);
                return siblings;
            });
        }
    }
    if (accept_steering != AcceptSteering::hash && workers > 1) steer_accepts(cpus);
    try {
        threads.reserve(workers > 0 ? workers - 1 : 0);
        for (std::size_t index = 1; index < workers; ++index) {
            const int cpu = cpus.empty() ? -1 : cpus[index];
            threads.emplace_back([this, index, cpu, &record] {
                try {
                    if (cpu >= 0) pin_current_thread(cpu, !worker_cpus.empty());
                    name_current_thread("mtdd-r" + std::to_string(index));
                    reactors[index]->run();
                } catch (...) {
                    record(std::current_exception());
                    shared->stop_all();
                }
            });
        }
    } catch (...) {
        shared->stop_all();
        masking_dns->stop();
        for (auto& thread : threads) {
            if (thread.joinable()) thread.join();
        }
        threads.clear();
        throw;
    }
    // Reactor 0 runs on the caller's thread (the main thread in production):
    // it keeps the process name, so pidof and ps still find "mtdd".
    try {
        if (!cpus.empty()) pin_current_thread(cpus.front(), !worker_cpus.empty());
        reactors.front()->run();
    } catch (...) {
        record(std::current_exception());
        shared->stop_all();
    }
    // Every reactor is stopping now. Stopping the resolver before joining the
    // others overlaps its one in-flight lookup with their drain; reactors still
    // running only read the cache, which stays valid.
    masking_dns->stop();
    for (auto& thread : threads) {
        if (thread.joinable()) thread.join();
    }
    threads.clear();
    // Final flush on clean shutdown (also on a reactor failure: counters are
    // still the best known values).
    if (usage_keeper) usage_keeper->stop();
    std::exception_ptr result;
    {
        const std::lock_guard lock{failure_mutex};
        result = failure;
    }
    if (result) std::rethrow_exception(result);
}

void Runtime::RuntimeState::request_stop() noexcept {
    if (shared) shared->stop_all();
}

std::uint16_t Runtime::RuntimeState::port() const noexcept {
    return reactors.empty() ? 0 : reactors.front()->port();
}

std::vector<std::uint64_t> Runtime::RuntimeState::accepted_clients_per_worker() const {
    std::vector<std::uint64_t> counts;
    counts.reserve(workers);
    for (std::size_t index = 0; index < workers; ++index) {
        counts.push_back(shared->accepted_per_worker[index].load(std::memory_order_relaxed));
    }
    return counts;
}

std::vector<std::uint64_t> Runtime::RuntimeState::replay_rejections_per_worker() const {
    std::vector<std::uint64_t> counts;
    counts.reserve(workers);
    for (std::size_t index = 0; index < workers; ++index) {
        counts.push_back(
            shared->replay_rejected_per_worker[index].load(std::memory_order_relaxed));
    }
    return counts;
}

void Runtime::RuntimeState::set_tunables(std::uint32_t me_clients_per_writer,
                                         std::uint32_t me_connections_per_dc) {
    if (me_clients_per_writer < 1 || me_clients_per_writer > 1000000) {
        throw std::invalid_argument("me_clients_per_writer must be in 1..1000000");
    }
    if (me_connections_per_dc < 1 || me_connections_per_dc > 24) {
        throw std::invalid_argument("me_connections_per_dc must be in 1..24");
    }
    shared->me_clients_per_writer.store(me_clients_per_writer, std::memory_order_relaxed);
    shared->me_connections_per_dc.store(me_connections_per_dc, std::memory_order_relaxed);
    // Release pairs with the reactors' acquire load of the generation.
    shared->tunables_generation.fetch_add(1, std::memory_order_release);
}

void Runtime::RuntimeState::set_me_writer_cap(std::uint32_t me_connections_per_dc_total) {
    if (me_connections_per_dc_total > 1024) {
        throw std::invalid_argument("me_connections_per_dc_total must be 0 or 1..1024");
    }
    // Read by every reactor at its next capped dial. Writers above a lowered
    // cap are not closed: they leave through scale-down or replacement, and
    // no capped dial succeeds until the total is below the new cap.
    shared->me_connections_per_dc_total.store(me_connections_per_dc_total,
                                              std::memory_order_relaxed);
}

void Runtime::RuntimeState::set_shaping(const ShapingConfig& shaping) noexcept {
    shared->set_shaping(shaping);
}

void Runtime::RuntimeState::set_ad_tag(const std::array<std::uint8_t, 16>& tag) {
    // All-zero clears the ad tag (no sponsored channel); the reactors stop
    // emitting the TL_PROXY_TAG block on their next frames.
    {
        std::lock_guard lock(shared->ad_tag_mutex);
        shared->ad_tag = tag;
    }
    // Release pairs with the reactors' acquire load of the generation.
    shared->ad_tag_generation.fetch_add(1, std::memory_order_release);
}

void Runtime::RuntimeState::on_reload(std::function<void()> hook) {
    shared->reload_hook = std::move(hook);
}

Runtime::Runtime(const Config& config, control::UserStore& users,
                 control::Statistics& statistics, MetadataProvider& metadata,
                 RevisionBarrier& barrier)
    : state_(std::make_unique<RuntimeState>(config, users, statistics, metadata,
                                            barrier)) {}

Runtime::~Runtime() = default;

void Runtime::run() { state_->run(); }

void Runtime::request_stop() noexcept { state_->request_stop(); }

void Runtime::set_tunables(std::uint32_t me_clients_per_writer,
                           std::uint32_t me_connections_per_dc) {
    state_->set_tunables(me_clients_per_writer, me_connections_per_dc);
}

void Runtime::set_me_writer_cap(std::uint32_t me_connections_per_dc_total) {
    state_->set_me_writer_cap(me_connections_per_dc_total);
}

void Runtime::on_reload(std::function<void()> hook) { state_->on_reload(std::move(hook)); }

void Runtime::set_ad_tag(const std::array<std::uint8_t, 16>& tag) { state_->set_ad_tag(tag); }

bool Runtime::RuntimeState::inject_web_stream(io::UniqueFd fd, io::Endpoint peer,
                                              std::string user, WebSecretMode mode) {
    if (reactors.empty() || !fd.valid()) return false;
    const std::size_t index =
        next_web_reactor.fetch_add(1, std::memory_order_relaxed) % reactors.size();
    return reactors[index]->post_web_stream(
        Impl::WebStreamHandoff{std::move(fd), std::move(peer), std::move(user), mode});
}

bool Runtime::RuntimeState::set_web_tls_sink(Runtime::WebTlsSink sink) {
    if (!shared->web_tls) return false;
    shared->web_tls->sink = std::move(sink);
    return true;
}

bool Runtime::set_web_tls_sink(WebTlsSink sink) { return state_->set_web_tls_sink(std::move(sink)); }

bool Runtime::inject_web_stream(io::UniqueFd fd, io::Endpoint peer, std::string user,
                                WebSecretMode mode) {
    return state_->inject_web_stream(std::move(fd), std::move(peer), std::move(user), mode);
}

void Runtime::set_shaping(const ShapingConfig& shaping) noexcept {
    state_->set_shaping(shaping);
}

ShapingState Runtime::shaping_state() const noexcept {
    const auto read = [](const detail::SharedState::MediaShaping& media) {
        ShapingClassState out;
        out.active_users = std::max<std::int64_t>(
            media.active_users.load(std::memory_order_relaxed), 0);
        out.heavy_users = std::max<std::int64_t>(
            media.heavy_users.load(std::memory_order_relaxed), 0);
        out.light_bytes_per_sec = static_cast<std::uint64_t>(std::max<std::int64_t>(
            media.light_bytes.load(std::memory_order_relaxed), 0));
        return out;
    };
    ShapingState state;
    state.media_upload = read(state_->shared->media[0]);
    state.media_download = read(state_->shared->media[1]);
    return state;
}

std::uint16_t Runtime::port() const noexcept { return state_->port(); }

std::size_t Runtime::worker_count() const noexcept { return state_->worker_count(); }

std::vector<std::uint64_t> Runtime::accepted_clients_per_worker() const {
    return state_->accepted_clients_per_worker();
}

std::vector<std::uint64_t> Runtime::replay_rejections_per_worker() const {
    return state_->replay_rejections_per_worker();
}

} // namespace mtdd
