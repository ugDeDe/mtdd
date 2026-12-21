#include "runtime/internal.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <random>
#include <exception>
#include <stdexcept>
#include <system_error>
#include <string>
#include <utility>

#ifndef TCP_SAVE_SYN
#define TCP_SAVE_SYN 27  // Linux 4.2+
#endif
#ifndef TCP_SAVED_SYN
#define TCP_SAVED_SYN 28
#endif

namespace mtdd {
namespace {

std::runtime_error syscall_error(const char* what) {
    return std::runtime_error(std::string(what) + ": " + std::strerror(errno));
}

bool numeric_loopback(std::string_view host) {
    std::array<std::uint8_t, 16> bytes{};
    in_addr v4{};
    if (::inet_pton(AF_INET, std::string(host).c_str(), &v4) == 1) {
        return (ntohl(v4.s_addr) >> 24) == 127;
    }
    if (::inet_pton(AF_INET6, std::string(host).c_str(), bytes.data()) == 1) {
        return host == "::1" || host == "0:0:0:0:0:0:0:1";
    }
    return false;
}

// Masking relay targets may be any non-wildcard IP or DNS hostname; deep
// validation already happened in Config::parse, this is a direct-construction
// backstop for embedders that build Config by hand.
bool fallback_target_valid(std::string_view host) {
    if (host.empty() || host == "0.0.0.0" || host == "::") return false;
    if (numeric_loopback(host)) return true;
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, std::string(host).c_str(), &v4) == 1) return true;
    if (::inet_pton(AF_INET6, std::string(host).c_str(), &v6) == 1) return true;
    if (host.size() > 253 || host.front() == '-' || host.back() == '-' ||
        host.find("..") != std::string_view::npos) {
        return false;
    }
    for (const char c : host) {
        const auto ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

} // namespace

namespace detail {

namespace {
std::mutex g_replay_capacity_mutex;
std::optional<std::size_t> g_replay_capacity;
}  // namespace

void set_replay_capacity_for_test(std::optional<std::size_t> value) {
    const std::lock_guard lock{g_replay_capacity_mutex};
    g_replay_capacity = value;
}

std::size_t replay_capacity() {
    const std::lock_guard lock{g_replay_capacity_mutex};
    return g_replay_capacity.value_or(kReplayCapacity);
}

namespace {

std::uint64_t replay_mix(std::uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

std::uint64_t replay_seed() noexcept {
    std::uint64_t seed = 0;
    try {
        std::random_device device;
        seed = (static_cast<std::uint64_t>(device()) << 32) ^ device();
    } catch (...) {
    }
    // Still distinct per process when random_device is unavailable.
    seed ^= static_cast<std::uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    seed ^= static_cast<std::uint64_t>(::getpid()) << 17;
    return replay_mix(seed);
}

}  // namespace

ReplayCache::ReplayCache(std::size_t capacity)
    : buckets_(std::max<std::size_t>(1, (capacity + kReplayBucketSlots - 1) / kReplayBucketSlots)),
      buckets_per_shard_(std::max<std::size_t>(1, (buckets_ + kReplayShards - 1) / kReplayShards)),
      shard_count_((buckets_ + buckets_per_shard_ - 1) / buckets_per_shard_),
      seed_(replay_seed()),
      base_(std::chrono::steady_clock::now()), shards_(std::make_unique<Shard[]>(shard_count_)) {
    // Bucket is an implicit-lifetime aggregate of integers: zeroed memory is a
    // table of empty slots, and untouched pages are never committed.
    table_ = static_cast<Bucket*>(std::calloc(buckets_, sizeof(Bucket)));
    if (table_ == nullptr) throw std::bad_alloc();
}

ReplayCache::~ReplayCache() { std::free(table_); }

void ReplayCache::set_retention(std::chrono::seconds retention) noexcept {
    const auto seconds = std::clamp<std::int64_t>(retention.count(), 1, 86400LL * 365);
    retention_.store(static_cast<std::uint32_t>(seconds), std::memory_order_relaxed);
}

std::uint32_t ReplayCache::tick(std::chrono::steady_clock::time_point now) const noexcept {
    // Ticks start at 1 so 0 can mean "never used"; a time before base_ (a
    // caller's earlier timestamp) is tick 1.
    if (now <= base_) return 1;
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now - base_).count();
    return static_cast<std::uint32_t>(std::min<std::int64_t>(seconds, 0x7fffffffLL)) + 1U;
}

std::size_t ReplayCache::bucket_of(const std::array<std::uint8_t, 32>& key) const noexcept {
    std::uint64_t word = 0;
    std::memcpy(&word, key.data() + 16, sizeof(word));
    const std::uint64_t hash = replay_mix(word ^ seed_);
    // Multiply-shift range reduction: any bucket count, no modulo bias worth
    // the name for counts far below 2^32.
    return static_cast<std::size_t>(((hash >> 32) * static_cast<std::uint64_t>(buckets_)) >> 32);
}

ReplayCache::Outcome ReplayCache::insert(const std::array<std::uint8_t, 32>& key,
                                         std::chrono::steady_clock::time_point now) {
    const std::uint32_t now_tick = tick(now);
    // +1: a slot never expires before its full retention has passed.
    const std::uint32_t expiry = now_tick + retention_.load(std::memory_order_relaxed) + 1U;
    std::uint64_t k0 = 0;
    std::uint64_t k1 = 0;
    std::memcpy(&k0, key.data(), sizeof(k0));
    std::memcpy(&k1, key.data() + sizeof(k0), sizeof(k1));
    const std::size_t index = bucket_of(key);
    Shard& shard = shard_of(index);
    Bucket& bucket = table_[index];
    const std::lock_guard lock{shard.mutex};
    std::size_t free_slot = kReplayBucketSlots;
    std::size_t soonest = 0;
    for (std::size_t slot = 0; slot < kReplayBucketSlots; ++slot) {
        const std::uint32_t slot_expiry = bucket.expiry[slot];
        if (slot_expiry > now_tick) {
            std::uint64_t s0 = 0;
            std::uint64_t s1 = 0;
            std::memcpy(&s0, bucket.keys[slot].data(), sizeof(s0));
            std::memcpy(&s1, bucket.keys[slot].data() + sizeof(s0), sizeof(s1));
            if (s0 == k0 && s1 == k1) {
                return Outcome::duplicate;
            }
            if (slot_expiry < bucket.expiry[soonest] || bucket.expiry[soonest] <= now_tick) {
                soonest = slot;
            }
        } else if (free_slot == kReplayBucketSlots ||
                   (slot_expiry != 0 && bucket.expiry[free_slot] == 0)) {
            // Prefer an expired slot to a never-used one: it is still counted
            // in `used`, so reusing it keeps size() close to the live count.
            free_slot = slot;
        }
    }
    Outcome outcome = Outcome::accepted;
    if (free_slot == kReplayBucketSlots) {
        free_slot = soonest;
        outcome = Outcome::evicted;
        evicted_.fetch_add(1, std::memory_order_relaxed);
    } else if (bucket.expiry[free_slot] == 0) {
        shard.used.store(shard.used.load(std::memory_order_relaxed) + 1U,
                         std::memory_order_relaxed);
    }
    std::memcpy(bucket.keys[free_slot].data(), key.data(), 16);
    bucket.expiry[free_slot] = expiry;
    return outcome;
}

void ReplayCache::evict(std::chrono::steady_clock::time_point now) {
    const std::size_t shard_idx =
        sweep_cursor_.fetch_add(1, std::memory_order_relaxed) % shard_count_;
    Shard& shard = shards_[shard_idx];
    if (shard.used.load(std::memory_order_relaxed) == 0) return;
    const std::size_t begin = shard_idx * buckets_per_shard_;
    if (begin >= buckets_) return;
    const std::size_t end = std::min(buckets_, begin + buckets_per_shard_);
    const std::uint32_t now_tick = tick(now);
    const std::lock_guard lock{shard.mutex};
    if (shard.used.load(std::memory_order_relaxed) == 0) return;
    std::uint32_t freed = 0;
    for (std::size_t index = begin; index < end; ++index) {
        Bucket& bucket = table_[index];
        for (std::size_t slot = 0; slot < kReplayBucketSlots; ++slot) {
            if (bucket.expiry[slot] != 0 && bucket.expiry[slot] <= now_tick) {
                bucket.expiry[slot] = 0;
                bucket.keys[slot] = {};
                ++freed;
            }
        }
    }
    if (freed != 0) {
        shard.used.store(shard.used.load(std::memory_order_relaxed) - freed,
                         std::memory_order_relaxed);
    }
}

std::size_t ReplayCache::size() const noexcept {
    std::size_t total = 0;
    for (std::size_t i = 0; i < shard_count_; ++i) {
        total += shards_[i].used.load(std::memory_order_relaxed);
    }
    return total;
}

bool SkewSeenCache::insert(const std::array<std::uint8_t, 32>& digest,
                           std::chrono::steady_clock::time_point now) {
    const std::lock_guard lock{mutex_};
    while (!order_.empty() && (now - order_.front().second >= kSkewSeenRetention ||
                               entries_.size() >= kSkewSeenCapacity)) {
        const auto found = entries_.find(order_.front().first);
        if (found != entries_.end() && found->second == order_.front().second) {
            entries_.erase(found);
        }
        order_.pop_front();
    }
    if (entries_.find(digest) != entries_.end()) return false;
    entries_.emplace(digest, now);
    order_.emplace_back(digest, now);
    return true;
}

IpKey hello_ip_key(const protocol::Endpoint& peer) noexcept {
    const auto wire = peer.wire20();
    IpKey key{};
    std::copy_n(wire.begin(), key.size(), key.begin());
    return key;
}

IpKey hello_prefix_key(const IpKey& ip) noexcept {
    constexpr std::array<std::uint8_t, 12> mapped_prefix{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    IpKey key = ip;
    const bool v4 = std::equal(mapped_prefix.begin(), mapped_prefix.end(), ip.begin());
    // IPv4 /24 (last octet); IPv6 /56 (bytes 7..15).
    std::fill(key.begin() + (v4 ? 15 : 7), key.end(), std::uint8_t{0});
    return key;
}

void SharedState::register_wake(int fd) {
    const std::lock_guard lock{wake_mutex};
    wake_fds.push_back(fd);
    if (!stop.load(std::memory_order_relaxed)) return;
    const std::uint64_t one = 1;
    ssize_t written = 0;
    do {
        written = ::write(fd, &one, sizeof(one));
    } while (written < 0 && errno == EINTR);
}

void SharedState::unregister_wake(int fd) noexcept {
    const std::lock_guard lock{wake_mutex};
    const auto found = std::find(wake_fds.begin(), wake_fds.end(), fd);
    if (found != wake_fds.end()) wake_fds.erase(found);
}

void SharedState::stop_all() noexcept {
    if (stop.exchange(true, std::memory_order_relaxed)) return;
    const std::lock_guard lock{wake_mutex};
    const std::uint64_t one = 1;
    for (const int fd : wake_fds) {
        ssize_t written = 0;
        do {
            written = ::write(fd, &one, sizeof(one));
        } while (written < 0 && errno == EINTR);
    }
}

namespace {
// Per-reactor fatal-injection slots. Relaxed atomics: the flag is consumed once
// by the owning reactor thread and never orders any other state.
std::array<std::atomic<bool>, kMaxWorkers> g_reactor_fatal{};
} // namespace

void set_reactor_fatal_for_test(int worker_index) {
    if (worker_index < 0 ||
        static_cast<std::size_t>(worker_index) >= kMaxWorkers) {
        return;
    }
    g_reactor_fatal[static_cast<std::size_t>(worker_index)].store(
        true, std::memory_order_relaxed);
}

bool consume_reactor_fatal_for_test(std::size_t worker_index) noexcept {
    if (worker_index >= kMaxWorkers) return false;
    return g_reactor_fatal[worker_index].exchange(false, std::memory_order_relaxed);
}

void clear_reactor_fatal_for_test() noexcept {
    for (auto& slot : g_reactor_fatal) slot.store(false, std::memory_order_relaxed);
}

std::shared_ptr<SharedState> standalone_shared_state(const Config& config) {
    auto state = std::make_shared<SharedState>(1, config.global_buffer_bytes);
    state->me_connections_per_dc_total.store(config.me_connections_per_dc_total,
                                             std::memory_order_relaxed);
    return state;
}

} // namespace detail

Runtime::Impl::Impl(const Config& config, control::UserStore& users,
                    control::Statistics& statistics, MetadataProvider& metadata,
                    RevisionBarrier& barrier,
                    std::shared_ptr<detail::SharedState> shared,
                    std::size_t worker_index, bool reuse_port,
                    bool signal_owner)
    : config_(config), ping_tuning_(detail::me_ping_tuning()), users_(users),
      stats_(statistics), metadata_(metadata), barrier_(barrier),
      shared_(shared ? std::move(shared) : detail::standalone_shared_state(config)),
      worker_index_(worker_index), reuse_port_(reuse_port),
      signal_owner_(signal_owner), random_(protocol::buffered_random()) {
    if (config_.max_frame_bytes == 0 || config_.connection_queue_bytes == 0) {
        throw std::invalid_argument("runtime configuration has zero limits");
    }
    // Every reactor carries the same config: storing the same value is benign.
    shared_->replay.set_retention(
        detail::replay_retention_for_skew(config_.client_clock_skew_seconds));
    {
        std::array<std::uint8_t, 56> seeds{};
        random_(seeds);
        const auto seed_at = [&](std::size_t offset) {
            std::uint64_t value = 0;
            std::memcpy(&value, seeds.data() + offset, sizeof(value));
            return value;
        };
        hello_ip_hints_.set_seed(seed_at(0));
        hello_prefix_hints_.set_seed(seed_at(8));
        hello_failures_.set_seed(seed_at(16));
        // CSPRNG-seeded xoshiro256++ for non-secret S2C transport padding,
        // stored inline (single-pointer capture fits std::function SBO).
        pad_prng_.s = {seed_at(24), seed_at(32), seed_at(40), seed_at(48)};
        if ((pad_prng_.s[0] | pad_prng_.s[1] | pad_prng_.s[2] | pad_prng_.s[3]) == 0) {
            pad_prng_.s[0] = 1;
        }
        s2c_pad_random_ = [this](std::span<std::uint8_t> out) { pad_prng_.fill(out); };
    }
    for (const auto& entry : config_.watch_ips) {
        auto net = detail::parse_watch_net(entry);
        if (!net) throw std::invalid_argument("invalid watch_ips entry: " + entry);
        watch_.push_back(*net);
    }
    if (config_.proxy_protocol) {
        for (const auto& entry : config_.proxy_protocol_allow) {
            auto net = detail::parse_watch_net(entry);
            if (!net) throw std::invalid_argument("invalid proxy_protocol_allow entry: " + entry);
            proxy_allow_.push_back(*net);
        }
        if (proxy_allow_.empty()) {
            throw std::invalid_argument("proxy_protocol requires a non-empty proxy_protocol_allow");
        }
    }
    if (config_.handshake_timeout.count() <= 0 || config_.shutdown_timeout.count() <= 0) {
        throw std::invalid_argument("runtime timeouts must be positive");
    }
    if (config_.me_connections_per_dc < 1 || config_.me_connections_per_dc > 24) {
        throw std::invalid_argument("me_connections_per_dc must be in 1..24");
    }
    if (config_.me_clients_per_writer == 0 || config_.me_clients_per_writer > 1000000) {
        throw std::invalid_argument("me_clients_per_writer must be in 1..1000000");
    }
    if (config_.fallback_port != 0) {
        if (!fallback_target_valid(config_.fallback_host)) {
            throw std::invalid_argument("fallback_host must be an IP address or a DNS hostname");
        }
        if (config_.fallback_port == config_.proxy_port ||
            config_.fallback_port == config_.control_port) {
            throw std::invalid_argument("fallback_port must differ from proxy/control ports");
        }
    }
    // The freelist is per reactor, so bound it by the per-worker share of the
    // process-wide cap: 256 reactors must not retain 256 * 8192 objects.
    const auto pool_budget =
        std::max<std::size_t>(64, detail::kMaxPooledClients / shared_->workers);
    client_pool_limit_ = config_.max_connections == 0
                             ? pool_budget
                             : std::min<std::size_t>(config_.max_connections,
                                                     pool_budget);
    stats_.set_unique_ip_min_bytes(config_.unique_ip_min_bytes);
    tls_domain_lower_ = config_.tls_domain;
    for (auto& c : tls_domain_lower_) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (!tls_domain_lower_.empty() && tls_domain_lower_.back() == '.') tls_domain_lower_.pop_back();
    setup();
}

Runtime::Impl::~Impl() {
    request_stop();
    if (started_.load(std::memory_order_relaxed)) {
        // R3: never finalize/destroy Impl while run() is still using it. The
        // wait is intentionally unbounded: if the reactor is blocked in an
        // unbounded dependency call, memory safety wins over a time bound.
        // Callers should normally join run() first; the public header documents
        // this synchronization contract.
        std::unique_lock lock{exit_mutex_};
        exit_changed_.wait(lock, [this] { return exited_; });
    }
    if (!finalized_) finalize();
    // Backstop: finalize() releases the pool, but if it threw midway the
    // recycled objects must still be freed here.
    release_client_pool();
    // The eventfd is about to be closed; drop it from the process-wide stop
    // list so a later stop_all() cannot write to a closed/reused descriptor.
    if (wake_.valid()) shared_->unregister_wake(wake_.get());
}

void Runtime::Impl::setup() {
    epoll_.reset(::epoll_create1(EPOLL_CLOEXEC));
    if (!epoll_) throw syscall_error("epoll_create1");

    wake_.reset(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
    if (!wake_) throw syscall_error("eventfd");
    shared_->register_wake(wake_.get());
    inbox_fd_.reset(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
    if (!inbox_fd_) throw syscall_error("eventfd");

    const int backlog = config_.max_connections == 0
                            ? 4096
                            : static_cast<int>(
                                  std::min<std::uint32_t>(config_.max_connections, 4096));
    auto listener = io::listen_tcp(config_.proxy_host, config_.proxy_port, backlog, reuse_port_);
    if (!listener.ok()) {
        errno = listener.error;
        throw syscall_error("cannot bind proxy listener");
    }
    listener_ = std::move(listener.fd);
    // Accepted sockets inherit these from the listener (Linux copies the
    // listening socket's options on accept), so the accept path issues no
    // per-connection setsockopt. Small FakeTLS records: no Nagle. Keepalive and
    // TCP_USER_TIMEOUT find vanished peers instead of idle_timeout.
    (void)io::set_tcp_nodelay(listener_.get());
    // Inherited by every accepted socket on Linux: bounds unsent kernel TCP
    // buffer per client without issuing a setsockopt() on every accept4().
    (void)io::set_tcp_notsent_lowat(listener_.get(), 32768U);
    // hello_hold: the smallest receive buffer (the kernel rounds it up to its
    // minimum) makes the SYN-ACK offer a ~1.1 KB window, inherited by every
    // accepted socket; release_hello_hold() enlarges it per connection.
    if (config_.hello_hold_max.count() > 0 && !config_.proxy_protocol) {
        const int smallest = 1;
        if (::setsockopt(listener_.get(), SOL_SOCKET, SO_RCVBUF, &smallest, sizeof(smallest)) != 0) {
            throw syscall_error("setsockopt SO_RCVBUF (hello_hold)");
        }
    }
    // Keep each connection's SYN for the platform fingerprint (read once in
    // make_client; the kernel frees it on read or close).
    if (config_.fingerprint) {
        const int enable = 1;
        (void)::setsockopt(listener_.get(), IPPROTO_TCP, TCP_SAVE_SYN, &enable, sizeof(enable));
    }
    if (config_.client_keepalive.count() > 0) {
        const int idle = static_cast<int>(config_.client_keepalive.count());
        (void)io::set_tcp_keepalive(listener_.get(), idle, std::clamp(idle / 4, 5, 30), 4);
    }
    if (config_.client_ack_timeout.count() > 0) {
        (void)io::set_tcp_user_timeout(
            listener_.get(), static_cast<unsigned>(config_.client_ack_timeout.count()) * 1000U);
    }

    const auto local = io::local_endpoint(listener_.get());
    if (!local) throw std::runtime_error("cannot read bound proxy port");
    port_public_.store(local->port, std::memory_order_relaxed);

    // Fixed reactor tokens: listener, wake and (optionally) signal.
    auto add_fixed = [this](Kind kind, int fd, std::uint32_t events, std::uint32_t& armed,
                            std::uint64_t& token_out) {
        token_out = add_target(Target{kind, nullptr});
        epoll_event event{};
        event.events = events;
        event.data.u64 = token_out;
        if (::epoll_ctl(epoll_.get(), EPOLL_CTL_ADD, fd, &event) != 0) {
            throw syscall_error("epoll_ctl add");
        }
        armed = events;
    };
    add_fixed(Kind::listener, listener_.get(), EPOLLIN, listener_events_, listener_token_);
    add_fixed(Kind::wake, wake_.get(), EPOLLIN, wake_events_, wake_token_);
    add_fixed(Kind::inbox, inbox_fd_.get(), EPOLLIN, inbox_events_, inbox_token_);
    if (const int tfd = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC); tfd >= 0) {
        timer_fd_.reset(tfd);
        add_fixed(Kind::timer, timer_fd_.get(), EPOLLIN, timer_events_, timer_token_);
    }

    // signalfd only works for signals that are actually blocked by the process.
    // The leader blocks SIGINT/SIGTERM before creating threads. When a test or a
    // different embedder does not, we deliberately do not install a handler and
    // the caller uses request_stop() instead (documented limitation).
    sigset_t all{};
    sigemptyset(&all);
    sigaddset(&all, SIGINT);
    sigaddset(&all, SIGTERM);
    sigset_t current{};
    // SIGHUP (reload) is taken only when the embedder blocked it as well;
    // otherwise its default action is left to the process.
    sigset_t blocked{};
    if (::pthread_sigmask(SIG_SETMASK, nullptr, &blocked) == 0 &&
        sigismember(&blocked, SIGHUP) == 1) {
        sigaddset(&all, SIGHUP);
    }
    if (signal_owner_ && ::pthread_sigmask(SIG_SETMASK, nullptr, &current) == 0 &&
        (sigismember(&current, SIGINT) == 1 || sigismember(&current, SIGTERM) == 1)) {
        const int fd = ::signalfd(-1, &all, SFD_NONBLOCK | SFD_CLOEXEC);
        if (fd >= 0) {
            signal_.reset(fd);
            add_fixed(Kind::signal, signal_.get(), EPOLLIN, signal_events_, signal_token_);
            signal_registered_ = true;
        }
    }

    // The read buffer is charged to the relay budget (shared_bytes): the
    // larger ME batch only where it is a negligible share of the budget.
    read_buffer_.resize(config_.global_buffer_bytes >= 16U * detail::kMeReadBatch
                            ? detail::kMeReadBatch
                            : detail::kReadBatch);
    next_eof_sweep_ = Clock::now();
    next_eof_deadline_ = Time::max();
    reaccount_shared();
}

void Runtime::Impl::run() {
    if (started_.exchange(true, std::memory_order_relaxed)) return;
    std::exception_ptr fatal;
    try {
        start_ring();
        Time now = Clock::now();
        poll_users(now);
        poll_metadata(now);
        reaccount_shared();
        recompute_ready();
        next_poll_ = now + detail::kPollInterval;
        next_gauge_ = now + std::chrono::seconds(1);
        // Publish one initial worker sample so a reactor that stalls before its
        // first 1 Hz tick still has a heartbeat that snapshot() can age out.
        stats_.set_worker_diagnostics(worker_index_, budget_used_,
                                      config_.global_buffer_bytes,
                                      clients_.size(), handshake_count_);
        stats_.set_worker_heartbeat(worker_index_);
        stats_.set_worker_housekeeping_lateness(worker_index_, 0, 0);

        std::array<epoll_event, detail::kEpollBatch> events{};
        register_web_loop();
        now = Clock::now();
        while (true) {
            bool ran_periodic = false;
            if (accept_fd_paused_until_ != Time{} && now >= accept_fd_paused_until_) {
                accept_fd_paused_until_ = Time{};
                update_listener_interest();
            }
            if (web_loop_token_ == 0) register_web_loop();
            if (exit_requested() && !stopping_) begin_shutdown(now);
            if (stopping_) {
                shutdown_pump(now);
                if (clients_.empty()) break;
                if (now >= shutdown_deadline_) break;
            }
            if (now >= next_poll_) {
                ran_periodic = true;
                // Record how late the fixed 150 ms housekeeping tick actually
                // ran. A late tick with a fresh heartbeat separates event-loop
                // blocking from budget gating; a stale heartbeat separates a
                // stopped reactor.
                const auto late = now > next_poll_
                                      ? std::chrono::duration_cast<
                                            std::chrono::milliseconds>(
                                            now - next_poll_)
                                            .count()
                                      : 0;
                housekeeping_lateness_ms_ =
                    static_cast<std::uint64_t>(late > 0 ? late : 0);
                housekeeping_lateness_max_ms_ =
                    std::max(housekeeping_lateness_max_ms_,
                             housekeeping_lateness_ms_);
                poll_users(now);
                poll_metadata(now);
                housekeeping(now);
                if (web_loop_token_ != 0) {
                    shared_->web_driver.tick(worker_index_);
                    account_web_queues();
                }
                // Test seam: a synthetic fatal error leaves the loop like any
                // other exception, so finalize() runs and run() rethrows.
                if (detail::consume_reactor_fatal_for_test(worker_index_)) {
                    throw std::runtime_error("injected reactor failure (test seam)");
                }
                next_poll_ = now + detail::kPollInterval;
            }
            if (now >= next_gauge_) {
                ran_periodic = true;
                reaccount_shared();
                unpause_clients_if_possible(now);
                if (worker_index_ == 0) publish_shaping_state();
                // The cache is shared. insert() checks expiry immediately;
                // sweeping only reclaims stale entries for the size gauge.
                if (worker_index_ == 0) {
                    shared_->replay.evict(now);
                    stats_.set_replay_cache_entries(0, shared_->replay.size());
                }

                // 1. Flush per-user batched payload only for clients that moved
                //    bytes since the last tick (never touches idle clients).
                const auto revision = shared_->media_shaping_revision.load(std::memory_order_acquire);
                const bool scan_shaping = revision != shaping_revision_;
                dirty_batch_.clear();
                dirty_batch_.swap(dirty_clients_);
                for (const std::uint64_t token : dirty_batch_) {
                    const auto found = clients_.find(token);
                    if (found == clients_.end()) continue;
                    Client& client = *found->second;
                    client.in_dirty_list = false;
                    flush_payload(client);
                    // Preserve window_bytes for step 2 on rate-tracked/shaping
                    // clients so active ones are not immediately decayed.
                    if (!scan_shaping && !client.in_rate_tracked && !client.counted_active &&
                        client.rate) {
                        client.rate->window_bytes = 0;
                    }
                }

                // A live rule change can affect previously unlimited clients.
                // Otherwise note_activity() enrolls media clients on demand.
                if (scan_shaping) {
                    shaping_revision_ = revision;
                    for (auto& [token, client] : clients_) {
                        (void)token;
                        if (client->counted_active &&
                            (!client->rate || client->rate->window_bytes == 0) &&
                            !client->rate_pause_c2s && !client->rate_pause_s2c) {
                            set_counted_active(*client, false);
                        }
                        if (client->rate) client->rate->window_bytes = 0;
                        update_rate_demand(*client);
                        if (client->counted_active || client->rate_up() != 0 ||
                            client->rate_down() != 0 || rate_limited(*client)) {
                            recompute_rate_share(*client);
                        }
                    }
                } else if (!rate_tracked_clients_.empty()) {
                    rate_tracked_remaining_.clear();
                    for (const std::uint64_t token : rate_tracked_clients_) {
                        const auto found = clients_.find(token);
                        if (found == clients_.end()) continue;
                        Client& client = *found->second;
                        if (client.counted_active &&
                            (!client.rate || client.rate->window_bytes == 0) &&
                            !client.rate_pause_c2s && !client.rate_pause_s2c) {
                            set_counted_active(client, false);
                        }
                        if (client.rate) client.rate->window_bytes = 0;
                        update_rate_demand(client);
                        if (client.counted_active || client.rate_pause_c2s || client.rate_pause_s2c ||
                            client.has_precharge() || client.has_user_rate_limit) {
                            recompute_rate_share(client);
                            rate_tracked_remaining_.push_back(token);
                        } else {
                            client.in_rate_tracked = false;
                        }
                    }
                    rate_tracked_clients_.swap(rate_tracked_remaining_);
                }

                // 3. Idle-buffer trim: visit only clients not yet idle-trimmed.
                if (!untrimmed_clients_.empty()) {
                    untrimmed_remaining_.clear();
                    for (const std::uint64_t token : untrimmed_clients_) {
                        const auto found = clients_.find(token);
                        if (found == clients_.end()) continue;
                        Client& client = *found->second;
                        if (client.idle_trimmed) {
                            client.in_untrimmed_list = false;
                            continue;
                        }
                        if (now - client.last_activity >= detail::kIdleTrimAfter) {
                            trim_idle_client(client);
                            client.in_untrimmed_list = false;
                        } else {
                            untrimmed_remaining_.push_back(token);
                        }
                    }
                    untrimmed_clients_.swap(untrimmed_remaining_);
                }

                // 4. Incremental client buffer totals + ME pool totals.
                std::uint64_t queued = clients_queued_bytes_;
                std::uint64_t pending_write = clients_pending_write_bytes_;
                std::uint64_t relay = clients_relay_bytes_;
                std::uint64_t me_pending = 0;
                for (const auto& [dc, pool] : me_pool_) {
                    std::uint64_t dc_depth = 0;
                    std::uint64_t dc_clients = 0;
                    std::uint64_t dc_frames = 0;
                    std::uint64_t dc_out_bytes = 0;
                    for (const auto& me : pool.conns) {
                        if (!me) continue;
                        queued += me->frame_bytes;
                        dc_depth += static_cast<std::uint64_t>(me->ready_clients.size());
                        dc_clients += static_cast<std::uint64_t>(me->queued_clients);
                        dc_frames += static_cast<std::uint64_t>(me->frame_bytes);
                        const auto ob = me->pending_out_bytes();
                        if (ob != 0) {
                            pending_write += ob;
                            me_pending += ob;
                            dc_out_bytes += static_cast<std::uint64_t>(ob);
                        }
                        if (me->session) relay += me->session->retained_bytes();
                        me_pending += me->frame_bytes;
                    }
                    stats_.me_queue(worker_index_, dc, dc_depth, dc_clients, dc_frames, dc_out_bytes);
                    // Per-DC socket bytes are base + live members; snapshot()
                    // adds the reactors together.
                    publish_me_io(dc);
                    // Pool gauges, readiness and keepalive are reactor-owned
                    // per-DC aggregates (see publish_me_pool).
                    publish_me_pool(dc);
                    // The same 1 Hz pool traversal also publishes the
                    // per-worker budget/read diagnostics; no extra client scan.
                    publish_me_worker_diagnostics(dc, now);
                    // Publishes the age of the newest answer of a live member,
                    // or an explicit "no answer" when no live member has one.
                    publish_me_answer_age(dc, now);
                }
                // Direct counters use the same bounded signed-DC labels. All
                // configured Direct DCs are published even before their first
                // connection, so a connect failure is observable.
                std::vector<std::int16_t> direct_dcs = config_.direct_fallback_dcs;
                for (const auto& [dc, ignored] : direct_accepted_) {
                    (void)ignored;
                    if (std::find(direct_dcs.begin(), direct_dcs.end(), dc) == direct_dcs.end()) {
                        direct_dcs.push_back(dc);
                    }
                }
                for (const std::int16_t dc : direct_dcs) {
                    const auto active = direct_active_counts_.find(dc);
                    const auto accepted = direct_accepted_.find(dc);
                    const auto failed = direct_connect_fail_.find(dc);
                    const auto rx = direct_rx_bytes_.find(dc);
                    const auto tx = direct_tx_bytes_.find(dc);
                    stats_.me_direct(worker_index_, dc,
                                     active == direct_active_counts_.end() ? 0 : active->second,
                                     accepted == direct_accepted_.end() ? 0 : accepted->second,
                                     failed == direct_connect_fail_.end() ? 0 : failed->second,
                                     rx == direct_rx_bytes_.end() ? 0 : rx->second,
                                     tx == direct_tx_bytes_.end() ? 0 : tx->second);
                }
                stats_.set_buffer_bytes(worker_index_, control::BufferState::queued, queued);
                stats_.set_buffer_bytes(worker_index_, control::BufferState::pending_write,
                                        pending_write);
                stats_.set_buffer_bytes(worker_index_, control::BufferState::relay, relay);
                stats_.me_pending_buffer_bytes(worker_index_, me_pending);
                stats_.set_buffer_budget_used(worker_index_, budget_used_);
                stats_.set_handshakes_pending(worker_index_, handshake_count_);
                // Per-worker truth: the summed budget gauge above can hide one
                // reactor at its local partition limit. The heartbeat is a
                // monotonic stamp; snapshot() derives its age independently.
                stats_.set_worker_diagnostics(
                    worker_index_, budget_used_, config_.global_buffer_bytes,
                    clients_.size(), handshake_count_);
                stats_.set_worker_heartbeat(worker_index_);
                loop_stats_.rate_paused_clients = rate_clients_.size();
                stats_.set_reactor_counters(worker_index_, loop_stats_);
                stats_.set_worker_housekeeping_lateness(
                    worker_index_, housekeeping_lateness_ms_,
                    housekeeping_lateness_max_ms_);
                const auto& lifecycle = detail::client_lifecycle_telemetry();
                stats_.set_client_pool(
                    worker_index_, free_clients_.size(),
                    lifecycle.allocations.load(std::memory_order_relaxed),
                    lifecycle.reuses.load(std::memory_order_relaxed));
                next_gauge_ = now + std::chrono::seconds(1);
                log_budget_pressure(now);
                // Expiry and quota are time/traffic driven, not snapshot driven.
                sweep_user_policy(now);
            }

            // Requests staged for ME sockets during the previous batch, deferred
            // closes, deadlines and housekeeping: one write per ME socket.
            process_deferred();
            flush_pending_me(now);
            process_deferred();
            const int timeout = wait_timeout_ms(now);
            const Time wait_from = ran_periodic ? Clock::now() : now;
            ++loop_stats_.epoll_wait;
            if (timeout == 0) ++loop_stats_.epoll_zero_timeout;
            const int epoll_timeout = ring_ ? timeout : arm_wait_timer(now, timeout);
            const int count = ring_ ? wait_ring(events, timeout)
                                    : ::epoll_wait(epoll_.get(), events.data(),
                                                   static_cast<int>(events.size()), epoll_timeout);
            if (count < 0) {
                const int error = errno;
                if (error == EINTR) {
                    now = Clock::now();
                    continue;
                }
                throw std::system_error(error, std::generic_category(), "epoll_wait");
            }
            now = Clock::now();
            ++wait_round_;
            wait_slept_ = now - wait_from >= detail::kWaitSleptAfter;
            // Paused connections whose time has come go before this wake's
            // events: a new connection's first request must not take a freed
            // shared budget from the connections already waiting for it.
            if (const auto next = rate_clients_.next(); next && *next <= now) {
                process_rate_resumes(now);
            }
            for (int i = 0; i < count; ++i) {
                const std::uint64_t token = events[static_cast<std::size_t>(i)].data.u64;
                const Target* found = find_target(token);
                if (found == nullptr) continue;
                const Target target = *found;
                try {
                    handle_event(target, events[static_cast<std::size_t>(i)].events, now);
                } catch (...) {
                    // close_client()/fail_me() allocate (ME close frame). A
                    // throw here must not escape and turn one bad event into a
                    // fatal process shutdown.
                    try {
                        if (target.kind == Kind::client) {
                            close_client(token);
                        } else if (target.kind == Kind::direct_backend ||
                                   target.kind == Kind::fallback_backend) {
                            // Backend target tokens are not the client token.
                            const auto owner_client = clients_.find(target.owner);
                            if (owner_client != clients_.end()) close_client(owner_client->first);
                        } else if ((target.kind == Kind::me || target.kind == Kind::me_ping) &&
                                   target.object != nullptr) {
                            fail_me(*static_cast<MeConn*>(target.object), now);
                        }
                    } catch (...) {
                    }
                }
            }
            process_deferred();
            now = Clock::now();
            process_deadlines(now);
            if (!rate_clients_.empty()) process_rate_resumes(now);
            // O(eof/fin clients) work after the batch, not a full client scan.
            // This makes a drained EOF close prompt instead of waiting for the
            // 150 ms housekeeping tick.
            finish_eof_clients(now);
            // The WEB gateway's deferred work and the socketless streams'
            // notifications, once per iteration.
            deliver_web_events();
            // Fallback pairs are pumped by their own read/write events; the
            // sweep only closes finished or expired pairs, so it runs from the
            // 150 ms housekeeping tick instead of after every epoll batch.
        }
    } catch (...) {
        fatal = std::current_exception();
    }
    // Finalization must run on every path, including fatal errors, so that
    // clients/counters/barrier reach a consistent terminal state.
    ring_.reset();
    try {
        finalize();
    } catch (...) {
        if (!fatal) fatal = std::current_exception();
        mark_exited();
    }
    if (fatal) std::rethrow_exception(fatal);
}

void Runtime::Impl::request_stop() noexcept {
    stop_requested_.store(true, std::memory_order_relaxed);
    // Wakes every reactor, not just this one. Idempotent.
    shared_->stop_all();
}

std::uint64_t Runtime::Impl::add_target(const Target& target) {
    std::uint32_t idx = 0;
    if (!target_free_.empty()) {
        idx = target_free_.back();
        target_free_.pop_back();
    } else {
        idx = static_cast<std::uint32_t>(target_slots_.size());
        target_slots_.push_back(TargetSlot{});
    }
    TargetSlot& slot = target_slots_[idx];
    slot.target = target;
    slot.occupied = true;
    return (static_cast<std::uint64_t>(slot.generation) << 32) | static_cast<std::uint64_t>(idx);
}

Runtime::Impl::Target* Runtime::Impl::find_target(std::uint64_t token) {
    const std::uint32_t idx = static_cast<std::uint32_t>(token & 0xffffffffULL);
    const std::uint32_t gen = static_cast<std::uint32_t>(token >> 32);
    if (idx >= target_slots_.size()) return nullptr;
    TargetSlot& slot = target_slots_[idx];
    if (!slot.occupied || slot.generation != gen) return nullptr;
    return &slot.target;
}

void Runtime::Impl::remove_target(std::uint64_t token) {
    const std::uint32_t idx = static_cast<std::uint32_t>(token & 0xffffffffULL);
    const std::uint32_t gen = static_cast<std::uint32_t>(token >> 32);
    if (idx >= target_slots_.size()) return;
    TargetSlot& slot = target_slots_[idx];
    if (!slot.occupied || slot.generation != gen) return;
    slot.occupied = false;
    slot.target = Target{};
    ++slot.generation;
    if (slot.generation == 0 || (slot.generation & 0xc0000000U) != 0) slot.generation = 1;
    try {
        target_free_.push_back(idx);
    } catch (...) {
    }
}

bool Runtime::Impl::set_interest(std::uint64_t token, int fd, std::uint32_t& armed,
                                 std::uint32_t desired) {
    if (desired == armed) return true;
    epoll_event event{};
    event.events = desired;
    event.data.u64 = token;
    int operation = EPOLL_CTL_MOD;
    if (desired == 0) {
        operation = EPOLL_CTL_DEL;
    } else if (armed == 0) {
        operation = EPOLL_CTL_ADD;
    }
    const auto apply = [&](int op) {
        detail::reactor_syscall_telemetry().epoll_ctl.add(worker_index_, 1);
        if (::epoll_ctl(epoll_.get(), op, fd, &event) == 0) return 0;
        ++loop_stats_.epoll_ctl_errors;
        return errno;
    };
    int error = apply(operation);
    if (error == ENOENT && operation == EPOLL_CTL_MOD) {
        error = apply(EPOLL_CTL_ADD);
    } else if (error == EEXIST && operation == EPOLL_CTL_ADD) {
        error = apply(EPOLL_CTL_MOD);
    } else if (error == ENOENT && operation == EPOLL_CTL_DEL) {
        error = 0;
    }
    if (error != 0) return false;
    armed = desired;
    return true;
}

void Runtime::Impl::update_client_interest(Client& client) {
    if (client.token == 0) return;
    if (client.ring_read && client.phase != Client::Phase::relay) return;  // the first recv owns the socket until its CQE
    if (client.phase == Client::Phase::fallback) {
        update_fallback_client_interest(client);
        return;
    }
    std::uint32_t desired = 0;
    // EPOLLRDHUP is level-triggered. Once the FIN bit has been observed (or EOF
    // has been reached), keep it out of the interest set or the reactor spins.
    if (!client.fin_pending && !client.read_eof) desired |= EPOLLRDHUP;
    // EPOLLIN stays armed until recv()==0. A pending FIN alone must NOT stop
    // reading: bytes may still be queued behind the FIN. Budget pause disables
    // it temporarily; the unpause path re-arms it so the tail is preserved.
    // A rate-limited direction stops reading its source. On the ME route the
    // shared ME socket cannot be paused per user, so a drained s2c bucket
    // throttles the requests that drive downloads (c2s) instead. Upstream
    // backpressure (c2s_backpressured) stops reading until the queue drains.
    const bool rate_paused =
        client.rate_pause_c2s ||
        (client.rate_pause_s2c && client.route != Client::Route::direct);
    // A held ServerHello stops reading too: nothing the client sends may be
    // processed (or answered) before the hello is out. That EPOLLIN is
    // dropped lazily: the client waits for the hello and normally sends
    // nothing meanwhile, so an armed bit stays in place (saving an epoll_ctl
    // pair per held hello). A client that does send reaches
    // client_may_read(), which marks it and drops the bit then.
    const bool want_read = !client.read_eof && !client.draining && !client.budget_paused &&
        !client.close_requested && !rate_paused && !client.c2s_backpressured &&
        !client.hello_hold && !client.tls_front_done &&
        (client.held_server_hello_empty() ||
         (!client.held_input_seen && (client.armed & EPOLLIN) != 0));
    if (want_read) {
        if (ring_ && ring_->direct_relay && client.phase == Client::Phase::relay &&
            !client.pipe && !client.web_stream && client.fd.valid() &&
            budget_allows(detail::kClientReadReservation)) {
            if (!client.ring_read && ring_->reading < 2048U) {
                const int fixed_slot = acquire_fixed_file(client.token, client.fd.get());
                ring_->io.receive_multishot(client.fd.get(), client.token, fixed_slot);
                ++ring_->reading;
                client.ring_read = true;
            }
            if (client.ring_read) {
                desired &= ~static_cast<std::uint32_t>(EPOLLRDHUP);
            } else {
                desired |= EPOLLIN;
            }
        } else if (!client.ring_read) {
            desired |= EPOLLIN;
        }
    } else if (client.ring_read) {
        desired &= ~static_cast<std::uint32_t>(EPOLLRDHUP);
    }
    if (client_wants_write(client) && !client.ring_send_pending) desired |= EPOLLOUT;
    if (client.pipe) {
        // A socketless WEB stream: no epoll. The gateway pushes input; once
        // the stream takes input again after refusing some, its port hears
        // it at the end of this iteration.
        if ((desired & EPOLLIN) != 0 && client.pipe->want_input) {
            client.pipe->want_input = false;
            pipe_wakeups_.push_back(client.token);
        }
        // Output waits (a socket would arm EPOLLOUT): it moves at the end of
        // this iteration if the session has room; with none, room() marks the
        // port starved and output_ready() follows.
        if ((desired & EPOLLOUT) != 0 && !client.pipe->output_queued && client.pipe->port->room() > 0) {
            client.pipe->output_queued = true;
            pipe_outputs_.push_back(client.token);
        }
        client.armed = desired;
        return;
    }
    if (!client.fd.valid()) {  // a socketless stream before its pipe is attached
        client.armed = desired;
        return;
    }
    if (!set_interest(client.token, client.fd.get(), client.armed, desired)) defer_close(client.token);
}

void Runtime::Impl::update_me_interest(MeConn& me) {
    // Staged requests are written by flush_pending_me() before the next
    // epoll_wait, which then sets the mask once; arming EPOLLOUT for bytes
    // that are about to be written would cost two epoll_ctl per iteration.
    if (me.flush_pending && me.state == MeConn::State::ready && me.fd.valid()) return;
    if (!me.fd.valid()) {
        if (me.armed != 0) {
            // The descriptor is already closed; the reactor token is removed
            // separately, so there is nothing to deregister here.
            me.armed = 0;
        }
        return;
    }
    std::uint32_t desired = 0;
    if (me.state == MeConn::State::connecting) {
        // A SOCKS5 upstream answers the handshake once connected: read it.
        desired |= EPOLLRDHUP | (me.socks && me.socks->started() ? EPOLLIN : EPOLLOUT);
    } else {
        // While the relay budget refused a read, neither unread data nor a
        // level-triggered FIN bit may keep the reactor spinning. The 150 ms
        // housekeeping tick retries the unpause and re-arms the mask.
        const bool ring_owns_read =
            ring_ && ring_->direct_relay && me.state == MeConn::State::ready &&
            !me.budget_paused && !me.failure_deferred &&
            (me.ring_recv_pending || arm_ring_me_recv(me));
        if (!me.budget_paused && !ring_owns_read) desired |= EPOLLIN | EPOLLRDHUP;
        if (me.has_pending_out() && !me.ring_send_pending) desired |= EPOLLOUT;
    }
    if (!set_interest(me.token, me.fd.get(), me.armed, desired)) defer_me_failure(me);
}

void Runtime::Impl::update_listener_interest() {
    // Keep EPOLLIN off while the buffer budget cannot admit a client; otherwise
    // the reactor accepts sockets only to close them. Housekeeping re-evaluates
    // this every tick, so acceptance resumes once the budget drains.
    const bool budget_ok = budget_allows(detail::kBudgetHeadroom + 8192);
    // Count each transition into the budget pause, not every re-evaluation.
    if (!budget_ok && !accept_budget_paused_ && !stopping_ && listener_.valid()) {
        note_budget_refusal(control::BudgetRefusal::accept);
    }
    accept_budget_paused_ = !budget_ok;
    const bool fd_paused =
        accept_fd_paused_until_ != Time{} && Clock::now() < accept_fd_paused_until_;
    if (!fd_paused) accept_fd_paused_until_ = Time{};
    const bool accept = !stopping_ && listener_.valid() && budget_ok && !fd_paused &&
        (config_.max_connections == 0 ||
         (clients_.size() < static_cast<std::size_t>(config_.max_connections) &&
          shared_->connections.load(std::memory_order_relaxed) <
              config_.max_connections));
    const std::uint32_t desired = accept ? EPOLLIN : std::uint32_t{0};
    if (ring_) {
        ring_->want_accept = accept;
        return;
    }
    if (listener_.valid()) {
        if (!set_interest(listener_token_, listener_.get(), listener_events_, desired)) {
            throw syscall_error("epoll_ctl listener");
        }
    }
}

int Runtime::Impl::wait_timeout_ms(Time now) const {
    // Pending staged ME frames, deferred teardown or socketless WEB pipe work:
    // poll immediately so the next iteration drains them without sleeping.
    if (!me_flush_tokens_.empty() || !deferred_closes_.empty() ||
        !deferred_me_failures_.empty() || !pipe_outputs_.empty() ||
        !pipe_wakeups_.empty() || !dead_pipes_.empty()) {
        return 0;
    }
    Time limit = now + std::chrono::milliseconds(250);
    if (accept_fd_paused_until_ != Time{} && accept_fd_paused_until_ < limit) {
        limit = accept_fd_paused_until_;
    }
    if (next_poll_ < limit) limit = next_poll_;
    if (next_gauge_ < limit) limit = next_gauge_;
    if (const auto deadline = deadlines_.next(); deadline && *deadline < limit) limit = *deadline;
    // Wake for the earliest FIN/read-EOF expiry even when no traffic arrives.
    // The sweep never runs before next_eof_sweep_, so waking earlier is wasted.
    if (next_eof_deadline_ != Time::max()) {
        const Time eof_wake = std::max(next_eof_deadline_, next_eof_sweep_);
        if (eof_wake < limit) limit = eof_wake;
    }
    if (const auto next = rate_clients_.next()) {
        if (rate_refund_pending_) return 0;
        limit = std::min(limit, *next);
    }
    if (stopping_ && shutdown_deadline_ < limit) limit = shutdown_deadline_;
    if (limit <= now) return 0;
    // Round a positive sub-millisecond delay up: truncating it to 0 would turn
    // epoll_wait into a busy poll until the deadline.
    const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(limit - now);
    const auto count = std::max<std::int64_t>(remaining.count(), 1);
    return static_cast<int>(std::min<std::int64_t>(count, 250));
}

int Runtime::Impl::arm_wait_timer(Time now, int timeout_ms) {
    if (timeout_ms <= 0 || !timer_fd_.valid()) return timeout_ms;
    const Time desired = now + std::chrono::milliseconds(timeout_ms);
    if (timer_armed_deadline_ != Time::max() && timer_armed_deadline_ > now &&
        desired >= timer_armed_deadline_) {
        // Keep the already-armed kernel hrtimer so epoll_wait(timeout=-1)
        // skips schedule_hrtimeout_range / rb_erase / WRMSR on busy loops.
        return -1;
    }
    itimerspec spec{};
    spec.it_value.tv_sec = timeout_ms / 1000;
    spec.it_value.tv_nsec = static_cast<long>(timeout_ms % 1000) * 1'000'000L;
    if (::timerfd_settime(timer_fd_.get(), 0, &spec, nullptr) == 0) {
        timer_armed_deadline_ = desired;
        return -1;
    }
    return timeout_ms;
}

void Runtime::Impl::handle_event(const Target& target, std::uint32_t events, Time now) {
    switch (target.kind) {
    case Kind::listener:
        if ((events & EPOLLIN) != 0) accept_clients(now);
        break;
    case Kind::wake: {
        std::uint64_t value = 0;
        ssize_t read = 0;
        do {
            read = ::read(wake_.get(), &value, sizeof(value));
        } while (read < 0 && errno == EINTR);
        (void)read;
        // A process signal is global: the signal-owning reactor must stop all
        // peers, not only itself.
        request_stop();
        begin_shutdown(now);
        break;
    }
    case Kind::timer: {
        std::uint64_t expirations = 0;
        ssize_t read = 0;
        do {
            read = ::read(timer_fd_.get(), &expirations, sizeof(expirations));
        } while (read < 0 && errno == EINTR);
        (void)read;
        timer_armed_deadline_ = Time::max();
        break;
    }
    case Kind::web_loop:
        if (web_loop_token_ != 0) shared_->web_driver.ready(worker_index_);
        break;
    case Kind::inbox: {
        std::uint64_t value = 0;
        ssize_t read = 0;
        do {
            read = ::read(inbox_fd_.get(), &value, sizeof(value));
        } while (read < 0 && errno == EINTR);
        (void)read;
        drain_inbox(now);
        break;
    }
    case Kind::signal: {
        signalfd_siginfo info{};
        ssize_t read = 0;
        do {
            read = ::read(signal_.get(), &info, sizeof(info));
        } while (read < 0 && errno == EINTR);
        if (read != static_cast<ssize_t>(sizeof(info))) break;
        if (info.ssi_signo == SIGHUP) {
            // Reload: apply live tunables, keep every connection.
            if (shared_->reload_hook) {
                try {
                    shared_->reload_hook();
                } catch (...) {
                }
            }
            break;
        }
        if (info.ssi_signo == SIGINT || info.ssi_signo == SIGTERM) {
            // A process signal is global: the signal-owning reactor must stop all
            // peers, not only itself.
            request_stop();
            begin_shutdown(now);
        }
        break;
    }
    case Kind::client: {
        auto* client = static_cast<Client*>(target.object);
        if (client == nullptr) break;
        // Only count pure writable wakes that leave the same queue blocked.
        // A handler may close and recycle the client, so revalidate its token.
        const bool check = events == EPOLLOUT && client->out.has_value();
        const auto token = client->token;
        const auto pending = check ? client->out->bytes() + client->s2c_staged_bytes() : 0;
        handle_client(*client, events, now);
        if (check && find_target(token) && (client->armed & EPOLLOUT) != 0 && client->out &&
            client->out->bytes() + client->s2c_staged_bytes() == pending) {
            ++loop_stats_.epoll_no_progress;
        }
        break;
    }
    case Kind::me: {
        auto* me = static_cast<MeConn*>(target.object);
        if (me == nullptr) break;
        const auto sent = me->tx_bytes;
        const auto token = me->token;
        const bool check = events == EPOLLOUT && me->state == MeConn::State::ready;
        handle_me(*me, events, now);
        if (check && find_target(token) && (me->armed & EPOLLOUT) != 0 && sent == me->tx_bytes) {
            ++loop_stats_.epoll_no_progress;
        }
        break;
    }
    case Kind::me_ping:
        // Deadline-only token: it is never registered with epoll.
        break;
    case Kind::direct_backend: {
        Client* client = find_client(target.owner);
        if (client == nullptr) break;
        if (client->route != Client::Route::direct) break;
        handle_direct_backend(*client, events, now);
        break;
    }
    case Kind::fallback_backend: {
        Client* client = find_client(target.owner);
        if (client == nullptr) break;
        // The target table is authoritative for this backend registration; it
        // is removed on close, so no stale pointer/token can reach this branch.
        if (!client->fallback_link || !client->fallback_link->backend.valid()) break;
        handle_fallback_backend(*client, events, now);
        break;
    }
    }
}

void Runtime::Impl::process_deadlines(Time now) {
    deadlines_.due(now, due_tokens_, 256);
    for (const std::uint64_t token : due_tokens_) {
        const Target* target = find_target(token);
        if (target == nullptr) continue;
        // Copy before dispatch: the handler may remove_target(token).
        const Kind kind = target->kind;
        void* const object = target->object;
        const std::uint64_t owner = target->owner;
        try {
            if (kind == Kind::client && object != nullptr) {
                on_client_deadline(*static_cast<Client*>(object), now);
            } else if (kind == Kind::me && object != nullptr) {
                auto& me = *static_cast<MeConn*>(object);
                if (me.state == MeConn::State::backoff) {
                    if (!stopping_ && !me.draining) connect_me(me, now);
                } else if (me.state == MeConn::State::connecting ||
                           me.state == MeConn::State::handshaking) {
                    stats_.me_request(worker_index_, me.dc, control::MeResult::timeout);
                    fail_me(me, now, me.state == MeConn::State::connecting
                                         ? control::MeEvent::connect_timeout
                                         : control::MeEvent::handshake_timeout);
                } else if (me.state == MeConn::State::ready) {
                    // Bounded self-wake for a ready queue that still has work
                    // but no readiness event left to fire.
                    pump_me_ready_queue(me, now);
                }
            } else if (kind == Kind::me_ping && object != nullptr) {
                on_me_ping_deadline(*static_cast<MeConn*>(object), now);
            } else if (kind == Kind::direct_backend) {
                Client* client = find_client(owner);
                if (client == nullptr) continue;
                if (client->route != Client::Route::direct) continue;
                if (client->direct_view().connecting) {
                    ++direct_connect_fail_[client->route_dc];
                    close_client(client->token);
                } else if ((client->direct_view().eof &&
                            now >= client->direct_view().eof_at + config_.shutdown_timeout) ||
                           (client->direct_view().fin_pending && !client->direct_view().eof &&
                            now >= client->direct_view().fin_at + config_.shutdown_timeout)) {
                    close_client(client->token);
                }
            } else if (kind == Kind::fallback_backend) {
                Client* client = find_client(owner);
                if (client == nullptr) continue;
                if (client->backend_token() == token) on_fallback_deadline(*client, now);
            }
        } catch (...) {
            try {
                if (kind == Kind::client) {
                    close_client(token);
                } else if (kind == Kind::direct_backend || kind == Kind::fallback_backend) {
                    if (Client* owner_client = find_client(owner); owner_client != nullptr) {
                        close_client(owner_client->token);
                    }
                } else if ((kind == Kind::me || kind == Kind::me_ping) && object != nullptr) {
                    fail_me(*static_cast<MeConn*>(object), now);
                }
            } catch (...) {
            }
        }
    }
}

} // namespace mtdd
