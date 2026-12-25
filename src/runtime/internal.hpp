// Private runtime reactor model. Included only by src/runtime/*.cpp.
//
// The reactor is deliberately single-threaded: every socket, timer, queue and
// protocol object below is owned by the thread executing Runtime::run().
#pragma once

#include "me_control.hpp"
#include "mtdd/config.hpp"
#include "mtdd/control.hpp"
#include "mtdd/io.hpp"
#include "mtdd/metadata.hpp"
#include "mtdd/protocol.hpp"
#include "mtdd/reactor_ring.hpp"
#include "mtdd/runtime.hpp"
#include "tls_front.hpp"
#include "mtdd/runtime_support.hpp"
#include "client_extra_fd.hpp"

#include <linux/filter.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <mtdd/usage_state.hpp>

#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <sys/epoll.h>

namespace mtdd {

namespace detail {

// Socket read/write batches. The protocol review found that TLS records may be
// larger than 4 KiB, so a 32 KiB batch is used instead of a 4 KiB recv. It is
// still bounded, which keeps one event from monopolising the worker.
inline constexpr std::size_t kReadBatch = 32U * 1024U;
// Client relay reads use a larger batch than kReadBatch (32 KiB is 10 bytes
// short of two full 16,389-byte FakeTLS records, splitting ~50% of upload
// records). Non-relay reads (hello, proxy header, tls_front, fallback) stay
// at kReadBatch.
inline constexpr std::size_t kClientRelayReadBatch = 128U * 1024U;
// WEB stream hand-offs a reactor may hold before draining its inbox; beyond
// that Runtime::inject_web_stream() refuses (the WEB session closes the stream).
inline constexpr std::size_t kWebInboxLimit = 4096;
// One ME read event: a ME socket multiplexes hundreds of clients, so a larger
// batch means fewer recv() calls and more answers coalesced into each
// client's TLS record and send (flush_s2c_batches). The read buffer is sized
// for this; client and Direct reads stay bounded by kReadBatch.
inline constexpr std::size_t kMeReadBatch = 256U * 1024U;
inline constexpr std::size_t kWriteBatch = 64U * 1024U;
// Fixed epoll wait batch. A 64-entry array forced a busy reactor back into
// epoll_wait for every 64 ready descriptors, which starved new handshakes under
// DC2 load. 512 amortises the syscall while keeping the array on the worker
// stack (a few KiB per reactor, independent of the connection count).
inline constexpr std::size_t kEpollBatch = 512;
// Sockets accepted per listener readiness event. Bounded so a connection burst
// cannot monopolise one reactor; the listen backlog holds the remainder.
inline constexpr std::size_t kAcceptBatch = 128;
// An epoll_wait() that returned sooner than this found its events already
// pending: the reactor is behind, so a full accept burst means a backlog.
inline constexpr std::chrono::microseconds kWaitSleptAfter{20};
// Masking-target DNS refresh period. Names are resolved by MaskingResolver's
// background thread, never on a reactor. A failed lookup is retried after
// kMaskingResolveRetryMin, doubling up to kMaskingResolveRetryMax, while the
// last good address keeps being served. kMaskingResolvePoll bounds how late
// a personal tls_domain change is picked up.
inline constexpr std::chrono::seconds kFallbackResolveTtl{300};
inline constexpr std::chrono::seconds kMaskingResolveRetryMin{5};
inline constexpr std::chrono::seconds kMaskingResolveRetryMax{60};
inline constexpr std::chrono::seconds kMaskingResolvePoll{1};
// Server-flight probes of every masked tls_domain (see measure_server_flight),
// run by the same background thread. The first probe of a domain waits
// kServerFlightProbeDelayMin plus up to kServerFlightProbeJitter; success is
// refreshed after kServerFlightRefresh plus up to kServerFlightProbeJitter;
// failure retries after kServerFlightRetryMin, doubling up to
// kServerFlightRetryMax, while the last good measurement stays in use. Each
// probe is kServerFlightSamples sequential handshakes, each bounded by
// kServerFlightProbeTimeout.
inline constexpr std::chrono::seconds kServerFlightProbeDelayMin{30};
inline constexpr std::chrono::seconds kServerFlightProbeJitter{60};
inline constexpr std::chrono::hours kServerFlightRefresh{6};
inline constexpr std::chrono::seconds kServerFlightRetryMin{60};
inline constexpr std::chrono::hours kServerFlightRetryMax{1};
inline constexpr std::size_t kServerFlightSamples = 5;
inline constexpr std::chrono::seconds kServerFlightProbeTimeout{5};
// Each FakeTLS hello widens the measured range by this many bytes either way
// (uniform per hello): a stable server otherwise yields one exact length per
// domain, and real flights already vary by a byte or two (ECDSA signature
// DER encoding; MTProxy jitters its measurement by -1..+1 likewise).
inline constexpr std::size_t kServerFlightJitter = 2;
// Per-reactor pool of pre-generated X25519 ServerHello key shares. One key
// costs one X25519 scalar multiplication (~25 us); housekeeping tops the pool
// up by at most kX25519PoolRefill keys per tick, so a handshake burst is
// served from the pool and an empty pool falls back to generating inline.
inline constexpr std::size_t kX25519PoolSize = 32;
inline constexpr std::size_t kX25519PoolRefill = 8;
// Addresses hashed per housekeeping tick when a new hour, day or week starts
// with everyone who is online (Runtime::Impl::seed_ip_history).
inline constexpr std::size_t kIpSeedBatch = 2048;
inline constexpr std::size_t kIdleRetainedBytes = 64U * 1024U;
// A client's coalesced ME answers are handed to its queue once they reach this
// size even before the ME read ends, bounding the per-read staging copy.
inline constexpr std::size_t kS2cBatchFlushBytes = 128U * 1024U;
// Per-connection payload bytes are added to the process-wide per-user counters
// (control::UserMetrics) in batches of this size, by the 1 Hz client pass and
// on close, instead of one shared atomic write per frame.
inline constexpr std::uint64_t kPayloadFlushBytes = 64U * 1024U;
// Decoded client messages of one read event (Runtime::Impl::decoded_messages_)
// keep at most this many slots between events.
inline constexpr std::size_t kMessageScratchRetain = 1024;

// Payload bytes a connection moved but has not yet added to its user's shared
// UserMetrics counters. With one public secret every reactor writes the same
// per-user atomics, so a per-frame fetch_add bounced one cache line between all
// reactors on every frame. Totals read from UserMetrics (stats snapshots, the
// API, quota checks, usage_state checkpoints) therefore lag the wire by at most
// kPayloadFlushBytes per live connection or one 1 Hz pass, whichever is first;
// a closed connection's bytes are always fully counted (close_client flushes).
struct PayloadBatch {
    std::uint64_t c2s{0};
    std::uint64_t s2c{0};

    // Adds `bytes`; true when the batch reached kPayloadFlushBytes and should
    // be flushed now.
    bool add(control::Direction direction, std::uint64_t bytes) noexcept {
        (direction == control::Direction::client_to_server ? c2s : s2c) += bytes;
        return c2s + s2c >= kPayloadFlushBytes;
    }
    bool empty() const noexcept { return c2s == 0 && s2c == 0; }
    // Moves the pending bytes to `metrics` and zeroes the batch, so a second
    // flush (e.g. the 1 Hz pass followed by close) never counts them twice.
    // Without metrics the bytes are dropped, as before batching.
    void flush(control::UserMetrics* metrics) noexcept {
        if (metrics != nullptr) {
            if (c2s != 0) metrics->add_payload(control::Direction::client_to_server, c2s);
            if (s2c != 0) metrics->add_payload(control::Direction::server_to_client, s2c);
        }
        c2s = 0;
        s2c = 0;
    }
};

// Releases a worker scratch buffer that grew for one large frame.
inline void trim_buffer(std::vector<std::uint8_t>& buffer) {
    if (buffer.capacity() > kIdleRetainedBytes) {
        std::vector<std::uint8_t>().swap(buffer);
    } else {
        buffer.clear();
    }
}

// Hot-path scratch reset shared by the ME and client worker paths. A per-message
// shrink would malloc/free (mmap/munmap above 128 KiB) for every media response,
// so only genuinely large capacity is released and 64 KiB is kept warm.
// Interior buffers are charged to the relay budget by capacity.
inline constexpr std::size_t kScratchShrinkBytes = 512U * 1024U;
inline constexpr std::size_t kScratchRetainBytes = 64U * 1024U;

template <typename Vec>
inline void trim_scratch(Vec& buffer) {
    if (buffer.capacity() <= kScratchShrinkBytes) {
        buffer.clear();
        return;
    }
    Vec warm;
    warm.reserve(kScratchRetainBytes);
    buffer = std::move(warm);
}

// How many ready clients one ME event may drain before yielding. Bounded so a
// busy DC cannot monopolise the reactor; the remainder is re-armed by an
// explicit deadline (kMeReadyWakeDelay) when it can make progress without a
// readiness event.
inline constexpr std::size_t kMeReadyBatch = 64;
inline constexpr std::chrono::milliseconds kMeReadyWakeDelay{1};
// Concurrent dial/handshake budget per DC pool. The pool target follows demand,
// so a cold start or a load step would otherwise open every missing writer at
// once; a shortfall is filled as earlier attempts finish instead.
inline constexpr std::size_t kMePendingBatch = 4;
// Socket attempts admitted by one ensure_me() call. A pool target of 24 is
// reached over several ticks, and a synchronously failing endpoint cannot turn
// one call into a connect storm.
inline constexpr std::size_t kMeDialBatch = 4;
// After the process-wide writer cap refused a dial, the pool does not ask
// again (and does not count another refusal) for this long: client attaches
// and housekeeping ticks would otherwise retry on every event.
inline constexpr std::chrono::seconds kMeCapRetry{1};
// Address-family fallback of ME dials (Config::me_ipv6): this many
// consecutive failed attempts of the preferred family move new dials of the
// DC to the other family for kMeFamilyFallbackWindow; then the preferred
// family is tried again.
inline constexpr unsigned kMeFamilyFailover = 3;
inline constexpr std::chrono::seconds kMeFamilyFallbackWindow{300};
// TCP_USER_TIMEOUT for ME sockets (milliseconds).
inline constexpr unsigned kMeUserTimeoutMs = 30000;

// Bound for configured reactors. Fixed-size statistic arrays use the same cap.
inline constexpr std::size_t kMaxWorkers = 256;

// Replay cache: fixed-size global set of authenticated canonical ClientHello
// HMACs, retained for the FakeTLS timestamp horizon (2 x client clock skew +
// 30 s, see replay_retention_for_skew). One instance is shared by every
// reactor; it is sharded, so concurrent handshakes rarely meet on a lock, and
// the lock is taken once per handshake, never per relayed packet. A full
// bucket evicts the entry that expires soonest (counted in
// mtdd_replay_cache_evicted_total) instead of refusing the handshake: a flood
// of valid hellos from someone holding a public secret cannot lock everybody
// out. The capacity covers ~2900 authenticated hellos/s for the default 270 s
// retention (the live node admitted ~890/s at peak); entries still expiring
// soonest are the oldest, which are the least useful to a replay.
// Memory at the default capacity, allocated once (calloc, so pages are
// committed only as buckets are touched): 786432 slots x 20 B (16-byte key +
// 4-byte expiry) = 15 MiB, plus 256 x 64 B shard locks = 16 KiB.
inline constexpr std::chrono::seconds kReplayRetention{270};  // default skew 120 s
// client_clock_skew_seconds == 0: no timestamp horizon; capacity eviction
// bounds the memory.
inline constexpr std::chrono::seconds kReplayRetentionNoSkew{3600};
inline constexpr std::size_t kReplayCapacity = 786432;
inline constexpr std::size_t kReplayBucketSlots = 8;
inline constexpr std::size_t kReplayShards = 256;

constexpr std::chrono::seconds replay_retention_for_skew(std::uint32_t skew_seconds) noexcept {
    return skew_seconds == 0 ? kReplayRetentionNoSkew
                             : std::chrono::seconds(2LL * skew_seconds + 30);
}
// Test-only: replay-cache capacity for SharedState objects built afterwards.
// Production never installs one, so kReplayCapacity is used unchanged; tests
// must not send half a million hellos to reach saturation.
void set_replay_capacity_for_test(std::optional<std::size_t> value);
std::size_t replay_capacity();

// Snapshot/metadata checks happen on this cadence, not per packet.
inline constexpr std::chrono::milliseconds kPollInterval{150};
// Minimum spacing of the per-reactor "buffer budget exhausted" log line.
inline constexpr std::chrono::seconds kBudgetLogInterval{60};

// Minimum interval between full FIN/read-EOF sweeps. The sweep is also forced
// by the 150 ms housekeeping tick and by an earlier exact EOF deadline, so an
// EOF close is bounded by this cadence without scanning every epoll batch.
inline constexpr std::chrono::milliseconds kEofSweepInterval{150};

// After the client's read EOF, how long a session whose only pending work is
// an unanswered ME request is kept for that reply.
inline constexpr std::chrono::milliseconds kEofReplyGrace{2000};

// After this much inactivity a client releases its empty per-connection
// buffers (output block, TLS/decoder reassembly capacity, staged TLS wire).
// Relay connections are mostly idle between bursts and there can be tens of
// thousands of them, so retained-but-idle capacity is trimmed instead of
// being charged to the global relay-buffer budget for the session lifetime.
// Only empty buffers are released: pending bytes are never touched.
inline constexpr std::chrono::seconds kIdleTrimAfter{1};

// Operation counters for the EOF drain. The reactor is single-threaded; relaxed
// atomics make test-side reads well-defined without affecting hot-path work
// (these are incremented per sweep/visit, not per packet).
struct EofDrainTelemetry {
    std::atomic<std::uint64_t> sweeps{0};
    std::atomic<std::uint64_t> visits{0};
    std::atomic<std::uint64_t> output_pumps{0};
    std::atomic<std::uint64_t> map_lookups{0};
    std::atomic<std::uint64_t> closes{0};
};

EofDrainTelemetry& eof_drain_telemetry() noexcept;

// Cache-line-isolated per-worker counter with the same .load()/.store() surface
// as std::atomic<std::uint64_t> so tests keep working unchanged while reactors
// never bounce a shared cache line across cores.
struct ShardedCounter {
    static constexpr std::size_t kSlots = 64;
    struct alignas(64) Slot {
        std::atomic<std::uint64_t> value{0};
    };
    std::array<Slot, kSlots> slots{};

    void add(std::size_t worker, std::uint64_t n = 1) noexcept {
        slots[worker & (kSlots - 1)].value.fetch_add(n, std::memory_order_relaxed);
    }
    void sub(std::size_t worker, std::uint64_t n = 1) noexcept {
        slots[worker & (kSlots - 1)].value.fetch_sub(n, std::memory_order_relaxed);
    }
    std::uint64_t fetch_add(std::uint64_t n, std::memory_order = std::memory_order_relaxed) noexcept {
        return slots[0].value.fetch_add(n, std::memory_order_relaxed);
    }
    std::uint64_t fetch_sub(std::uint64_t n, std::memory_order = std::memory_order_relaxed) noexcept {
        return slots[0].value.fetch_sub(n, std::memory_order_relaxed);
    }
    std::uint64_t load(std::memory_order = std::memory_order_seq_cst) const noexcept {
        std::uint64_t sum = 0;
        for (const auto& slot : slots) sum += slot.value.load(std::memory_order_relaxed);
        return sum;
    }
    void store(std::uint64_t v, std::memory_order = std::memory_order_seq_cst) noexcept {
        slots[0].value.store(v, std::memory_order_relaxed);
        for (std::size_t i = 1; i < kSlots; ++i) {
            slots[i].value.store(0, std::memory_order_relaxed);
        }
    }
};

// Per-connection syscall counters (tests): epoll_ctl calls made by
// set_interest() and recv()/accept4() calls that only returned EAGAIN. Sharded
// per worker so concurrent reactors never contend on one cache line.
struct ReactorSyscallTelemetry {
    ShardedCounter epoll_ctl;
    ShardedCounter recv_eagain;
    ShardedCounter accept_eagain;
};

ReactorSyscallTelemetry& reactor_syscall_telemetry() noexcept;

// Client object lifecycle counters, sharded per worker so concurrent reactors
// do not bounce a single shared cache line on every accept/close/transition.
struct ClientLifecycleTelemetry {
    // Object source: fresh heap allocation vs. freelist reuse.
    ShardedCounter allocations;
    ShardedCounter reuses;
    ShardedCounter releases;
    ShardedCounter discards;
    // Addresses observed by the test seam, to prove identity reuse.
    alignas(64) std::atomic<std::uintptr_t> last_recycled{0};
    alignas(64) std::atomic<std::uintptr_t> last_reused{0};
    // Current freelist depth (bounded by config.max_connections and
    // kMaxPooledClients; zero after shutdown).
    ShardedCounter pooled;
    // Post-auth retention guard: every transition into relay, and how many of
    // them still carried ClientHello capacity (must stay zero).
    ShardedCounter relay_transitions;
    ShardedCounter relay_with_hello_capacity;
};

ClientLifecycleTelemetry& client_lifecycle_telemetry() noexcept;

// Upper bound on recycled Client objects kept for reuse. Each object is about
// 500 B, so the freelist costs at most ~4 MiB and is additionally bounded by
// config.max_connections.
inline constexpr std::size_t kMaxPooledClients = 8192;

// Budget headroom kept free for a single event's transient copies.
inline constexpr std::size_t kBudgetHeadroom = 128U * 1024U;

// A Direct DC read event may consume one full kReadBatch plus TLS/queue growth.
// The admission gate reserves this much, not an 8 KiB token, so a pass cannot
// overshoot the reservation by 4x.
inline constexpr std::size_t kDirectReadReservation = kReadBatch + kBudgetHeadroom / 2;

// Client and fallback socket reads must stop admitting data strictly before an
// ME read does. The ME session is shared by every client bound to it: if it is
// paused for budget while clients keep filling the remaining headroom, the
// writer stops receiving, its keepalive window sees no inbound bytes and the
// whole pool member (with all its clients) is failed.
inline constexpr std::size_t kClientReadReservation =
    kReadBatch + kBudgetHeadroom / 2 + 8U * 1024U;

// Test/benchmark-only override for the Direct Telegram DC endpoint. Production
// startup never installs one, so the compiled official address table is used
// unchanged. This exists so local integration tests and the loopback benchmark
// can point the Direct route at a fake DC without touching production config.
struct DirectEndpointOverride {
    std::string host;
    std::uint16_t port{443};
};
void set_direct_endpoint_override(std::optional<DirectEndpointOverride> value);
// Test-only: every automatic masking target (SNI name or tls_domain) dials
// this endpoint instead, so tests never resolve or reach the real domain.
void set_masking_endpoint_override(std::optional<DirectEndpointOverride> value);
// Test-only masking DNS seam, so tests never resolve real names. `resolve`
// replaces io::resolve_numeric_host, `refresh` replaces kFallbackResolveTtl,
// and a nonzero `port` replaces 443 for the automatic (SNI/tls_domain)
// targets. Production never installs it.
struct MaskingResolveHooks {
    std::function<std::optional<std::string>(const std::string&)> resolve;
    std::chrono::milliseconds refresh{kFallbackResolveTtl};
    std::uint16_t port{0};
    // Replaces the startup delay before the first server-flight probe of each
    // domain (kServerFlightProbeDelayMin plus jitter).
    std::optional<std::chrono::milliseconds> probe_delay;
};
void set_masking_resolve_hooks_for_test(std::optional<MaskingResolveHooks> hooks);

// What FakeTLS can mirror of one TLS 1.3 ServerHello handshake message
// (type 2, 24-bit length, body), parsed from the raw bytes so the extension
// order is the server's own.
struct ServerHelloFacts {
    bool retry{false};       // a HelloRetryRequest (RFC 8446 special random)
    std::uint16_t cipher{0};
    std::uint16_t group{0};  // key_share: selected group (HRR: requested one)
    std::vector<std::uint16_t> extensions;  // types in wire order
};
// nullopt for anything that is not one well-formed ServerHello message.
std::optional<ServerHelloFacts> parse_server_hello(std::span<const std::uint8_t> message);

// Observes the server's handshake messages in order and keeps the final
// ServerHello: a HelloRetryRequest is noted and never taken for it.
struct ServerHelloCapture {
    std::optional<ServerHelloFacts> hello;
    bool retried{false};
    void observe(std::span<const std::uint8_t> message);
};

// The group a server answers when offered X25519MLKEM768 and X25519 shares:
// unknown when the probe could not offer X25519MLKEM768 (OpenSSL without it).
enum class PqAnswer : std::uint8_t { unknown, pq, classical };

// What one probe handshake learned about the real server.
struct ServerProbe {
    // Encrypted first flight as one record body (see measure_server_flight).
    std::size_t flight{0};
    // ApplicationData records that flight came in. FakeTLS can only ever send
    // one (every client reads exactly one); more is visible to an active
    // check comparing the proxy with the real server.
    std::size_t records{0};
    // From its final ServerHello; 0 / empty when it could not be parsed.
    std::uint16_t cipher{0};  // chosen from 1301:1302:1303 offered in that order
    std::uint16_t group{0};
    std::vector<std::uint16_t> extensions;
    bool key_share_first{false};  // key_share(51) before supported_versions(43)
    PqAnswer pq{PqAnswer::unknown};
    bool retried{false};  // the server sent a HelloRetryRequest first
    // Timing of this handshake: TCP connect start -> connected, and the last
    // ClientHello fully written -> first byte of the answer to it (the
    // ServerHello; after a HelloRetryRequest, the answer to the second
    // ClientHello). `processing` is server_processing_time() of the two.
    std::chrono::microseconds connect_rtt{0};
    std::optional<std::chrono::microseconds> hello_latency;
    std::optional<std::chrono::microseconds> processing;
};

// The real server's own processing time before its ServerHello: the
// ClientHello -> ServerHello latency already contains one network round trip,
// which the TCP connect measured; the rest is the server's work (key
// exchange, certificate selection, signature). Clamped at 0, as a noisy RTT
// can exceed the latency.
std::chrono::microseconds server_processing_time(std::chrono::microseconds connect_rtt,
                                                 std::chrono::microseconds hello_latency);

// Summary of the recent processing-time samples of one domain.
struct ServerTiming {
    std::chrono::microseconds low{0};     // p25
    std::chrono::microseconds median{0};  // p50
    std::chrono::microseconds high{0};    // p75
    std::size_t samples{0};
};

// The last kCapacity processing-time samples of one domain (oldest replaced
// first); quantiles interpolate linearly between the sorted samples.
class ServerTimingHistory {
public:
    static constexpr std::size_t kCapacity = 8;
    void add(std::chrono::microseconds sample) noexcept;
    std::size_t size() const noexcept { return size_; }
    // nullopt while empty.
    std::optional<ServerTiming> summary() const;

private:
    std::array<std::chrono::microseconds, kCapacity> samples_{};
    std::size_t next_{0};
    std::size_t size_{0};
};

// How long one FakeTLS ServerHello is held. Manual bounds above 0 win: a
// uniform millisecond draw from [server_hello_delay_min, _max]. Otherwise,
// with server_hello_delay_auto and a measured `timing`, a uniform microsecond
// draw from its [low, high], both capped at Config::kMaxAutoServerHelloDelay
// (`automatic` is then set, also when the draw is 0). Otherwise no delay.
// `draw` is a uniform 32-bit random value.
struct ServerHelloDelayChoice {
    std::chrono::microseconds delay{0};
    bool automatic{false};
};
ServerHelloDelayChoice pick_server_hello_delay(const Config& config,
                                               const std::optional<ServerTiming>& timing,
                                               std::uint32_t draw) noexcept;

// One bounded TLS 1.3 handshake with address:port (SNI `server_name`) that
// offers what the Telegram client offers where it shapes the answer: the
// browser ALPN list, the suites TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
// TLS_CHACHA20_POLY1305_SHA256 in that order, and key shares for
// X25519MLKEM768 and X25519 (supported groups also P-256, P-384). Without
// X25519MLKEM768 in the linked OpenSSL (or with `offer_pq` false) only the
// classical groups are offered and the PQ answer stays unknown.
// The flight is the ApplicationData records the server sends between
// ServerHello and its Finished, expressed as the body length of the one
// record that would carry the same bytes (sum of the bodies plus the headers
// of all records but one), capped at kServerFlightMax. nullopt on any
// failure, a non-TLS-1.3 answer, a flight below kServerFlightMin, after
// `timeout`, or as soon as `cancelled` returns true. Sends close_notify and
// nothing else after the handshake. Blocking: resolver thread (and tests)
// only, never a reactor.
std::optional<ServerProbe> probe_server(const std::string& address, std::uint16_t port,
                                        const std::string& server_name,
                                        std::chrono::milliseconds timeout,
                                        const std::function<bool()>& cancelled = {},
                                        bool offer_pq = true,
                                        const io::ConnectOptions& connect_options = {},
                                        protocol::CertCompression compression = protocol::CertCompression::none);
// probe_server(...)->flight.
std::optional<std::size_t> measure_server_flight(const std::string& address, std::uint16_t port,
                                                 const std::string& server_name,
                                                 std::chrono::milliseconds timeout,
                                                 const std::function<bool()>& cancelled = {});

// Masking-target DNS: one helper thread per runtime, shared by all reactors.
// It keeps the configured names (fallback_host when it is a hostname,
// otherwise tls_domain and every personal tls_domain of the current user
// snapshot) resolved in a keyed cache and refreshes them in the background.
// Reactors only call address(), a short locked map lookup; the lock is never
// held across a lookup. The same thread probes the real server of every
// automatically masked domain (tls_domain and personal ones, at its cached
// address or the test endpoint override) for server_profile(). Owned by
// Runtime::RuntimeState, which starts it before the reactors run and stops it
// when they finish.
class MaskingResolver {
public:
    MaskingResolver(const Config& config, control::UserStore& users);
    ~MaskingResolver();
    MaskingResolver(const MaskingResolver&) = delete;
    MaskingResolver& operator=(const MaskingResolver&) = delete;

    // No thread when no configured target is a hostname.
    void start();
    // Native TLS front: the WEB hosts' real server is mtdd itself, so their
    // flight is measured on 127.0.0.1:`port` (this process). Call before
    // start().
    void set_self_probe(std::vector<std::string> hosts, std::uint16_t port);
    // Waits for at most the one lookup in flight (a probe in flight is
    // cancelled within a poll slice). Idempotent.
    void stop() noexcept;
    // Cached address of `host`, or empty (then the thread is woken to pick up
    // a newly configured name). Never blocks on DNS.
    std::string address(std::string_view host);
    // Advances to the next cached address for `host` after a connect failure
    // against `failed_address`, when multiple addresses were resolved.
    void note_connect_failure(std::string_view host, std::string_view failed_address);

    // The last successful probe of `domain`, or nullopt while unmeasured: the
    // inclusive range of the real server's encrypted first-flight size over
    // its samples, and the ServerHello choices of its first sample (a
    // load-balanced origin may mix stacks; any one observed answer is a real
    // one). A short locked lookup; never blocks on I/O.
    struct ServerShape {
        std::size_t min{0};
        std::size_t max{0};
        std::uint16_t cipher{0};  // 0: not measured
        bool key_share_first{false};
        // Answers a classical group although X25519MLKEM768 is offered
        // (FakeTLS then answers X25519, its only classical shape).
        bool decline_pq{false};
    };
    struct ServerProfile : ServerShape {
        ServerShape chrome;
        ServerShape safari;
        const ServerShape& for_client(protocol::CertCompression compression) const {
            if (compression == protocol::CertCompression::brotli && chrome.min) return chrome;
            if (compression == protocol::CertCompression::zlib && safari.min) return safari;
            return *this;
        }
        // Most ApplicationData records any sample's flight came in (0: unknown).
        std::size_t flight_records{0};
        // Processing time over the domain's last ServerTimingHistory samples
        // (successful probes only); nullopt until one probe succeeded.
        std::optional<ServerTiming> timing;
    };
    std::optional<ServerProfile> server_profile(std::string_view domain);
    // Every probed domain with a measurement, for metrics.
    std::vector<std::pair<std::string, ServerProfile>> server_profiles();
    // Monotonic version bumped whenever probes_ updates a ServerProfile or
    // evicts a domain, so reactors can cache profiles locally lock-free.
    std::uint64_t profiles_version() const noexcept {
        return profiles_version_.load(std::memory_order_acquire);
    }

private:
    using Clock = std::chrono::steady_clock;
    struct Entry {
        std::vector<std::string> addresses;  // last good answers; empty until the first one
        std::size_t next_index{0};
        Clock::time_point next_attempt;
        std::chrono::milliseconds backoff;
    };
    struct Probe {
        Clock::time_point next_attempt;
        std::chrono::milliseconds backoff;
        std::optional<ServerProfile> profile;  // last good measurement
        ServerTimingHistory timing;            // successful probes only
        // Flight record count already reported in the journal (0: none yet).
        std::size_t warned_records{0};
    };
    struct Names {
        std::vector<std::string> resolve;
        std::vector<std::string> probe;
    };
    bool needed() const;
    void run();
    // Thread only: the configured names, or nullopt when unchanged.
    std::optional<Names> configured_names();
    // Thread only: failed optional compression probes fall back to the baseline.
    // `processing` receives the processing time of each handshake.
    std::optional<ServerProfile> probe_profile(const std::string& address, std::uint16_t port,
                                               const std::string& name,
                                               std::vector<std::chrono::microseconds>& processing,
                                               const io::ConnectOptions& connect_options);
    // Thread only, `lock` held on entry and on return (released while the
    // due probe of `name` runs); reschedules it.
    void run_probe(std::unique_lock<std::mutex>& lock, const std::string& name);

    control::UserStore& users_;
    const std::string tls_domain_;
    const std::string fallback_host_;
    const std::uint16_t fallback_port_;
    const bool masking_;
    io::ConnectOptions probe_connect_options_;
    std::function<std::vector<std::string>(const std::string&)> resolve_;
    std::chrono::milliseconds refresh_{kFallbackResolveTtl};
    std::chrono::milliseconds retry_min_{kMaskingResolveRetryMin};
    std::optional<std::chrono::milliseconds> probe_delay_;
    std::uint16_t probe_port_{443};
    std::vector<std::string> self_hosts_;
    std::uint16_t self_port_{0};
    // configured_names() state (thread only).
    std::shared_ptr<const control::UserSnapshot> names_snapshot_;
    bool names_overridden_{false};
    bool names_valid_{false};

    std::mutex mutex_;
    std::condition_variable wake_;
    std::unordered_map<std::string, Entry> entries_;  // guarded by mutex_
    std::unordered_map<std::string, Probe> probes_;   // guarded by mutex_
    std::atomic<std::uint64_t> profiles_version_{1};
    bool kicked_{false};                              // guarded by mutex_
    bool stop_{false};                                // guarded by mutex_
    std::atomic<bool> cancel_{false};                 // stop_ for a probe in flight
    std::thread thread_;
};

// Test-only fault injection. Production never calls these; they let the local
// tests prove failure paths without touching sockets or real crypto.
//
// The Direct hook is a process-global counter: a single injected fault fires in
// exactly one reactor, which is deterministic while workers == 1. Tests that
// need a specific reactor use the per-reactor hook below.
void set_direct_event_throw_for_test(int count);
// The next `count` ring reads find no buffer budget.
// Returns how many refusals of the previous call were left.
int set_ring_read_refusals_for_test(int count);
bool consume_direct_event_throw_for_test();
void set_remote_close_push_failure_for_test(int count);
bool consume_remote_close_push_failure_for_test();

// Test-only fatal-reactor injection. Arms the reactor with `worker_index` to
// throw a synthetic std::runtime_error from its 150 ms housekeeping tick, which
// exercises the "one reactor dies, every reactor stops, run() rethrows"
// contract. Per-reactor so it stays deterministic with N > 1. Production never
// calls it; the arm flag is a single relaxed atomic per reactor slot.
void set_reactor_fatal_for_test(int worker_index);
bool consume_reactor_fatal_for_test(std::size_t worker_index) noexcept;
void clear_reactor_fatal_for_test() noexcept;

// Bounded observation of the Direct EOF/FIN drain branch. Incremented when the
// FIN sweep performs the explicit direct_out pump.
struct DirectDrainTelemetry {
    std::atomic<std::uint64_t> pumps{0};
};
DirectDrainTelemetry& direct_drain_telemetry() noexcept;

// Single-consumer coalescing gate for queued Direct client->DC writes. Marking is
// idempotent: all records read in one reactor event become one pending flush.
// Clearing before the flush means a would-block retry is driven by EPOLLOUT,
// not an immediate spin or a second flush in the same event.
class DirectFlushGate {
public:
    void mark() noexcept { pending_ = true; }
    [[nodiscard]] bool take() noexcept {
        const bool was_pending = pending_;
        pending_ = false;
        return was_pending;
    }
    void clear() noexcept { pending_ = false; }
    [[nodiscard]] bool pending() const noexcept { return pending_; }

private:
    bool pending_{false};
};

// The ME layer wraps an inner MTProto message in 96 bytes of RPC header and
// frame padding. The client decoder limit is deliberately lower than
// config.max_frame_bytes so that a maximum client message always fits the ME
// frame budget instead of failing after it has been accepted.
inline constexpr std::size_t kMeFrameOverhead = 96;
// Frame length/CRC/CBC padding beyond the RPC header, used by both the C2S
// admission check and the encode-time budget check.
inline constexpr std::size_t kMeEncodeOverhead = 112;
// RPC_CLOSE_CONN payload is 12 bytes; with the 8-byte frame header, 4-byte CRC
// and CBC padding the encoded frame is exactly 32 bytes. Admitting this size
// before encode_close() keeps write_seq/CBC atomic if the frame cannot be
// staged.
inline constexpr std::size_t kEncodedCloseFrameBytes = 32;
// RPC_PING payload is 12 bytes and, like RPC_CLOSE_CONN, is padded to exactly
// 32 encoded bytes. The same pre-encode capacity admission applies: a ping must
// never advance write_seq/CBC if its frame cannot be staged.
inline constexpr std::size_t kEncodedPingFrameBytes = 32;
// ME connections whose requests are encrypted together. More than the CPU runs
// side by side, so that a short stream makes room for the next one.
inline constexpr std::size_t kMeSealBatch = 32;
// When the writer is full, do not busy-poll the ping deadline; retry shortly.
// A PONG clears unanswered_pings but only the ids up to its own, so a peer that
// answers one ping of several would grow the pending deque for the lifetime of
// the connection. Keep the last samples (about 400 s at the default cadence).
inline constexpr std::size_t kMePingHistory = 16;
inline constexpr std::chrono::milliseconds kPingBusyRetry{200};
inline constexpr std::size_t kDecoderHeadroom = 128;
inline constexpr std::uint8_t kMeFirstReplySlots = 8;
inline constexpr std::uint8_t kMeFirstReplyUnsampled = kMeFirstReplySlots;
inline constexpr std::uint8_t kMeFirstReplyUnseen = kMeFirstReplySlots + 1;
inline constexpr std::chrono::seconds kMeFirstReplyMaxAge{10};
// A short, soft new-client preference, independent of the ME PING and
// destructive stall timers. One delayed client is insufficient evidence.
inline constexpr std::chrono::seconds kMeFirstReplySlowAge{3};
inline constexpr std::chrono::seconds kMeFirstReplyFastProofAge{3};

// Test-only override for the ME keepalive cadence. Production startup leaves it
// empty, so the compiled 25 s +/- 5 s policy is used unchanged. Tests must not
// wait 25 seconds for a liveness decision.
struct MePingTuning {
    std::chrono::milliseconds interval{25000};
    std::chrono::milliseconds jitter{5000};
    std::size_t max_unanswered{3};
    // Slow-writer containment. A ready writer whose newest PONG sample, or whose
    // oldest unanswered ping, is at least `slow_rtt` is "slow". One that stays
    // slow for `slow_evict_after` is retired from new-client admission and given
    // `slow_drain` for its bound clients, while the pool dials a replacement.
    // The shared stream is head-of-line blocked, so every client on such a
    // writer suffers together; averaging it into a DC gauge only hid it.
    std::chrono::milliseconds slow_rtt{3000};
    std::chrono::milliseconds slow_evict_after{60000};
    std::chrono::milliseconds slow_drain{20000};
    std::chrono::milliseconds slow_evict_gap{10000};
};
void set_me_ping_tuning_for_test(std::optional<MePingTuning> value);
MePingTuning me_ping_tuning();

// Metadata replacement grace period. Endpoint-only changes may keep clients
// receiving replies for a bounded extra interval. A secret change or DC removal
// always uses the hard deadline. Tests shorten this period.
inline constexpr std::chrono::seconds kMeDrainDeadline{300};
void set_me_drain_deadline_for_test(std::optional<std::chrono::seconds> value);
std::chrono::seconds me_drain_deadline();

using ConnId = protocol::MiddleEndSession::ConnId;

// Normalized peer key: first 16 bytes of Endpoint::wire20(). IPv4 is the
// IPv4-mapped form, so native IPv4 and IPv4-mapped IPv6 share one key; ports
// are ignored. Native IPv6 stays distinct.
using IpKey = std::array<std::uint8_t, 16>;

// Unique-IP counting key: IPv4 and IPv4-mapped addresses stay as they are; any
// other IPv6 address collapses to its /64, because privacy-address rotation
// hands one device many interface identifiers inside one prefix. Applied only
// at the counting boundary (make_ip_key), never to the stored peer address.
inline IpKey collapse_ip_key(IpKey key) noexcept {
    constexpr std::array<std::uint8_t, 12> mapped_prefix{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (std::equal(mapped_prefix.begin(), mapped_prefix.end(), key.begin())) return key;
    std::fill(key.begin() + 8, key.end(), std::uint8_t{0});
    return key;
}

struct IpKeyHash {
    std::size_t operator()(const IpKey& key) const noexcept {
        std::uint64_t lo = 0;
        std::uint64_t hi = 0;
        std::memcpy(&lo, key.data(), sizeof(lo));
        std::memcpy(&hi, key.data() + sizeof(lo), sizeof(hi));
        std::uint64_t hash = lo ^ (hi * 0x9e3779b97f4a7c15ULL);
        hash ^= hash >> 30;
        hash *= 0xbf58476d1ce4e5b9ULL;
        hash ^= hash >> 27;
        hash *= 0x94d049bb133111ebULL;
        hash ^= hash >> 31;
        return static_cast<std::size_t>(hash);
    }
};

struct ConnIdHash {
    std::size_t operator()(const ConnId& id) const noexcept {
        static_assert(sizeof(ConnId) == sizeof(std::uint64_t));
        std::uint64_t word = 0;
        std::memcpy(&word, id.data(), sizeof(word));
        word ^= word >> 30;
        word *= 0xbf58476d1ce4e5b9ULL;
        word ^= word >> 27;
        word *= 0x94d049bb133111ebULL;
        word ^= word >> 31;
        return static_cast<std::size_t>(word);
    }
};

// Flat open-addressed power-of-two table mapping 8-byte ConnId -> Value*
// with backward-shift deletion (no tombstones, no per-node heap allocations).
template <typename ValuePtr>
class ConnClientMap {
public:
    struct Slot {
        ConnId first{};
        ValuePtr second{nullptr};
        bool occupied{false};
    };
    using iterator = Slot*;
    using const_iterator = const Slot*;

    iterator end() noexcept { return nullptr; }
    const_iterator end() const noexcept { return nullptr; }
    std::size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }

    iterator find(const ConnId& key) noexcept {
        if (slots_.empty()) return nullptr;
        const std::size_t mask = slots_.size() - 1U;
        std::size_t pos = ConnIdHash{}(key) & mask;
        while (slots_[pos].occupied) {
            if (slots_[pos].first == key) return &slots_[pos];
            pos = (pos + 1U) & mask;
        }
        return nullptr;
    }

    const_iterator find(const ConnId& key) const noexcept {
        if (slots_.empty()) return nullptr;
        const std::size_t mask = slots_.size() - 1U;
        std::size_t pos = ConnIdHash{}(key) & mask;
        while (slots_[pos].occupied) {
            if (slots_[pos].first == key) return &slots_[pos];
            pos = (pos + 1U) & mask;
        }
        return nullptr;
    }

    std::size_t count(const ConnId& key) const noexcept {
        return find(key) != nullptr ? 1U : 0U;
    }

    std::pair<iterator, bool> try_emplace(const ConnId& key, ValuePtr value) {
        if (iterator existing = find(key); existing != nullptr) {
            return {existing, false};
        }
        if ((size_ + 1U) * 2U > slots_.size()) {
            rehash(slots_.empty() ? 16U : slots_.size() * 2U);
        }
        const std::size_t mask = slots_.size() - 1U;
        std::size_t pos = ConnIdHash{}(key) & mask;
        while (slots_[pos].occupied) {
            pos = (pos + 1U) & mask;
        }
        slots_[pos] = Slot{key, value, true};
        ++size_;
        return {&slots_[pos], true};
    }

    std::pair<iterator, bool> emplace(const ConnId& key, ValuePtr value) {
        return try_emplace(key, value);
    }

    std::size_t erase(const ConnId& key) noexcept {
        if (slots_.empty()) return 0;
        const std::size_t mask = slots_.size() - 1U;
        std::size_t pos = ConnIdHash{}(key) & mask;
        while (slots_[pos].occupied) {
            if (slots_[pos].first == key) {
                --size_;
                std::size_t hole = pos;
                std::size_t cur = (hole + 1U) & mask;
                while (slots_[cur].occupied) {
                    const std::size_t home = ConnIdHash{}(slots_[cur].first) & mask;
                    if (((cur - home) & mask) >= ((cur - hole) & mask)) {
                        slots_[hole] = slots_[cur];
                        hole = cur;
                    }
                    cur = (cur + 1U) & mask;
                }
                slots_[hole].occupied = false;
                slots_[hole].second = nullptr;
                return 1U;
            }
            pos = (pos + 1U) & mask;
        }
        return 0;
    }

    void clear() noexcept {
        for (auto& slot : slots_) {
            slot.occupied = false;
            slot.second = nullptr;
        }
        size_ = 0;
    }

private:
    void rehash(std::size_t new_cap) {
        std::vector<Slot> fresh(new_cap);
        const std::size_t mask = new_cap - 1U;
        for (const auto& s : slots_) {
            if (!s.occupied) continue;
            std::size_t pos = ConnIdHash{}(s.first) & mask;
            while (fresh[pos].occupied) {
                pos = (pos + 1U) & mask;
            }
            fresh[pos] = s;
        }
        slots_.swap(fresh);
    }

    std::vector<Slot> slots_;
    std::size_t size_{0};
};

// ClientHello admission state kept per reactor (no locks). With SO_REUSEPORT
// the kernel may spread one address over several reactors, so each of them
// learns hints and counts failures on its own; the bounds are per reactor.
inline constexpr std::size_t kHelloHintEntries = 4096;
inline constexpr std::size_t kHelloFailureEntries = 4096;
// An address with this many failed authentications (every candidate key
// missed) in the sliding window is throttled: its hellos are tried against the
// keys hinted for that address and prefix only, and against every key once per
// Config::hello_throttle_scan_interval.
inline constexpr std::uint32_t kHelloThrottleFailures = 16;
inline constexpr std::chrono::seconds kHelloThrottleWindow{60};
// At most this many such full scans per second and reactor, however many
// addresses are throttled: a scanner with many addresses gets no more CPU.
inline constexpr std::uint32_t kHelloThrottledScansPerSecond = 8;
// Revoked secrets tried after every active key missed (newest first).
inline constexpr std::size_t kMaxRevokedKeys = 256;

// Hint keys: the address itself, and its /24 (IPv4) or /56 (IPv6) prefix.
inline IpKey hello_ip_key(const std::array<std::uint8_t, 20>& wire) noexcept {
    IpKey key{};
    std::copy_n(wire.begin(), key.size(), key.begin());
    return key;
}
IpKey hello_ip_key(const protocol::Endpoint& peer) noexcept;
IpKey hello_prefix_key(const IpKey& ip) noexcept;

// Fixed-capacity IpKey -> Value map: 4-way set-associative, the least
// recently written way of a full set is replaced. Storage is allocated on the
// first write. The set index is a keyed mix, so remote addresses cannot aim at
// one set to push out a chosen entry. Single-threaded.
template <typename Value>
class BoundedIpMap {
public:
    static constexpr std::size_t kWays = 4;

    explicit BoundedIpMap(std::size_t capacity = 4096, std::uint64_t seed = 0) noexcept
        : sets_(std::bit_floor(std::max<std::size_t>(1, capacity / kWays))), seed_(seed) {}

    void set_seed(std::uint64_t seed) noexcept { seed_ = seed; }

    Value* find(const IpKey& key) noexcept {
        if (slots_.empty()) return nullptr;
        Slot* set = &slots_[set_of(key) * kWays];
        for (std::size_t way = 0; way < kWays; ++way) {
            if (set[way].stamp != 0 && set[way].key == key) return &set[way].value;
        }
        return nullptr;
    }
    // The entry for `key`, created value-initialized when absent.
    Value& upsert(const IpKey& key) {
        if (slots_.empty()) slots_.resize(sets_ * kWays);
        Slot* set = &slots_[set_of(key) * kWays];
        Slot* victim = &set[0];
        for (std::size_t way = 0; way < kWays; ++way) {
            Slot& slot = set[way];
            if (slot.stamp != 0 && slot.key == key) {
                slot.stamp = ++clock_;
                return slot.value;
            }
            if (victim->stamp != 0 && (slot.stamp == 0 || slot.stamp < victim->stamp)) {
                victim = &slot;
            }
        }
        if (victim->stamp == 0) ++size_;
        victim->key = key;
        victim->stamp = ++clock_;
        victim->value = Value{};
        return victim->value;
    }
    std::size_t size() const noexcept { return size_; }
    std::size_t capacity() const noexcept { return sets_ * kWays; }

private:
    struct Slot {
        IpKey key{};
        std::uint64_t stamp{0};  // 0 = empty; else last write order
        Value value{};
    };
    std::size_t set_of(const IpKey& key) const noexcept {
        std::uint64_t lo = 0;
        std::uint64_t hi = 0;
        std::memcpy(&lo, key.data(), sizeof(lo));
        std::memcpy(&hi, key.data() + sizeof(lo), sizeof(hi));
        std::uint64_t hash = (lo ^ seed_) ^ (hi * 0x9e3779b97f4a7c15ULL);
        hash ^= hash >> 30;
        hash *= 0xbf58476d1ce4e5b9ULL;
        hash ^= hash >> 27;
        hash *= 0x94d049bb133111ebULL;
        hash ^= hash >> 31;
        return static_cast<std::size_t>(hash) & (sets_ - 1U);
    }

    std::size_t sets_;
    std::uint64_t seed_;
    std::uint64_t clock_{0};
    std::size_t size_{0};
    std::vector<Slot> slots_;
};

// The users that last authenticated from an address, most recent first
// (hashes of their names: user indices change with every snapshot, and a
// collision only reorders keys; 0 = empty). Several users share one address
// behind a CGNAT or a home router, and each of them stays hinted.
inline constexpr std::size_t kHelloHintUsers = 4;
struct HelloHint {
    std::array<std::uint64_t, kHelloHintUsers> users{};

    // Moves `user` to the front; a new one pushes out the least recent.
    void note(std::uint64_t user) noexcept {
        std::size_t at = users.size() - 1;
        for (std::size_t i = 0; i < users.size(); ++i) {
            if (users[i] == user || users[i] == 0) {
                at = i;
                break;
            }
        }
        for (std::size_t i = at; i > 0; --i) users[i] = users[i - 1];
        users[0] = user;
    }
};
// Failed authentications of one address, in fixed windows of
// kHelloThrottleWindow; the previous window decays linearly. `scanned_ms`:
// when every key was last tried for it (steady clock, ms; 0 = never).
struct HelloFailures {
    std::uint64_t window{0};
    std::uint32_t current{0};
    std::uint32_t previous{0};
    std::int64_t scanned_ms{0};
};

// FNV-1a over a 32-byte digest (SkewSeenCache).
struct ReplayHash {
    std::size_t operator()(const std::array<std::uint8_t, 32>& key) const noexcept {
        std::uint64_t hash = 0xcbf29ce484222325ULL;
        for (const auto byte : key) {
            hash ^= byte;
            hash *= 0x100000001b3ULL;
        }
        return static_cast<std::size_t>(hash);
    }
};

// Sharded set-associative replay set (see kReplayCapacity). Each bucket holds
// kReplayBucketSlots slots of {first 16 bytes of the canonical HMAC, expiry
// tick in seconds}; an empty or expired slot is free. The bucket is chosen by
// a per-process keyed mix of HMAC bytes 16..23, so a client cannot aim its
// hellos at a victim's bucket. `duplicate` is exact for every key still held.
class ReplayCache {
public:
    // evicted: accepted, after dropping the live entry that expires soonest.
    enum class Outcome : std::uint8_t { accepted, evicted, duplicate };

    explicit ReplayCache(std::size_t capacity = kReplayCapacity);
    ~ReplayCache();
    ReplayCache(const ReplayCache&) = delete;
    ReplayCache& operator=(const ReplayCache&) = delete;

    Outcome insert(const std::array<std::uint8_t, 32>& key,
                   std::chrono::steady_clock::time_point now);
    // Frees expired slots of the next slice of buckets (a full pass every
    // kReplayShards calls), so size() follows retention without a full scan.
    void evict(std::chrono::steady_clock::time_point now);
    // Occupied slots, expired ones included until reused or swept.
    std::size_t size() const noexcept;
    std::size_t capacity() const noexcept { return buckets_ * kReplayBucketSlots; }
    bool empty() const noexcept { return size() == 0; }
    // Live entries dropped to make room since construction.
    std::uint64_t evicted() const noexcept { return evicted_.load(std::memory_order_relaxed); }
    // Applies to entries inserted afterwards.
    void set_retention(std::chrono::seconds retention) noexcept;
    std::chrono::seconds retention() const noexcept {
        return std::chrono::seconds(retention_.load(std::memory_order_relaxed));
    }

private:
    struct Bucket {
        std::array<std::uint32_t, kReplayBucketSlots> expiry;  // 0 = never used
        std::array<std::array<std::uint8_t, 16>, kReplayBucketSlots> keys;
    };
    struct alignas(64) Shard {
        std::mutex mutex;
        std::atomic<std::uint32_t> used{0};
    };

    std::uint32_t tick(std::chrono::steady_clock::time_point now) const noexcept;
    std::size_t bucket_of(const std::array<std::uint8_t, 32>& key) const noexcept;
    Shard& shard_of(std::size_t bucket) const noexcept {
        return shards_[bucket / buckets_per_shard_];
    }

    std::size_t buckets_;
    std::size_t buckets_per_shard_;
    std::size_t shard_count_;
    std::uint64_t seed_;
    std::chrono::steady_clock::time_point base_;
    Bucket* table_{nullptr};
    std::unique_ptr<Shard[]> shards_;
    std::atomic<std::uint32_t> retention_{static_cast<std::uint32_t>(kReplayRetention.count())};
    std::atomic<std::uint64_t> evicted_{0};
    std::atomic<std::size_t> sweep_cursor_{0};
};

// Public ClientHello digests (record bytes 11..43) of valid-secret hellos
// rejected for clock skew. A mis-clocked client sends a fresh random on every
// attempt; a repeat is a stale replay. At capacity the oldest entry is evicted,
// so a full set only fails open toward counting, never refuses a connection.
inline constexpr std::chrono::minutes kSkewSeenRetention{30};
inline constexpr std::size_t kSkewSeenCapacity = 65536;

class SkewSeenCache {
public:
    // True on the first sighting within the retention, false on a repeat.
    bool insert(const std::array<std::uint8_t, 32>& digest,
                std::chrono::steady_clock::time_point now);

private:
    std::mutex mutex_;
    std::unordered_map<std::array<std::uint8_t, 32>, std::chrono::steady_clock::time_point,
                       ReplayHash>
        entries_;
    std::deque<std::pair<std::array<std::uint8_t, 32>, std::chrono::steady_clock::time_point>>
        order_;
};

// Coarse client platform (see platform.cpp for the reference fingerprints).
enum class Platform : std::uint8_t { undefined, apple, android, linux_desktop, windows };
enum class SynLayout : std::uint8_t { other, linux_stack, apple_stack, windows_stack };
enum class TlsTemplate : std::uint8_t { other, safari, chrome };
struct SynPrint {
    bool valid{false};
    std::uint8_t ttl{0};
    std::uint16_t window{0};
    std::uint16_t mss{0};
    std::int8_t wscale{-1};
    bool timestamps{false};
    SynLayout layout{SynLayout::other};
};
const char* platform_name(Platform platform) noexcept;
// `syn` is what TCP_SAVED_SYN returns: the IP header followed by the TCP header.
SynPrint parse_saved_syn(std::span<const std::uint8_t> syn) noexcept;
// `record` is the whole ClientHello TLS record, header included.
TlsTemplate classify_client_hello(std::span<const std::uint8_t> record) noexcept;
Platform classify_platform(const SynPrint& syn, TlsTemplate tls) noexcept;

// Config::watch_ips entry: IPv4 is stored IPv4-mapped, its prefix offset by 96.
struct WatchNet {
    std::array<std::uint8_t, 16> address{};
    std::uint8_t prefix{128};
};
std::optional<WatchNet> parse_watch_net(std::string_view text);
bool watch_net_contains(const WatchNet& net, const protocol::Endpoint& peer) noexcept;

// Per-IP suspicious-behaviour table (suspects.cpp), shared by all reactors.
// Touched on connection events only (accept, handshake outcome, close), never
// per packet. Sharded by address; bounded with FIFO eviction.
class SuspectTable {
public:
    using Clock = std::chrono::steady_clock;
    using Signal = control::SuspectSignal;
    struct Context {
        const protocol::Endpoint* peer{nullptr};
        const SynPrint* syn{nullptr};
        Platform platform{Platform::undefined};
        TlsTemplate tls{TlsTemplate::other};
        std::string_view user;
        std::string_view sni;
        std::string_view ja4;
    };
    struct Recorded {
        double score{0};
        std::uint32_t matches{0};
        bool crossed_watch{false};  // first time at or above the watch score
        std::string signals;        // "probe_session,raw_obfuscated2"
    };
    struct Seen {
        bool known{false};
        double score{0};
        bool repeat_visit{false};  // this accept starts another short visit (G)
    };

    explicit SuspectTable(std::size_t capacity = 65536);
    // A connection from `peer` presented a non-zero auth_key_id: a real
    // client. Lock-free hashed slot, plus a flag on an existing entry.
    void mark_real(const protocol::Endpoint& peer, Clock::time_point now);
    bool recently_real(const protocol::Endpoint& peer, Clock::time_point now) const noexcept;
    // Global budget for automatic per-stage logging: false once
    // kWatchPerMinute connections were put under watch this minute.
    bool watch_budget(Clock::time_point now) noexcept;
    Recorded record(const Context& context, Signal signal, Clock::time_point now,
                    std::int64_t unix_now, double watch_score);
    // An accepted connection: counts visits of known addresses, returns the
    // current score. Never creates an entry.
    Seen accept(const protocol::Endpoint& peer, Clock::time_point now);
    double score(const protocol::Endpoint& peer, Clock::time_point now);
    // Multi-mode correlation (D): a FakeTLS session authenticated at
    // `auth_at` and closing now; true when the same address sent raw
    // obfuscated2 within 3 s of it. Also records the session length (G).
    bool close_session(const protocol::Endpoint& peer, Clock::time_point auth_at,
                       Clock::time_point now);
    std::vector<control::Statistics::SuspectInfo> list(Clock::time_point now,
                                                       std::int64_t unix_now,
                                                       double watch_score, double ban_score);
    void prune(Clock::time_point now, std::chrono::hours ttl);
    static double score_of(const std::array<std::uint32_t, control::kSuspectSignals>& hits,
                           double age_hours, bool real = false) noexcept;
    static constexpr std::uint32_t kWatchPerMinute = 30;
    static constexpr std::size_t kRealSlots = 1U << 16;

private:
    struct Entry {
        std::array<std::uint32_t, control::kSuspectSignals> hits{};
        Clock::time_point first{};
        Clock::time_point last{};
        Clock::time_point last_visit{};
        Clock::time_point last_raw{};       // last raw obfuscated2 (C)
        std::int64_t first_unix{0};
        std::int64_t last_unix{0};
        std::uint32_t visits{0};
        std::chrono::seconds longest_session{0};
        std::uint64_t sequence{0};
        bool watch_reported{false};
        bool real{false};
        protocol::Endpoint peer{};
        SynPrint syn{};
        Platform platform{Platform::undefined};
        TlsTemplate tls{TlsTemplate::other};
        std::string user;
        std::string sni;
        std::string ja4;
    };
    struct Shard {
        std::mutex mutex;
        std::unordered_map<IpKey, Entry, IpKeyHash> entries;
        std::deque<std::pair<IpKey, std::uint64_t>> order;
        std::uint64_t sequence{0};
    };
    static constexpr std::size_t kShards = 16;
    Shard& shard_for(const IpKey& key) noexcept;
    std::size_t per_shard_;
    std::array<Shard, kShards> shards_;
    // (32-bit address tag << 32) | minute of the last real session.
    std::unique_ptr<std::atomic<std::uint64_t>[]> real_;
    std::atomic<std::int64_t> watch_minute_{0};
    std::atomic<std::uint32_t> watch_used_{0};
};
IpKey suspect_key(const protocol::Endpoint& peer) noexcept;

// What a non-TLS first segment looks like (B, C or H).
enum class RawProbe : std::uint8_t { secret_text, raw_obfuscated2, junk };
RawProbe classify_raw_probe(std::span<const std::uint8_t> bytes) noexcept;
// `name` is `domain` or a subdomain of it (case-insensitive, trailing dot ok).
bool domain_covers(std::string_view name, std::string_view domain);

// Leading client frames inspected for a non-zero auth_key_id. Key exchange
// (auth_key_id 0) takes a few frames; nothing after the first key is read.
inline constexpr std::uint8_t kDeviceScanFrames = 16;

// Per-user device table for max_devices. A device is identified by the MTProto
// auth_key_id its connections present, per signed DC (Android keeps a separate
// temporary key for media DCs). One app installation keeps one current key per
// signed DC, so the device count is the maximum over DCs. Only keys with an
// open connection hold a slot against the limit: over the limit, the least
// recently seen idle key is displaced, so a device that disconnected frees its
// slot at once and a rotated temporary key does not lock its own device out.
// Idle keys stay listed (and counted in the gauge) for `window`. Touched once
// per connection (admit/release) and by a periodic prune, never per packet.

class DeviceTable {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kHardCapPerUser = 65536;
    static constexpr std::size_t kHardCapGlobal = 131072;
    enum class Admit : std::uint8_t { ok, limit };
    // Max over DCs of the listed keys, and of the keys with an open connection.
    struct Count {
        std::uint64_t recent{0};
        std::uint64_t connected{0};
    };

    explicit DeviceTable(std::size_t per_user_cap = kHardCapPerUser,
                         std::size_t global_cap = kHardCapGlobal) noexcept
        : per_user_cap_(std::max<std::size_t>(per_user_cap, 1)),
          global_cap_(std::max<std::size_t>(global_cap, 1)) {}

    Admit admit(const std::string& user, std::int16_t dc, std::uint64_t key,
                const protocol::Endpoint& peer, Platform platform, std::uint32_t max_devices,
                Clock::time_point now,
                std::chrono::seconds window, Count& devices, bool* changed = nullptr);
    void release(const std::string& user, std::int16_t dc, std::uint64_t key,
                 Clock::time_point now, std::chrono::seconds window, Count& devices,
                 bool* changed = nullptr);
    // The keys of one user, for GET /v1/users/{name}/devices.
    std::vector<control::Statistics::DeviceInfo> list(const std::string& user,
                                                      Clock::time_point now,
                                                      std::chrono::seconds window);
    // Drops expired keys; reports the device count of every known user.
    void prune(Clock::time_point now, std::chrono::seconds window,
               std::vector<std::pair<std::string, Count>>& counts);

private:
    static constexpr std::size_t kShards = 32;
    struct Key {
        std::uint64_t auth_key_id{0};
        std::int16_t dc{0};
        bool operator==(const Key&) const = default;
    };
    struct KeyHash {
        std::size_t operator()(const Key& key) const noexcept {
            return static_cast<std::size_t>(key.auth_key_id ^
                                            (static_cast<std::uint64_t>(
                                                 static_cast<std::uint16_t>(key.dc)) *
                                             0x9e3779b97f4a7c15ULL));
        }
    };
    // Idle keys (no open connection) of one user on one DC, least recently
    // seen first: a key is appended when its last connection closes, so the
    // list is ordered by Entry::last up to the clock skew between reactors.
    using IdleList = std::list<Key>;
    struct GlobalIdle {
        // Points into Shard::users key (std::unordered_map guarantees node/key
        // pointer stability until that user is erased, which only happens once
        // all of its keys — and thus its GlobalIdle nodes — are gone).
        const std::string* user{nullptr};
        Key key;
    };
    using GlobalIdleList = std::list<GlobalIdle>;
    struct Entry {
        std::uint32_t open{0};
        Clock::time_point last{};
        protocol::Endpoint peer{};
        Platform platform{Platform::undefined};
        IdleList::iterator idle{};             // valid only while open == 0
        GlobalIdleList::iterator global_idle{};  // valid only while open == 0
    };
    using Keys = std::unordered_map<Key, Entry, KeyHash>;
    struct PerDc {
        Count count;
        IdleList idle;
    };
    // Keys of one user plus per-DC counts kept incrementally: admit/release
    // run on every connection and must not scan all keys of the user (a
    // shared pool user holds tens of thousands of them). Expiry pops only the
    // expired head of each idle list, so prune(), list() and admit() at the
    // limit cost O(expired keys), never O(keys), under the shard mutex.
    // Between prunes the "recent" count may still include keys expired since
    // the last pass.
    struct UserKeys {
        Keys keys;
        std::unordered_map<std::int16_t, PerDc> per_dc;
    };
    struct alignas(64) Shard {
        std::mutex mutex;
        std::unordered_map<std::string, UserKeys> users;
        GlobalIdleList global_idle;
    };
    static std::size_t shard_index(std::string_view user) noexcept;
    void erase_key(Shard& shard, UserKeys& user, Keys::iterator it);
    void expire(Shard& shard, UserKeys& user, PerDc& dc, Clock::time_point now,
                std::chrono::seconds window);
    static Count total(const UserKeys& user);
    Count prune_locked(Shard& shard, UserKeys& user, Clock::time_point now,
                       std::chrono::seconds window);
    bool evict_one_user_idle(Shard& shard, UserKeys& user, PerDc& preferred_dc);
    bool evict_one_shard_idle(Shard& shard);
    bool evict_one_other_shard_idle(std::size_t skip_shard);

    std::size_t per_user_cap_{kHardCapPerUser};
    std::size_t global_cap_{kHardCapGlobal};
    std::array<Shard, kShards> shards_;
    alignas(64) std::atomic<std::size_t> total_keys_{0};
};

// State shared by all reactors. Hot-path relay traffic never touches this
// object; only admission (connection/handshake reservation, replay cache,
// unique-IP accounting) and shutdown coordination do.
// Process-wide spacing of max-age closes per client address: one close per
// address, then that address waits until the caller's drawn `until`, so a
// device's sessions are retired one at a time across all reactors.
inline constexpr std::chrono::seconds kMaxAgeSpacingMin{30};
inline constexpr std::chrono::seconds kMaxAgeSpacingMax{90};
class MaxAgeGate {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kMaxEntries = 65536;
    // True when `ip` may retire a session now; it is then held until `until`.
    bool try_take(const IpKey& ip, Clock::time_point now, Clock::time_point until) {
        const std::lock_guard lock{mutex_};
        const auto found = next_.find(ip);
        if (found != next_.end()) {
            if (now < found->second) return false;
            found->second = until;
            return true;
        }
        if (next_.size() >= kMaxEntries) {
            for (auto it = next_.begin(); it != next_.end();) {
                it = now >= it->second ? next_.erase(it) : std::next(it);
            }
            if (next_.size() >= kMaxEntries) return true;
        }
        next_.emplace(ip, until);
        return true;
    }
    void prune(Clock::time_point now) {
        const std::lock_guard lock{mutex_};
        for (auto it = next_.begin(); it != next_.end();) {
            it = now >= it->second ? next_.erase(it) : std::next(it);
        }
    }
    std::size_t size() const {
        const std::lock_guard lock{mutex_};
        return next_.size();
    }

private:
    mutable std::mutex mutex_;
    std::unordered_map<IpKey, Clock::time_point, IpKeyHash> next_;
};

struct TransparentStringHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view value) const noexcept {
        return std::hash<std::string_view>{}(value);
    }
};

struct TransparentStringEqual {
    using is_transparent = void;
    bool operator()(std::string_view left, std::string_view right) const noexcept {
        return left == right;
    }
};

// Native TLS front (stage 4): shared by every reactor, set before run().
struct WebTlsFront {
    std::unique_ptr<TlsContextHolder> contexts;
    std::vector<std::string> hosts;  // lowercase
    Runtime::WebTlsSink sink;
};

// Own TLS for tls_domain (config own_tls): shared by every reactor, set
// before run(). The plain HTTP of each session goes to config own_tls.site.
struct OwnTlsFront {
    std::unique_ptr<TlsContextHolder> contexts;
};

// server_hello_split: client.chop_left until the first flush decides.
inline constexpr std::uint32_t kChopUndecided = 0xffffffffU;

// How many bytes of a connection's first answer leave as a segment of their
// own under server_hello_split (0: none, send as usual). `head` holds the
// first queued bytes (up to 5), `queued` how many are queued, `draw` a random
// value. "record": a cut inside the first TLS handshake record, at 1..min(256,
// record/2) bytes; "after_record": the whole record (the field test's
// negative control). An answer that is not a TLS handshake record goes as
// usual, and so does an "after_record" one whose record is not all queued.
inline std::size_t server_hello_first_piece(Config::ServerHelloSplit mode, std::span<const std::uint8_t> head,
                                            std::size_t queued, std::uint32_t draw) {
    if (mode == Config::ServerHelloSplit::off || queued == 0 || head.empty() || head[0] != 0x16) return 0;
    if (head.size() > 1 && head[1] != 0x03) return 0;
    if (head.size() < 5) {
        // A record header still on its way (a masked site's answer cut short):
        // whatever is here ends inside the record.
        return mode == Config::ServerHelloSplit::record ? std::min(queued, head.size()) : 0;
    }
    const std::size_t record = 5 + ((static_cast<std::size_t>(head[3]) << 8) | head[4]);
    if (mode == Config::ServerHelloSplit::after_record) return queued >= record ? record : 0;
    const std::size_t cap = std::max<std::size_t>(1, std::min<std::size_t>(256, record / 2));
    return std::min<std::size_t>(queued, 1 + draw % cap);
}

// ServerHello pacing per address (Config::hello_pace_*): GCRA, `burst`
// answers at once, then one per `refill`. Shared by the reactors, so one
// address is paced as a whole whichever reactor accepts it.
class HelloPacer {
public:
    using Clock = std::chrono::steady_clock;
    enum class Verdict { now, wait, drop };
    struct Result {
        Verdict verdict{Verdict::now};
        Clock::duration wait{};
    };
    static constexpr std::size_t kMaxEntries = 65536;

    // Takes the address's next turn: now, after `wait`, or none (drop: the
    // turn is further than wait_max; nothing is reserved then).
    Result admit(const IpKey& key, Clock::time_point now, std::uint32_t burst, Clock::duration refill,
                 Clock::duration wait_max) {
        const std::lock_guard lock{mutex_};
        // Full of live addresses (a spread-out burst): sweep again no sooner
        // than a second later. Until then strangers are answered unpaced, so
        // no handshake pays for a walk over 64K entries under the shared lock.
        if (now >= next_sweep_ || (tat_.size() >= kMaxEntries && now >= next_full_sweep_)) {
            std::erase_if(tat_, [now](const auto& entry) { return entry.second <= now; });
            next_sweep_ = now + std::chrono::seconds(60);
            next_full_sweep_ = now + std::chrono::seconds(1);
            ++sweeps_;
        }
        auto found = tat_.find(key);
        if (found == tat_.end()) {
            // Full of live addresses: answer rather than hold a stranger.
            if (tat_.size() >= kMaxEntries) return {};
            found = tat_.emplace(key, now).first;
        }
        const auto tat = std::max(found->second, now);
        const auto tolerance = refill * static_cast<long>(burst == 0 ? 0 : burst - 1);
        const auto turn = tat - tolerance;
        const auto wait = turn > now ? turn - now : Clock::duration::zero();
        if (wait > wait_max) {
            if (found->second <= now) tat_.erase(found);
            return {Verdict::drop, wait};
        }
        found->second = tat + refill;
        return {wait > Clock::duration::zero() ? Verdict::wait : Verdict::now, wait};
    }
    std::size_t size() {
        const std::lock_guard lock{mutex_};
        return tat_.size();
    }
    std::size_t sweeps() {
        const std::lock_guard lock{mutex_};
        return sweeps_;
    }

private:
    std::mutex mutex_;
    std::unordered_map<IpKey, Clock::time_point, IpKeyHash> tat_;
    Clock::time_point next_sweep_{};
    Clock::time_point next_full_sweep_{};
    std::size_t sweeps_{0};
};

struct SharedState {
    SharedState(std::size_t worker_count, std::size_t budget_per_worker)
        : workers(worker_count == 0 ? 1 : worker_count),
          worker_budget(budget_per_worker),
          client_extra_fds(workers),
          replay(replay_capacity()) {}

    std::atomic<bool> stop{false};
    MaxAgeGate max_age;
    HelloPacer hello_pacer;
    // Non-null when the native TLS front is active.
    std::unique_ptr<WebTlsFront> web_tls;
    // Non-null when own_tls is configured (kernel TLS is then required).
    std::unique_ptr<OwnTlsFront> own_tls;
    // The WEB gateway's loops, run by the reactors: written once, then
    // web_driver_set (release); a reactor reads it only after seeing the flag.
    WebLoopDriver web_driver;
    std::atomic<bool> web_driver_set{false};
    // Wall clock (Unix seconds) when this process's replay cache started
    // empty. A hello signed before it may have been seen by a previous run.
    std::int64_t started_unix{std::chrono::duration_cast<std::chrono::seconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count()};
    // Live-reloadable ME pool tunables (Runtime::set_tunables). Reactors pick
    // them up on their housekeeping tick when the generation changes.
    std::atomic<std::uint32_t> me_clients_per_writer{0};
    std::atomic<std::uint32_t> me_connections_per_dc{0};
    std::atomic<std::uint64_t> tunables_generation{0};
    // Process-wide ME writer cap per signed DC (Config::
    // me_connections_per_dc_total, 0 = none). Read at every non-floor dial,
    // so a reload applies to the next dial without a generation.
    std::atomic<std::uint32_t> me_connections_per_dc_total{0};
    // Live ME writer slots per signed DC across every reactor. A pool member
    // holds its slot (MeWriterSlot) from creation until it leaves the pool,
    // whatever the path (retire, rollback, finalize). The map only grows (one
    // node per DC ever served) and nodes never move, so a reactor resolves
    // the counter once under the mutex and then uses the atomic lock-free.
    std::atomic<std::uint64_t>& me_writer_counter(std::int16_t dc) {
        const std::lock_guard lock{me_writers_mutex};
        return me_writers[dc];
    }
    std::uint64_t me_writers_of(std::int16_t dc) {
        const std::lock_guard lock{me_writers_mutex};
        const auto found = me_writers.find(dc);
        return found == me_writers.end() ? 0 : found->second.load(std::memory_order_relaxed);
    }
    // Takes one slot: a floor slot (cap 0) always succeeds, a capped one only
    // while fewer than `cap` slots are held process-wide.
    static bool reserve_me_writer(std::atomic<std::uint64_t>& counter,
                                  std::uint64_t cap) noexcept {
        if (cap == 0) {
            counter.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        return reserve_below(counter, cap);
    }
    // Live ad-tag override (Runtime::set_ad_tag). The value is read under the
    // mutex only when the generation changed, never per relayed packet.
    std::mutex ad_tag_mutex;
    std::array<std::uint8_t, 16> ad_tag{};
    std::atomic<std::uint64_t> ad_tag_generation{0};
    // Media shaping classes (Config::shaping), indexed by media_class():
    // [0] = media_upload (client -> Telegram), [1] = media_download.
    // Rates and burst are bytes/s and bytes, 0 = off/default. The total rate
    // is split evenly over the users active in the class (active_users), and
    // each user's part over that user's active connections in the class.
    struct MediaShaping {
        std::atomic<std::uint64_t> user_rate{0};
        std::atomic<std::uint64_t> total_rate{0};
        std::atomic<std::uint64_t> burst{0};
        // Bit (-dc - 1) for each selected media DC -1..-5; 0 = all media DCs.
        std::atomic<std::uint32_t> dc_mask{0};
        std::atomic<std::int64_t> active_users{0};
        // Users with a heavy connection in the class, and the last-second
        // payload of the class's light connections (work-conserving split).
        std::atomic<std::int64_t> heavy_users{0};
        std::atomic<std::int64_t> light_bytes{0};
        // The class's process-wide budget (total_rate): every byte of every
        // connection in the class is charged here, so connection churn or
        // pipelined requests cannot multiply the total.
        control::SharedRateBucket total_bucket;
        // Bumped when active_users or the rule changes, so connections in the
        // class recompute their share before the next charge.
        std::atomic<std::uint64_t> generation{0};
        bool selects(std::int16_t dc) const noexcept {
            if (dc >= 0) return false;
            const std::uint32_t mask = dc_mask.load(std::memory_order_relaxed);
            if (mask == 0) return true;
            return dc >= -5 && (mask & (1U << static_cast<unsigned>(-dc - 1))) != 0;
        }
    };
    std::array<MediaShaping, 2> media;
    // Read-mostly flag on its own cache line: true iff any media shaping rate
    // (user_rate or total_rate) is non-zero, letting note_activity() skip
    // reading MediaShaping atomics on every media packet when shaping is off.
    alignas(64) std::atomic<bool> media_shaping_active{false};
    // Let the optional larger socket write decline while the class rules
    // are changing. Ordinary shaping and accounting still use the atomics.
    std::shared_mutex media_shaping_mutex;
    std::atomic<std::uint64_t> media_shaping_revision{1};
    void set_shaping(const ShapingConfig& shaping) noexcept {
        const std::lock_guard lock{media_shaping_mutex};
        const auto apply = [](MediaShaping& target, const MediaShapingRule& rule) {
            std::uint32_t mask = 0;
            for (const auto dc : rule.dcs) {
                if (dc <= -1 && dc >= -5) mask |= 1U << static_cast<unsigned>(-dc - 1);
            }
            // kbit/s -> bytes/s, KiB -> bytes.
            target.user_rate.store(rule.user_kbps * 125U, std::memory_order_relaxed);
            target.total_rate.store(rule.total_kbps * 125U, std::memory_order_relaxed);
            target.burst.store(rule.burst_kib * 1024U, std::memory_order_relaxed);
            target.dc_mask.store(mask, std::memory_order_relaxed);
            target.generation.fetch_add(1, std::memory_order_relaxed);
        };
        apply(media[0], shaping.media_upload);
        apply(media[1], shaping.media_download);
        const bool active = shaping.media_upload.user_kbps != 0 ||
                            shaping.media_upload.total_kbps != 0 ||
                            shaping.media_download.user_kbps != 0 ||
                            shaping.media_download.total_kbps != 0;
        media_shaping_active.store(active, std::memory_order_relaxed);
        media_shaping_revision.fetch_add(1, std::memory_order_release);
    }
    // SIGHUP handler installed before run(); invoked on the signal reactor.
    std::function<void()> reload_hook;
    DeviceTable devices;
    SuspectTable suspects;
    const std::size_t workers;
    const std::size_t worker_budget;
    ClientExtraFdCounts client_extra_fds;
    ReplayCache replay;
    SkewSeenCache skew_seen;

    // Global admission counters. Reservations are CAS loops, so N reactors can
    // enforce one process-wide limit without a per-packet mutex.
    std::atomic<std::uint64_t> connections{0};
    std::atomic<std::uint64_t> handshakes{0};

    // Reactor wake eventfds, written by stop_all(). Guarded because a reactor
    // registers during construction while another may already be running.
    std::mutex wake_mutex;
    std::vector<int> wake_fds;

    // Global unique-IP accounting, 64-way sharded by IpKey hash so concurrent
    // handshakes/closes across reactors (even for one shared user) never
    // serialize on a single mutex. Transparent UserIpKeyView avoids allocating
    // a std::string on lookup.
    static constexpr std::size_t kIpShards = 64;
    struct UserIpKey {
        std::string user;
        IpKey ip{};
        bool operator==(const UserIpKey&) const = default;
    };
    struct UserIpKeyView {
        std::string_view user;
        const IpKey& ip;
    };
    struct UserIpKeyHash {
        using is_transparent = void;
        std::size_t operator()(const UserIpKey& k) const noexcept {
            return std::hash<std::string_view>{}(k.user) ^
                   (IpKeyHash{}(k.ip) * 0x9e3779b97f4a7c15ULL);
        }
        std::size_t operator()(const UserIpKeyView& k) const noexcept {
            return std::hash<std::string_view>{}(k.user) ^
                   (IpKeyHash{}(k.ip) * 0x9e3779b97f4a7c15ULL);
        }
    };
    struct UserIpKeyEqual {
        using is_transparent = void;
        bool operator()(const UserIpKey& a, const UserIpKey& b) const noexcept {
            return a.ip == b.ip && a.user == b.user;
        }
        bool operator()(const UserIpKey& a, const UserIpKeyView& b) const noexcept {
            return a.ip == b.ip && a.user == b.user;
        }
        bool operator()(const UserIpKeyView& a, const UserIpKey& b) const noexcept {
            return a.ip == b.ip && a.user == b.user;
        }
    };
    struct alignas(64) IpShard {
        std::mutex mutex;
        std::unordered_map<IpKey, std::uint32_t, IpKeyHash> unique_ip_counts;
        std::unordered_map<UserIpKey, std::uint32_t, UserIpKeyHash, UserIpKeyEqual>
            user_unique_ip_counts;
        // Same maps restricted to connections that moved >= unique_ip_min_bytes
        // ("active"). Written only when a connection first crosses the threshold
        // and on close, under this shard's mutex.
        std::unordered_map<IpKey, std::uint32_t, IpKeyHash> active_ip_counts;
        std::unordered_map<UserIpKey, std::uint32_t, UserIpKeyHash, UserIpKeyEqual>
            user_active_ip_counts;
    };
    std::array<IpShard, kIpShards> ip_shards;
    IpShard& ip_shard_for(const IpKey& key) noexcept {
        return ip_shards[IpKeyHash{}(key) & (kIpShards - 1)];
    }

    // Number of reactors that have finished finalization. The last one clears
    // shared gauges (unique IPs, replay entries) before the process reports
    // shutdown state.
    std::atomic<std::size_t> exited{0};

    // Test/operations telemetry: accepted clients and replay rejections per
    // reactor, used to prove that SO_REUSEPORT actually distributes work.
    std::array<std::atomic<std::uint64_t>, kMaxWorkers> accepted_per_worker{};
    // Config::accept_steering is in effect (its program is on the listeners).
    std::atomic<bool> accept_steered{false};
    std::array<std::atomic<std::uint64_t>, kMaxWorkers> replay_rejected_per_worker{};

    bool try_connection(std::uint64_t limit) noexcept {
        if (limit == 0) {
            connections.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        return reserve_below(connections, limit);
    }
    void release_connection() noexcept { connections.fetch_sub(1, std::memory_order_relaxed); }
    bool try_handshake(std::uint64_t limit) noexcept {
        if (limit == 0) {
            handshakes.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        return reserve_below(handshakes, limit);
    }
    void release_handshake() noexcept { handshakes.fetch_sub(1, std::memory_order_relaxed); }

    void register_wake(int fd);
    // Removes a reactor's eventfd during teardown. Without this a later
    // stop_all() would write to a closed (possibly reused) descriptor.
    void unregister_wake(int fd) noexcept;
    void stop_all() noexcept;

private:
    std::mutex me_writers_mutex;
    std::map<std::int16_t, std::atomic<std::uint64_t>> me_writers;

    static bool reserve_below(std::atomic<std::uint64_t>& counter,
                              std::uint64_t limit) noexcept {
        std::uint64_t current = counter.load(std::memory_order_relaxed);
        while (current < limit) {
            if (counter.compare_exchange_weak(current, current + 1,
                                              std::memory_order_relaxed,
                                              std::memory_order_relaxed)) {
                return true;
            }
        }
        return false;
    }
};

// SharedState of a reactor constructed without one (a single-reactor
// embedding or a unit test): the shared limits come from `config`.
std::shared_ptr<SharedState> standalone_shared_state(const Config& config);

// One process-wide ME writer slot (SharedState::me_writer_counter), owned by
// the pool member it was taken for. Destruction releases it, so every path a
// member leaves its pool by (retire, failed creation, finalize, reactor
// destruction) returns the slot exactly once. The statistics mirror moves by
// the same +1/-1, which keeps the exported gauge exact under concurrency.
class MeWriterSlot {
public:
    MeWriterSlot() = default;
    MeWriterSlot(std::atomic<std::uint64_t>& counter, control::Statistics& stats,
                 std::int16_t dc) noexcept
        : counter_(&counter), stats_(&stats), dc_(dc) {
        stats_->me_writer_slot(dc_, true);
    }
    ~MeWriterSlot() { release(); }
    MeWriterSlot(const MeWriterSlot&) = delete;
    MeWriterSlot& operator=(const MeWriterSlot&) = delete;
    MeWriterSlot(MeWriterSlot&& other) noexcept
        : counter_(std::exchange(other.counter_, nullptr)),
          stats_(std::exchange(other.stats_, nullptr)), dc_(other.dc_) {}
    MeWriterSlot& operator=(MeWriterSlot&& other) noexcept {
        if (this != &other) {
            release();
            counter_ = std::exchange(other.counter_, nullptr);
            stats_ = std::exchange(other.stats_, nullptr);
            dc_ = other.dc_;
        }
        return *this;
    }
    bool held() const noexcept { return counter_ != nullptr; }
    void release() noexcept {
        if (counter_ == nullptr) return;
        counter_->fetch_sub(1, std::memory_order_relaxed);
        if (stats_ != nullptr) stats_->me_writer_slot(dc_, false);
        counter_ = nullptr;
        stats_ = nullptr;
    }

private:
    std::atomic<std::uint64_t>* counter_{nullptr};
    control::Statistics* stats_{nullptr};
    std::int16_t dc_{0};
};

// Per-worker acceptance counters are part of SharedState; tests read them
// through Runtime::accepted_clients_per_worker()/replay_rejections_per_worker().

} // namespace detail

struct Runtime::Impl {
    struct PipeStream;  // a socketless WEB stream (web_pipe.cpp)
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;

    Impl(const Config& config, control::UserStore& users, control::Statistics& statistics,
         MetadataProvider& metadata, RevisionBarrier& barrier,
         std::shared_ptr<detail::SharedState> shared = nullptr,
         std::size_t worker_index = 0, bool reuse_port = false,
         bool signal_owner = true);
    ~Impl();
    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;

    void run();
    void request_stop() noexcept;
    std::uint16_t port() const noexcept { return port_public_.load(std::memory_order_relaxed); }
    // Classic BPF listener choice for the whole SO_REUSEPORT group. Returns errno.
    int attach_accept_program(std::span<const sock_filter> program) const noexcept;
    std::size_t worker_index() const noexcept { return worker_index_; }

    // ------------------------------------------------------------------
    // Objects
    // ------------------------------------------------------------------
    enum class Kind : std::uint8_t {
        client,
        me,
        listener,
        wake,
        // One-shot CLOCK_MONOTONIC timerfd so epoll_wait can sleep with
        // timeout=-1 instead of churning a kernel hrtimer + WRMSR per wait.
        timer,
        // Cross-thread hand-off queue (inbox_): WEB proxy logical streams.
        inbox,
        // The WEB gateway's event loop run by this reactor (WebLoopDriver).
        web_loop,
        signal,
        fallback_backend,
        direct_backend,
        me_ping
    };

    struct Target {
        Kind kind{Kind::listener};
        void* object{nullptr};
        // For fallback_backend: owner client token. Resolving through clients_
        // avoids dereferencing an object that was closed earlier in a batch.
        std::uint64_t owner{0};
    };

    struct MeConn;

    // Lazy ByteQueue (8 B instead of 80 B inline): keeps optional-like API so
    // idle connections pay only a null pointer when no output queue exists.
    class LazyByteQueue {
        std::unique_ptr<io::ByteQueue> ptr_;

    public:
        explicit operator bool() const noexcept { return ptr_ != nullptr; }
        [[nodiscard]] bool has_value() const noexcept { return ptr_ != nullptr; }
        io::ByteQueue* operator->() noexcept { return ptr_.get(); }
        const io::ByteQueue* operator->() const noexcept { return ptr_.get(); }
        io::ByteQueue& operator*() noexcept { return *ptr_; }
        const io::ByteQueue& operator*() const noexcept { return *ptr_; }
        template <typename... Args>
        io::ByteQueue& emplace(Args&&... args) {
            ptr_ = std::make_unique<io::ByteQueue>(std::forward<Args>(args)...);
            return *ptr_;
        }
        void reset() noexcept { ptr_.reset(); }
    };

    // libstdc++ allocates a map and a block even for an empty deque. Keep even
    // the single-message slot out-of-line so idle connections pay 8 B (not 48 B),
    // while still avoiding a deque allocation for a single queued message.
    class RequestQueue {
        using Message = protocol::TransportDecoder::Message;
        struct Storage {
            std::optional<Message> first;
            std::unique_ptr<std::deque<Message>> overflow;
        };
        std::unique_ptr<Storage> storage_;

    public:
        bool empty() const noexcept { return !storage_ || !storage_->first; }
        bool has_overflow_storage() const noexcept {
            return storage_ != nullptr && storage_->overflow != nullptr;
        }
        const Message& front() const noexcept { return *storage_->first; }

        void push_back(Message&& message) {
            if (!storage_) storage_ = std::make_unique<Storage>();
            if (!storage_->first) {
                storage_->first.emplace(std::move(message));
                return;
            }
            if (!storage_->overflow) storage_->overflow = std::make_unique<std::deque<Message>>();
            storage_->overflow->push_back(std::move(message));
        }

        void pop_front() noexcept {
            if (!storage_) return;
            if (!storage_->overflow || storage_->overflow->empty()) {
                storage_->first.reset();
                return;
            }
            storage_->first.emplace(std::move(storage_->overflow->front()));
            storage_->overflow->pop_front();
        }

        void release_idle() noexcept {
            if (empty()) storage_.reset();
        }
    };

    struct Client {
        // proxy_header: Config::proxy_protocol is on and the PROXY header has
        // not been read yet; `peer` is still the front's socket address.
        // tls_front: a WEB host's real TLS handshake run by mtdd (stage 4).
        enum class Phase : std::uint8_t { proxy_header, tls_hello, tls_handshake, relay, fallback, tls_front };
        enum class Route : std::uint8_t { me, direct };
        enum class DeadlineKind : std::uint8_t {
            handshake,
            wait_me,
            idle,
            fallback_connect,
            fallback_idle,
            // held_server_hello is released when it fires (server_hello_delay_*)
            server_hello_delay,
            // ClientHello still incomplete at hello_masking_timeout: masking
            hello_masking,
            // hello_hold_*: the socket is left unread (zero window) until this
            // fires; then the window opens and the handshake deadlines start.
            hello_hold
        };

        // Cold handshake/diagnostic state. Allocated only while reading the
        // ClientHello, holding ServerHello, or when suspects/ja4/watch_ips
        // needs it; recycled into hs_pool_ on entering Phase::relay.
        struct HandshakeAux {
            std::vector<std::uint8_t> hello;
            std::vector<std::uint8_t> held_server_hello;
            std::string ja4;
            detail::SynPrint syn;
            Time watch_start{};

            void clear() noexcept {
                hello.clear();
                std::vector<std::uint8_t>().swap(hello);
                held_server_hello.clear();
                std::vector<std::uint8_t>().swap(held_server_hello);
                ja4.clear();
                ja4.shrink_to_fit();
                syn = {};
                watch_start = {};
            }
        };

        // Cold ME output / burst / shaping state. Allocated only during active
        // ME reads, queued s2c tails, or active output shaping; returned to
        // burst_pool_ once empty and idle.
        struct BurstState {
            std::vector<std::uint8_t> s2c_wire; // ordered TLS wire not yet queued
            // ME answers for this client decoded during the current ME read,
            // coalesced into open TLS records and written once per read by
            // flush_s2c_batches(). Empty outside read_me().
            protocol::UninitBytes s2c_batch;
            std::size_t s2c_open_record{protocol::FakeTlsConnection::kNoOpenRecord};
            Time me_output_progress_at{};  // oldest write in the most recent qualifying group
            Time me_output_progress_started_at{};
            std::uint64_t me_output_progress_shaping_revision{0};
            std::uint64_t me_output_progress_users_revision{0};
            std::size_t me_output_progress_bytes{0};
            std::size_t me_output_extra_staging{0};
            std::size_t s2c_offset{0};
            std::uint64_t last_large_me_flush_round{0};
            // Media class revision when this backlog of profiled ME output
            // began to fill. Later queued answers retain that revision until drain.
            std::uint64_t me_output_shaping_revision{0};

            void clear() noexcept {
                s2c_wire.clear();
                std::vector<std::uint8_t>().swap(s2c_wire);
                s2c_batch.clear();
                protocol::UninitBytes().swap(s2c_batch);
                s2c_open_record = protocol::FakeTlsConnection::kNoOpenRecord;
                me_output_progress_at = {};
                me_output_progress_started_at = {};
                me_output_progress_shaping_revision = 0;
                me_output_progress_users_revision = 0;
                me_output_progress_bytes = 0;
                me_output_extra_staging = 0;
                s2c_offset = 0;
                last_large_me_flush_round = 0;
                me_output_shaping_revision = 0;
            }
        };

        // 8-byte aligned fields first to eliminate internal padding.
        std::uint64_t token{};
        std::unique_ptr<HandshakeAux> hs;
        std::optional<protocol::FakeTlsConnection> tls;
        std::optional<protocol::TransportDecoder> decoder;
        LazyByteQueue out;
        std::unique_ptr<BurstState> burst;
        RequestQueue c2s;
        std::size_t c2s_capacity{0}; // allocated bytes of c2s message vectors
        std::string user_name;
        std::uint64_t generation{0};
        std::shared_ptr<control::UserMetrics> metrics;
        // Payload not yet added to `metrics` (see detail::PayloadBatch).
        detail::PayloadBatch payload_pending;
        detail::ConnId conn_id{};
        MeConn* me{nullptr};
        Client* me_prev{nullptr};
        Client* me_next{nullptr};
        Time last_activity{};
        Time last_me_payload{};  // matched reply admitted to this client's relay
        std::size_t accounted{0};
        std::size_t accounted_queued{0};
        std::size_t accounted_pending_write{0};
        std::size_t accounted_relay{0};
        std::uint64_t ip_bytes{0};
        Time read_eof_at{};
        Time fin_at{};
        Time reply_wait_since{};
        // Device accounting (max_devices): the first non-zero auth_key_id the
        // connection presents, registered once in SharedState::devices.
        std::uint64_t auth_key_id{0};
        // Suspect detection (suspects.cpp): connection timeline and what the
        // first MTProto frames looked like.
        Time accepted_at{};
        Time auth_at{};            // FakeTLS authenticated, Time{} otherwise
        Time max_age_at{};         // relay_max_age_*: drawn lifetime end, Time{} = none
        // Rate limits and media shaping state. Allocated only for connections
        // subject to a user rate limit or active media shaping class.
        struct RateState {
            std::uint64_t rate_up{0};
            std::uint64_t rate_down{0};
            std::uint64_t burst_up{0};
            std::uint64_t burst_down{0};
            std::uint64_t policy_up{0};
            std::uint64_t policy_down{0};
            std::array<std::uint64_t, 2> media_policy{};
            std::array<bool, 2> media_policy_set{};
            std::int64_t rate_tat_up{0};
            std::int64_t rate_tat_down{0};
            std::uint64_t window_bytes{0};
            std::array<std::uint64_t, 2> rate_window{};
            std::array<bool, 2> rate_window_paused{};
            std::array<bool, 2> rate_pause_own{};
            std::array<bool, 2> demand_heavy{};
            std::array<std::int64_t, 2> demand_light{};
            std::uint64_t precharge_down{0};
            std::uint64_t share_generation{0};
            std::array<std::uint64_t, 2> share_media_generation{};
            std::uint64_t rate_wait_seq{0};
        };
        std::unique_ptr<RateState> rate;
        // Raw-TLS fallback pair state (phase == fallback). `out` is the
        // backend->client queue; c2b is client->backend. Most connections
        // never fall back, so it lives outside Client and fb() creates it on
        // first use; a recycled Client frees it.
        struct FallbackLink {
            detail::ClientExtraFd backend;
            std::uint64_t backend_token{0};
            std::optional<io::ByteQueue> c2b;
            std::uint32_t backend_armed{0};
            bool backend_connecting{false};
            bool backend_eof{false};
            bool backend_fin_pending{false};
            Time backend_fin_at{};
            bool backend_budget_paused{false};
            bool backend_write_shutdown{false};
            bool client_write_shutdown{false};
            bool fallback_tracked{false};
            // SOCKS5 upstream handshake of the masking socket; the socket
            // counts as connecting until it is Done.
            std::unique_ptr<protocol::Socks5Client> backend_socks;
            // Target hostname and resolved address for rotating on connect failure.
            std::string target_host;
            std::string target_address;
        };
        std::unique_ptr<FallbackLink> fallback_link;
        // Direct Telegram DC route (opt-in per signed DC). The client's FakeTLS
        // state stays independent; the direct socket owns its own obfuscated2
        // stream. The authenticated padded-intermediate bytes are relayed
        // verbatim, never decoded and re-framed.
        // Only Direct connections need this state, so it lives outside Client:
        // direct() creates it on first use, direct_view() reads it (defaults when
        // absent) and a recycled Client frees it.
        struct DirectLink {
            detail::ClientExtraFd fd;
            std::uint64_t token{0};
            std::uint32_t armed{0};
            bool connecting{false};
            bool eof{false};
            Time eof_at{};
            // RDHUP only says a FIN is queued; like the client path, EOF is latched
            // only on recv()==0. While set, RDHUP is removed from the interest mask
            // (level-triggered) and EPOLLIN stays armed while the client queue has
            // room so the tail can be drained.
            bool fin_pending{false};
            Time fin_at{};
            // The DC->client budget gate refused a read event. While set EPOLLIN is
            // removed so a level-triggered reactor cannot spin on unread data.
            bool budget_paused{false};
            LazyByteQueue out;
            // One or more client records were appended since the last upstream
            // flush. The read event drains the whole client batch (up to kReadBatch)
            // and then flushes once, instead of one sendmsg per FakeTLS record.
            // Pending data always remains covered by EPOLLOUT.
            detail::DirectFlushGate flush;
            std::unique_ptr<protocol::crypto::AesCtr> encrypt;
            std::unique_ptr<protocol::crypto::AesCtr> decrypt;
            // SOCKS5 upstream handshake of the Direct DC socket; the socket
            // counts as connecting until it is Done.
            std::unique_ptr<protocol::Socks5Client> socks;
            // Direct route: auth_key_id scan over the relayed padded-intermediate
            // stream (frame length prefix, then the MTProto message).
            std::uint32_t scan_skip{0};
            std::uint8_t scan_have{0};
            // 4-byte length + the first 24 payload bytes: auth_key_id(8), and for
            // unencrypted key exchange msg_id(8) + msg_len(4) + the TL constructor.
            std::array<std::uint8_t, 28> scan_head{};
        };
        std::unique_ptr<DirectLink> direct_link;
        // Native TLS front handshake (Phase::tls_front).
        std::unique_ptr<detail::TlsFront> tls_front;
        // A WEB stream without a socket (open_web_stream): bytes come and go
        // through the gateway's port, fd stays invalid.
        std::unique_ptr<PipeStream> pipe;
        // The user's own ad tag (UserPolicy::ad_tag) or pool profile tag for
        // RPC_PROXY_REQ; allocated only when a connection overrides the global
        // tag or borrows a pool slot.
        struct TagState {
            protocol::AdTag ad_tag{};
            std::uint32_t pool_slot{0};
            std::uint64_t pool_generation{0};
            std::array<std::uint8_t, 16> pool_tag{};
            bool has_ad_tag{false};
        };
        std::unique_ptr<TagState> tags;

        // 4-byte aligned fields.
        io::UniqueFd fd;
        std::uint32_t armed{0};
        // Bytes of the first answer still to leave chopped
        // (server_hello_chop_bytes); 0 = written normally.
        std::uint32_t chop_left{0};
        std::uint32_t ring_send_slot{0};  // valid while ring_send_pending
        std::uint32_t max_devices{0};   // user's policy, 0 = unlimited

        // 2-byte aligned fields.
        std::int16_t route_dc{0};
        std::int16_t device_dc{0};      // signed DC

        // 1-byte aligned structs/arrays/enums/flags packed together.
        protocol::Endpoint peer;
        std::array<std::uint8_t, 20> peer_wire{};
        detail::IpKey ip_key{};
        // Latest RPC_SIMPLE_ACK confirm not yet sent. A quick ack is never
        // written on its own: alone it would be a TLS record with a 4-byte
        // body, which real TLS (>= 17 bytes of AEAD overhead) never sends. It
        // rides in front of the next answer to this client instead; a newer
        // ack replaces an unsent one. Quick acks are an optional hint to the
        // client, so a late or dropped one costs nothing.
        std::optional<std::array<std::uint8_t, 4>> pending_quick_ack;
        Phase phase{Phase::tls_hello};
        Route route{Route::me};
        DeadlineKind deadline_kind{DeadlineKind::handshake};
        std::uint8_t first_reply_slot{detail::kMeFirstReplyUnseen};
        // First recorded reason this relay session is being closed for;
        // published once by close_client() for authenticated sessions.
        control::RelayCloseReason close_reason{control::RelayCloseReason::other};
        detail::Platform platform{detail::Platform::undefined};
        detail::TlsTemplate tls_template{detail::TlsTemplate::other};
        std::uint8_t zero_key_frames{0};  // frames with auth_key_id 0 (key exchange)
        std::uint8_t watch_frames{0};
        std::uint8_t ring_quiet_reads{0};
        std::uint8_t device_scan_left{0};  // messages still inspected for a key
        // Media shaping classes this connection belongs to, fixed when its DC
        // is known (signed DC < 0 selected by the rule's dcs), indexed like
        // SharedState::media. Active counts are kept by these flags.
        std::array<bool, 2> media{};
        // hello_pace_*: its turn was too far away; when the
        // server_hello_delay deadline fires the connection is closed and
        // held_server_hello never sent.
        bool paced_drop : 1 {false};
        bool me_output_burst : 1 {false};
        bool me_output_extended_burst : 1 {false};
        bool in_s2c_batch : 1 {false};
        bool me_output_policy_changed : 1 {false};
        bool ja4_done : 1 {false};
        bool idle_trimmed : 1 {false};
        bool in_dirty_list : 1 {false};
        bool in_untrimmed_list : 1 {false};
        bool in_rate_tracked : 1 {false};
        bool policy_tracked : 1 {false};
        bool connection_counted : 1 {false};
        bool metrics_counted : 1 {false};
        bool handshake_pending : 1 {false};
        bool ring_read : 1 {false};
        bool ring_expiring : 1 {false};
        bool ring_send_pending : 1 {false};
        // Uploading in bulk: read by epoll, see ring_goes_quiet().
        bool ring_bulk : 1 {false};
        // Unread on purpose until its hello_hold deadline (hello_hold_*_ms).
        bool hello_hold : 1 {false};
        // Input arrived while the ServerHello was held: EPOLLIN is dropped
        // until the release (see update_client_interest()).
        bool held_input_seen : 1 {false};
        bool draining : 1 {false};
        bool budget_paused : 1 {false};
        // Set when the budget paused this client's reads before its handshake
        // finished; a handshake timeout is then the proxy's stall, not the
        // client's silence.
        bool handshake_budget_stalled : 1 {false};
        bool in_me_queue : 1 {false};
        bool conn_registered : 1 {false};
        bool deferred : 1 {false};
        bool close_requested : 1 {false};
        bool has_user_rate_limit : 1 {false};
        bool me_flush_policy_canary : 1 {false};
        bool counted_active : 1 {false};
        // Upstream (client->server) backpressure: direct_out (Direct) or the
        // undelivered c2s backlog (ME) passed its high watermark, so client
        // reads stop (EPOLLIN removed) until flush_direct()/pump_c2s() drains
        // it to the low watermark. See update_c2s_backpressure().
        bool c2s_backpressured : 1 {false};
        bool ip_counted : 1 {false};
        // Per-connection payload bytes (c2s+s2c) until the IP qualifies as
        // active; plain reactor-local fields, no lock or lookup per packet.
        bool ip_qualified : 1 {false};
        bool read_eof : 1 {false};   // recv()==0: socket read side is truly empty
        bool fin_pending : 1 {false}; // RDHUP observed: FIN queued, tail may remain
        bool drain_tracked : 1 {false};
        // No ME request correlation exists. This is a conservative heuristic:
        // true between forwarding any C2S message and the next S2C response.
        bool awaiting_reply : 1 {false};
        bool close_reason_set : 1 {false};
        // Config::watch_ips: this connection is logged stage by stage.
        bool watched : 1 {false};
        // PROXY protocol LOCAL/UNKNOWN: `peer` is the front itself, not a
        // client, so it is never scored as a suspect.
        bool front_peer : 1 {false};
        // A WEB proxy logical stream (Runtime::inject_web_stream): raw
        // obfuscated2 without FakeTLS, user fixed by the WEB session, peer
        // taken from the trusted front. Never masked, never a suspect.
        bool web_stream : 1 {false};
        // The TLS front runs own_tls (plain HTTP to own_tls.site afterwards),
        // not a WEB host (the socket goes to the gateway).
        bool tls_front_own : 1 {false};
        // OpenSSL handshake verified; waiting for client.out to drain before
        // moving traffic keys into kernel TLS.
        bool tls_front_done : 1 {false};
        bool canary : 1 {false};        // authenticated as a bait user
        bool saw_req_dh : 1 {false};    // key exchange went past req_pq
        bool device_registered : 1 {false};
        // Plain bools so policy.cpp can bind them as bool& (still fits in the 8 B tail).
        bool rate_pause_c2s{false};
        bool rate_pause_s2c{false};

        BurstState& ensure_burst() {
            if (!burst) burst = std::make_unique<BurstState>();
            return *burst;
        }
        [[nodiscard]] bool has_s2c_wire() const noexcept {
            return burst && burst->s2c_offset < burst->s2c_wire.size();
        }
        [[nodiscard]] bool s2c_wire_empty() const noexcept {
            return !burst || burst->s2c_wire.empty();
        }
        [[nodiscard]] bool s2c_batch_empty() const noexcept {
            return !burst || burst->s2c_batch.empty();
        }
        [[nodiscard]] std::size_t s2c_staged_bytes() const noexcept {
            return burst ? (burst->s2c_wire.size() - burst->s2c_offset) : 0;
        }
        [[nodiscard]] std::size_t s2c_batch_size() const noexcept {
            return burst ? burst->s2c_batch.size() : 0;
        }
        [[nodiscard]] std::uint64_t me_output_shaping_rev() const noexcept {
            return burst ? burst->me_output_shaping_revision : 0;
        }
        [[nodiscard]] std::uint64_t last_large_me_flush_round() const noexcept {
            return burst ? burst->last_large_me_flush_round : 0;
        }
        [[nodiscard]] std::size_t me_output_extra_staging() const noexcept {
            return burst ? burst->me_output_extra_staging : 0;
        }

        HandshakeAux& ensure_hs() {
            if (!hs) hs = std::make_unique<HandshakeAux>();
            return *hs;
        }
        [[nodiscard]] const std::vector<std::uint8_t>& hello_view() const noexcept {
            static const std::vector<std::uint8_t> kEmpty;
            return hs ? hs->hello : kEmpty;
        }
        [[nodiscard]] bool hello_empty() const noexcept { return !hs || hs->hello.empty(); }
        [[nodiscard]] bool held_server_hello_empty() const noexcept {
            return !hs || hs->held_server_hello.empty();
        }
        RateState& ensure_rate() {
            if (!rate) rate = std::make_unique<RateState>();
            return *rate;
        }
        [[nodiscard]] std::uint64_t rate_up() const noexcept { return rate ? rate->rate_up : 0; }
        [[nodiscard]] std::uint64_t rate_down() const noexcept { return rate ? rate->rate_down : 0; }
        [[nodiscard]] bool has_precharge() const noexcept {
            return rate && rate->precharge_down != 0;
        }
        FallbackLink& fb() {
            if (!fallback_link) fallback_link = std::make_unique<FallbackLink>();
            return *fallback_link;
        }
        // Read-only checks that must not create the state.
        [[nodiscard]] std::uint64_t backend_token() const noexcept {
            return fallback_link ? fallback_link->backend_token : 0;
        }
        [[nodiscard]] io::ByteQueue* c2b() const noexcept {
            return fallback_link && fallback_link->c2b ? &*fallback_link->c2b : nullptr;
        }
        DirectLink& direct() {
            if (!direct_link) direct_link = std::make_unique<DirectLink>();
            return *direct_link;
        }
        [[nodiscard]] const DirectLink& direct_view() const noexcept {
            static const DirectLink none{};
            return direct_link ? *direct_link : none;
        }
        // Client->DC bytes still queued on the Direct socket.
        [[nodiscard]] bool direct_backlog() const noexcept {
            return direct_link && direct_link->out && !direct_link->out->empty();
        }
        void note_forward(Time now) noexcept {
            if (!awaiting_reply) reply_wait_since = now;
            awaiting_reply = true;
        }
        TagState& ensure_tags() {
            if (!tags) tags = std::make_unique<TagState>();
            return *tags;
        }
        [[nodiscard]] const protocol::AdTag* active_ad_tag() const noexcept {
            return (tags && tags->has_ad_tag) ? &tags->ad_tag : nullptr;
        }
    };

    struct StagedFrame {
        std::vector<std::uint8_t> bytes;
        std::size_t offset{0};
    };

    struct MeConn {
        enum class State : std::uint8_t { idle, connecting, handshaking, ready, backoff };

        std::int16_t dc{0};
        // Reactor-side metadata generation this connection was created for. A
        // newer generation drains every older one of the same DC, but only
        // after it has reached ready (see on_me_ready).
        std::uint64_t generation{0};
        std::uint64_t token{0};
        io::UniqueFd fd;
        State state{State::idle};
        // SOCKS5 upstream of this attempt; while it is not Done the state stays
        // connecting. `target` is the ME endpoint itself (the socket peer is
        // the proxy), used as the server address of the key derivation.
        std::unique_ptr<protocol::Socks5Client> socks;
        protocol::Endpoint target{};
        std::size_t candidate{0};
        std::size_t attempt{0};
        Time next_attempt{};
        std::shared_ptr<const MeMetadata> meta;
        std::unique_ptr<protocol::MiddleEndSession> session;
        std::deque<StagedFrame> frames;
        std::size_t frame_bytes{0};
        std::size_t frame_capacity{0};

        void stage_frame(std::vector<std::uint8_t>&& bytes) {
            frames.push_back(StagedFrame{std::move(bytes), 0});
            frame_bytes += frames.back().bytes.size();
            frame_capacity += frames.back().bytes.capacity();
        }

        void clear_frames() noexcept {
            frames.clear();
            frame_bytes = 0;
            frame_capacity = 0;
        }

        // Contiguous C2S fast-path staging buffer. Used only while `out` and
        // `frames` are empty so encoded ME frames are written straight into one
        // flat buffer and flushed with a single ::send() without copying
        // through me_encode_buffer_ -> ByteQueue chunks.
        protocol::Bytes fast_out;
        std::size_t fast_offset{0};
        // The last bytes of fast_out that are encoded but not encrypted yet.
        // They are never sent: seal_me_out() encrypts them first, normally in
        // the flush of the same reactor iteration and together with those of
        // the other ME connections.
        std::size_t fast_plain{0};

        protocol::MiddleEndSession::Unsealed unsealed() noexcept {
            return {session.get(), std::span<std::uint8_t>(fast_out).last(fast_plain)};
        }
        // After MiddleEndSession::seal(); false: the session cannot continue.
        bool note_sealed() noexcept {
            if (!session->ready() || session->unsealed_bytes() != 0) return false;
            fast_plain = 0;
            return true;
        }

        void clear_fast_out() noexcept {
            fast_offset = 0;
            fast_plain = 0;
            protocol::Bytes().swap(fast_out);
        }

        void compact_fast_out() noexcept {
            if (fast_offset == 0) return;
            if (fast_offset >= fast_out.size()) {
                fast_offset = 0;
                fast_out.clear();
                return;
            }
            const std::size_t remaining = fast_out.size() - fast_offset;
            std::memmove(fast_out.data(), fast_out.data() + fast_offset, remaining);
            fast_out.resize(remaining);
            fast_offset = 0;
        }

        // Make room before encoding advances the shared CBC stream. Both
        // queued and immediate requests must use the same bounded growth.
        bool prepare_fast_out(std::size_t bytes) noexcept {
            if (!out || !out->empty() || !frames.empty()) return false;
            const std::size_t max_bytes = out->max_bytes();
            if (bytes > max_bytes || fast_out.size() - fast_offset > max_bytes - bytes) {
                return false;
            }
            if (fast_out.size() > max_bytes - bytes) compact_fast_out();
            const std::size_t cap = fast_out.capacity();
            if (bytes <= cap - fast_out.size()) return true;
            const std::size_t need = fast_out.size() + bytes;
            const std::size_t doubled = cap > max_bytes / 2 ? max_bytes : cap * 2;
            try {
                fast_out.reserve(std::max(need, doubled));
                return true;
            } catch (const std::bad_alloc&) {
                return false;
            }
        }

        std::size_t pending_out_bytes() const noexcept {
            return fast_out.size() - fast_offset + (out ? out->bytes() : 0);
        }

        bool has_pending_out() const noexcept {
            return !fast_out.empty() || (out && !out->empty()) || !frames.empty();
        }

        LazyByteQueue out;
        std::deque<std::uint64_t> ready_clients;
        // Unique live clients currently present in ready_clients. depth minus
        // this value is the duplicate/stale-entry count (must stay zero).
        std::size_t queued_clients{0};
        std::uint64_t rx_bytes{0};
        std::uint64_t tx_bytes{0};
        struct FirstReply {
            std::uint64_t token{0};
            // End of the first frame in the cumulative socket-write stream.
            // Zero means the final byte has already been accepted by send().
            std::uint64_t write_end{0};
            Time since{};  // when staged, then replaced by the socket-write time
        };
        std::array<FirstReply, detail::kMeFirstReplySlots> first_replies{};
        std::uint32_t first_reply_writes{0};  // one bit per sample waiting for send()
        Time last_fast_first_reply{};
        bool first_reply_stalled(Time now) const noexcept;
        // RPC_PROXY_ANS callbacks observed for this signed DC. "received" is
        // counted even when the conn id is unknown; only "delivered" means a
        // client actually got the answer.
        std::uint64_t ans_received{0};
        std::uint64_t ans_delivered{0};
        std::uint64_t ans_dropped_unknown{0};
        std::uint64_t ans_dropped_other{0};
        // Last published inbound control counters of THIS TCP connection.
        // Folded into the DC base when the connection is replaced so the
        // per-DC totals never move backwards.
        std::uint64_t control_close_conn{0};
        std::uint64_t control_close_ext{0};
        std::uint64_t control_unknown{0};
        std::uint64_t control_malformed{0};
        // Bounded RPC_CLOSE_CONN feedback for late/orphan answers and acks.
        // Queued from the decoder callback, flushed after feed() returns.
        detail::RemoteCloseControl remote_close;
        Time last_answer_at{};
        // Most recent payload successfully staged for a client of this writer.
        Time last_staged_answer{};
        bool answer_seen{false};
        std::uint32_t armed{0};
        std::size_t accounted{0};
        bool attempted{false};
        bool failure_deferred{false};
        bool ring_recv_pending{false};
        bool ring_send_pending{false};
        bool ring_bulk{false};  // as Client::ring_bulk
        std::uint8_t ring_quiet_reads{0};
        std::uint32_t ring_recv_slot{0};  // valid while ring_recv_pending
        std::uint32_t ring_send_slot{0};  // valid while ring_send_pending
        // Client requests were staged into `out` during this reactor
        // iteration; the socket write happens once in flush_pending_me()
        // before the next epoll_wait (one sendmsg for many small requests).
        bool flush_pending{false};
        // The global relay-buffer budget refused a read event. EPOLLIN is
        // removed while set so a level-triggered reactor cannot spin on unread
        // socket data; unpause_clients_if_possible() re-arms it. Unlike a
        // client budget pause this never fails the shared ME session.
        bool budget_paused{false};
        // Worker-diagnostic counters for that pause. `budget_pauses` increments
        // once per false->true transition (not per refused read), `budget_resumes`
        // once when housekeeping clears it. `budget_paused_at` is the monotonic
        // start; `budget_pause_max_ms` retains the longest completed/ongoing
        // pause until the connection is folded into its DC base.
        std::uint64_t budget_pauses{0};
        std::uint64_t budget_resumes{0};
        Time budget_paused_at{};
        std::uint64_t budget_pause_max_ms{0};
        // Keepalive state. ping_token is a separate deadline token because
        // Deadlines allows exactly one deadline per token, and the ME token is
        // already used for handshake/retry/ready-wake scheduling.
        std::uint64_t ping_token{0};
        std::int64_t next_ping_id{1};
        std::deque<std::pair<std::int64_t, Time>> pending_pings;
        // Ids from here up to the oldest pending one were sent on this socket
        // but dropped from the history. Their PONG still proves liveness; it
        // has no RTT. Zero: none.
        std::int64_t untimed_ping_floor{0};
        void reset_ping_history() noexcept {
            pending_pings.clear();
            untimed_ping_floor = 0;
        }
        std::size_t unanswered_pings{0};
        // rx_bytes snapshot taken when the current unanswered-ping window
        // started. Any growth proves the peer is alive even when it ignores or
        // delays PONG, so a missing PONG alone never tears the connection down.
        std::uint64_t ping_window_rx{0};
        bool rtt_valid{false};
        double rtt_ema_us{0};
        // Newest raw PONG sample (not smoothed): the EMA reacts too slowly to
        // tell a fresh stall from an old one.
        std::uint64_t rtt_last_us{0};
        // First moment the writer was observed slow, Time{} while healthy.
        Time slow_since{};
        // At most one extra dial for the same uninterrupted slow period.
        Time last_stall_probe{};
        // A probe is marked draining until its control PING is answered, so no
        // client can attach. It has one bounded attempt and no extra target yet.
        Time stall_probe_until{};
        // A stall reserve must prove each TCP connection before it can justify
        // eviction of a slow sibling.
        bool stall_reserve{false};
        // Earliest possible start of an uninterrupted wait without useful
        // progress. Only check the bound clients when this hint expires.
        Time unanswered_since{};
        void note_staged_reply(Time now) noexcept {
            // A reply to B buys the whole writer a fresh window, but cannot
            // erase a wait on A forever if no new requests follow. With a
            // single bound client this reply accounts for the only waiter.
            if (unanswered_since != Time{}) {
                unanswered_since = clients > 1 ? now : Time{};
            }
        }
        // Pool bookkeeping: live clients bound to this exact ME connection.
        // A connection failure closes only these clients; conn ids are
        // protocol-bound and cannot migrate to another ME socket.
        std::size_t clients{0};
        // Clients have stable addresses until close_client unlinks them.
        // No per-connection node allocation or reactor-wide reconnect scan.
        Client* first_client{nullptr};
        void link_client(Client& client) noexcept {
            client.me = this;
            client.me_next = first_client;
            if (first_client) first_client->me_prev = &client;
            first_client = &client;
            ++clients;
        }

        void unlink_client(Client& client) noexcept {
            if (client.me_prev) client.me_prev->me_next = client.me_next;
            else first_client = client.me_next;
            if (client.me_next) client.me_next->me_prev = client.me_prev;
            client.me_prev = client.me_next = nullptr;
            client.me = nullptr;
            if (--clients == 0) unanswered_since = Time{};
        }

        // Cold path: called only after both slow-writer windows have elapsed.
        // An expired request must never lend its age to a new client. Rebase
        // the cheap writer timer if all the original waiters have gone away.
        bool has_stalled_client(Time cutoff) noexcept {
            Time oldest{};
            for (auto* c = first_client; c; c = c->me_next) {
                if (!c->awaiting_reply || c->close_requested ||
                    c->phase != Client::Phase::relay || c->reply_wait_since == Time{}) {
                    continue;
                }
                if (c->reply_wait_since <= cutoff) return true;
                if (oldest == Time{} || c->reply_wait_since < oldest) {
                    oldest = c->reply_wait_since;
                }
            }
            unanswered_since = oldest;
            return false;
        }
        // Metadata replacement: no new client attaches once draining is set.
        // Retire at zero clients or at the next deadline unless active clients
        // qualify for an extension. Only an endpoint change sets a limit.
        bool draining{false};
        bool scale_draining{false};
        Time draining_deadline{};
        struct EndpointDrain {
            Time original_deadline;
            Time limit;
        };
        // Retained across temporary promotion if the successor fails.
        std::optional<EndpointDrain> endpoint_drain;
        void revoke_endpoint_drain() {
            if (endpoint_drain && draining && !scale_draining) {
                draining_deadline = std::min(draining_deadline, endpoint_drain->original_deadline);
            }
            endpoint_drain.reset();
        }
        // Address family of the current/last dial attempt (me_ipv6 failover).
        bool dialed_v6{false};
        // Process-wide writer slot (me_connections_per_dc_total). Released
        // when this object is destroyed, i.e. when it leaves the pool.
        detail::MeWriterSlot slot;
    };

    struct DcPool {
        // Newest metadata generation this pool has been asked to build.
        std::uint64_t desired_generation{0};
        // A rekey remains a rekey even if the previous dialled secret matches.
        bool endpoint_only{false};
        // Newest generation that reached ready and is not draining: the working
        // set new clients attach to. Older generations drain after a newer one
        // becomes ready, so at most one successor generation is built at a
        // time and generations cannot accumulate.
        std::uint64_t serving_generation{0};
        std::size_t scale_target{1};
        Time next_scale{};
        Time low_load_since{};
        unsigned pressure_samples{0};
        unsigned media_demand_samples{0};
        std::uint64_t scale_up_total{0};
        std::uint64_t scale_down_total{0};
        std::uint64_t creation_failures_total{0};
        // Writers retired for sustained slow PONGs, and the earliest time the
        // next one may be retired (spreads replacement over several ticks).
        std::uint64_t slow_evictions_total{0};
        Time next_slow_evict{};
        // Inbound control counters accumulated from connections that were
        // already replaced or failed. Keeps mtdd_me_control_frames monotone per
        // DC across replacements.
        std::uint64_t control_close_conn{0};
        std::uint64_t control_close_ext{0};
        std::uint64_t control_unknown{0};
        std::uint64_t control_malformed{0};
        // Worker ME budget-pause totals folded from connections that already
        // left the pool. Published value is base + Σ live members, so the
        // counters stay monotone across replacements (same rule as bytes).
        std::uint64_t budget_pauses{0};
        std::uint64_t budget_resumes{0};
        std::uint64_t budget_pause_max_ms{0};
        // Socket bytes folded from connections that were already replaced or
        // failed. Published value is base + Σ live members, so
        // mtdd_me_{rx,tx}_bytes_total never moves backwards when the pool
        // rotates (see fold_me_counters).
        std::uint64_t rx_bytes{0};
        std::uint64_t tx_bytes{0};
        // Process-wide writer cap: no further capped dial is attempted (or
        // counted as refused) before this time.
        Time cap_retry_at{};
        // me_ipv6 failover: consecutive failed dials of the preferred family,
        // and while now < family_fallback_until new dials use the other one.
        unsigned family_failures{0};
        Time family_fallback_until{};
        // unique_ptr keeps MeConn addresses stable across vector growth: open
        // epoll targets, sink callbacks and Client::me all store raw pointers.
        std::vector<std::unique_ptr<MeConn>> conns;
    };

    struct MeSink final : protocol::MiddleEndSession::Sink {
        MeSink(Impl* runtime, MeConn* connection) : impl(runtime), me(connection) {}
        void on_proxy_payload(const detail::ConnId& id,
                              std::span<const std::uint8_t> payload) override;
        void on_quick_ack(const detail::ConnId& id,
                          std::array<std::uint8_t, 4> confirm) override;
        void on_remote_close(const detail::ConnId& id) override;
        void on_pong(std::int64_t ping_id) override;
        void on_seal_needed() override;

        Impl* impl;
        MeConn* me;
    };

    // ------------------------------------------------------------------
    // Setup / loop
    // ------------------------------------------------------------------
    void setup();
    void finalize();
    void mark_exited() noexcept;
    bool exit_requested() const noexcept {
        return stop_requested_.load(std::memory_order_relaxed) ||
               shared_->stop.load(std::memory_order_relaxed);
    }
    void begin_shutdown(Time now);
    void shutdown_pump(Time now);
    void handle_event(const Target& target, std::uint32_t events, Time now);
    void process_deadlines(Time now);
    int wait_timeout_ms(Time now) const;
    int arm_wait_timer(Time now, int timeout_ms);
    void housekeeping(Time now);
    void apply_shared_ad_tag();

    std::uint64_t add_target(const Target& target);
    Target* find_target(std::uint64_t token);
    void remove_target(std::uint64_t token);
    Client* find_client(std::uint64_t token) noexcept {
        if (Target* target = find_target(token);
            target != nullptr && target->kind == Kind::client && target->object != nullptr) {
            return static_cast<Client*>(target->object);
        }
        const auto found = clients_.find(token);
        return found == clients_.end() ? nullptr : found->second.get();
    }
    MeConn* find_me(std::uint64_t token) noexcept {
        if (Target* target = find_target(token);
            target != nullptr && target->kind == Kind::me && target->object != nullptr) {
            return static_cast<MeConn*>(target->object);
        }
        const auto found = me_by_token_.find(token);
        return found == me_by_token_.end() ? nullptr : found->second;
    }
    // Effective read batch for a client socket: kClientRelayReadBatch in relay
    // phase when queue capacity, read_buffer_ and budget allow; kReadBatch
    // otherwise (preserving kClientReadReservation headroom invariants).
    std::size_t client_relay_read_batch(const Client& client) const noexcept {
        if (client.phase != Client::Phase::relay) return detail::kReadBatch;
        const std::size_t hard_limit =
            client.route == Client::Route::direct
                ? (client.direct_view().out ? client.direct_view().out->max_bytes() : 0)
                : std::max(config_.connection_queue_bytes, config_.max_frame_bytes + 4096);
        const std::size_t batch = std::min(detail::kClientRelayReadBatch, read_buffer_.size());
        if (batch <= detail::kReadBatch) return detail::kReadBatch;
        if (hard_limit <= batch + protocol::kFakeTlsMaxRecordBody + detail::kReadBatch) {
            return detail::kReadBatch;
        }
        return batch;
    }
    bool set_interest(std::uint64_t token, int fd, std::uint32_t& armed,
                      std::uint32_t desired);
    void update_client_interest(Client& client);
    void update_fallback_client_interest(Client& client);
    void update_fallback_backend_interest(Client& client);
    void update_me_interest(MeConn& me);
    void update_listener_interest();

    // ------------------------------------------------------------------
    // Budget
    // ------------------------------------------------------------------
    bool budget_allows(std::size_t extra) const;
    // budget_allows() less this reactor's WEB queues: the gate of a WEB
    // stream's input. That input already waits in its session's queue and is
    // counted there; taking it into the relay adds nothing, and a budget full
    // of WEB queues must not stop the very streams that drain them.
    bool budget_allows_without_web(std::size_t extra) const;
    // The WEB queues of this reactor's gateway loop into budget_used_, at
    // each housekeeping tick (after the loop's own sample).
    void account_web_queues();
    // A new WEB session would not fit (counted as a web_session refusal).
    bool web_budget_full();
    // Counts one budget refusal locally (for the periodic log line) and in the
    // process-wide statistics.
    void note_budget_refusal(control::BudgetRefusal kind);
    // At most once per kBudgetLogInterval: one stderr line naming the stalled
    // paths when this reactor's budget refused work since the previous line.
    void log_budget_pressure(Time now);
    // Warns once when Config::accept_steering loads one reactor.
    void check_accept_skew(Time now);
    void reaccount(Client& client);
    void reaccount(MeConn& me);
    void reaccount_shared();
    void forget_accounting(std::size_t accounted);
    std::size_t shared_bytes() const noexcept;
    void unpause_clients_if_possible(Time now);

    // ------------------------------------------------------------------
    // Users / metadata / readiness
    // ------------------------------------------------------------------
    void poll_users(Time now);
    void poll_metadata(Time now);
    void apply_user_snapshot(bool initial);
    // Per-user policy runtime (src/runtime/policy.cpp).
    void load_client_policy(Client& client, const control::UserRecord& user);
    void untrack_policy(Client& client) noexcept;
    // Client::ad_tag from UserPolicy::ad_tag (live: called again on reload).
    void load_client_ad_tag(Client& client, const control::UserRecord& user) noexcept;
    void load_client_own_ad_tag(Client& client, const control::UserRecord& user) noexcept;
    void release_pool_tag(Client& client) noexcept;
    void charge_rate(Client& client, control::Direction direction, std::uint64_t bytes,
                     Time now);
    void process_rate_resumes(Time now);
    void sweep_user_policy(Time now);
    void recompute_ready();
    void start_warming(Time now);
    void advance_warming(Time now);
    std::uint64_t enabled_user_count() const noexcept;
    void set_ready(bool ready);

    // ------------------------------------------------------------------
    // Clients
    // ------------------------------------------------------------------
    void accept_clients(Time now);
    bool adopt_socket(io::UniqueFd fd, std::optional<io::Endpoint> peer, Time now, bool eager);
    void start_ring();
    void sync_ring_accept();
    int wait_ring(std::span<epoll_event> events, int timeout);
    std::size_t pull_ring_completions(int timeout);
    bool settle_ring_send_now(std::uint64_t tag, Time now);
    void finish_ring_read(io::ReactorRing::Completion completion, Time now);
    bool start_ring_send(Client& client, Time now);
    // After a read of `bytes` in bulk mode: true once the flow has calmed down
    // and the ring should read this socket again.
    template <class Peer>
    static bool ring_goes_quiet(Peer& peer, std::size_t bytes) noexcept {
        if (!peer.ring_bulk) return false;
        peer.ring_quiet_reads = bytes < HybridReactor::kQuietRead
            ? static_cast<std::uint8_t>(peer.ring_quiet_reads + 1) : std::uint8_t{0};
        if (peer.ring_quiet_reads < HybridReactor::kQuietReads) return false;
        peer.ring_bulk = false;
        peer.ring_quiet_reads = 0;
        return true;
    }
    bool start_ring_me_send(MeConn& me);
    void finish_ring_send(std::uint64_t tag, const io::ReactorRing::Completion& completion, Time now);
    bool requeue_client_send(Client& client, std::span<const std::uint8_t> tail);
    void settle_client_send(std::uint64_t token, std::uint64_t tag, int result, bool zero_copy,
                            std::span<const std::uint8_t> data, Time now);
    void retire_client_ring_ops(Client& client);
    bool arm_ring_me_recv(MeConn& me);
    void finish_ring_me_recv(std::uint64_t tag, const io::ReactorRing::Completion& completion, Time now);
    void retire_me_ring_ops(MeConn& me);
    void stop_ring() noexcept;
    // `peer` is the address accept4() returned; nullopt falls back to
    // getpeername().
    // `web_stream`: a WEB proxy logical stream (start_web_stream), adopted
    // past the ClientHello stage.
    Client* make_client(io::UniqueFd fd, Time now, control::RejectReason& failure,
                        std::optional<io::Endpoint> peer = std::nullopt,
                        bool web_stream = false);

    // WEB proxy logical streams (Runtime::inject_web_stream). The hand-off is
    // posted from any thread into this reactor's inbox and adopted on the
    // reactor thread; a refused or late hand-off closes its descriptor.
    struct WebStreamHandoff {
        io::UniqueFd fd;
        io::Endpoint peer;
        std::string user;
        WebSecretMode mode{WebSecretMode::dd};
    };
    // Thread-safe. False once the reactor is stopping (the fd is closed).
    bool post_web_stream(WebStreamHandoff handoff);
    // Socketless WEB streams (open_web_stream). Shared by start_web_stream:
    // a client for `user` in `mode`, nullptr when refused.
    // read_client()'s gate: false (with the pause recorded) when the client
    // must not be read now.
    bool client_may_read(Client& client, Time now);
    Client* adopt_web_client(io::UniqueFd fd, const io::Endpoint& peer, const std::string& user,
                             WebSecretMode mode, Time now);
    WebStream* open_pipe_stream(WebStreamPort& port, const io::Endpoint& peer, const std::string& user,
                                WebSecretMode mode);
    std::size_t pipe_input(std::uint64_t token, std::span<const std::uint8_t> data);
    void pipe_output(std::uint64_t token);
    void pipe_close(std::uint64_t token);
    // End of every reactor iteration: port notifications (want_input,
    // closed) delivered outside any call from the gateway, then its flush.
    void deliver_web_events();
    void register_web_loop();
    // Native TLS front: a WEB host's ClientHello that FakeTLS did not
    // authenticate gets a real TLS session here instead of masking.
    bool native_tls_target(std::span<const std::uint8_t> hello) const;
    // SNI of this (single-record) ClientHello is a WEB host.
    bool web_host_hello(std::span<const std::uint8_t> record) const;
    // own_tls: this ClientHello gets mtdd's own TLS for tls_domain (any name
    // but a user's personal tls_domain; not the ACME challenge).
    bool own_tls_target(std::span<const std::uint8_t> hello);
    bool start_tls_front(Client& client, std::span<const std::uint8_t> records, Time now,
                         bool own = false);
    // own_tls after kernel TLS: relays the plain session to own_tls.site.
    void start_own_site(Client& client, Time now);
    // The masking relay's connection to the configured target.
    // `automatic`: the test endpoint override and hooks may replace it.
    void connect_masking_backend(Client& client, const std::string& host,
                                 std::uint16_t port, Time now, bool automatic);
    void feed_tls_front(Client& client, Time now);
    void finish_tls_front(Client& client, Time now);
    void drain_inbox(Time now);
    void start_web_stream(WebStreamHandoff handoff, Time now);
    // Admission shared by FakeTLS and WEB streams after the user is known:
    // expiry, data quota, per-user connection slot, rates. False = rejected
    // and closed.
    bool admit_user(Client& client, const control::UserRecord& user, Time now,
                    std::shared_ptr<control::UserMetrics> cached_metrics = nullptr);
    // Unique-IP and IP-history accounting once the handshake reply is out.
    bool admit_user_ip(Client& client, const control::UserRecord& user);
    // Client object pool. acquire_client() returns a default-constructed,
    // fully reset Client; recycle_client() returns one after close_client has
    // removed every external reference, and is noexcept.
    std::unique_ptr<Client> acquire_client();
    void recycle_client(std::unique_ptr<Client> client) noexcept;
    void release_client_pool() noexcept;
    void handle_client(Client& client, std::uint32_t events, Time now);
    void read_client(Client& client, Time now);
    void consume_client_bytes(Client& client, std::span<const std::uint8_t> wire, Time now);
    // Phase::proxy_header: parses client.hello as a PROXY header; once it is
    // complete, adopts its source address and continues with the bytes after
    // it as the start of the ClientHello.
    void consume_proxy_header(Client& client, Time now);
    // Classifies the buffered client.hello (Phase::tls_hello).
    void classify_client_hello(Client& client, Time now);
    // Peer-dependent admission work (watch_ips, suspects), run at accept or,
    // with PROXY protocol, once the header named the client.
    void admit_client_peer(Client& client, Time now);
    void process_client_hello(Client& client, Time now, const protocol::ClientHelloScan& scan);
    void refresh_personal_domains();
    /// The configured domain (global first, then personal) that covers `sni`
    /// (equal or a subdomain); empty when the name is not ours.
    std::string domain_for_sni(std::string_view sni);
    /// False with `clock_skew` set (server clock - client timestamp, seconds)
    /// and `user` = the matched user when the secret matched but the
    /// timestamp is outside the window; false with both untouched otherwise.
    bool authenticate_hello(Client& client, std::span<const std::uint8_t> record,
                            Time now, protocol::ClientHelloInfo& info,
                            const control::UserRecord*& user,
                            const protocol::crypto::HmacSha256Key*& hmac_key,
                            std::shared_ptr<control::UserMetrics>& metrics,
                            std::optional<std::int64_t>& clock_skew);
    void rebuild_hello_keys(const std::shared_ptr<const control::UserSnapshot>& snapshot);
    void rebuild_revoked_keys(const control::UserSnapshot& snapshot);
    // Plain obfuscated2 (mode dd) on the listener: the 64-byte header of
    // client.hello against every user allowed dd. True when the connection
    // was taken (accepted, or refused as a replay); false: not ours.
    bool accept_raw_client(Client& client, Time now);
    // Hints the user to the client's address and prefix (after replay check).
    void note_hello_success(const Client& client, const control::UserRecord& user);
    // True when the client's address is over the failed-probe threshold.
    bool hello_throttled(const Client& client, Time now);
    // True when this hello may be tried against the hinted keys only: the
    // address is throttled and its occasional full scan is not due (or the
    // reactor's budget for them is spent).
    bool hello_limited_to_hints(const Client& client, Time now);
    // A hello that every candidate key missed; `scanned`: all keys were tried.
    void note_hello_failure(const Client& client, Time now, bool scanned);
    void begin_client_tls(Client& client, const control::UserRecord& user,
                          protocol::ClientHelloInfo&& info,
                          const protocol::crypto::HmacSha256Key* hmac_key,
                          std::span<const std::uint8_t> record,
                          Time now);
    const detail::MaskingResolver::ServerProfile* cached_server_profile(std::string_view domain);
    void acquire_s2c_batch(Client& client) noexcept;
    void release_s2c_batch(Client& client) noexcept;
    void feed_client_tls(Client& client, std::span<const std::uint8_t> wire, Time now);
    void client_tls_ready(Client& client, Time now);
    // pick_server_hello_delay() with a fresh random draw (none when no delay
    // is possible).
    // hello_pace_*: raises `delay` to the address's turn, or marks the client
    // paced_drop (held until wait_max, then closed unanswered). False: no
    // turn and wait_max 0, close now. Shared by FakeTLS and the TLS front.
    bool pace_server_hello(Client& client, Time now, std::chrono::microseconds& delay);
    detail::ServerHelloDelayChoice server_hello_delay(
        const std::optional<detail::ServerTiming>& timing);
    // The server_hello_delay deadline: sends the held ServerHello and starts
    // the handshake deadline.
    void release_server_hello(Client& client, Time now);
    // hello_hold_*_ms: per-connection pause, and its end (window reopened).
    std::chrono::milliseconds hello_hold_delay();
    void release_hello_hold(Client& client, Time now);
    // Lifts the listener's minimal receive buffer from an accepted socket.
    void open_hello_window(Client& client);
    // Gives the handshake slot back without counting a FakeTLS result.
    void release_handshake_slot(Client& client);
    void arm_hello_deadlines(Client& client, Time now);
    void pump_client_out(Client& client, Time now = Time{});
    // Writes client.out to the client socket: the first answer chopped
    // (server_hello_chop_*), then batches as usual.
    io::FlushResult flush_client_out(Client& client);
    bool reject_me_output_limit(Client& client, control::MeOutputLimitReason reason) noexcept;
    bool queue_me_tail(Client& client, std::span<const std::uint8_t> wire);
    bool me_output_progress_allowed(const Client& client) const noexcept;
    void note_me_output_progress(Client& client, std::size_t written, Time now) noexcept;
    void release_me_output_extra_staging(Client& client) noexcept;
    void note_me_output_burst_drained(Client& client) noexcept;
    bool push_client_wire(Client& client, std::span<const std::uint8_t> wire,
                          bool rearm_interest = true);
    bool client_wants_write(const Client& client) const noexcept;
    void pump_c2s(Client& client, Time now);
    void update_c2s_backpressure(Client& client);
    // Direct Telegram DC route (opt-in, authenticated clients only).
    bool direct_route_enabled(std::int16_t dc) const noexcept;
    bool start_direct(Client& client, std::int16_t dc, Time now);
    void on_direct_connected(Client& client, Time now);
    void pump_direct_c2s(Client& client);
    bool send_direct_bytes(Client& client, std::span<const std::uint8_t> wire);
    void flush_direct(Client& client);
    void read_direct_backend(Client& client, Time now);
    void handle_direct_backend(Client& client, std::uint32_t events, Time now);
    void update_direct_interest(Client& client);
    void finish_direct_eof(Time now);
    void schedule_client_deadline(Client& client, Time now);
    void on_client_deadline(Client& client, Time now);
    void touch(Client& client, Time now) { client.last_activity = now; }
    void apply_shared_tunables();
    // max_devices: record the connection's auth key; false = over the limit
    // (the client is already being closed).
    bool register_device(Client& client, std::uint64_t auth_key_id, Time now);
    bool scan_direct_auth_key(Client& client, std::span<const std::uint8_t> plain, Time now);
    void release_device(Client& client, Time now) noexcept;
    void publish_devices(Time now);
    // Config::watch_ips investigation log (watch.cpp). Callers check
    // client.watched first; nothing here runs for other connections.
    void watch_accept(Client& client, Time now);
    void watch_log(const Client& client, std::string_view event, std::string_view detail);
    void watch_hello(Client& client, std::span<const std::uint8_t> record);
    void watch_frame(Client& client, std::span<const std::uint8_t> payload, std::size_t length);
    void watch_close(const Client& client);
    // Records a suspect signal for this connection's address (suspects.cpp).
    void suspect(Client& client, control::SuspectSignal signal, std::string_view sni = {});
    // JA4 fingerprint of the client's ClientHello (ja4.cpp), computed at most
    // once per connection. record_ja4() adds it to the process-wide table;
    // failed outcomes are sampled (Ja4Table::sample_failed) unless the JA4 is
    // already known, so the HMAC-free reject path pays nothing past budget.
    const std::string& client_ja4(Client& client, std::span<const std::uint8_t> record);
    void record_ja4(Client& client, std::span<const std::uint8_t> record,
                    control::Ja4Outcome outcome);
    void suspect_first_bytes(Client& client);
    void suspect_close(Client& client, Time now);
    bool suspect_shadow_ban(Client& client, Time now);
    Time next_suspect_prune_{};
    Time next_max_age_sweep_{};
    std::vector<std::uint64_t> max_age_due_;
    Time next_max_age_prune_{};
    // relay_max_age_*: draw a relay session's lifetime end (Time{} when off),
    // and close idle sessions past theirs, one per client address at a time.
    Time draw_max_age(Time now);
    void retire_aged_clients(Time now);
    // Fair-share rate limits: recompute this connection's share, and publish
    // this reactor's active-connection counts (1 Hz, from the gauge pass).
    void recompute_rate_share(Client& client) noexcept;
    bool rate_limited(const Client& client) const noexcept;
    bool rate_share_stale(const Client& client) const noexcept;
    bool profiled_me_flush_allowed(Client& client, std::size_t bytes) noexcept;
    // Shared budgets a direction of this connection is charged to: the
    // user's own (rate_limit_*), the user's media class and the class total.
    struct SharedLimit {
        control::SharedRateBucket* bucket{nullptr};
        std::uint64_t rate{0};
        std::uint64_t tolerance{0};
    };
    std::size_t shared_limits(Client& client, std::size_t direction,
                              std::array<SharedLimit, 3>& out) noexcept;
    std::int64_t shared_resume(Client& client, std::size_t direction, std::int64_t now_ns) noexcept;
    // Pauses a direction until `resume_ns` (steady clock) unless already paused.
    // `own`: the connection's own share is overdrawn (not only a shared
    // budget); only that makes it heavy in the work-conserving split.
    void pause_rate(Client& client, bool up, std::int64_t resume_ns, bool own) noexcept;
    // Before a limited direction moves more data: pause it while its share
    // or a shared budget is overdrawn. Returns true when paused.
    bool rate_gate(Client& client, control::Direction direction, Time now) noexcept;
    // ME route: charge the shared download budgets for one forwarded media
    // request in advance. Returns true when that overdrew them (paused).
    bool precharge_media_request(Client& client, Time now) noexcept;
    void refund_precharge(Client& client) noexcept;
    // 1 Hz: classify each limited direction as heavy or light from the last
    // second and publish the change to the user's and the media counters.
    void update_rate_demand(Client& client) noexcept;
    void set_rate_demand(Client& client, std::size_t direction, bool heavy,
                         std::int64_t light) noexcept;
    // 1 Hz on reactor 0: publish the media shaping classes to statistics.
    void publish_shaping_state() noexcept;
    // Media shaping classes of a connection to signed DC `dc`.
    void assign_media_classes(Client& client, std::int16_t dc) noexcept;
    void set_counted_active(Client& client, bool active) noexcept;
    void mark_dirty(Client& client) noexcept {
        if (client.in_dirty_list || client.token == 0) return;
        try {
            dirty_clients_.push_back(client.token);
            client.in_dirty_list = true;
        } catch (...) {
        }
    }
    void mark_untrimmed(Client& client) noexcept {
        if (client.in_untrimmed_list || client.token == 0) return;
        try {
            untrimmed_clients_.push_back(client.token);
            client.in_untrimmed_list = true;
        } catch (...) {
        }
    }
    void mark_rate_tracked(Client& client) noexcept {
        if (client.in_rate_tracked || client.token == 0) return;
        try {
            rate_tracked_clients_.push_back(client.token);
            client.in_rate_tracked = true;
        } catch (...) {
        }
    }
    void forget_client_gauges(Client& client) noexcept;

    // Hot path: one add, plus a read-mostly check before calling rate_limited().
    void note_activity(Client& client, std::size_t bytes) noexcept {
        if (client.rate) client.rate->window_bytes += bytes;
        mark_dirty(client);
        if (!client.counted_active &&
            (client.has_user_rate_limit ||
             ((client.media[0] || client.media[1]) &&
              shared_->media_shaping_active.load(std::memory_order_relaxed)))) {
            if (rate_limited(client)) set_counted_active(client, true);
        }
    }
    // Hot path: per-user payload accounting, batched per connection. Shared
    // UserMetrics counters are written once per kPayloadFlushBytes, by the 1 Hz
    // dirty-client pass (before sweep_user_policy) and by close_client.
    void add_payload(Client& client, control::Direction direction,
                     std::uint64_t bytes) noexcept {
        if (client.payload_pending.add(direction, bytes)) {
            flush_payload(client);
        } else if (bytes != 0) {
            mark_dirty(client);
        }
    }
    static void flush_payload(Client& client) noexcept {
        client.payload_pending.flush(client.metrics.get());
    }
    void reject_close(Client& client, control::RejectReason reason,
                      std::optional<control::HandshakeResult> handshake);
    void close_client(std::uint64_t token, bool record_pending_handshake = true,
                      control::MeLostCause me_lost_cause = control::MeLostCause::other_retirement);
    // Appends the current ME read's coalesced answers to every touched client
    // and writes them with one direct flush each (EPOLLOUT only on EAGAIN).
    void flush_s2c_batches(Time now = Time{});
    // write_now=false only queues (safe inside an ME decoder callback, where a
    // socket error must not close the client and re-enter the ME session).
    bool finish_s2c_batch(Client& client, bool write_now = true, Time now = Time{});
    static void note_close(Client& client, control::RelayCloseReason reason) noexcept {
        if (client.close_reason_set) return;
        client.close_reason_set = true;
        client.close_reason = reason;
    }
    void close_client(std::uint64_t token, control::RelayCloseReason reason,
                      control::MeLostCause me_lost_cause = control::MeLostCause::other_retirement);
    void close_fallback_backend(Client& client);
    enum class IpCountResult { ok, failure, limit };
    IpCountResult count_client_unique_ip(Client& client,
                                         std::optional<std::uint32_t> max_unique_ips);
    void decrement_client_unique_ip(Client& client) noexcept;
    // Hot path: a bool test once qualified, otherwise one add and compare.
    void note_ip_payload(Client& client, std::uint64_t bytes) {
        if (client.ip_qualified || !client.ip_counted) return;
        client.ip_bytes += bytes;
        if (client.ip_bytes >= config_.unique_ip_min_bytes) qualify_client_unique_ip(client);
    }
    void qualify_client_unique_ip(Client& client);
    void refresh_ip_history();
    void refresh_ip_history(std::int64_t unix_seconds);
    void seed_ip_history();
    void defer_close(std::uint64_t token);
    void defer_close_conn(const detail::ConnId& id);
    bool fallback_enabled() const noexcept;
    bool masking_enabled() const noexcept;  // automatic SNI masking for probes
    // Literal host, else its cached address or empty (never resolves).
    std::string fallback_address(std::string_view host);
    // `prefetched` is queued to the backend verbatim; `client_hello` (the
    // reassembled ClientHello, when it differs) selects the SNI target.
    bool start_fallback(Client& client, std::span<const std::uint8_t> prefetched, Time now,
                        std::span<const std::uint8_t> client_hello = {},
                        std::optional<std::string> matched_domain = std::nullopt);
    void handle_fallback_client(Client& client, std::uint32_t events, Time now);
    void handle_fallback_backend(Client& client, std::uint32_t events, Time now);
    std::size_t fallback_read_batch() const;
    void read_fallback_client(Client& client, Time now);
    void read_fallback_backend(Client& client, Time now);
    void on_fallback_connected(Client& client, Time now);
    void pump_fallback_c2b(Client& client, Time now = Time{});
    void pump_fallback_b2c(Client& client, Time now = Time{});
    void finish_fallback_pairs(Time now);
    void track_fallback_drain(Client& client);
    void on_fallback_deadline(Client& client, Time now);
    bool append_fallback_bytes(Client& client, io::ByteQueue& queue,
                               std::span<const std::uint8_t> bytes);
    void process_deferred();
    void latch_fin_pending(Client& client, Time now);
    void latch_read_eof(Client& client, Time now);
    void finish_eof_clients(Time now, bool force = false);
    void trim_idle_client(Client& client);
    void record_handshake(Client& client, control::HandshakeResult result);
    void attach_to_me(Client& client, MeConn& me);

    // ------------------------------------------------------------------
    // Middle-End pool
    // ------------------------------------------------------------------
    MeConn* ensure_me(std::int16_t dc, Time now, MeConn* stalled_writer = nullptr,
                      bool new_client = false, bool media_spare = false);
    bool persistent_me_stall(MeConn& me, Time now);
    bool promote_me_stall_probe(MeConn& me, Time now);
    MeConn* pick_me(std::int16_t dc, bool new_client = true) noexcept;
    std::size_t me_generation_count(const DcPool& pool,
                                    std::uint64_t generation) const noexcept;
    void erase_me_from_pool(DcPool& pool, MeConn* me) noexcept;
    void publish_me_pool(std::int16_t dc) noexcept;
    // Cumulative per-DC socket bytes: folded pool base + live members.
    void publish_me_io(std::int16_t dc) noexcept;
    // Age of the newest RPC_PROXY_ANS of a live pool member, or an explicit
    // "no live member has answered" publication.
    void publish_me_answer_age(std::int16_t dc, Time now) noexcept;
    void publish_me_rtt(std::int16_t dc) noexcept;
    void publish_me_control(std::int16_t dc) noexcept;
    void fold_me_control(MeConn& me) noexcept;
    // Retires every per-connection mirror that feeds a cumulative per-DC series
    // (control counters and socket bytes) into the pool base, then zeroes the
    // mirrors. Called exactly once, when the connection leaves the pool: a
    // failed connection keeps its slot (and its byte mirror) across retries.
    void fold_me_counters(MeConn& me) noexcept;
    // Ends the running budget pause of `me` (budget_paused_at), folding its
    // duration into budget_pause_max_ms. `resumed`: the read was re-armed on
    // the same socket (counted in budget_resumes); otherwise the socket failed
    // or retired. budget_paused itself is left to the caller.
    void end_me_budget_pause(MeConn& me, Time now, bool resumed) noexcept;
    void close_idle_me_drains(Time now);
    void reap_me_pool(Time now);
    void evict_slow_me_writers(Time now);
    void scale_me_pool(std::int16_t dc, Time now);
    void retire_me(MeConn& me, Time now);
    // Successor-first metadata replacement: build the new generation, keep the
    // working generation serving until the successor is ready, and only then
    // drain the older one.
    void advance_me_generation(std::int16_t dc, Time now, bool secret_changed = false);
    void drain_me_generations_below(DcPool& pool, std::uint64_t keep, Time now);
    void drain_me_pool(std::int16_t dc, Time now);
    // Rollback when the successor dies after taking over: the previous
    // generation is still draining and ready, so it is promoted back intact
    // instead of leaving the node not-ready while it relays traffic.
    bool restore_me_serving_generation();
    bool me_candidates(std::int16_t dc, std::vector<MeEndpoint>& out) const;
    // The endpoints a new dial of `dc` uses: me_candidates() narrowed to one
    // address family by Config::me_ipv6 and the pool's failover state.
    bool me_dial_candidates(std::int16_t dc, Time now, std::vector<MeEndpoint>& out);
    // Feeds the me_ipv6 failover with the outcome of one dial attempt.
    void note_me_dial_result(MeConn& me, bool success, Time now);
    void connect_me(MeConn& me, Time now);
    void on_me_connected(MeConn& me, Time now);
    void fail_me(MeConn& me, Time now, control::MeEvent reason = control::MeEvent::internal_error);
    void defer_me_failure(MeConn& me);
    std::size_t me_frame_capacity() const noexcept;
    void handle_me(MeConn& me, std::uint32_t events, Time now);
    void read_me(MeConn& me, Time now);
    void on_me_ready(MeConn& me, Time now);
    void schedule_me_retry(MeConn& me, Time now);
    bool push_me_bytes(MeConn& me, std::span<const std::uint8_t> bytes);
    bool push_me_frame(MeConn& me, std::vector<std::uint8_t>&& frame);
    void pump_me_out(MeConn& me);
    void sample_me_first_reply(MeConn& me, Client& client, Time now) noexcept;
    // Both request paths call this once, after successful staging but before
    // schedule_me_flush can write. A subsequent queued request must not
    // replace the first request's byte watermark.
    void note_staged_me_request(MeConn& me, Client& client, Time now) noexcept {
        stats_.me_request(worker_index_, me.dc, control::MeResult::success);
        if (me.dc < 0 && client.first_reply_slot == detail::kMeFirstReplyUnseen) {
            sample_me_first_reply(me, client, now);
        }
        client.note_forward(now);
        if (me.unanswered_since == Time{}) me.unanswered_since = now;
    }
    void note_me_first_writes(MeConn& me) noexcept;
    void finish_me_first_reply(MeConn& me, Client& client, Time reply_at) noexcept;
    void clear_me_first_replies(MeConn& me) noexcept;
    // Encodes one client request and queues it for the flush at the end of
    // this reactor iteration. `full`: nothing was done, the connection takes
    // the request after that flush, which resumes ready_clients; `refused`:
    // the request is not acceptable, close the client; `failed`: the shared
    // session is lost, fail the ME connection.
    enum class MeRequestStage : std::uint8_t { staged, full, refused, failed };
    MeRequestStage stage_me_request(MeConn& me, Client& client,
                                    std::span<const std::uint8_t> payload, bool quick_ack,
                                    Time now);
    // Encrypts MeConn::fast_plain of the given connections, side by side where
    // there are several. It stays non-zero where a session cannot continue.
    bool seal_me_out(MeConn& me) noexcept;
    void seal_me_out(std::span<const std::uint64_t> tokens) noexcept;
    // Encoded client request bytes into `out` (overflow into `frames`)
    // without a socket write; false on an allocation failure.
    bool stage_me_bytes(MeConn& me, std::span<const std::uint8_t> bytes);
    // RPC_CLOSE_CONN for one logical connection, staged like a request and
    // written by flush_pending_me(): a burst of closes on one ME socket costs
    // one sendmsg, not one each. `skipped`: nothing was encoded (no room for
    // the frame, or the session is not ready); `failed`: seq/CBC advanced but
    // the frame was lost, so the shared session must be failed.
    enum class MeCloseStage : std::uint8_t { staged, skipped, failed };
    MeCloseStage stage_me_close(MeConn& me, const detail::ConnId& conn_id,
                                bool fail_after_encode_for_test = false);
    void schedule_me_flush(MeConn& me);
    void flush_pending_me(Time now);
    void pump_me_ready_queue(MeConn& me, Time now);
    void enqueue_ready(Client& client);
    void arm_me_ready_wake(MeConn& me, Time now);
    void publish_me_queue(MeConn& me);
    // One-reactor, one-DC budget/read diagnostics for the 1 Hz gauge tick.
    // Bounded traversal of the existing pool; never called per packet.
    void publish_me_worker_diagnostics(std::int16_t dc, Time now) noexcept;
    void deliver_payload(MeConn& me, const detail::ConnId& id,
                         std::span<const std::uint8_t> payload, Time now);
    void deliver_quick_ack(MeConn& me, const detail::ConnId& id,
                           std::array<std::uint8_t, 4> confirm, Time now);
    void queue_remote_close(MeConn& me, const detail::ConnId& id, Time now = Time{});
    void flush_remote_closes(MeConn& me);
    void close_me_clients(MeConn& me,
                          control::MeLostCause cause = control::MeLostCause::other_retirement);
    void shutdown_me(MeConn& me);
    void schedule_me_ping(MeConn& me, Time now);
    void on_me_ping_deadline(MeConn& me, Time now);
    void send_me_ping(MeConn& me, Time now);
    void handle_me_pong(MeConn& me, std::int64_t ping_id, Time now);

    static std::optional<protocol::Endpoint>
    to_protocol_endpoint(const io::Endpoint& endpoint);

    // Outbound upstreams (Config::upstreams, src/runtime/upstream.cpp).
    struct Dialed {
        io::FdResult connected;
        // Set for a SOCKS5 upstream: run socks_start()/socks_read() once the
        // TCP connect to the proxy completed.
        std::unique_ptr<protocol::Socks5Client> socks;
        const UpstreamConfig* upstream{nullptr};  // nullptr: plain direct
    };
    // Weighted pick among the upstreams of `scope`; nullptr when none are
    // configured.
    const UpstreamConfig* pick_upstream(std::string_view scope);
    // Starts a non-blocking connect to numeric host:port through an upstream
    // of `scope`.
    Dialed dial(std::string_view scope, const std::string& host, std::uint16_t port);
    enum class SocksProgress : std::uint8_t { pending, done, failed };
    // Sends the greeting on a connected socket; then wait for EPOLLIN.
    SocksProgress socks_start(int fd, protocol::Socks5Client& socks);
    // Reads exactly what the handshake needs and answers it.
    SocksProgress socks_read(int fd, protocol::Socks5Client& socks);

    // ------------------------------------------------------------------
    // State
    // ------------------------------------------------------------------
    Config config_;
    detail::MePingTuning ping_tuning_;
    control::UserStore& users_;
    control::Statistics& stats_;
    MetadataProvider& metadata_;
    RevisionBarrier& barrier_;
    std::shared_ptr<detail::SharedState> shared_;
    std::size_t worker_index_{0};
    bool reuse_port_{false};
    bool signal_owner_{true};
    protocol::RandomFn random_;
    // Fast CSPRNG-seeded per-reactor PRNG for non-secret S2C transport padding
    // (0..15 random bytes per MTProto frame). All cryptographic secrets/nonces
    // continue to use `random_` (OpenSSL CSPRNG).
    struct PadPrng {
        std::array<std::uint64_t, 4> s{1, 0, 0, 0};
        std::uint64_t next() noexcept {
            const auto rotl = [](std::uint64_t x, int k) noexcept {
                return (x << k) | (x >> (64 - k));
            };
            const std::uint64_t result = rotl(s[0] + s[3], 23) + s[0];
            const std::uint64_t t = s[1] << 17;
            s[2] ^= s[0];
            s[3] ^= s[1];
            s[1] ^= s[2];
            s[0] ^= s[3];
            s[2] ^= t;
            s[3] = rotl(s[3], 45);
            return result;
        }
        void fill(std::span<std::uint8_t> out) noexcept {
            std::size_t off = 0;
            while (off < out.size()) {
                const std::uint64_t word = next();
                const std::size_t take = std::min<std::size_t>(sizeof(word), out.size() - off);
                std::memcpy(out.data() + off, &word, take);
                off += take;
            }
        }
    };
    PadPrng pad_prng_{};
    protocol::RandomFn s2c_pad_random_;
    // Worker-local snapshot of MaskingResolver::server_profiles(), refreshed
    // only when MaskingResolver::profiles_version() changes (~once per 6 h).
    std::uint64_t server_profiles_version_{0};
    std::unordered_map<std::string, detail::MaskingResolver::ServerProfile,
                       detail::TransparentStringHash, detail::TransparentStringEqual>
        server_profiles_cache_;
    // Warm staging buffers reused across finish_s2c_batch() / deliver_payload()
    // so media answers do not malloc/free per client per read_me().
    static constexpr std::size_t kS2cBatchPoolMax = 256;
    // Reuse staging buffers up to a full framed ME read (e.g. 2x64 KiB or
    // 256 KiB media answers), capped at 4 MiB total per worker.
    static constexpr std::size_t kS2cBatchPoolMaxBuf = detail::kMeReadBatch + (64U << 10);
    static constexpr std::size_t kS2cBatchPoolBytes = 4U << 20;
    protocol::UninitBytes s2c_single_batch_;
    std::vector<protocol::UninitBytes> s2c_batch_pool_;
    std::size_t s2c_batch_pool_bytes_{0};
    std::size_t me_output_extra_staging_bytes_{0};
    // Pre-generated ServerHello X25519 public keys (kX25519PoolSize), topped
    // up by housekeeping; each is used for exactly one handshake.
    std::vector<std::array<std::uint8_t, 32>> x25519_pool_;
    // Next of SharedState::ip_shards for seed_ip_history(); past the last one
    // while there is nothing to do.
    std::size_t ip_seed_shard_{detail::SharedState::kIpShards};

    io::UniqueFd epoll_;
    struct HybridReactor {
        using Ring = io::ReactorRing;
        static constexpr auto buffer_bytes = Ring::buffer_count * Ring::buffer_size;
        static constexpr std::uint64_t poll_tag = 2;
        static constexpr std::uint64_t kSendTagBase = 1ULL << 62;
        static constexpr std::uint64_t kMeRecvTagBase = 2ULL << 62;
        static constexpr std::uint64_t kTagKindMask = 3ULL << 62;
        // The ring carries small messages, where the system call is a real part
        // of the cost. A larger write is made at once while its bytes are in
        // the CPU cache: queued, they would leave it before the kernel copies
        // them, which costs more than the call.
        static constexpr std::size_t kMaxSend = 8U * 1024U;
        static constexpr std::size_t kZeroCopySend = 16U * 1024U;
        static constexpr std::size_t kMeRecv = detail::kReadBatch;
        // Bulk mode ends after this many reads in a row below the size.
        static constexpr std::size_t kQuietRead = 4U * 1024U;
        static constexpr std::uint8_t kQuietReads = 16;

        struct RingSend {
            std::uint64_t tag{0};
            std::uint64_t client_token{0};
            std::uint32_t gen{1};
            // SEND_ZC only: the client moved on, the buffer waits for CQE_F_NOTIF.
            bool client_released{false};
            bool is_me{false};
            bool zc{false};
            bool in_use{false};
            protocol::UninitBytes buf;
        };
        struct RingMeRecv {
            std::uint64_t tag{0};
            std::uint64_t me_token{0};
            std::uint32_t gen{1};
            bool in_use{false};
            protocol::UninitBytes buf;
        };
        // A closed socket that requests in the ring still name. It stays open
        // until both have posted their final completion.
        struct RetiredFd {
            std::uint64_t tag1{0};
            std::uint64_t tag2{0};
            io::UniqueFd fd;
        };

        bool poll_pending{false};
        bool accepting{false};
        bool cancelling{false};
        bool want_accept{false};
        bool direct_relay{false};
        bool send_zc{false};
        std::size_t reading{0};
        std::size_t pending_sends{0};
        std::size_t pending_me_recvs{0};
        std::size_t send_bytes{0};
        std::size_t me_recv_bytes{0};
        std::vector<RingSend> sends;
        std::vector<std::uint32_t> free_sends;
        std::vector<RingMeRecv> me_recvs;
        std::vector<std::uint32_t> free_me_recvs;
        std::vector<RetiredFd> retired;
        // Client reads waiting for buffer budget, oldest first; `resuming` is
        // the previous list while wait_ring() goes through it.
        std::vector<Ring::Completion> paused;
        std::vector<Ring::Completion> resuming;
        // Reaped but not dispatched yet, from `ready_next` on. A member, so that
        // settle_ring_send_now() can look for one result ahead of its turn.
        std::vector<Ring::Completion> ready;
        std::size_t ready_next{0};
        // Destroy the ring on its issuer thread before releasing retired fds and buffers.
        Ring io;

        HybridReactor() = default;
        HybridReactor(const HybridReactor&) = delete;
        HybridReactor& operator=(const HybridReactor&) = delete;
        ~HybridReactor();
        // `tag` has posted its final completion.
        void release_retired(std::uint64_t tag) noexcept;
    };
    std::unique_ptr<HybridReactor> ring_;
    io::UniqueFd wake_;
    io::UniqueFd timer_fd_;
    io::UniqueFd listener_;
    io::UniqueFd signal_;
    std::uint64_t listener_token_{0};
    std::uint64_t wake_token_{0};
    std::uint64_t timer_token_{0};
    std::uint64_t signal_token_{0};
    std::uint32_t listener_events_{0};
    std::uint32_t wake_events_{0};
    std::uint32_t timer_events_{0};
    std::uint32_t signal_events_{0};
    Time timer_armed_deadline_{Time::max()};
    // WEB stream hand-offs from other threads (post_web_stream). The eventfd
    // is created in setup() and never replaced, so posting needs no lock on it.
    io::UniqueFd inbox_fd_;
    std::uint64_t inbox_token_{0};
    std::uint64_t web_loop_token_{0};
    std::uint32_t web_loop_events_{0};
    // Socketless WEB streams: those to wake (input accepted again) and those
    // ended by the core, kept until their port hears about it.
    std::vector<std::uint64_t> pipe_wakeups_;
    std::vector<std::uint64_t> pipe_outputs_;
    std::vector<std::unique_ptr<PipeStream>> dead_pipes_;
    std::uint32_t inbox_events_{0};
    std::mutex inbox_mutex_;
    std::vector<WebStreamHandoff> inbox_;
    bool inbox_closed_{false};

    struct TargetSlot {
        Target target{};
        std::uint32_t generation{1};  // never 0 so packed token is never 0
        bool occupied{false};
    };
    std::vector<TargetSlot> target_slots_;
    std::vector<std::uint32_t> target_free_;
    std::unordered_map<std::uint64_t, std::unique_ptr<Client>> clients_;
    // Recycled Client objects. Ownership is owned here; entries are deleted by
    // release_client_pool() during finalization.
    std::vector<Client*> free_clients_;
    std::size_t client_pool_limit_{0};
    std::map<std::int16_t, DcPool> me_pool_;
    bool me_resume_needed_{false};
    // Masking-target DNS cache, owned by RuntimeState (null for a reactor
    // built without one: hostname targets then never resolve). Literal IPs
    // bypass it entirely.
    detail::MaskingResolver* masking_dns_{nullptr};
    // Stable identity for deferred failures and deadline/target lookups. Raw
    // pointers are valid while the owning DcPool holds the connection.
    std::unordered_map<std::uint64_t, MeConn*> me_by_token_;
    detail::ConnClientMap<Client*> clients_by_conn_;

    Deadlines deadlines_;

    std::shared_ptr<const control::UserSnapshot> users_snapshot_;
    std::vector<std::uint64_t> s2c_batch_tokens_;
    std::vector<std::uint64_t> s2c_flush_batch_;
    std::size_t accept_burst_{1};
    // epoll_wait() rounds of this reactor, whether the last one had to sleep
    // for its events, and the round in which the last listener event
    // accepted a full burst (accept_clients()).
    std::uint64_t wait_round_{0};
    std::uint64_t large_me_flush_round_{0};
    std::size_t large_me_flushes_{0};
    bool wait_slept_{true};
    std::uint64_t accept_full_round_{0};
    Time next_device_prune_{};
    Time next_accept_skew_check_{};
    std::vector<std::uint64_t> accepted_seen_;
    std::vector<detail::WatchNet> watch_;
    std::vector<detail::WatchNet> proxy_allow_;  // Config::proxy_protocol_allow
    // One check per active limited user. A recreated user can have the same
    // name but a different quota counter, so use the counter's identity.
    struct LivePolicy {
        std::optional<std::int64_t> expires_at;
        std::optional<std::uint64_t> quota;
        std::size_t connections{0};
        bool due{false};
    };
    std::unordered_map<std::shared_ptr<control::UserMetrics>, LivePolicy> live_policies_;
    std::vector<std::uint64_t> policy_doomed_;
    std::uint64_t tunables_seen_{0};
    std::uint64_t ad_tag_seen_{0};
    // Pre-keyed ClientHello HMAC per enabled user of hello_keys_snapshot_
    // (held so the UserRecord pointers stay valid). Rebuilt on snapshot change.
    std::shared_ptr<const control::UserSnapshot> hello_keys_snapshot_;
    std::vector<protocol::crypto::HmacSha256Key> hello_keys_;
    std::vector<const protocol::crypto::HmacSha256Key*> hello_key_ptrs_;
    std::vector<const control::UserRecord*> hello_key_users_;
    std::vector<std::shared_ptr<control::UserMetrics>> hello_key_metrics_;
    // Per key: the expected SNI (lowercase, no trailing dot; empty = any),
    // the user name hash (hints), and the duplicate-secret chain in snapshot
    // order (first key with this secret, next key with it or npos).
    std::vector<std::string> hello_key_domain_;
    std::vector<std::uint64_t> hello_key_name_;
    std::vector<std::uint32_t> hello_key_dup_first_;
    std::vector<std::uint32_t> hello_key_dup_next_;
    // Keys by expected SNI, and keys accepting any SNI, in snapshot order.
    std::unordered_map<std::string, std::vector<std::uint32_t>> hello_domain_keys_;
    std::vector<std::uint32_t> hello_any_domain_keys_;
    std::unordered_map<std::uint64_t, std::uint32_t> hello_key_by_name_;
    // Mode dd: the secret of every enabled user allowed it (same snapshot).
    struct RawKey {
        std::array<std::uint8_t, 16> secret{};
        const control::UserRecord* user{nullptr};
        std::shared_ptr<control::UserMetrics> metrics;
        std::uint64_t name_hash{0};
    };
    std::vector<RawKey> raw_keys_;
    std::unordered_map<std::uint64_t, std::size_t> raw_key_by_name_;
    // Revoked secrets of the same snapshot: disabled users' and the store's
    // deleted and rotated ones, newest first, at most kMaxRevokedKeys. Tried
    // only after every active key missed (and never for a throttled
    // address): a former user's device is told apart from a guess, so it does
    // not throttle its address. Its hello is still masked like any failure.
    struct RevokedKey {
        std::string name;
        control::RevokedReason reason{control::RevokedReason::deleted};
        std::uint64_t revision{0};
    };
    std::vector<RevokedKey> revoked_keys_;
    // Mode ee: pre-keyed HMAC, its RevokedKey and expected SNI ("" = any).
    std::vector<protocol::crypto::HmacSha256Key> revoked_hello_keys_;
    std::vector<std::uint32_t> revoked_hello_owner_;
    std::vector<std::string> revoked_hello_domain_;
    // Mode dd.
    struct RevokedRawKey {
        std::array<std::uint8_t, 16> secret{};
        std::uint32_t owner{0};
    };
    std::vector<RevokedRawKey> revoked_raw_keys_;
    // revoked_hello_keys_ indices among the current hello's candidates.
    std::vector<std::uint32_t> hello_revoked_candidates_;
    // The RevokedKey the last authenticated hello or dd header matched
    // (kNoRevoked: none).
    static constexpr std::uint32_t kNoRevoked = UINT32_MAX;
    std::uint32_t hello_last_revoked_{kNoRevoked};
    void note_revoked_hello(const Client& client, std::uint32_t owner);
    // Candidates of the hello being authenticated (reused, no allocation).
    std::vector<const protocol::crypto::HmacSha256Key*> hello_candidates_;
    std::vector<std::uint32_t> hello_candidate_index_;
    std::vector<std::uint32_t> hello_key_mark_;
    std::uint32_t hello_mark_generation_{0};
    std::string hello_sni_;
    // The last authenticate_hello() ran for a throttled address.
    bool hello_last_throttled_{false};
    // Full scans granted to throttled addresses in the current second.
    std::int64_t hello_scan_second_{-1};
    std::uint32_t hello_scans_{0};
    // Admission hints and failed-probe throttle (see kHelloHintEntries).
    detail::BoundedIpMap<detail::HelloHint> hello_ip_hints_{detail::kHelloHintEntries};
    detail::BoundedIpMap<detail::HelloHint> hello_prefix_hints_{detail::kHelloHintEntries};
    detail::BoundedIpMap<detail::HelloFailures> hello_failures_{detail::kHelloFailureEntries};
    // Distinct personal tls_domain values of domains_snapshot_ (users with a
    // personal FakeTLS domain). Rebuilt on snapshot change; masking and the
    // suspect "ours" test accept any configured domain, not only the global.
    std::shared_ptr<const control::UserSnapshot> domains_snapshot_;
    std::unordered_map<std::string, std::string, detail::TransparentStringHash,
                       detail::TransparentStringEqual>
        personal_domains_;
    std::string tls_domain_lower_;
    std::shared_ptr<const MeMetadata> metadata_snapshot_;
    std::size_t enabled_users_{0};
    bool warming_{false};
    std::vector<std::int16_t> warm_dcs_;

    std::size_t budget_used_{0};
    std::size_t shared_accounted_{0};
    std::size_t web_accounted_{0};  // this reactor's gateway loop (account_web_queues)
    std::uint64_t clients_queued_bytes_{0};
    std::uint64_t clients_pending_write_bytes_{0};
    std::uint64_t clients_relay_bytes_{0};
    std::map<std::int16_t, std::uint64_t> direct_active_counts_;
    std::vector<std::uint64_t> dirty_clients_;
    std::vector<std::uint64_t> dirty_batch_;
    std::vector<std::uint64_t> untrimmed_clients_;
    std::vector<std::uint64_t> untrimmed_remaining_;
    std::vector<std::uint64_t> rate_tracked_clients_;
    std::vector<std::uint64_t> rate_tracked_remaining_;
    std::uint64_t shaping_revision_{1};
    control::ReactorCounters loop_stats_;
    std::size_t client_count_{0};
    std::size_t handshake_count_{0};

    std::vector<std::uint8_t> read_buffer_;
    static constexpr std::size_t kMaxSpareHellos = 32;
    std::vector<std::vector<std::uint8_t>> spare_hellos_;
    std::size_t spare_hellos_bytes_{0};
    std::vector<std::unique_ptr<Client::HandshakeAux>> hs_pool_;
    std::vector<std::unique_ptr<Client::BurstState>> burst_pool_;
    void release_burst(Client& client) noexcept {
        if (!client.burst) return;
        client.burst->clear();
        if (burst_pool_.size() < 128) {
            try {
                burst_pool_.push_back(std::move(client.burst));
                return;
            } catch (...) {
            }
        }
        client.burst.reset();
    }
    Client::BurstState& acquire_burst(Client& client) {
        if (client.burst) return *client.burst;
        if (!burst_pool_.empty()) {
            client.burst = std::move(burst_pool_.back());
            burst_pool_.pop_back();
            return *client.burst;
        }
        return client.ensure_burst();
    }
    void release_hs(Client& client) noexcept {
        if (!client.hs) return;
        client.hs->clear();
        if (hs_pool_.size() < 128) {
            try {
                hs_pool_.push_back(std::move(client.hs));
                return;
            } catch (...) {
            }
        }
        client.hs.reset();
    }
    Client::HandshakeAux& acquire_hs(Client& client) {
        if (client.hs) return *client.hs;
        if (!hs_pool_.empty()) {
            client.hs = std::move(hs_pool_.back());
            hs_pool_.pop_back();
            return *client.hs;
        }
        return client.ensure_hs();
    }
    protocol::UninitBytes plain_buffer_;
    std::vector<std::uint8_t> frame_buffer_;
    std::vector<std::uint8_t> wire_buffer_;
    std::vector<std::uint8_t> to_me_buffer_;
    // Reused output of the client TransportDecoder (feed_client_tls); empty
    // between read events.
    std::vector<protocol::TransportDecoder::Message> decoded_messages_;
    // Reused output of encode_client_message (no allocation per request).
    std::vector<std::uint8_t> me_encode_buffer_;
    // Reused output of encode_close (separate: a close can happen while
    // me_encode_buffer_ still holds a request being staged).
    std::vector<std::uint8_t> me_close_buffer_;
    // ME connections with staged, not yet written requests (by token: a
    // connection can be retired mid-iteration).
    std::vector<std::uint64_t> me_flush_tokens_;
    std::vector<std::uint64_t> me_flush_batch_;

    std::vector<std::uint64_t> deferred_closes_;
    std::vector<std::uint64_t> deferred_close_batch_;
    std::vector<std::uint64_t> deferred_me_failures_;
    std::vector<std::uint64_t> deferred_me_batch_;
    std::vector<detail::ConnId> remote_close_batch_;
    std::vector<std::uint64_t> due_tokens_;
    std::vector<std::uint64_t> rate_due_tokens_;
    std::vector<std::uint64_t> paused_clients_;
    std::vector<std::uint64_t> unpause_remaining_;
    Deadlines rate_clients_;  // Earliest pause per client, independent of idle/handshake timers.
    bool rate_refund_pending_{false};
    std::uint64_t rate_wait_seq_{0};
    std::vector<std::uint64_t> eof_clients_;
    // Scratch storage for the sweep's survivor list: swapped with eof_clients_
    // so a steady-state sweep allocates nothing.
    std::vector<std::uint64_t> eof_remaining_;
    std::vector<std::uint64_t> fallback_clients_;
    std::vector<std::uint64_t> fallback_remaining_; // sweep scratch, reused
    std::vector<std::uint64_t> direct_eof_clients_;
    std::vector<std::uint64_t> direct_eof_remaining_;
    std::map<std::int16_t, std::uint64_t> direct_accepted_;
    std::map<std::int16_t, std::uint64_t> direct_connect_fail_;
    std::map<std::int16_t, std::uint64_t> direct_tx_bytes_;
    std::map<std::int16_t, std::uint64_t> direct_rx_bytes_;

    Time next_poll_{};
    Time next_gauge_{};
    // Budget refusals of this reactor, and the values already reported by
    // log_budget_pressure(). Indexed by control::BudgetRefusal.
    std::array<std::uint64_t, control::kBudgetRefusalKinds> budget_refusals_{};
    std::array<std::uint64_t, control::kBudgetRefusalKinds> budget_refusals_logged_{};
    std::uint64_t budget_handshake_stalls_{0};
    std::uint64_t budget_handshake_stalls_logged_{0};
    Time next_budget_log_{};
    bool accept_budget_paused_{false};
    Time accept_fd_paused_until_{};
    Time me_read_now_{};
    // Housekeeping lateness vs. the scheduled next_poll_ deadline. Sampled on
    // the existing 150 ms tick; published with the 1 Hz worker diagnostics.
    std::uint64_t housekeeping_lateness_ms_{0};
    std::uint64_t housekeeping_lateness_max_ms_{0};
    // Sweep cadence and the earliest FIN/read-EOF expiry. The latter is also
    // published to wait_timeout_ms so the reactor wakes for a deadline even
    // without traffic.
    Time next_eof_sweep_{};
    Time next_eof_deadline_{Time::max()};
    Time shutdown_deadline_{};

    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> started_{false};
    std::atomic<std::uint16_t> port_public_{0};
    bool stopping_{false};
    bool finalized_{false};
    bool signal_registered_{false};

    std::mutex exit_mutex_;
    std::condition_variable exit_changed_;
    bool exited_{false};

    std::uint64_t next_token_{100};
    // Monotone reactor generation counter for ME metadata replacements (see
    // advance_me_generation). Kept separate from MeMetadata::generation because
    // the provider bumps its generation for a pure proxy_for reorder, which must
    // not trigger a replacement.
    std::uint64_t next_me_generation_{0};
};

// Public facade state: resolves the configured worker count, owns N independent
// reactors and the thread that drives each one. Defined here (not in the public
// header) so Runtime::Impl stays a private implementation detail.
// The core's side of a socketless WEB stream (Runtime::open_web_stream). Owned
// by its Client; when the core ends the stream it moves to dead_pipes_ (calls
// become no-ops) until the port has been told.
struct Runtime::Impl::PipeStream final : WebStream {
    PipeStream(Runtime::Impl& impl_in, std::uint64_t token_in, WebStreamPort& port_in)
        : impl(&impl_in), token(token_in), port(&port_in) {}
    std::size_t input(std::span<const std::uint8_t> data) override {
        return dead ? 0 : impl->pipe_input(token, data);
    }
    void input_eof() override { close(); }
    void output_ready() override {
        if (!dead) impl->pipe_output(token);
    }
    void close() override {
        // The gateway is forgetting its port (it frees it right after this
        // call), so the port must never be called again, even when the core
        // ended the stream first and it still waits in dead_pipes_ to tell
        // the port: deliver_web_events() would call a freed object. Both ends
        // closing in one reactor iteration did exactly that (SIGSEGV in
        // deliver_web_events).
        closed_by_gateway = true;
        if (dead) return;
        impl->pipe_close(token);
    }

    Runtime::Impl* impl;
    std::uint64_t token;
    WebStreamPort* port;
    bool dead{false};
    bool closed_by_gateway{false};
    // input() refused bytes: tell the port once the stream accepts again.
    bool want_input{false};
    // Queued output moves at the end of this reactor iteration.
    bool output_queued{false};
};

struct Runtime::RuntimeState {
    RuntimeState(const Config& config, control::UserStore& users,
                 control::Statistics& statistics, MetadataProvider& metadata,
                 RevisionBarrier& barrier);
    ~RuntimeState();
    RuntimeState(const RuntimeState&) = delete;
    RuntimeState& operator=(const RuntimeState&) = delete;

    void run();
    void request_stop() noexcept;
    std::uint16_t port() const noexcept;
    std::size_t worker_count() const noexcept { return workers; }
    void finish_run() noexcept;
    std::vector<std::uint64_t> accepted_clients_per_worker() const;
    std::vector<std::uint64_t> replay_rejections_per_worker() const;
    void set_tunables(std::uint32_t me_clients_per_writer, std::uint32_t me_connections_per_dc);
    void set_me_writer_cap(std::uint32_t me_connections_per_dc_total);
    void set_shaping(const ShapingConfig& shaping) noexcept;
    void set_ad_tag(const std::array<std::uint8_t, 16>& tag);
    void on_reload(std::function<void()> hook);
    bool inject_web_stream(io::UniqueFd fd, io::Endpoint peer, std::string user,
                           WebSecretMode mode);
    bool set_web_tls_sink(Runtime::WebTlsSink sink);
    // Round-robin reactor choice for WEB stream hand-offs.
    std::atomic<std::size_t> next_web_reactor{0};

private:
    void run_impl();
    void steer_accepts(const std::vector<int>& cpus);

public:
    std::size_t workers{1};
    // Config::cpu_affinity: reactors pin themselves at run() (run_impl).
    bool cpu_affinity{false};
    std::vector<int> worker_cpus;
    AcceptSteering accept_steering{AcceptSteering::hash};
    std::shared_ptr<detail::SharedState> shared;
    // Declared before `reactors` so it outlives them (they hold raw pointers).
    std::unique_ptr<detail::MaskingResolver> masking_dns;
    std::vector<std::unique_ptr<Impl>> reactors;
    std::vector<std::thread> threads;
    // Quota counter persistence (no-op without Config::usage_state_path).
    std::unique_ptr<control::UsageStateKeeper> usage_keeper;
    control::Statistics* statistics_{nullptr};
    // A concurrent destructor must not clear reactors/threads while run() is
    // still starting or joining workers. The destructor requests stop first,
    // then waits here for run() to publish its terminal state.
    std::mutex run_mutex_;
    std::condition_variable run_done_;
    bool started_{false};
    bool finished_{false};
};

} // namespace mtdd
