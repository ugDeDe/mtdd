// mtdd data-plane runtime: one or more Linux epoll reactors that terminate
// FakeTLS on the client side and multiplex every logical client over shared,
// pooled Telegram Middle-End (ME) connections selected by exact signed DC.
//
// Threading model
// ---------------
// The constructor binds the proxy listener on the calling thread. With
// workers=1 run() drives the whole reactor on the calling thread; with N>1 it
// binds N SO_REUSEPORT listeners, starts N-1 worker threads and drives reactor
// 0 on the calling thread. Each reactor owns its clients, ME pool and buffers.
// The only cross-reactor state is admission accounting (global connection and
// handshake limits, replay cache, unique-IP sets), readiness and stop
// coordination; none of it is touched per relayed packet.
//
// request_stop() may be called from any thread and wakes every reactor through
// its eventfd. The process is expected to block SIGINT/SIGTERM before creating
// any thread (the leader does this before constructing the runtime). When those
// signals are blocked, reactor 0 installs a signalfd and stops all reactors
// gracefully. When they are not blocked, no signalfd is installed and the
// caller must invoke request_stop() from a signal-aware thread instead.
//
// The referenced Config, UserStore, Statistics, MetadataProvider and
// RevisionBarrier must outlive the Runtime. The runtime never owns them.
//
// Relay fallback is
// limited to an optional fixed raw-TLS masking backend (any IP or hostname,
// e.g. a real web site such as github.com) selected only for
// invalid/unauthenticated initial ClientHello input before any ServerHello
// is emitted; replay/user-cap/saturation failures close and never fall back.
// Authenticated clients are served only through a pooled ME connection carrying
// the mandatory ad-tag unless Direct fallback is explicitly configured.
#pragma once

#include "mtdd/io.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace mtdd {

struct Config;
struct ShapingConfig;

// Live state of one media shaping class (Runtime::shaping_state()).
struct ShapingClassState {
    // Users with at least one rate-limited connection in the class that moved
    // payload in the last second; the total is split over these.
    std::int64_t active_users{0};
    // Users with a connection held at its share (it was paused, or used at
    // least 90% of it): they share what the light users leave unused.
    std::int64_t heavy_users{0};
    // Payload of the class's light connections (below their share) in the
    // last second, bytes/s.
    std::uint64_t light_bytes_per_sec{0};
};

struct ShapingState {
    ShapingClassState media_download;
    ShapingClassState media_upload;
};
class MetadataProvider;
class RevisionBarrier;

// Secret mode of a WEB proxy capability: `plain` accepts the intermediate and
// secure obfuscated2 tags, `dd` only secure (padded intermediate).
enum class WebSecretMode : std::uint8_t { plain, dd };

// A WEB proxy logical stream without a socket (docs/web-proxy.md, stage 3).
// The gateway's event loops run on the reactors' threads (WebLoopDriver), so
// a stream's bytes move between the gateway and the core by calls. Every call
// below happens on that reactor's thread.
//
// The gateway's side of one stream.
class WebStreamPort {
public:
    virtual ~WebStreamPort() = default;
    // Relay output the client may take now (its credit, the downlink room).
    virtual std::size_t room() = 0;
    // Relay output for the client, at most room() bytes.
    virtual void push(std::span<const std::uint8_t> data) = 0;
    // The stream takes client input again after refusing some (input() < size).
    virtual void want_input() = 0;
    // The core ended the stream (error, limits, revocation, shutdown). The
    // WebStream is gone afterwards. Never called re-entrantly from input().
    virtual void closed() = 0;
};

// The core's side of one stream; valid until port.closed() or close().
class WebStream {
public:
    virtual ~WebStream() = default;
    // Client bytes (raw obfuscated2), decrypted and relayed now; returns how
    // many were taken (fewer while the stream is paused: budget, rate limit,
    // upstream backpressure; want_input() follows).
    virtual std::size_t input(std::span<const std::uint8_t> data) = 0;
    // The client ended the stream (a CLOSE frame).
    virtual void input_eof() = 0;
    // room() grew: queued relay output may move now.
    virtual void output_ready() = 0;
    // The gateway ends the stream; no closed() follows.
    virtual void close() = 0;
};

// Runs the gateway's event loops inside the reactors: loop i on reactor i.
struct WebLoopDriver {
    std::function<int(std::size_t)> fd;       // loop i's epoll descriptor
    std::function<void(std::size_t)> ready;   // that descriptor is readable
    std::function<void(std::size_t)> tick;    // every reactor housekeeping tick
    std::function<void(std::size_t)> flush;   // end of every reactor iteration
    std::function<void(std::size_t)> stop;    // the reactor ends: close everything
    // Bytes loop i holds for its sessions (relay frames for clients, client
    // data not yet taken), as of its last tick; counted in the reactor's
    // share of global_buffer_bytes.
    std::function<std::uint64_t(std::size_t)> queued;
};

namespace control {
class Statistics;
class UserStore;
} // namespace control

class Runtime final {
public:
    Runtime(const Config& config, control::UserStore& users,
            control::Statistics& statistics, MetadataProvider& metadata,
            RevisionBarrier& barrier);

    /// @warning If run() has started, the destructor requests stop and waits
    /// without a time bound until the reactor actually exits, so that it never
    /// destroys state still in use. Callers that need a hard time bound must
    /// join run() themselves and treat a stuck reactor as a process fault.
    ~Runtime();

    Runtime(const Runtime&) = delete;
    Runtime& operator=(const Runtime&) = delete;
    Runtime(Runtime&&) = delete;
    Runtime& operator=(Runtime&&) = delete;

    /// Runs the reactor until request_stop(), SIGINT/SIGTERM (when blocked by
    /// the process), or a fatal reactor error. Fatal errors are finalized and
    /// rethrown as std::exception; embedders that call run() on another thread
    /// must catch them (otherwise std::thread terminates the process). Call at
    /// most once.
    void run();

    /// Thread-safe and idempotent. Posts the stop request through an eventfd.
    void request_stop() noexcept;

    /// Bound listener port (the actual port when config.proxy_port was 0).
    std::uint16_t port() const noexcept;

    /// Thread-safe. Changes the ME pool scaling limits of every reactor without
    /// touching live connections; reactors apply them within one housekeeping
    /// tick and existing pools converge through normal scaling. Values must be
    /// in the ranges accepted by Config (1..1000000 and 1..24).
    void set_tunables(std::uint32_t me_clients_per_writer, std::uint32_t me_connections_per_dc);

    /// Thread-safe. Process-wide ME writers per signed DC across every reactor
    /// (Config::me_connections_per_dc_total; 0 removes the cap, otherwise
    /// 1..1024). Applies to the next dial; live writers are never closed for it.
    void set_me_writer_cap(std::uint32_t me_connections_per_dc_total);

    /// Thread-safe. Replaces the media shaping rules (Config::shaping). Rates
    /// and burst apply to live connections on their next charge; a changed
    /// DC selection applies to connections whose DC is chosen afterwards.
    void set_shaping(const ShapingConfig& shaping) noexcept;

    /// Thread-safe. Live counters of the media shaping classes.
    ShapingState shaping_state() const noexcept;

    /// Thread-safe. Replaces the ad tag of every reactor: live ME sessions
    /// carry it in their next RPC_PROXY_REQ, new sessions start with it.
    /// Reactors apply it within one housekeeping tick; nothing is persisted
    /// (a restart returns to config.ad_tag). An all-zero tag clears it (no tag).
    void set_ad_tag(const std::array<std::uint8_t, 16>& tag);

    /// Installs a SIGHUP handler (call before run()). It runs on the reactor
    /// that owns the process signals; a throwing hook is ignored.
    void on_reload(std::function<void()> hook);

    /// Number of reactors created from `workers` (auto-detection included).
    std::size_t worker_count() const noexcept;

    // Operations telemetry: TCP admissions and replay rejections per reactor.
    // These prove that SO_REUSEPORT distributes work; both are bounded by the
    // configured worker count and never read on the relay hot path.
    std::vector<std::uint64_t> accepted_clients_per_worker() const;

    /// Thread-safe. Adopts one WEB proxy logical stream: `fd` carries the raw
    /// obfuscated2 stream of the authenticated WEB session (no FakeTLS) for
    /// `user` in `mode`; `peer` is the client address taken from the trusted
    /// front. The stream is relayed like a FakeTLS client (ME, ad tag, limits,
    /// statistics) but never masked. Returns false (and closes `fd`) when the
    /// runtime is stopping. Unknown or disabled users are closed after
    /// adoption, like a failed handshake.
    bool inject_web_stream(io::UniqueFd fd, io::Endpoint peer, std::string user,
                           WebSecretMode mode);

    /// Native TLS front (Config::web.tls_cert_path): where a WEB connection
    /// goes once its TLS session runs in the kernel — a plain-text socket and
    /// the client address. Set before run(). Returns whether native TLS is
    /// active (certificate loaded and kernel TLS available).
    // `h2`: ALPN chose HTTP/2 (offered only with web.http2).
    using WebTlsSink = std::function<void(io::UniqueFd, io::Endpoint, bool h2)>;
    bool set_web_tls_sink(WebTlsSink sink);

    /// Runs the WEB gateway's event loops on the reactors (loop i on reactor
    /// i, worker_count() loops). Once; reactors already running pick it up
    /// within a housekeeping tick.
    void set_web_driver(WebLoopDriver driver);

    /// On reactor `reactor`'s thread only (from a WebLoopDriver callback):
    /// opens a WEB logical stream for `user` in `mode` from `peer`, relayed
    /// like a FakeTLS client but without a socket. nullptr when refused
    /// (capacity, unknown or disabled user); otherwise valid until
    /// port.closed() or WebStream::close().
    WebStream* open_web_stream(std::size_t reactor, WebStreamPort& port, io::Endpoint peer,
                               std::string user, WebSecretMode mode);
    /// On reactor `reactor`'s thread (from its gateway loop): true when its
    /// share of global_buffer_bytes, WEB queues included, has no room for a
    /// new WEB session.
    bool web_budget_full(std::size_t reactor);
    std::vector<std::uint64_t> replay_rejections_per_worker() const;

private:
    struct Impl;
    struct RuntimeState;
    std::unique_ptr<RuntimeState> state_;
};

} // namespace mtdd
