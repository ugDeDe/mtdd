#pragma once

#include "mtdd/modes.hpp"
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <nlohmann/json_fwd.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace mtdd {
// One way out of the host for outbound connections (Telegram ME and Direct
// DCs, masking, metadata downloads), as telemt's [[upstreams]]:
//   direct  connect from here, optionally through `interface`
//           (SO_BINDTODEVICE) or from `bind_address`;
//   socks5  connect through a SOCKS5 proxy at host:port (numeric), with
//           optional username/password; interface/bind_address then apply
//           to the connection to the proxy.
// A connection picks among the upstreams of its scope by weight: Telegram
// connections and metadata use the upstreams without scopes, masking uses
// Config::masking_scope.
struct UpstreamConfig {
    enum class Type { direct, socks5 };
    std::string name;
    Type type{Type::direct};
    std::string interface;
    std::string bind_address;
    std::string host;  // socks5 server address
    std::uint16_t port{0};
    std::string username;
    std::string password;
    std::uint32_t weight{1};
    std::vector<std::string> scopes;  // empty: the default scope
};

// One media shaping rule (config "shaping.media_download" / "media_upload").
// It applies to media connections (signed DC < 0: file/photo/video transfers)
// in one direction, selected by `dcs`. Rates are kbit/s, 0 = no limit.
//   user_kbps   per proxy user, split over the user's active connections in
//               this class (a user's media_rate_limit_* overrides it);
//   total_kbps  process-wide, split evenly over the users active in this
//               class first, then over each user's connections;
//   burst_kib   bytes a connection that has been quiet may move at full speed
//               before the rate applies (a user's burst is split over its
//               active connections). Short transfers such as photos fit in
//               it; long ones (video, files) settle at the rate. 0 = one
//               second of the connection's share, at least 64 KiB.
//   dcs         media DCs this rule covers (-1..-5); empty = every media DC.
// Rates and burst reload with SIGHUP; a dcs change applies to new connections.
struct MediaShapingRule {
    std::uint64_t user_kbps{0};
    std::uint64_t total_kbps{0};
    std::uint64_t burst_kib{0};
    std::vector<std::int16_t> dcs;
    bool operator==(const MediaShapingRule&) const = default;
};

// WEB proxy gateway (docs/web-proxy.md). A TLS front (Caddy) sends every
// request of the WEB hosts as plain HTTP/1.1 to `listen`; authenticated bridge
// and carrier requests are served here, everything else goes to `decoy`.
struct WebRtcListen {
    std::string host;
    std::uint16_t port{0};
    bool operator==(const WebRtcListen&) const = default;
};

struct WebConfig {
    // WebRTC UDP sockets (one host candidate each, the first preferred).
    std::vector<WebRtcListen> rtc_listen;
    std::string rtc_public_ip;
    // rtc_return: wait after a working channel ends before the next try.
    std::chrono::seconds rtc_delay{5}, rtc_standby{30}, rtc_retry{300}, rtc_return{15};
    std::chrono::milliseconds rtc_probe{3000};
    std::size_t rtc_attempts{3}, max_rtc_associations{256}, max_rtc_associations_per_user{8};
    // SCTP send and receive buffer of each association: what a channel can
    // have in flight, so its speed limit is this over the RTT.
    std::size_t rtc_buffer_kib{1024};
    bool enabled{false};
    std::string listen_host{"127.0.0.1"};
    std::uint16_t listen_port{18080};
    // Fronts whose single X-Forwarded-For address is the client's.
    std::vector<std::string> trusted_proxies{"127.0.0.1/32", "::1/128"};
    // Public hostnames (lowercase); default: tls_domain.
    std::vector<std::string> hosts;
    std::string base_path;
    // Carrier of new sessions: "websocket" or "https" (the first of the two in
    // `carriers`).
    std::string carrier{"websocket"};
    // Carriers by priority (web.carriers): "websocket", "https", "webrtc".
    // https after websocket: the bridge moves to it when no WebSocket opens.
    // webrtc before websocket: a session moves to the DataChannel
    // rtc_delay after it starts; after websocket: only once its WebSocket
    // path froze or dropped (rtc_fallback). Without the key: "carrier", then
    // https after a websocket, and webrtc first when rtc_listen is set.
    std::vector<std::string> carriers{"websocket", "https"};
    bool https_fallback{true};
    bool rtc_fallback{false};
    // HTTP/2 at the native TLS front (ALPN h2): Chromium (Android WebView,
    // WebView2) then runs the bridge's WebSockets as streams of the page's
    // connection (RFC 8441) instead of separate http/1.1 connections. Off by
    // default; not with stripes (they would share one TCP connection).
    bool http2{false};
    // Users allowed on WEB; empty = every enabled user.
    std::vector<std::string> users;
    std::string decoy_host{"127.0.0.1"};
    std::uint16_t decoy_port{0};
    std::filesystem::path token_key_path;
    // This node in a cluster behind one balancer, 1..65535: every token
    // carries it, so with one token key on all nodes a node tells a token
    // of another node (a client the balancer moved) from one of its own.
    // Default: derived from the machine id (default_web_node_id()); 0 only
    // in a configuration that was not loaded (tokens then carry none).
    std::uint16_t node_id{0};
    // Native TLS front (stage 4): mtdd ends TLS for the WEB hosts itself with
    // this certificate (PEM chain, key) and moves the session into kernel
    // TLS. Empty = the TLS front (Caddy) behind masking does it. Reloaded when
    // the files change. Needs the kernel "tls" module; without it mtdd logs
    // that and keeps masking.
    std::filesystem::path tls_cert_path;
    std::filesystem::path tls_key_path;
    // TLS 1.3 session tickets at the native TLS front: a reconnecting client
    // resumes without the certificate chain. Keys live in memory only.
    bool tls_session_tickets{true};
    std::chrono::seconds long_poll{25};
    std::chrono::seconds reconnect_grace{120};
    // A resumable (v2, single carrier) session still without a carrier after
    // reconnect_grace lets its streams and buffers go and waits as a small
    // shell until this long after the loss; 0 = off (the session ends).
    std::chrono::seconds idle_grace{0};
    std::size_t batch_bytes{2U << 20};
    // 0 = no limit (the default: one shared secret may serve tens of
    // thousands of people; memory and max_connections bound the rest).
    std::size_t max_sessions{0};
    std::uint64_t queue_high_water_bytes{0};  // soft admission threshold across all WEB loops
    std::size_t max_sessions_per_user{0};
    std::size_t max_streams_per_session{64};
    // WebSocket rotation (carrier v2): the bridge replaces its WebSocket with
    // a new one after a volume drawn from [min, max] KiB (both directions)
    // or an age drawn from [min, max] seconds, whichever comes first, in a
    // pause of the traffic when there is one. The new socket opens before
    // the old one goes; nothing is lost or repeated for the app. max 0 (the
    // default) = off; max defaults to min.
    std::uint64_t rotate_kib_min{0};
    std::uint64_t rotate_kib_max{0};
    std::chrono::seconds rotate_seconds_min{0};
    std::chrono::seconds rotate_seconds_max{0};
    // Carrier v2 padding: every message shorter than this grows to the next
    // power of two from 128 bytes (both directions), so record sizes no
    // longer follow MTProto message sizes. 0 (the default) = off; else
    // 128..16384, a power of two.
    std::size_t pad_bucket_max{0};
    // Carrier v2 coalescing: a small downlink (or uplink, at the bridge)
    // waits up to this long for more, so bursts of small messages leave as
    // fewer, larger records. Adds that much latency to lone small messages.
    // 0 (the default) = off, at most 50.
    std::chrono::milliseconds coalesce{0};
    // Frozen carrier detection. Some mobile networks freeze a TLS connection
    // in place: packets vanish both ways, no RST, and TCP retransmits for
    // minutes. When data has waited this long without an acknowledgment, the
    // bridge drops its WebSocket and resumes on a new one, and the gateway
    // drops a socket whose sent data the client has not acknowledged for as
    // long (TCP_INFO), with TCP_USER_TIMEOUT as the backstop. 0 = off; else
    // 3..120.
    std::chrono::seconds stall{10};
    // After a frozen carrier the bridge also replaces its WebSocket by age,
    // drawn from [min, max] seconds, for the rest of the session: a network
    // that froze one connection tends to freeze the next. max 0 = off; max
    // defaults to min.
    std::chrono::seconds stall_rotate_seconds_min{30};
    std::chrono::seconds stall_rotate_seconds_max{90};
    // Striping (carrier v2): the bridge keeps this many WebSockets of one
    // session open at once and both ends spread batches over them, so no
    // single connection carries much: each socket is closed and replaced
    // once its volume (both directions) reaches a limit drawn from
    // [stripe_kib_min, stripe_kib_max] KiB. A socket whose batch waits
    // longer than stripe_resend (plus in-flight bytes at 32 KB/s) is taken
    // for frozen: its batches go again on the others. 0 (the default) = off;
    // else 2..8. Replaces web.rotate_* for sessions that stripe.
    std::size_t stripes{0};
    std::uint64_t stripe_kib_min{8};
    std::uint64_t stripe_kib_max{12};
    std::chrono::milliseconds stripe_resend{2000};
};

struct ShapingConfig {
    MediaShapingRule media_download;  // Telegram -> client
    MediaShapingRule media_upload;    // client -> Telegram
    bool operator==(const ShapingConfig&) const = default;
};

// Parses a "shaping" object (the config key, or a PATCH /v1/shaping body).
// Rules and fields that `value` leaves out keep their values from `base`; a
// given "dcs" replaces the list. Throws std::invalid_argument with the
// offending key on a bad value.
ShapingConfig parse_shaping(const nlohmann::json& value, const ShapingConfig& base = {});
// {"media_download": {user_kbps, total_kbps, burst_kib, dcs}, "media_upload": ...}
nlohmann::json shaping_view(const ShapingConfig& shaping);

inline constexpr std::uint64_t kMaxShapingRateKbps = 100'000'000;
inline constexpr std::uint64_t kMinShapingBurstKib = 16;
inline constexpr std::uint64_t kMaxShapingBurstKib = 1024 * 1024;

enum class ReactorBackend { epoll, io_uring, automatic };

// Which reactor's listener takes a new connection. hash: the kernel's choice by
// address and port. cpu: the reactor pinned nearest to the CPU that handled the
// SYN (that CPU, its SMT sibling, its L3 cache, its NUMA node). numa: any
// reactor of that CPU's NUMA node.
enum class AcceptSteering { hash, cpu, numa };

struct Config {
    std::string proxy_host{"127.0.0.1"};
    std::uint16_t proxy_port{14443};
    std::string public_host;
    std::uint16_t public_port{0};
    std::string control_host{"127.0.0.1"};
    std::uint16_t control_port{9090};
    bool allow_remote_control{false};
    // PROXY protocol (HAProxy v1/v2) on the proxy listener, for a trusted
    // front (SNI router, load balancer) that forwards client connections.
    // When on, every connection must start with a PROXY header, sent by a peer
    // in proxy_protocol_allow; others are closed. The header's source address
    // then stands for the client everywhere (limits, statistics, suspects,
    // watch_ips, the address reported to Telegram).
    bool proxy_protocol{false};
    std::vector<std::string> proxy_protocol_allow{"127.0.0.0/8", "::1"};
    std::string fallback_host{"127.0.0.1"};
    std::uint16_t fallback_port{0}; // Nonzero pins the masking relay to this target.
    // Begin every masking connection to the fixed fallback target with a PROXY
    // protocol v2 header naming the client, so a local site (for example the
    // TLS front of the WEB proxy) sees real addresses. Requires fallback_port.
    bool fallback_proxy_protocol{false};
    // Probe masking on by default: unrecognised ClientHellos are relayed to the
    // real server of the probed SNI name when it belongs to tls_domain.
    bool masking{true};
    std::string api_token_env{"MTDD_API_TOKEN"};
    // Optional GET-only API token; empty means no read token is accepted.
    std::string api_read_token_env;
    // Peer allowlist for the API listener; empty admits any peer with a token.
    std::vector<std::string> control_allow;
    // Separate Prometheus listener. Port 0 disables it. 9091 rather than 9100
    // so it does not collide with node_exporter on the same host.
    std::string metrics_host{"127.0.0.1"};
    std::uint16_t metrics_port{9091};
    // Optional scrape token; without it only metrics_allow guards /metrics.
    std::string metrics_token_env;
    std::vector<std::string> metrics_allow{"127.0.0.0/8", "::1"};
    std::string tls_domain;
    // Own TLS for tls_domain ("own_tls"; self-steal without a front): a TLS
    // client that FakeTLS did not authenticate gets mtdd's own TLS 1.3
    // handshake with this certificate (any name but a user's personal
    // tls_domain, like a server with one site), the session moves into kernel
    // TLS and its plain HTTP is relayed to `site`. Needs "ee" and the kernel
    // "tls" module. Files reloaded when they change.
    struct OwnTls {
        std::filesystem::path cert_path;
        std::filesystem::path key_path;
        std::string site_host{"127.0.0.1"};
        std::uint16_t site_port{0};
        bool enabled() const noexcept { return !cert_path.empty(); }
    };
    OwnTls own_tls;
    // Connection modes the server offers (kModeEe | kModeDd | kModeWeb, see
    // modes.hpp; config key "modes": ["ee", "dd", "web"]). Without the key:
    // ee, plus web when web.enabled. With it, web.enabled follows it.
    std::uint8_t modes{kModeEe};
    std::array<std::uint8_t, 16> ad_tag{};
    // Outbound upstreams; empty means one plain direct upstream.
    std::vector<UpstreamConfig> upstreams;
    // Scope of the masking connections (telemt's tls_fetch_scope); empty is
    // the default scope. E.g. "local" with a direct upstream scoped "local"
    // keeps a local mask site off a tunnel the Telegram traffic takes.
    std::string masking_scope;
    // The address Telegram's middle-end sees this host connect from, when it
    // is not the socket's own: behind NAT or through a tunnel/upstream whose
    // exit address is fixed (telemt's middle_proxy_nat_ip). It replaces the
    // local IP in the ME key derivation and in RPC_PROXY_REQ; the port is
    // kept, so the NAT must preserve source ports. Empty: the socket address
    // (or, through SOCKS5, the address the proxy reports).
    std::string me_nat_ip;
    std::filesystem::path users_path;
    // Deleted users' secrets and secrets replaced by a rotation are kept this
    // long ("<users_path>.revoked"): a device still using one is a former
    // user, not a guess, and does not throttle its address. 0 = keep none.
    std::uint32_t revoked_secrets_retention_days{30};
    std::filesystem::path unique_ip_stats_path; // optional private HLL checkpoints
    std::filesystem::path usage_state_path;     // optional private per-user quota counters
    // Payload bytes (c2s + s2c) one connection must transfer before its IP
    // counts as "active" unique. 0 qualifies at handshake (active == seen).
    std::uint64_t unique_ip_min_bytes{1024 * 1024};
    std::filesystem::path me_config_path;
    std::filesystem::path me_secret_path;
    // IPv6 Middle-End endpoints (getProxyConfigV6):
    //   off   only the IPv4 list (getProxyConfig), as before;
    //   auto  also load the IPv6 list; a DC dials IPv6 only when it has no
    //         IPv4 endpoint or its IPv4 dials keep failing (see me.cpp);
    //   on    IPv6 first, IPv4 as the fallback by the same rule.
    // A failed IPv6 list never fails a metadata refresh: the previous IPv6
    // list (or none) is kept.
    enum class MeIpv6 : std::uint8_t { off, automatic, on };
    MeIpv6 me_ipv6{MeIpv6::automatic};
    // Local IPv6 list instead of the download (like me_config_path). With
    // me_config_path set and this empty, no IPv6 list is used.
    std::filesystem::path me_config_v6_path;
    std::uint32_t workers{0};
    // Startup only. "auto" tries io_uring and falls back to epoll on setup failure.
    ReactorBackend reactor_backend{ReactorBackend::epoll};
    // Zero means unlimited; set a positive value to enforce a global cap.
    std::uint32_t max_connections{0};
    // Pin reactors within the process affinity mask, preferring separate
    // cores before SMT siblings. With RFS the kernel then processes each
    // connection's packets on the CPU of the reactor that owns it, and
    // reactors keep their caches instead of migrating.
    bool cpu_affinity{true};
    std::string worker_cpus;
    std::vector<int> worker_cpu_ids() const;
    // Startup only, needs pinned reactors. Off by default: with packets arriving
    // on few CPUs (one RX queue), "cpu" would load few reactors.
    AcceptSteering accept_steering{AcceptSteering::hash};
    std::uint32_t me_wait_limit{128}; // per unready writer
    bool me_stall_reserve{false};
    bool me_media_spare{false};
    bool me_output_progress{false};
    // Maximum active ME connections per signed DC and reactor, range 1..24.
    std::uint32_t me_connections_per_dc{16};
    // Process-wide ME writers per signed DC across all reactors, 1..1024;
    // 0 = no process-wide cap. Each reactor's first writer of a DC (and of a
    // metadata successor generation) is exempt, so no reactor is starved.
    // Reloadable with SIGHUP.
    std::uint32_t me_connections_per_dc_total{0};
    std::uint32_t me_clients_per_writer{400};
    // Zero means unlimited; set a positive value to cap pending handshakes.
    std::uint32_t max_handshakes{0};
    std::size_t max_frame_bytes{2 * 1024 * 1024};
    std::size_t connection_queue_bytes{256 * 1024};
    // Relay-buffer budget shared by all reactors. When the config omits it,
    // Config::parse sizes it from memory (default_global_buffer_bytes) and
    // sets global_buffer_auto.
    std::size_t global_buffer_bytes{256 * 1024 * 1024};
    bool global_buffer_auto{false};
    std::chrono::seconds handshake_timeout{15};
    // Accepted |server clock - ClientHello timestamp|, seconds. 0 ignores the
    // client timestamp entirely (replay protection then rests on the replay
    // cache alone, with a fixed one-hour retention).
    std::uint32_t client_clock_skew_seconds{120};
    // FakeTLS ServerHello held back by a uniform draw from this inclusive
    // range, as a real server answers only after its own key exchange and
    // signature. 0/0 (the default) answers at once: every Telegram connection
    // pays the delay. At most kMaxServerHelloDelay, min <= max; the maximum
    // defaults to the minimum.
    std::chrono::milliseconds server_hello_delay_min{0};
    std::chrono::milliseconds server_hello_delay_max{0};
    static constexpr std::chrono::milliseconds kMaxServerHelloDelay{1000};
    // With both bounds at 0 (the default), hold the ServerHello for the
    // processing time measured on the real server of the client's masked
    // tls_domain (its p25..p75, at most kMaxAutoServerHelloDelay); a domain not
    // measured yet answers at once. Manual bounds above 0 always win.
    bool server_hello_delay_auto{true};
    static constexpr std::chrono::milliseconds kMaxAutoServerHelloDelay{100};
    // Upper bound of the random padding on FakeTLS answers relayed from the
    // Middle-End (padded intermediate), 0..15. Telegram DCs themselves pad
    // encrypted frames with 0..15 bytes, which every client accepts; 3 restores
    // the historical 0..3. Direct routes relay the DC's own framing untouched.
    std::uint32_t s2c_padding_max_bytes{15};
    // Chopped first answer: the first server_hello_chop_limit_bytes the proxy
    // sends on each accepted connection (ServerHello, the rest of the TLS
    // flight, a masked site's answer alike) leave in writes of at most
    // server_hello_chop_bytes, each its own TCP segment (MSG_EOR keeps the
    // kernel from merging them), so no packet carries a whole ServerHello
    // record for a DPI that matches it in the first packet of the answer.
    // 0 (the default) = off; else 16..1400. The limit is 1..65536 bytes.
    std::uint32_t server_hello_chop_bytes{0};
    std::uint32_t server_hello_chop_limit_bytes{8192};
    // Split first answer: one cut, inside the first TLS record of the first
    // answer on each accepted connection (FakeTLS flight, native WEB TLS
    // flight, a masked site's TLS answer), at a point drawn from 1..min(256,
    // record/2) bytes; the rest leaves with the usual flush. Two sends in all,
    // so no first packet carries a whole ServerHello record, a DPI that does
    // not reassemble the server's stream cannot match it, and nothing after
    // the first record is touched. An answer that is not a TLS handshake
    // record (an HTTP page) goes as usual. "after_record" cuts right after
    // the whole record instead: the negative control of a field test (that
    // first packet still carries the whole ServerHello). Exclusive with
    // server_hello_chop_bytes.
    enum class ServerHelloSplit { off, record, after_record };
    ServerHelloSplit server_hello_split{ServerHelloSplit::off};
    // With masking on, a ClientHello still incomplete this long after accept
    // (nothing sent, or a partial record) is handed to the real site with the
    // bytes received so far, so the site's own timeouts and close decide what
    // the visitor sees instead of a fixed handshake_timeout close by mtdd.
    // Telegram sends its ClientHello right after connect. 0 = off (wait
    // handshake_timeout, then close); at or above handshake_timeout = off.
    std::chrono::milliseconds hello_masking_timeout{5000};
    // An address with many failed ClientHellos is throttled: its hellos are
    // tried against the keys of the users last seen from it and its prefix
    // only. Once per this interval such an address still gets every key
    // tried, so a user new to a shared (CGNAT) address is let in on a retry
    // instead of locked out. 0 = never.
    std::chrono::milliseconds hello_throttle_scan_interval{1000};
    // Pause in the middle of the ClientHello (TCP flow control). The listener
    // gets the smallest receive buffer the kernel allows, so the SYN-ACK
    // offers a ~1.1 KB window and the first ClientHello bytes fill it: the
    // client's stack then sees a zero window and waits. Each connection is
    // left unread for a delay drawn from [min, max]; then its buffer is
    // enlarged and read, the window opens and the client sends the rest. A
    // ClientHello that fits the first window (the 517-byte record) is only
    // delayed. Costs: every connection's window scale is 0 (client->proxy
    // window at most 64 KiB, upload <= 64 KiB per RTT) and the SYN-ACK window
    // is unusual. Handshake and masking timeouts start when the pause ends.
    // max 0 (the default) = off; max defaults to min.
    std::chrono::milliseconds hello_hold_min{0};
    std::chrono::milliseconds hello_hold_max{0};
    static constexpr std::chrono::milliseconds kMaxHelloHold{5000};
    // ServerHello pacing per client address (IPv4; IPv6 by /64), shared by all
    // workers and by FakeTLS and the native TLS front of WEB (one turn per
    // address for both): `burst` handshakes (FakeTLS: authenticated) get their
    // ServerHello at once, then one per `refill`. A handshake over that waits
    // for its turn unanswered (the client not read, as with
    // server_hello_delay_*); one whose turn is further than `wait_max` away
    // is closed at wait_max without a ServerHello. A network that counts only
    // answered handshakes then sees a browser's pace however fast the client
    // reconnects. Addresses behind one CGNAT share the pace. burst 0 (the
    // default) = off.
    std::uint32_t hello_pace_burst{0};
    std::chrono::milliseconds hello_pace_refill{6000};
    std::chrono::milliseconds hello_pace_wait_max{10000};
    // Relay session lifetime. Each session draws its own lifetime uniformly
    // from [min, max] when it starts relaying; past it, the session is closed
    // as soon as it has been silent for relay_max_age_idle (no bytes either
    // way, no request awaiting its answer, nothing queued), so a transfer is
    // never cut. Closes of one client address are spaced 30..90 s apart, so a
    // device's connections are retired one by one. Hours-long TLS sessions
    // with periodic pings are rare for HTTPS; the client reconnects. max 0
    // (the default) = off; max defaults to min.
    std::chrono::seconds relay_max_age_min{0};
    std::chrono::seconds relay_max_age_max{0};
    std::chrono::seconds relay_max_age_idle{5};
    std::chrono::seconds idle_timeout{1800};
    std::chrono::seconds shutdown_timeout{10};
    // Client socket liveness. Keepalive probes start after this much silence
    // (0 disables), and TCP_USER_TIMEOUT resets a peer that leaves data or
    // probes unacknowledged this long (0 keeps the kernel default). Without
    // them a vanished mobile client holds its slot until idle_timeout.
    std::chrono::seconds client_keepalive{60};
    std::chrono::seconds client_ack_timeout{90};
    // Media shaping (see MediaShapingRule). The legacy top-level keys
    // media_user_rate_kbps / media_total_rate_kbps fill media_download.
    ShapingConfig shaping;
    WebConfig web;
    // How long a device's auth key stays listed in the devices gauge after its
    // last connection closed. An idle key never blocks a new device.
    std::chrono::seconds device_window{900};
    // Investigation aid: connections from these addresses/CIDRs get a
    // per-stage log in the journal ("mtdd watch: ..."): SYN fingerprint,
    // first bytes, ClientHello, auth result, masking, DC, auth_key_id,
    // MTProto frames, close reason and kernel byte counts. Empty = off.
    std::vector<std::string> watch_ips;
    // Client fingerprint: each accepted SYN is kept (TCP_SAVE_SYN) and read
    // back, and the ClientHello is classified, to name the platform of a
    // device or suspect (Android/Apple/Windows/Linux). Off by default: it costs
    // a getsockopt and a parse per connection; without it platforms are
    // "Undefined".
    bool fingerprint{false};
    // Process-wide JA4 ClientHello fingerprint table (GET /v1/ja4, mtdd_ja4_*).
    // Off by default: avoids computing and tracking JA4 fingerprints on every
    // handshake when not needed.
    bool ja4{false};
    // Suspicious-behaviour detection (GET /v1/suspects, mtdd-ctl suspects).
    // Off by default. Addresses at or above suspect_watch_score get the
    // watch_ips log automatically (0 = never). At or above suspect_ban_score
    // their connections go to masking even with a valid secret (0 = off).
    // Idle entries are dropped after suspect_ttl.
    bool suspects{false};
    std::uint32_t suspect_watch_score{60};
    std::uint32_t suspect_ban_score{0};
    std::chrono::hours suspect_ttl{168};
    std::chrono::seconds metadata_refresh{3600};
    // Opt-in Direct Telegram DC fallback. Disabled by default; only the listed
    // signed DCs use the trusted official direct address table.
    bool direct_fallback_enabled{false};
    std::vector<std::int16_t> direct_fallback_dcs;

    static Config parse(const nlohmann::json& value, const std::filesystem::path& base);
    static Config load(const std::filesystem::path& path);
    // Effective settings for GET /v1/config. Tokens never live in Config (only
    // their variable names do); the ad_tag is reduced to "is it set".
    nlohmann::json public_view() const;
    // Exposure summary for GET /v1/system/info: what listens where, with which
    // guard. Booleans and counts only.
    nlohmann::json security_posture() const;
};

// Upper bound of global_buffer_bytes, explicit or derived.
inline constexpr std::uint64_t kMaxGlobalBufferBytes = 64ULL << 30;

// Memory available to this process: the smaller of MemTotal and every cgroup
// memory limit on the process's cgroup path (v2 memory.max, v1
// memory.limit_in_bytes). `root` prefixes /proc and /sys for tests. 0 when
// MemTotal cannot be read.
std::uint64_t detect_memory_limit_bytes(const std::filesystem::path& root = "/");

// Budget used when global_buffer_bytes is not configured: a quarter of
// `memory_bytes`, clamped to 64 MiB..kMaxGlobalBufferBytes; 256 MiB when the
// memory size is unknown (0).
std::uint64_t default_global_buffer_bytes(std::uint64_t memory_bytes);

// Default web.node_id: a stable hash (1..65535) of the machine id
// (`root`/etc/machine-id, else `root`/var/lib/dbus/machine-id), else of the
// host name. Nodes cloned from one image can share a machine id: give each
// its own web.node_id then.
std::uint16_t default_web_node_id(const std::filesystem::path& root = "/");
// The hash itself, never 0.
std::uint16_t web_node_id_from(std::string_view identity);
} // namespace mtdd
