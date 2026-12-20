#pragma once

// WEB proxy gateway (docs/web-proxy.md, stage 2): a plain HTTP/1.1 listener
// behind the TLS front. It serves the bridge page for an authentic
// capability, runs the HTTPS and WebSocket carriers of authenticated
// sessions, hands every logical stream to the core as a socketless raw
// obfuscated2 client (Runtime::open_web_stream), and passes every other
// request to the decoy site unchanged. Its event loops run on the reactors
// (driver()): loop i on reactor i, no threads of its own.

#include "mtdd/config.hpp"
#include "mtdd/io.hpp"
#include "mtdd/runtime.hpp"
#include "mtdd/web.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace mtdd {
namespace control {
class UserStore;
}

namespace web {

struct GatewayDeps {
    // Runtime::open_web_stream, called on loop `index`'s reactor.
    std::function<WebStream*(std::size_t index, WebStreamPort&, io::Endpoint, std::string, WebSecretMode)> open;
    // Event loops: Runtime::worker_count(); 0 = config.workers (or the cores).
    std::size_t loops{0};
    control::UserStore* users{nullptr};
    // CSPRNG for tokens and page nonces; protocol::system_random() when empty.
    RandomBytes random;
    // Runtime::web_budget_full, called on loop `index`'s reactor: a new
    // session (or WebRTC channel) is refused while it returns true. Empty =
    // only web.queue_high_water_bytes limits them.
    std::function<bool(std::size_t index)> budget_full;
};

// Why a session ended.
enum class SessionEnd : std::uint8_t {
    ws_closed,        // the client closed its WebSocket (close frame or EOF)
    ws_error,         // the WebSocket failed (reset, write error)
    ws_ping_timeout,  // no answer to a ping for a second idle period
    ws_protocol,      // a malformed WebSocket frame or message
    deleted,          // DELETE /session (the bridge ended it)
    https_idle,       // no HTTPS request within web.reconnect_grace
                      // (a v2 session that got no new WebSocket in time counts
                      // as the way its last WebSocket ended)
    revoked,          // the user was disabled, deleted or rotated
    protocol_error,   // bad relay frames, sequence or cursor
    shutdown,
    ws_stalled,       // sent data unacknowledged for web.stall: a frozen path
    count
};
inline constexpr std::array<const char*, static_cast<std::size_t>(SessionEnd::count)> kSessionEndNames{
    "ws_closed", "ws_error", "ws_ping_timeout", "ws_protocol", "deleted",
    "https_idle", "revoked", "protocol_error", "shutdown", "ws_stalled"};

// Terminal session errors, not every socket replaced by a successful resume.
enum class WsError : std::uint8_t { reset, timeout, broken_pipe, read, write, hangup, h2_stream, watch, other, count };
inline constexpr std::array<const char*, static_cast<std::size_t>(WsError::count)> kWsErrorNames{
    "reset", "timeout", "broken_pipe", "read", "write", "hangup", "h2_stream", "watch", "other"};
enum class GoneRequest : std::uint8_t { ws_4404, ws_404, up, down, delete_session, other, count };
inline constexpr std::array<const char*, static_cast<std::size_t>(GoneRequest::count)> kGoneRequestNames{
    "ws_4404", "ws_404", "up", "down", "delete", "other"};

// Why an authentic credential got the local 404.
enum class Miss : std::uint8_t {
    session_gone,     // a session token whose session has ended
    bootstrap_spent,  // a bootstrap already used, expired or unknown
    ws_taken,         // a second WebSocket for one session
    bad_request,      // wrong method, path, query or body
    leak,             // a credential in a request bound for the site
    count
};
inline constexpr std::array<const char*, static_cast<std::size_t>(Miss::count)> kMissNames{
    "session_gone", "bootstrap_spent", "ws_taken", "bad_request", "leak"};

// How a WebRTC association ended: before it became the session's carrier
// (rtc_setup_failures) or after (rtc_ends).
enum class RtcEnd : std::uint8_t {
    no_udp,       // no authenticated STUN check reached the server
    ice,          // checks arrived, but the browser selected no pair
    dtls,         // DTLS handshake, fingerprint, alert or record error
    sctp,         // SCTP error
    consent,      // the selected path stopped answering checks (RFC 7675)
    closed,       // the bridge closed the channel
    stalled,      // sent data unacknowledged past web.stall_seconds
    protocol,     // a malformed carrier message or channel probe
    timeout,      // no working channel within the setup time
    resumed,      // the bridge resumed the session on a WebSocket meanwhile
    session_end,  // the session ended
    count
};
inline constexpr std::array<const char*, static_cast<std::size_t>(RtcEnd::count)> kRtcEndNames{
    "no_udp", "ice", "dtls", "sctp", "consent", "closed", "stalled", "protocol", "timeout", "resumed", "session_end"};
inline constexpr std::size_t kMaxRtcSockets = 4;  // web.rtc_listen entries
// What a bridge offered WebRTC reported: index = has RTCPeerConnection +
// 2 * runs in Desktop's loopback page (system browser) rather than the app's
// WebView object. Names are "api.embed".
inline constexpr std::array<const char*, 4> kRtcBridgeNames{
    "absent.app", "available.app", "absent.loopback", "available.loopback"};

// How an active channel looked when it ended, by its own reason (before a
// deferred end becomes session_end): bucket upper bounds, the last bucket
// open. Lifetime and silence (since the browser's last datagram on any of
// the association's paths) in ms, downlink in bytes handed to SCTP.
inline constexpr std::size_t kRtcBuckets = 8;
inline constexpr std::array<std::uint64_t, kRtcBuckets> kRtcLifetimeMs{
    3'000, 10'000, 30'000, 60'000, 300'000, 600'000, 1'800'000, 3'600'000};
inline constexpr std::array<std::uint64_t, kRtcBuckets> kRtcDownBytes{
    8 << 10, 16 << 10, 32 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20};
inline constexpr std::array<std::uint64_t, kRtcBuckets> kRtcSilenceMs{
    1'000, 2'000, 5'000, 10'000, 15'000, 25'000, 35'000, 60'000};
// Why the bridge left an active channel, as its next WebSocket says
// ("tproxy-rtc-end.<why>.<seconds the server had been silent>").
inline constexpr std::array<const char*, 8> kRtcBridgeEndNames{
    "silent",      // nothing from the server for 2 * poll + 10 s
    "stall",       // its uplink unacknowledged past web.stall_seconds
    "dc_close", "dc_error",
    "ice_failed",  // the browser's ICE (consent) failed
    "pc_closed", "send",
    "other"};
struct RtcHistogram {
    std::array<std::uint64_t, kRtcBuckets + 1> counts{};  // not cumulative
    std::uint64_t sum{0};
};
struct RtcChannelEnd {
    RtcHistogram lifetime_ms, down_bytes, silence_ms;
};

// Sessions and WebSockets (bounds in ms like the WebRTC ones, same count).
// Session lifetime, from its creation to its end.
inline constexpr std::array<std::uint64_t, kRtcBuckets> kWebSessionMs{
    10'000, 60'000, 300'000, 900'000, 1'800'000, 3'600'000, 14'400'000, 86'400'000};
// A resume as the server saw it: from losing the session's last carrier to
// the new one; 0 = the server still held the old one (the bridge left it
// first, after its own stall or silence check).
inline constexpr std::array<std::uint64_t, kRtcBuckets> kWebResumeGapMs{
    0, 1'000, 2'000, 5'000, 10'000, 30'000, 60'000, 120'000};
// Why the bridge left its last carrier, as the next one says: the
// WebSocket item "tproxy-re.<why>.<seconds>" or X-Resume-Why on the first
// request of an HTTPS run; the seconds are its silence there (since it last
// received a byte). An unknown reason counts as "other"; "none" (the last):
// not said (an older bridge, a striped socket).
inline constexpr std::array<const char*, 8> kResumeWhyNames{
    "stall",    // the uplink went unacknowledged past web.stall_seconds
    "silence",  // nothing from the server for long_poll + 10 s
    "error", "closed",  // the socket failed or closed
    "online", "visible",  // the page came back online or to the foreground
    "other", "none"};
inline constexpr std::array<const char*, 2> kResumeCarrierNames{"websocket", "https"};
// How an idle-phase shell (web.idle_grace_seconds) ended without a return:
// its time ran out, the shell limit or memory pressure pushed it out, a
// return found no session slot (web.max_sessions*), or anything else
// (revoked user, DELETE, protocol error, shutdown).
inline constexpr std::array<const char*, 4> kShellEndNames{"expired", "evicted", "refused", "other"};
// session_gone again, by where the token comes from (local: this node, or
// a node without web.node_id; foreign: another node with the same token
// key) and whether this loop remembers the session's end (tombstones, kept
// kTombstoneTtl).
inline constexpr std::array<const char*, 2> kGoneOriginNames{"local", "foreign"};
inline constexpr std::array<const char*, 2> kTombstoneNames{"found", "unknown"};
inline constexpr std::chrono::seconds kTombstoneTtl{3600};
inline constexpr std::size_t kMaxTombstones = 16384;  // per event loop, the oldest go first
// ws_carrier_ms: a session's single WebSocket left it for a SessionEnd
// reason, or (this index) a newer carrier replaced it.
inline constexpr std::size_t kCarrierReplaced = static_cast<std::size_t>(SessionEnd::count);
inline constexpr std::array<const char*, kCarrierReplaced + 1> kCarrierEndNames{
    "ws_closed", "ws_error", "ws_ping_timeout", "ws_protocol", "deleted",
    "https_idle", "revoked", "protocol_error", "shutdown", "ws_stalled", "replaced"};
static_assert([] {
    for (std::size_t i = 0; i < kSessionEndNames.size(); ++i) {
        if (std::string_view(kSessionEndNames[i]) != kCarrierEndNames[i]) return false;
    }
    return true;
}(), "kCarrierEndNames starts with kSessionEndNames");

struct GatewayCounters {
    std::uint64_t bridge_pages{0};
    std::uint64_t sessions_created{0};
    std::uint64_t sessions_live{0};
    std::uint64_t queue_bytes{0};
    std::uint64_t sessions_websocket{0};
    std::uint64_t streams_live{0};
    std::uint64_t decoy_requests{0};
    std::uint64_t local_404{0};
    std::uint64_t stream_refused{0};
    std::uint64_t native_tls{0};  // connections adopted from the native TLS front
    std::uint64_t h2_connections{0};  // native TLS connections that chose h2 (ALPN)
    std::uint64_t h2_live{0};         // of them, open now
    std::uint64_t websockets_h1{0};   // WebSocket carriers opened over HTTP/1.1
    std::uint64_t websockets_h2{0};   // over h2 (RFC 8441 extended CONNECT)
    std::uint64_t websockets_h2_live{0};  // of them, open now
    std::uint64_t handoffs{0};    // requests moved to the event loop owning their token
    std::uint64_t ws_resumes{0};  // v2 sessions continued on a new WebSocket after a loss
    std::uint64_t ws_rotations{0};  // v2 WebSockets replaced as planned (web.rotate_*)
    std::uint64_t https_resumes{0};  // v2 sessions continued over HTTPS after their WebSockets failed
    std::uint64_t https_returns{0};  // ...and back on a WebSocket from HTTPS
    // Idle phase (web.idle_grace_seconds): shells held now (not in
    // sessions_live), sessions that became one, returns by carrier
    // (kResumeCarrierNames) and ends without a return (kShellEndNames).
    std::uint64_t shells_live{0};
    std::uint64_t shells_entered{0};
    std::array<std::uint64_t, kResumeCarrierNames.size()> shell_returns{};
    std::array<std::uint64_t, kShellEndNames.size()> shell_ends{};
    std::uint64_t sessions_webrtc{0};
    std::uint64_t rtc_offers{0};       // SDP offers accepted
    std::uint64_t rtc_established{0};  // channels that became the session's carrier
    std::uint64_t rtc_visits{0};       // channel visits by the WebRTC tick (its CPU)
    std::uint64_t rtc_returns{0};      // ...in a session that had one before
    std::uint64_t rtc_fallbacks{0};    // channels lost while the session went on over a WebSocket
    std::uint64_t rtc_path_moves{0};   // channels whose path moved (NAT rebinding, other network or port)
    std::array<std::uint64_t, 4> rtc_bridges{};          // sessions by bridge kind (kRtcBridgeNames)
    std::array<std::uint64_t, 4> rtc_bridges_live{};     // live sessions by bridge kind
    std::array<std::uint64_t, 4> rtc_channels_live{};    // ...of them, on a channel now
    std::array<std::uint64_t, static_cast<std::size_t>(RtcEnd::count)> rtc_setup_failures{};
    std::array<std::uint64_t, static_cast<std::size_t>(RtcEnd::count)> rtc_ends{};
    // First selected path by UDP port; ports from web.rtc_listen, 0 = unused.
    std::array<std::uint16_t, kMaxRtcSockets> rtc_ports{};
    std::array<std::uint64_t, kMaxRtcSockets> rtc_paths{};
    std::array<RtcChannelEnd, static_cast<std::size_t>(RtcEnd::count)> rtc_channel_ends{};
    // Bridge reason x the server's (RtcEnd; [count] = none known), and the
    // server's silence the bridge saw, by bridge reason.
    std::array<std::array<std::uint64_t, static_cast<std::size_t>(RtcEnd::count) + 1>, kRtcBridgeEndNames.size()>
        rtc_bridge_ends{};
    std::array<RtcHistogram, kRtcBridgeEndNames.size()> rtc_bridge_silence_ms{};
    std::uint64_t stalled{0};       // carrier sockets dropped as frozen (web.stall)
    std::uint64_t stall_probes{0};  // TCP_INFO reads of the stall check
    std::uint64_t stripe_sockets{0};  // WebSockets that joined a striped session
    std::uint64_t stripe_retired{0};  // striped sockets closed at their volume limit
    std::uint64_t stripe_frozen{0};   // striped sockets left with an unacked batch (web.stripe_resend_ms)
    std::array<std::uint64_t, static_cast<std::size_t>(SessionEnd::count)> session_ends{};
    std::array<std::uint64_t, kWsErrorNames.size()> ws_errors{};
    std::array<std::uint64_t, kGoneRequestNames.size()> session_gone{};
    std::array<std::uint64_t, static_cast<std::size_t>(Miss::count)> misses{};
    // The same requests as session_gone, by origin and tombstone.
    std::array<std::array<std::array<std::uint64_t, kTombstoneNames.size()>, kGoneOriginNames.size()>,
               kGoneRequestNames.size()> session_gone_origin{};
    // Resumes by carrier (kResumeCarrierNames: their sums are ws_resumes and
    // https_resumes) and the bridge's reason; its silence by reason (said
    // ones only) and the server's gap by carrier.
    std::array<std::array<std::uint64_t, kResumeWhyNames.size()>, kResumeCarrierNames.size()> resumes{};
    std::array<RtcHistogram, kResumeWhyNames.size() - 1> resume_silence_ms{};
    std::array<RtcHistogram, kResumeCarrierNames.size()> resume_gap_ms{};
    // Session lifetimes by end reason; single WebSocket carriers by why they
    // left (kCarrierEndNames); for gone requests that found a tombstone, the
    // time since that end, by its reason (once per ended session).
    std::array<RtcHistogram, static_cast<std::size_t>(SessionEnd::count)> session_ms{};
    std::array<RtcHistogram, kCarrierEndNames.size()> ws_carrier_ms{};
    std::array<RtcHistogram, static_cast<std::size_t>(SessionEnd::count)> gone_age_ms{};
};

// One frozen-path check of a carrier socket (TCP_INFO fields). The kernel
// is backing off (retransmitting data, or probing a zero window, where
// nothing counts as unacknowledged) and no ACK came within the last second:
// `since` starts (or keeps) the stall; anything else clears it. True once
// the stall has lasted `stall`. A live peer answers retransmissions and
// window probes alike, so backoff with no ACK means it cannot be reached.
struct TcpProgress {
    std::uint32_t backoff{0};      // tcpi_backoff
    std::uint32_t last_ack_ms{0};  // tcpi_last_ack_recv
    std::uint32_t unacked{0};      // tcpi_unacked (segments)
    std::uint32_t notsent{0};      // tcpi_notsent_bytes
    bool has_notsent{false};       // the kernel reported tcpi_notsent_bytes
};
bool stall_step(const TcpProgress& progress, std::chrono::steady_clock::time_point now,
                std::chrono::steady_clock::time_point& since, std::chrono::seconds stall);
// After a stall_step() that found no stall: nothing of ours is in flight or
// queued in the kernel and no stall clock runs. Such a socket cannot start to
// back off (retransmits and zero-window probes need data, a FIN needs a
// shutdown) until the gateway writes to it again, so its next checks may be
// skipped until then.
bool stall_settled(const TcpProgress& progress, std::chrono::steady_clock::time_point since);

class Gateway {
public:
    // Binds config.web.listen and loads (or creates, mode 0600) the token key.
    Gateway(const Config& config, GatewayDeps deps);
    ~Gateway();
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

    // For Runtime::set_web_driver (before the reactors run).
    WebLoopDriver driver();
    // Refuses new connections; each loop ends its sessions when its reactor
    // ends (WebLoopDriver::stop). Destroy the gateway only after the
    // reactors have stopped. Idempotent.
    void stop() noexcept;
    std::uint16_t port() const noexcept;
    GatewayCounters counters() const;
    // Thread-safe. Takes a client connection whose TLS already runs in the
    // kernel (native TLS front): plain HTTP from `peer`, the real client.
    // `h2`: ALPN chose HTTP/2 (web.http2).
    void adopt(io::UniqueFd fd, io::Endpoint peer, bool h2 = false);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace web
}  // namespace mtdd
