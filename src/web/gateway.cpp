// WEB proxy gateway: one epoll thread behind the TLS front (docs/web-proxy.md).
//
// Every request of a WEB host arrives here as plain HTTP/1.1. Only three
// things are served locally: the bridge page for an authentic capability, the
// carrier endpoints for an authentic token, and an uncacheable 404 for an
// authentic credential used the wrong way. Everything else is passed to the
// decoy site byte for byte. The event loops run on the reactors' threads (loop
// i on reactor i, Gateway::driver()), and each logical stream of a session is a
// socketless raw obfuscated2 client of that reactor: bytes move between the
// session and the core by calls (WebStream / WebStreamPort), never through a
// socket.

#include "mtdd/web_gateway.hpp"

#include "bridge.hpp"
#include "h2.hpp"
#include "send_buffer.hpp"
#include "mtdd/control.hpp"
#include "mtdd/protocol.hpp"
#include "mtdd/web_session.hpp"
#ifdef MTDD_WEBRTC
#include "rtc/transport.hpp"
#endif

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
// tcp_info from the kernel UAPI header: glibc's <netinet/tcp.h> (2.39, Ubuntu
// 24.04 / CI) lacks tcpi_notsent_bytes.
#include <linux/tcp.h>
#include <linux/tls.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <iostream>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#ifndef SOL_TLS
#define SOL_TLS 282
#endif

namespace mtdd::web {

namespace {

using Clock = std::chrono::steady_clock;
using Bytes = std::vector<std::uint8_t>;

// With plain recv(), kTLS reports non-data records as a read error. Treat
// close_notify like FIN, but never pass alerts or handshake bytes to the WS parser.
ssize_t recv_tls(int fd, std::span<std::uint8_t> buffer) {
    iovec iov{buffer.data(), buffer.size()};
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(1)];
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    const auto got = ::recvmsg(fd, &msg, 0);
    if (got <= 0) return got;
    const auto* type = CMSG_FIRSTHDR(&msg);
    if (!(msg.msg_flags & MSG_CTRUNC) && type && type->cmsg_level == SOL_TLS &&
        type->cmsg_type == TLS_GET_RECORD_TYPE && type->cmsg_len == CMSG_LEN(1)) {
        constexpr unsigned char application_data = 23, alert = 21, close_notify = 0;
        if (*CMSG_DATA(type) == application_data) return got;
        if (*CMSG_DATA(type) == alert && got == 2 && buffer[1] == close_notify) return 0;
    }
    errno = EPROTO;
    return -1;
}

// A connection handed over as kernel TLS really has the TLS ULP: recv_tls
// needs the record type the kernel reports only there.
bool kernel_tls(int fd) {
    char name[16]{};
    socklen_t length = sizeof(name) - 1;
    return ::getsockopt(fd, IPPROTO_TCP, TCP_ULP, name, &length) == 0 && std::string_view(name) == "tls";
}

constexpr std::uint64_t kListenerTag = 1;
constexpr std::uint64_t kWakeTag = 2;
constexpr std::uint64_t kTimerTag = 3;  // coalescing deadlines
#ifdef MTDD_WEBRTC
constexpr std::uint64_t kRtcTimerTag = 5;
constexpr std::uint64_t kRtcSocketTag = 16;  // + the index of the web.rtc_listen entry
constexpr std::size_t kRtcBatch = 48U * 1024U;
constexpr auto kRtcSetupTimeout = std::chrono::seconds(40);
// A channel that carried the session this long was a good one: the next try
// after it ends waits only web.rtc_return; shorter ones double the wait.
constexpr auto kRtcHealthy = std::chrono::seconds(60);
// The bridge keeps its own copy of the schedule; the server allows an offer
// this much earlier so the two clocks never disagree into a 429.
constexpr auto kRtcSlack = std::chrono::seconds(2);
// A channel with nothing in flight is visited by the WebRTC tick at least
// this often (consent and the other slow checks); SCTP timers and every
// event that gives it work wake it at once.
constexpr auto kRtcIdleVisit = std::chrono::seconds(1);
#endif
constexpr std::uint64_t kKindShift = 60;
constexpr std::uint64_t kConnKind = 1;
constexpr std::uint64_t kDecoyKind = 2;
// The connection's HTTP/2 streams (H2::watch_fd): their HTTP/1.1 upstreams.
constexpr std::uint64_t kH2Kind = 3;
constexpr std::uint64_t kIdMask = (1ULL << kKindShift) - 1;

constexpr std::size_t kReadChunk = 64U * 1024U;
constexpr std::size_t kMaxConnBuffer = 4U << 20;       // request bytes held at once
constexpr std::size_t kMaxUpBody = 4U << 20;
// v2 over HTTPS: a /down response stops adding batches past this size.
constexpr std::size_t kHttpDownBytes = 1U << 20;
constexpr std::size_t kMaxCreateBody = 64;
constexpr std::size_t kSpliceBuffer = 256U * 1024U;
constexpr std::size_t kWsMaxMessage = 4U << 20;
constexpr std::size_t kWsOutLimit = 2U << 20;
constexpr std::size_t kH2OutLimit = 64U * 1024U;
constexpr std::size_t kMaxConnsPerLoop = 16384;
constexpr std::size_t kShrinkCapacity = 64U * 1024U;
#ifdef MTDD_WEBRTC
constexpr std::size_t kMaxRtcDtlsQueue = 1024;
constexpr std::size_t kMaxRtcStunQueue = 512;
#endif
// v2: a standalone uplink ACK once this much client data was applied.
constexpr std::size_t kAckBytes = 256U * 1024U;
// v2 coalescing (web.coalesce): a downlink below this waits for more.
constexpr std::size_t kCoalesceBytes = 16U * 1024U;
// Striping (web.stripes): downlink DATA frames and messages stay small, so a
// socket ends close to its volume limit and batches spread over sockets.
constexpr std::size_t kStripeDataFrame = 4096;
constexpr std::size_t kStripeMinMessage = 1024;
constexpr std::size_t kStripeMaxMessage = 16U * 1024U;
// Uplink batches a striped session keeps while an earlier one is on its way.
constexpr std::size_t kStripeReorderBytes = 4U << 20;
// Close code of a striped socket retired at its volume limit.
constexpr std::uint16_t kStripeRetiredCode = 4001;
// Live bridge bootstraps (two minutes each): room for a mass reconnect of
// tens of thousands of devices after a restart.
constexpr std::size_t kMaxBootstraps = 65536;
constexpr auto kHeadTimeout = std::chrono::seconds(30);
constexpr auto kBodyTimeout = std::chrono::seconds(90);
constexpr auto kDecoyIdle = std::chrono::seconds(300);
constexpr auto kDecoyUploadGrace = std::chrono::seconds(30);
constexpr auto kBootstrapTtl = std::chrono::seconds(120);
constexpr auto kTick = std::chrono::milliseconds(250);
// Idle phase (web.idle_grace_seconds): a session with more unacknowledged
// downlink batches than this ends instead; at most this many shells per
// loop (and at most web.max_sessions); shells ended per tick under memory
// pressure. kShell* index kShellEndNames.
constexpr std::size_t kShellJournal = 512;
constexpr std::size_t kMaxShells = 16384;
constexpr std::size_t kShellEvictPerTick = 64;
constexpr std::uint8_t kShellExpired = 0, kShellEvicted = 1, kShellRefused = 2, kShellOther = 3;
// The longest a parked HTTPS poll of a run a WebSocket ended waits for that
// WebSocket to be used (upgrade()).
constexpr auto kParkedHandover = std::chrono::seconds(2);

void shrink_if_empty(Bytes& bytes) {
    if (bytes.empty() && bytes.capacity() > kShrinkCapacity) Bytes{}.swap(bytes);
}

std::string lower(std::string_view text) {
    std::string out(text);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

struct Net {
    std::array<std::uint8_t, 16> address{};
    unsigned prefix{0};
    bool v6{false};
};

std::optional<Net> parse_net(const std::string& entry) {
    Net net;
    const auto slash = entry.find('/');
    const std::string address = entry.substr(0, slash);
    if (inet_pton(AF_INET, address.c_str(), net.address.data()) == 1) {
        net.prefix = 32;
    } else if (inet_pton(AF_INET6, address.c_str(), net.address.data()) == 1) {
        net.prefix = 128;
        net.v6 = true;
    } else {
        return std::nullopt;
    }
    if (slash != std::string::npos) {
        const std::string_view suffix(entry.data() + slash + 1, entry.size() - slash - 1);
        if (suffix.empty()) return std::nullopt;
        unsigned parsed = 0;
        const auto [stop, error] = std::from_chars(suffix.data(), suffix.data() + suffix.size(), parsed);
        const unsigned max_prefix = net.v6 ? 128U : 32U;
        if (error != std::errc{} || stop != suffix.data() + suffix.size() || parsed > max_prefix) {
            return std::nullopt;
        }
        net.prefix = parsed;
    }
    return net;
}

bool net_contains(const Net& net, const std::string& ip) {
    std::array<std::uint8_t, 16> bytes{};
    const bool v6 = ip.find(':') != std::string::npos;
    if (v6 != net.v6) return false;
    if (inet_pton(v6 ? AF_INET6 : AF_INET, ip.c_str(), bytes.data()) != 1) return false;
    unsigned bits = net.prefix;
    for (std::size_t i = 0; bits > 0; ++i, bits = bits >= 8 ? bits - 8 : 0) {
        const unsigned take = std::min(bits, 8U);
        const auto mask = static_cast<std::uint8_t>(0xff << (8 - take));
        if ((bytes[i] & mask) != (net.address[i] & mask)) return false;
    }
    return true;
}

bool numeric_ip(const std::string& text) {
    std::array<std::uint8_t, 16> bytes{};
    return inet_pton(AF_INET, text.c_str(), bytes.data()) == 1 ||
           inet_pton(AF_INET6, text.c_str(), bytes.data()) == 1;
}

std::optional<std::uint64_t> parse_u64(const std::string* text) {
    if (text == nullptr || text->empty() || text->size() > 19) return std::nullopt;
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(text->data(), text->data() + text->size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text->data() + text->size()) return std::nullopt;
    return value;
}

std::array<std::uint8_t, 32> load_token_key(const std::filesystem::path& path, const RandomBytes& random) {
    std::array<std::uint8_t, 32> key{};
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        struct stat info {};
        const bool ok = ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && (info.st_mode & 077) == 0 &&
                        info.st_size == static_cast<off_t>(key.size()) &&
                        ::read(fd, key.data(), key.size()) == static_cast<ssize_t>(key.size());
        ::close(fd);
        if (!ok) {
            throw std::runtime_error("web.token_key_path must be a private (0600) file of 32 bytes");
        }
        return key;
    }
    if (errno != ENOENT) throw std::runtime_error("cannot open web.token_key_path");
    random(key);
    const std::string tmp = path.string() + ".tmp." + std::to_string(::getpid());
    const int out = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (out < 0) throw std::runtime_error("cannot create web.token_key_path");
    const bool written = ::write(out, key.data(), key.size()) == static_cast<ssize_t>(key.size()) &&
                         ::fsync(out) == 0;
    const bool closed = ::close(out) == 0;
    if (!written || !closed || ::rename(tmp.c_str(), path.c_str()) != 0) {
        (void)::unlink(tmp.c_str());
        throw std::runtime_error("cannot write web.token_key_path");
    }
    return key;
}

struct SvHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view text) const noexcept { return std::hash<std::string_view>{}(text); }
};
struct SvEqual {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
};
using StringSet = std::unordered_set<std::string, SvHash, SvEqual>;

bool url_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '_';
}

std::size_t url_index(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return static_cast<std::size_t>(c - 'A');
    if (c >= 'a' && c <= 'z') return static_cast<std::size_t>(c - 'a' + 26);
    if (c >= '0' && c <= '9') return static_cast<std::size_t>(c - '0' + 52);
    if (c == '-') return 62;
    return 63;
}

std::size_t prefix12(std::string_view token) noexcept {
    return (url_index(token[0]) << 6) | url_index(token[1]);
}

int hex(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

struct Loop;

struct AtomicCounters {
    std::atomic<std::uint64_t> bridge_pages{0};
    std::atomic<std::uint64_t> sessions_created{0};
    std::atomic<std::uint64_t> streams_live{0};
    std::atomic<std::uint64_t> decoy_requests{0};
    std::atomic<std::uint64_t> local_404{0};
    std::atomic<std::uint64_t> stream_refused{0};
    std::atomic<std::uint64_t> native_tls{0};
    std::atomic<std::uint64_t> h2_connections{0};
    std::atomic<std::uint64_t> h2_live{0};      // h2 TLS connections open now
    std::atomic<std::uint64_t> websockets_h1{0};  // WebSocket upgrades over HTTP/1.1
    std::atomic<std::uint64_t> websockets_h2{0};  // over h2 (RFC 8441)
    std::atomic<std::uint64_t> websockets_h2_live{0};
    std::atomic<std::uint64_t> handoffs{0};
    std::atomic<std::uint64_t> ws_resumes{0};
    std::atomic<std::uint64_t> ws_rotations{0};
    std::atomic<std::uint64_t> https_resumes{0};
    std::atomic<std::uint64_t> https_returns{0};
    std::atomic<std::uint64_t> shells_entered{0};
    std::array<std::atomic<std::uint64_t>, kResumeCarrierNames.size()> shell_returns{};
    std::array<std::atomic<std::uint64_t>, kShellEndNames.size()> shell_ends{};
    std::atomic<std::uint64_t> sessions_webrtc{0}, rtc_offers{0}, rtc_established{0}, rtc_fallbacks{0};
    std::atomic<std::uint64_t> rtc_visits{0};
    std::atomic<std::uint64_t> rtc_returns{0}, rtc_path_moves{0};
    std::array<std::atomic<std::uint64_t>, 4> rtc_bridges{}, rtc_bridges_live{}, rtc_channels_live{};  // kRtcBridgeNames
    std::array<std::atomic<std::uint64_t>, static_cast<std::size_t>(RtcEnd::count)> rtc_setup_failures{};
    std::array<std::atomic<std::uint64_t>, static_cast<std::size_t>(RtcEnd::count)> rtc_ends{};
    std::array<std::atomic<std::uint64_t>, kMaxRtcSockets> rtc_paths{};  // first selected path, by socket
    struct Histogram {
        std::array<std::atomic<std::uint64_t>, kRtcBuckets + 1> counts{};
        std::atomic<std::uint64_t> sum{0};
        void add(const std::array<std::uint64_t, kRtcBuckets>& bounds, std::uint64_t value) {
            const auto bucket = static_cast<std::size_t>(std::ranges::lower_bound(bounds, value) - bounds.begin());
            counts[bucket].fetch_add(1, std::memory_order_relaxed);
            sum.fetch_add(value, std::memory_order_relaxed);
        }
        void load(RtcHistogram& out) const {
            for (std::size_t i = 0; i < counts.size(); ++i) out.counts[i] = counts[i].load(std::memory_order_relaxed);
            out.sum = sum.load(std::memory_order_relaxed);
        }
    };
    struct ChannelEnd {
        Histogram lifetime_ms, down_bytes, silence_ms;
    };
    std::array<ChannelEnd, static_cast<std::size_t>(RtcEnd::count)> rtc_channel_ends{};
    std::array<std::array<std::atomic<std::uint64_t>, static_cast<std::size_t>(RtcEnd::count) + 1>,
               kRtcBridgeEndNames.size()> rtc_bridge_ends{};
    std::array<Histogram, kRtcBridgeEndNames.size()> rtc_bridge_silence_ms{};
    std::atomic<std::uint64_t> stalled{0};
    std::atomic<std::uint64_t> stall_probes{0};
    std::atomic<std::uint64_t> stripe_sockets{0};
    std::atomic<std::uint64_t> stripe_retired{0};
    std::atomic<std::uint64_t> stripe_frozen{0};
    std::array<std::atomic<std::uint64_t>, static_cast<std::size_t>(SessionEnd::count)> session_ends{};
    std::array<std::atomic<std::uint64_t>, kWsErrorNames.size()> ws_errors{};
    std::array<std::atomic<std::uint64_t>, kGoneRequestNames.size()> session_gone{};
    std::array<std::array<std::array<std::atomic<std::uint64_t>, kTombstoneNames.size()>, kGoneOriginNames.size()>,
               kGoneRequestNames.size()> session_gone_origin{};
    std::array<std::array<std::atomic<std::uint64_t>, kResumeWhyNames.size()>, kResumeCarrierNames.size()> resumes{};
    std::array<Histogram, kResumeWhyNames.size() - 1> resume_silence_ms{};
    std::array<Histogram, kResumeCarrierNames.size()> resume_gap_ms{};
    std::array<Histogram, static_cast<std::size_t>(SessionEnd::count)> session_ms{};
    std::array<Histogram, kCarrierEndNames.size()> ws_carrier_ms{};
    std::array<Histogram, static_cast<std::size_t>(SessionEnd::count)> gone_age_ms{};
    std::array<std::atomic<std::uint64_t>, static_cast<std::size_t>(Miss::count)> misses{};
};

// State shared by every event loop. Sessions themselves belong to one loop
// (the owner byte of their tokens); only what all loops must agree on is
// here: the key, the live tokens (so no loop leaks another loop's token to
// the site) and the session limits.
struct Shared {
    Shared(const Config& config, GatewayDeps deps_in)
        : web(config.web),
          deps(std::move(deps_in)),
          random(deps.random ? deps.random : RandomBytes(protocol::system_random())),
          signer(load_token_key(config.web.token_key_path, random)) {
        base = web.base_path.empty() ? "/" : "/" + web.base_path + "/";
        for (const auto& entry : web.trusted_proxies) {
            if (auto net = parse_net(entry)) trusted.push_back(*net);
        }
        hosts.insert(web.hosts.begin(), web.hosts.end());
        allowed_users.insert(web.users.begin(), web.users.end());
#ifdef MTDD_WEBRTC
        if (!web.rtc_listen.empty()) {
            rtc_context = std::make_unique<rtc::Context>(web.rtc_buffer_kib * 1024);
            for (const auto& listen : web.rtc_listen) {
                rtc_udp.push_back(std::make_unique<rtc::Udp>(listen.host, listen.port));
                rtc_sockets.push_back(rtc_udp.back().get());
            }
        }
#endif
    }

    void add_token(const std::string& token) {
        const std::unique_lock lock{tokens_mutex};
        if (tokens.insert(token).second && token.size() >= 2) {
            token_prefix_counts[prefix12(token)].fetch_add(1, std::memory_order_release);
            token_count.fetch_add(1, std::memory_order_release);
        }
    }
    void remove_token(const std::string& token) {
        const std::unique_lock lock{tokens_mutex};
        if (tokens.erase(token) != 0 && token.size() >= 2) {
            token_prefix_counts[prefix12(token)].fetch_sub(1, std::memory_order_acq_rel);
            token_count.fetch_sub(1, std::memory_order_acq_rel);
        }
    }
    // One more session for `user` on loop `index` if the limits allow it.
    bool reserve_session(const std::string& user, std::size_t index) {
        if (queue_pressure() || budget_full(index)) return false;
        const std::lock_guard lock{sessions_mutex};
        auto& mine = user_sessions[user];
        if ((web.max_sessions != 0 && total_sessions >= web.max_sessions) ||
            (web.max_sessions_per_user != 0 && mine >= web.max_sessions_per_user)) {
            if (mine == 0) user_sessions.erase(user);
            return false;
        }
        ++mine;
        ++total_sessions;
        return true;
    }
    void release_session(const std::string& user) {
        const std::lock_guard lock{sessions_mutex};
        if (const auto found = user_sessions.find(user); found != user_sessions.end() && --found->second == 0) {
            user_sessions.erase(found);
        }
        if (total_sessions != 0) --total_sessions;
    }

    WebConfig web;
    GatewayDeps deps;
    RandomBytes random;
    TokenSigner signer;
    std::string base;
    std::vector<Net> trusted;
    std::unordered_set<std::string> hosts;
    std::unordered_set<std::string> allowed_users;
    AtomicCounters counters;
    std::shared_mutex tokens_mutex;
    StringSet tokens;  // live bootstrap and session tokens of every loop
    std::atomic<std::size_t> token_count{0};
    std::array<std::atomic<std::uint32_t>, 4096> token_prefix_counts{};
    std::mutex sessions_mutex;
    std::unordered_map<std::string, std::size_t> user_sessions;
    std::size_t total_sessions{0};
    std::atomic<std::uint64_t> queue_bytes{0};
    bool queue_pressure() const {
        return web.queue_high_water_bytes != 0 &&
               queue_bytes.load(std::memory_order_relaxed) >= web.queue_high_water_bytes;
    }
    // Loop `index`'s reactor has no buffer budget left (WEB queues included).
    bool budget_full(std::size_t index) const { return deps.budget_full && deps.budget_full(index); }
#ifdef MTDD_WEBRTC
    std::unique_ptr<rtc::Context> rtc_context;
    std::vector<std::unique_ptr<rtc::Udp>> rtc_udp;  // one per web.rtc_listen entry
    std::vector<rtc::Udp*> rtc_sockets;
    std::mutex rtc_paths_mutex;
    std::unordered_map<std::uint64_t, std::size_t> rtc_path_owners;
    std::size_t total_rtc{0};
    std::unordered_map<std::string, std::size_t> user_rtc;

    bool reserve_rtc(const std::string& user) {
        const std::lock_guard lock{sessions_mutex};
        if (total_rtc >= web.max_rtc_associations) return false;
        auto& count = user_rtc[user];
        if (count >= web.max_rtc_associations_per_user) return false;
        ++count;
        ++total_rtc;
        return true;
    }

    void release_rtc(const std::string& user) {
        const std::lock_guard lock{sessions_mutex};
        const auto found = user_rtc.find(user);
        if (found != user_rtc.end()) {
            if (--found->second == 0) user_rtc.erase(found);
            --total_rtc;
        }
    }
#endif
    std::vector<std::unique_ptr<Loop>> loops;
    std::atomic<bool> stopping{false};
    std::atomic<std::size_t> next_adopt{0};
};

// One event loop of the gateway: its own epoll, its own SO_REUSEPORT listener
// and the sessions whose tokens carry its index.
struct Loop {
    struct SessionEntry;

    struct Conn {
        // h2: the TLS connection speaks HTTP/2; each stream is a separate
        // HTTP/1.1 connection of this gateway (H2, RFC 8441 for WebSocket).
        enum class State { head, body, parked, websocket, decoy, closing, h2 };
        std::uint64_t id{0};
        io::UniqueFd fd;
        std::string peer_ip;
        std::uint16_t peer_port{0};
        State state{State::head};
        Bytes in;
        Bytes out;
        std::size_t out_offset{0};
        bool close_after_write{false};
        bool read_eof{false};
        bool h2_more{false};  // H2 has output beyond what `out` took
        bool via_h2{false};   // a stream of an h2 connection (socketpair)
        bool ktls{false};
        bool ws_h2_live{false};  // counted in websockets_h2_live
        std::unique_ptr<H2> h2;
        std::uint32_t armed{0};
        bool watch_failed{false};
        Clock::time_point started{};
        // Current request.
        HttpRequest request;
        std::size_t head_bytes{0};
        std::optional<BodyDecoder> body;
        Bytes body_bytes;
        int route{0};
        std::string token;
        std::size_t handoff{0};
        Miss miss{Miss::bad_request};  // why api_route() refused
        SessionEnd end{SessionEnd::ws_error};  // why a WebSocket drop ends its session
        WsError ws_error{WsError::other};
        // Parked /down.
        SessionEntry* session{nullptr};
        std::uint64_t cursor{0};
        Clock::time_point deadline{};
        bool http_v2{false};  // a v2 poll: answered with carrier messages
        // WebSocket.
        std::optional<WsReader> ws;
        Bytes ws_pending;        // a message the session could not take yet
        bool ws_has_pending{false};
        Clock::time_point last_rx{};
        Clock::time_point last_tx{};  // last carrier message (v2 heartbeat)
        bool ping_sent{false};
        // Since when the client has acknowledged nothing while data waits
        // and TCP retransmits (epoch = not stalling).
        Clock::time_point stall_since{};
        // stall_settled() at the last check and nothing sent since: the
        // stall check skips its TCP_INFO read. flush() clears it.
        bool stall_settled{false};
        bool v2{false};               // resumable carrier protocol (tproxy-v2)
        std::uint64_t ws_ack{0};      // v2: the client's last downlink batch
        bool ws_rotation{false};      // v2: a planned replacement (".r")
        bool ws_knows_gone{false};    // the bridge offered "tproxy-gone" (close 4404)
        int ws_rtc_api{-1};           // "tproxy-rtc.<0|1>[l]": kRtcBridgeNames index; -1 unsaid
        int ws_rtc_end{-1};           // "tproxy-rtc-end.<why>.<s>": kRtcBridgeEndNames index
        std::uint32_t ws_rtc_end_silence{0};  // seconds
        int ws_resume_why{-1};        // "tproxy-re.<why>.<s>": kResumeWhyNames index
        std::uint32_t ws_resume_silence{0};   // seconds
        bool foreign{false};          // the token is another node's (web.node_id)
        Clock::time_point carrier_since{};  // the session's single WebSocket since (ws_carrier_ms)
        std::string ws_protocol;      // the subprotocol item to echo
        // Striping (".s"): one of several sockets of the session.
        bool stripe{false};
        std::uint64_t stripe_rx{0};      // bytes read since the upgrade
        std::uint64_t stripe_tx{0};      // bytes written, the 101 included
        std::uint64_t stripe_limit{0};   // volume after which it retires
        bool retired{false};             // no new batches; closes once drained
        Clock::time_point retired_at{};
        Clock::time_point last_assign{};  // last batch placed on it
        // Decoy splice.
        io::UniqueFd decoy;
        std::uint32_t decoy_armed{0};
        bool decoy_connecting{false};
        Bytes to_decoy;
        std::size_t to_decoy_offset{0};
        bool decoy_eof{false};
        bool decoy_write_shut{false};
        bool client_write_shut{false};
        Clock::time_point last_io{};
    };

    // The gateway's side of one logical stream; the core holds a reference
    // until closed() or WebStream::close().
    struct Port final : WebStreamPort {
        Port(Loop& loop_in, SessionEntry& session_in, std::uint32_t id_in)
            : loop(loop_in), session(session_in), id(id_in) {}
        std::size_t room() override {
            const std::size_t room = loop.downlink_room(session, id);
            if (room == 0) starved = true;
            return room;
        }
        void push(std::span<const std::uint8_t> data) override {
            loop.push_downlink(session, id, data);
            // The core keeps whatever did not fit: tell it when room comes.
            if (loop.downlink_room(session, id) == 0) starved = true;
        }
        void want_input() override { loop.queue_pump(session); }
        void closed() override {
            stream = nullptr;
            loop.stream_ended(session, id);
        }

        Loop& loop;
        SessionEntry& session;
        std::uint32_t id;
        WebStream* stream{nullptr};
        bool starved{false};  // the core found no room: tell it when there is
    };

    struct StreamIo {
        std::unique_ptr<Port> port;
    };

#ifdef MTDD_WEBRTC
    struct RtcState {
        std::unique_ptr<rtc::Peer> peer;
        Clock::time_point deadline{};
        Clock::time_point standby{};
        Clock::time_point last_tx{};
        Clock::time_point last_progress{};
        Clock::time_point active_since{};
        Clock::time_point last_heard{};  // the browser's last datagram (STUN or DTLS)
        std::uint64_t down_bytes{0};     // carrier messages handed to SCTP while active
        std::uint64_t last_sent{0};
        std::uint64_t last_acked{0};
        Bytes incoming;
        Bytes ack;
        bool probed{false};
        bool active{false};
        // rtc_tick() scheduling: a hot channel is visited at every tick (in
        // rtc_hot); an idle one waits in rtc_idle until idle_until.
        bool hot{false};
        Clock::time_point idle_until{};
    };
#endif

    struct SessionEntry {
        std::string token;
        std::string bootstrap;
        std::string user;
        std::uint64_t generation{0};
        WebSecretMode mode{WebSecretMode::dd};
        std::string peer_ip;
        std::uint16_t peer_port{0};
        std::unique_ptr<Session> logic;
        std::unordered_map<std::uint32_t, StreamIo> streams;
        Conn* ws{nullptr};
#ifdef MTDD_WEBRTC
        std::unique_ptr<RtcState> rtc_state;
        // The next offer is allowed from rtc_retry. rtc_attempts counts
        // offers that never became a channel (web.rtc_attempts caps them);
        // a channel that worked refunds its attempt, and the next try after
        // it waits rtc_backoff.
        Clock::time_point rtc_retry{};
        std::size_t rtc_attempts{0};
        Clock::duration rtc_backoff{};
        bool rtc_had_channel{false};
        // A channel ended for this reason; counted once it is known whether
        // the session goes on over a WebSocket or ends.
        std::optional<RtcEnd> rtc_end_pending;
#endif
        int rtc_bridge{-1};  // what the bridge reported (kRtcBridgeNames); -1 unsaid
        // Striped (".s" sockets): every socket of the session; `ws` stays
        // empty. Batches go to the least loaded one.
        bool striped{false};
        std::vector<Conn*> stripes;
        Conn* parked{nullptr};
        Clock::time_point last_seen{};
        // v2: the session outlives its WebSocket for web.reconnect_grace;
        // carrier_end says why the last one went, for the session end count.
        bool resumable{false};
        SessionEnd carrier_end{SessionEnd::ws_error};
        WsError ws_error{WsError::other};
        // The carrier is HTTPS requests: v1 (X-Up-Seq / X-Down-Cursor) or the
        // v2 messages after a WebSocket (X-Carrier: v2). Never both.
        bool http_v1{false};
        bool http_v2{false};
        std::uint64_t http_run{0};  // v2: the bridge's latest HTTPS run here
        Clock::time_point created{};  // for session_ms
        // v2 coalescing: a small downlink waits until then (zero: not held).
        Clock::time_point hold_until{};
        bool closing{false};
        bool pump_queued{false};
        // Idle phase (web.idle_grace_seconds): no streams, queues or session
        // slot, only the token and sequence state, since shell_since.
        bool shell{false};
        Clock::time_point shell_since{};
        std::uint8_t shell_end{kShellOther};  // kShellEndNames, if it ends as a shell
    };

    struct Capability {
        std::string user;
        WebSecretMode mode{WebSecretMode::dd};
    };

    struct Bootstrap {
        Capability who;
        Clock::time_point expires{};
        std::string session;  // set once consumed
    };

    enum Route : int {
        kDecoy = 0,
        kLocal404,
        kBridge,
        kCreate,
        kDelete,
        kUp,
        kDown,
        kWs,
        kRtc,
        kWsGone,   // a v2 WebSocket for an ended session: 101, then close 4404
        kHandoff,  // a token of another loop: the connection moves there
    };

    Loop(Shared& shared_in, std::size_t index_in, std::uint16_t port)
        : shared(shared_in),
          web(shared_in.web),
          deps(shared_in.deps),
          random(shared_in.random),
          signer(shared_in.signer),
          base(shared_in.base),
          trusted(shared_in.trusted),
          hosts(shared_in.hosts),
          allowed_users(shared_in.allowed_users),
          counters(shared_in.counters),
          stopping(shared_in.stopping),
          index(index_in) {
        auto listened = io::listen_tcp(web.listen_host, port, 1024, true);
        if (!listened.ok()) {
            errno = listened.error;
            throw std::system_error(errno, std::generic_category(), "cannot bind web.listen");
        }
        listener = std::move(listened.fd);
        // Accepted sockets inherit it (as on the main listener): WebSocket
        // frames and small responses go out at once, not behind Nagle.
        (void)io::set_tcp_nodelay(listener.get());
        if (const auto local = io::local_endpoint(listener.get())) bound_port = local->port;
        epoll.reset(::epoll_create1(EPOLL_CLOEXEC));
        wake.reset(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
        if (!epoll || !wake) throw std::system_error(errno, std::generic_category(), "web gateway setup");
        add(listener.get(), kListenerTag, EPOLLIN);
        add(wake.get(), kWakeTag, EPOLLIN);
        if (web.coalesce.count() > 0) {
            timer.reset(::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC));
            if (!timer) throw std::system_error(errno, std::generic_category(), "web gateway timer");
            add(timer.get(), kTimerTag, EPOLLIN);
        }
#ifdef MTDD_WEBRTC
        if (!shared.rtc_sockets.empty()) {
            rtc_sockets = shared.rtc_sockets;
            rtc_timer.reset(::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC));
            if (!rtc_timer) throw std::system_error(errno, std::generic_category(), "WebRTC timer");
            if (index == 0) {
                for (std::size_t i = 0; i < rtc_sockets.size(); ++i) add(rtc_sockets[i]->fd(), kRtcSocketTag + i, EPOLLIN);
            }
            add(rtc_timer.get(), kRtcTimerTag, EPOLLIN);
        }
#endif
    }

    // --- epoll ----------------------------------------------------------------

    void add(int fd, std::uint64_t tag, std::uint32_t events) {
        epoll_event event{};
        event.events = events;
        event.data.u64 = tag;
        if (::epoll_ctl(epoll.get(), EPOLL_CTL_ADD, fd, &event) != 0) {
            throw std::system_error(errno, std::generic_category(), "epoll_ctl add");
        }
    }

    void set(Conn& conn, int fd, std::uint64_t tag, std::uint32_t& armed, std::uint32_t desired) {
        if (conn.watch_failed || armed == desired) return;
        epoll_event event{};
        event.events = desired;
        event.data.u64 = tag;
        if (::epoll_ctl(epoll.get(), EPOLL_CTL_MOD, fd, &event) == 0 ||
            (errno == ENOENT && ::epoll_ctl(epoll.get(), EPOLL_CTL_ADD, fd, &event) == 0)) {
            armed = desired;
            return;
        }
        const std::error_code error(errno, std::generic_category());
        // drop() can destroy a session still in use by the calling pump.
        conn.watch_failed = true;
        conn.ws_error = WsError::watch;
        failed_watches.push_back(conn.id);
        std::cerr << "mtdd: web gateway: epoll_ctl rearm fd " << fd << ": " << error.message() << "\n";
    }

    static std::uint64_t tag(std::uint64_t kind, std::uint64_t id) { return (kind << kKindShift) | id; }

    // --- run loop -------------------------------------------------------------

    // Reactor `index` saw the loop's epoll readable: one non-blocking round.
    void poll(Clock::time_point now) {
        std::array<epoll_event, 256> events{};
        const int count = ::epoll_wait(epoll.get(), events.data(), static_cast<int>(events.size()), 0);
        for (int i = 0; i < count; ++i) {
            try {
                dispatch(events[static_cast<std::size_t>(i)].data.u64, events[static_cast<std::size_t>(i)].events,
                         now);
            } catch (const std::exception& error) {
                std::cerr << "mtdd: web gateway: " << error.what() << "\n";
            }
        }
    }

    void tick(Clock::time_point now) {
        if (now < next_tick) return;
        next_tick = now + kTick;
        housekeeping(now);
    }

    // The reactor ends: every session and connection with it.
    void shutdown() {
        if (shut) return;
        {
            const std::lock_guard lock{adopt_mutex};
            shut = true;
            adopted.clear();
#ifdef MTDD_WEBRTC
            rtc_dtls_packets.clear();
            rtc_stun_packets.clear();
#endif
        }
        std::vector<std::string> tokens;
        for (const auto& [token, session] : sessions) tokens.push_back(token);
        for (const auto& token : tokens) close_session(token, SessionEnd::shutdown);
        pending_pumps.clear();
        ended_streams.clear();
        bootstrap_order.clear();
        for (auto& [id, conn] : conns) {
            if (conn->state != Conn::State::closing) drop(*conn);
        }
        failed_watches.clear();
        dead.clear();
        conns.clear();
        publish_queue_bytes(0);
        live_sessions.store(0, std::memory_order_relaxed);
        live_websocket.store(0, std::memory_order_relaxed);
        live_shells.store(0, std::memory_order_relaxed);
    }

    void dispatch(std::uint64_t value, std::uint32_t events, Clock::time_point now) {
#ifdef MTDD_WEBRTC
        if (value >= kRtcSocketTag && value < kRtcSocketTag + rtc_sockets.size()) {
            rtc_input(static_cast<std::uint8_t>(value - kRtcSocketTag), now);
            return;
        }
        if (value == kRtcTimerTag) {
            std::uint64_t elapsed = 0;
            (void)::read(rtc_timer.get(), &elapsed, sizeof(elapsed));
            rtc_tick(Clock::now());
            return;
        }
#endif
        if (value == kListenerTag) {
            accept_conns(now);
            return;
        }
        if (value == kTimerTag) {
            std::uint64_t ignored = 0;
            (void)::read(timer.get(), &ignored, sizeof(ignored));
            release_holds(Clock::now());
            return;
        }
        if (value == kWakeTag) {
            std::uint64_t ignored = 0;
            (void)::read(wake.get(), &ignored, sizeof(ignored));
            take_adopted(now);
#ifdef MTDD_WEBRTC
            take_rtc_packets(now);
#endif
            return;
        }
        const std::uint64_t kind = value >> kKindShift;
        const std::uint64_t id = value & kIdMask;
        const auto found = conns.find(id);
        if (found == conns.end()) return;
        Conn& conn = *found->second;
        if (conn.watch_failed) return;
        if (kind == kH2Kind) {
            if (conn.state == Conn::State::h2) drive_h2(conn);
        } else if (kind == kDecoyKind) {
            on_decoy(conn, events, now);
        } else {
            on_conn(conn, events, now);
        }
    }

    struct Adopted {
        io::UniqueFd fd;
        io::Endpoint peer;
        Bytes prefix;  // request bytes another loop already read
        bool native{false};
        bool ktls{false};   // retained across loop handoffs, unlike the admission count
        bool h2{false};  // ALPN chose h2
        bool via_h2{false};  // one stream of an h2 connection
    };

    // Thread-safe: a connection for this loop (from the native TLS front, or
    // handed over by another loop).
    bool post(Adopted item) {
        {
            const std::lock_guard lock{adopt_mutex};
            if (shut || stopping.load(std::memory_order_relaxed) || adopted.size() >= 65536) return false;
            adopted.push_back(std::move(item));
        }
        const std::uint64_t one = 1;
        (void)::write(wake.get(), &one, sizeof(one));
        return true;
    }

    void take_adopted(Clock::time_point now) {
        std::vector<Adopted> batch;
        {
            const std::lock_guard lock{adopt_mutex};
            batch.swap(adopted);
        }
        for (auto& item : batch) {
            if (conns.size() >= kMaxConnsPerLoop) continue;
            auto conn = std::make_unique<Conn>();
            conn->id = ++next_id;
            conn->fd = std::move(item.fd);
            conn->peer_ip = item.peer.address;
            conn->peer_port = item.peer.port;
            conn->started = now;
            conn->last_io = now;
            conn->in = std::move(item.prefix);
            conn->via_h2 = item.via_h2;
            conn->ktls = (item.native || item.ktls) && kernel_tls(conn->fd.get());
            if (!conn->via_h2) arm_user_timeout(conn->fd.get());
            add(conn->fd.get(), tag(kConnKind, conn->id), EPOLLIN | EPOLLRDHUP);
            conn->armed = EPOLLIN | EPOLLRDHUP;
            if (item.native) counters.native_tls.fetch_add(1, std::memory_order_relaxed);
            Conn& raw = *conn;
            conns.emplace(conn->id, std::move(conn));
            if (item.h2) {
                start_h2(raw, now);
                continue;
            }
            // Bytes that arrived with the hand-off raise no epoll event.
            if (!raw.in.empty()) {
                process(raw, now);
                if (raw.state != Conn::State::closing) update(raw);
            }
        }
    }

    void hand_off(Conn& conn) {
        Loop& owner = *shared.loops[conn.handoff];
        (void)::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, conn.fd.get(), nullptr);
        Adopted item;
        item.fd = std::move(conn.fd);
        item.peer = io::Endpoint{conn.peer_ip, conn.peer_port};
        item.prefix = std::move(conn.in);
        item.via_h2 = conn.via_h2;
        item.ktls = conn.ktls;
        conn.in.clear();
        drop(conn);
        counters.handoffs.fetch_add(1, std::memory_order_relaxed);
        (void)owner.post(std::move(item));
    }

    void accept_conns(Clock::time_point now) {
        for (int i = 0; i < 64; ++i) {
            sockaddr_storage address{};
            socklen_t length = sizeof(address);
            const int fd = ::accept4(listener.get(), reinterpret_cast<sockaddr*>(&address), &length,
                                     SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (fd < 0) return;
            if (conns.size() >= kMaxConnsPerLoop) {
                ::close(fd);
                continue;
            }
            auto conn = std::make_unique<Conn>();
            conn->id = ++next_id;
            conn->fd.reset(fd);
            if (const auto peer = io::endpoint_from_address(&address, static_cast<std::size_t>(length))) {
                conn->peer_ip = peer->address;
                conn->peer_port = peer->port;
            }
            conn->started = now;
            conn->last_io = now;
            arm_user_timeout(fd);
            add(fd, tag(kConnKind, conn->id), EPOLLIN | EPOLLRDHUP);
            conn->armed = EPOLLIN | EPOLLRDHUP;
            conns.emplace(conn->id, std::move(conn));
        }
    }

    // --- connection I/O ---------------------------------------------------------

    // HTTP/2 at the TLS edge: every request stream becomes a plain HTTP/1.1
    // connection of this loop over a socketpair, so bridge pages, carriers and
    // WebSockets (RFC 8441 extended CONNECT) take the same paths as over
    // HTTP/1.1, and the decoy gets the rest.
    void start_h2(Conn& conn, Clock::time_point now) {
        conn.state = Conn::State::h2;
        const auto h2_timeout = std::max<std::chrono::seconds>(
            std::chrono::seconds(60), web.long_poll + std::chrono::seconds(15));
        conn.h2 = std::make_unique<H2>(
            [this](const HttpRequest& request) { return h2_carrier(request); },
            [this, &conn](io::UniqueFd fd, Bytes initial, std::span<const std::uint8_t>, const HttpRequest&) {
                Adopted item;
                item.fd = std::move(fd);
                item.peer = {conn.peer_ip, conn.peer_port};
                item.prefix = std::move(initial);
                item.via_h2 = true;
                return post(std::move(item));
            }, random, now, h2_timeout);
        if (!conn.h2->valid()) {
            drop(conn);
            return;
        }
        counters.h2_connections.fetch_add(1, std::memory_order_relaxed);
        counters.h2_live.fetch_add(1, std::memory_order_relaxed);
        add(conn.h2->watch_fd(), tag(kH2Kind, conn.id), EPOLLIN);
        drive_h2(conn);
    }

    // An h2 request that may have the wide upload window (H2::IsCarrier): a
    // WebSocket or an upload of ours with an authentic session token. Only the
    // MAC is checked (the session may live on another loop); the gateway
    // still judges the request in full.
    bool h2_carrier(const HttpRequest& request) const {
        const std::string* host_header = request.header("host");
        if (host_header == nullptr) return false;
        std::string host = lower(*host_header);
        if (host.size() > 4 && host.compare(host.size() - 4, 4, ":443") == 0) host.resize(host.size() - 4);
        const std::string_view target = request.target;
        if (hosts.count(host) == 0 || target.find('?') != std::string_view::npos ||
            target.substr(0, base.size()) != base) return false;
        const std::string_view rest = target.substr(base.size());
        std::string_view token;
        if (rest == "api/v1/ws" && request.method == "CONNECT") {
            for (const auto& [name, value] : request.headers) {
                if (name != "sec-websocket-protocol") continue;
                std::string_view list = value;
                while (!list.empty() && token.empty()) {
                    const auto comma = list.find(',');
                    std::string_view item = list.substr(0, comma);
                    while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.remove_prefix(1);
                    while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) item.remove_suffix(1);
                    if (item.size() == 10 + 43 && item.substr(0, 10) == "tproxy-v1.") token = item.substr(10);
                    if (item.size() > 10 + 43 + 1 && item.substr(0, 10) == "tproxy-v2." && item[10 + 43] == '.')
                        token = item.substr(10, 43);
                    if (comma == std::string_view::npos) break;
                    list.remove_prefix(comma + 1);
                }
            }
        } else if (rest == "api/v1/up" && (request.method == "POST" || request.method == "PUT")) {
            const std::string* auth = request.header("authorization");
            if (auth != nullptr && auth->size() == 7 + 43 && auth->compare(0, 7, "Bearer ") == 0)
                token = std::string_view(*auth).substr(7);
        }
        if (token.size() != 43) return false;
        const auto raw = base64url_decode(token);
        if (!raw) return false;
        const auto info = signer.verify(*raw);
        return info && info->kind == TokenKind::session;
    }

    void drive_h2(Conn& conn) {
        detail::compact_sent(conn.out, conn.out_offset);
        if (!conn.h2->run(conn.out, conn.h2_more)) {
            drop(conn);
            return;
        }
        flush(conn);
    }

    // Plain recv() on kernel TLS reports close_notify (and any other
    // non-data record) as an error; recv_tls turns close_notify into EOF.
    ssize_t recv_from(const Conn& conn, std::span<std::uint8_t> buffer) {
        return conn.ktls ? recv_tls(conn.fd.get(), buffer) : ::recv(conn.fd.get(), buffer.data(), buffer.size(), 0);
    }

    void on_h2(Conn& conn, std::uint32_t events, Clock::time_point now) {
        if ((events & (EPOLLERR | EPOLLHUP)) != 0) {
            // Linux still hands out what was queued before the error: pass the
            // last frames on to their streams (a WebSocket close, a final
            // upload chunk) before the connection goes.
            for (int i = 0; i < 64; ++i) {
                const auto count = recv_from(conn, scratch);
                if (count > 0) {
                    conn.last_io = now;
                    if (!conn.h2->receive(std::span(scratch).first(static_cast<std::size_t>(count)))) break;
                    continue;
                }
                if (count < 0 && errno == EINTR) continue;
                break;
            }
            if (conn.h2) {
                detail::compact_sent(conn.out, conn.out_offset);
                (void)conn.h2->run(conn.out, conn.h2_more);
            }
            drop(conn);
            return;
        }
        if ((events & EPOLLOUT) != 0) {
            flush(conn);
            if (conn.state == Conn::State::closing) return;
        }
        if ((events & (EPOLLIN | EPOLLRDHUP)) != 0) {
            const auto count = recv_from(conn, scratch);
            if (count > 0) {
                conn.last_io = now;
                if (!conn.h2->receive(std::span(scratch).first(static_cast<std::size_t>(count)))) {
                    drop(conn);
                    return;
                }
            } else if (count == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                drop(conn);
                return;
            }
        }
        drive_h2(conn);
    }

    static WsError socket_error(const Conn& conn, int error, WsError fallback) {
        // An h2 stream uses a local socket pair, not the peer's TCP socket.
        if (conn.via_h2) return WsError::h2_stream;
        if (error == ECONNRESET) return WsError::reset;
        if (error == ETIMEDOUT) return WsError::timeout;
        if (error == EPIPE) return WsError::broken_pipe;
        return fallback;
    }

    void on_conn(Conn& conn, std::uint32_t events, Clock::time_point now) {
        if (conn.state == Conn::State::h2) {
            on_h2(conn, events, now);
            return;
        }
        if (conn.state == Conn::State::decoy) {
            on_decoy_client(conn, events, now);
            return;
        }
        if ((events & (EPOLLERR | EPOLLHUP)) != 0) {
            // Read what the socket still holds first (Linux returns queued
            // data before the error): the last frames (a WebSocket close, a
            // final batch, a DELETE) count, and so does the reason they give.
            if (conn.state == Conn::State::closing) {
                drop(conn);
            } else {
                read_conn(conn, now, true);
            }
            return;
        }
        if ((events & EPOLLOUT) != 0) flush(conn);
        if (conn.state == Conn::State::closing) return;
        if ((events & (EPOLLIN | EPOLLRDHUP)) != 0) read_conn(conn, now);
    }

    // `hangup`: the socket reported an error or a hangup; whatever it still
    // holds is processed, then the connection goes unless that ended it.
    void read_conn(Conn& conn, Clock::time_point now, bool hangup = false) {
        auto& chunk = scratch;
        int read_error = 0;
        while (conn.in.size() < kMaxConnBuffer) {
            const ssize_t got = recv_from(conn, chunk);
            if (got > 0) {
                if (conn.state == Conn::State::head && conn.in.empty()) conn.started = now;
                conn.in.insert(conn.in.end(), chunk.begin(), chunk.begin() + got);
                conn.last_io = now;
                conn.last_rx = now;
                if (conn.stripe) conn.stripe_rx += static_cast<std::uint64_t>(got);
                // A short read drained the socket (kTLS also returns every
                // complete record it holds). WEB sockets are level-triggered,
                // so leftover bytes or a FIN raise EPOLLIN again; the extra
                // recv only returned EAGAIN (~15% of the process's recv calls
                // on a live node).
                if (static_cast<std::size_t>(got) < chunk.size()) break;
                continue;
            }
            if (got == 0) {
                conn.read_eof = true;
                break;
            }
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) read_error = errno;
            break;
        }
        if (conn.state == Conn::State::websocket) {
            ws_input(conn, now);
        } else if (conn.state != Conn::State::parked) {
            process(conn, now);
        }
        if (conn.state == Conn::State::closing) return;
        if (read_error != 0) {
            conn.ws_error = socket_error(conn, read_error, WsError::read);
            drop(conn);
            return;
        }
        if (hangup) {
            if (conn.state == Conn::State::websocket) {
                int error = 0;
                socklen_t length = sizeof(error);
                (void)::getsockopt(conn.fd.get(), SOL_SOCKET, SO_ERROR, &error, &length);
                conn.ws_error = socket_error(conn, error, WsError::hangup);
            }
            drop(conn);
            return;
        }
        if (conn.read_eof && conn.state != Conn::State::decoy) {
            // The front finished sending; a parked or unfinished request has
            // nobody to answer.
            // A v1 session ends with its WebSocket; a v2 one waits (drop()).
            if (conn.state == Conn::State::websocket) conn.end = SessionEnd::ws_closed;
            drop(conn);
            return;
        }
        update(conn);
    }

    void process(Conn& conn, Clock::time_point now) {
        while (true) {
            if (conn.state == Conn::State::head) {
                if (conn.in.empty()) return;
                std::size_t used = 0;
                const auto status = parse_request_head(conn.in, conn.request, used);
                if (status == HttpStatus::need_more) return;
                if (status == HttpStatus::invalid) {
                    // Not ours to judge: the site answers malformed requests,
                    // unless the bytes carry an authentic credential.
                    if (leaks_credential_bytes(conn.in)) {
                        local_404(conn, false, Miss::leak);
                        return;
                    }
                    start_decoy(conn, conn.in.size(), now, false);
                    return;
                }
                conn.head_bytes = used;
                route(conn, now);
                if (conn.state != Conn::State::body) return;
            }
            if (conn.state == Conn::State::body) {
                std::size_t used = 0;
                const auto status = conn.body->feed(
                    std::span<const std::uint8_t>(conn.in).subspan(conn.head_bytes), conn.body_bytes, used);
                if (status == HttpStatus::invalid) {
                    local_404(conn, false);
                    return;
                }
                if (status == HttpStatus::need_more) {
                    conn.in.erase(conn.in.begin(), conn.in.begin() + static_cast<std::ptrdiff_t>(conn.head_bytes + used));
                    shrink_if_empty(conn.in);
                    conn.head_bytes = 0;
                    return;
                }
                conn.in.erase(conn.in.begin(), conn.in.begin() + static_cast<std::ptrdiff_t>(conn.head_bytes + used));
                shrink_if_empty(conn.in);
                conn.head_bytes = 0;
                conn.body.reset();
                handle(conn, now);
                conn.body_bytes.clear();
                shrink_if_empty(conn.body_bytes);
                if (conn.state != Conn::State::head) return;
            }
        }
    }

    // --- routing ----------------------------------------------------------------

    void route(Conn& conn, Clock::time_point now) {
        if (users_dirty || now - last_user_refresh >= kTick) refresh_users(now);
        const auto& request = conn.request;
        const std::string* host_header = request.header("host");
        std::string host = host_header ? lower(*host_header) : std::string{};
        if (host.size() > 4 && host.compare(host.size() - 4, 4, ":443") == 0) host.resize(host.size() - 4);
        const bool ours = hosts.count(host) != 0;
        conn.token.clear();
        conn.miss = Miss::bad_request;
        conn.http_v2 = false;
        const std::string_view target = request.target;
        const auto question = target.find('?');
        const std::string_view path = target.substr(0, question);
        const std::string_view query =
            question == std::string_view::npos ? std::string_view{} : target.substr(question + 1);
        int kind = kDecoy;
        if (ours && path.substr(0, base.size()) == base) {
            const std::string_view rest = path.substr(base.size());
            if (rest.empty() && query.size() == 7 + 43 && query.substr(0, 7) == "bridge=" &&
                request.method == "GET") {
                refresh_users(now);
                const auto found = capabilities.find(host + "\n" + std::string(query.substr(7)));
                if (found != capabilities.end()) {
                    serve_bridge(conn, host, found->second, now);
                    return;
                }
            } else if (rest == "api/v1/session" || rest == "api/v1/up" || rest == "api/v1/down" ||
                       rest == "api/v1/ws" || rest == "api/v1/rtc") {
                kind = api_route(conn, rest, query);
            }
        }
        if (kind == kHandoff) {
            hand_off(conn);
            return;
        }
        if (kind == kDecoy && leaks_credential(conn)) {
            kind = kLocal404;
            conn.miss = Miss::leak;
        }
        if (kind == kDecoy) {
            start_decoy(conn, conn.head_bytes, now, true);
            return;
        }
        if (kind == kLocal404) {
            local_404(conn, true, conn.miss);
            return;
        }
        conn.route = kind;
        // Bodies: HELLO for a create, frames for /up; the others carry none.
        constexpr std::size_t kMaxRtcBody = 16U * 1024U;
        const std::size_t limit = kind == kCreate ? kMaxCreateBody : kind == kUp ? kMaxUpBody :
                                  kind == kRtc ? kMaxRtcBody : 0;
        if ((request.chunked || request.content_length.value_or(0) > 0) && limit == 0) {
            local_404(conn, true);
            return;
        }
        if (request.content_length && *request.content_length > limit) {
            local_404(conn, true);
            return;
        }
        conn.body.emplace(request, limit);
        conn.body_bytes.clear();
        conn.state = Conn::State::body;
    }

    // Authenticated API request kind, kLocal404 for an authentic token used
    // wrongly, kDecoy without an authentic token.
    // "<why>.<seconds>" (from "tproxy-rtc-end." or X-Rtc-End): why the bridge
    // left a channel (kRtcBridgeEndNames, unknown: the last) and how long the
    // server had been silent on it.
    static void parse_rtc_end(std::string_view item, int& why, std::uint32_t& silence) {
        const auto dot = item.rfind('.');
        if (dot == std::string_view::npos) return;
        const auto digits = item.substr(dot + 1);
        std::uint32_t seconds = 0;
        const auto [stop, error] = std::from_chars(digits.data(), digits.data() + digits.size(), seconds);
        if (error != std::errc{} || stop != digits.data() + digits.size() || seconds > 999) return;
        const auto known = std::ranges::find(kRtcBridgeEndNames, item.substr(0, dot));
        why = static_cast<int>(known == kRtcBridgeEndNames.end()
                                   ? kRtcBridgeEndNames.size() - 1
                                   : static_cast<std::size_t>(known - kRtcBridgeEndNames.begin()));
        silence = seconds;
    }

    // "<why>.<seconds>" (from "tproxy-re." or X-Resume-Why): why the bridge
    // left its last carrier (kResumeWhyNames, unknown: "other") and its
    // silence there. Anything malformed is ignored.
    static void parse_resume_why(std::string_view item, int& why, std::uint32_t& silence) {
        const auto dot = item.rfind('.');
        if (dot == std::string_view::npos || dot == 0 || dot > 32) return;
        const auto digits = item.substr(dot + 1);
        std::uint32_t seconds = 0;
        const auto [stop, error] = std::from_chars(digits.data(), digits.data() + digits.size(), seconds);
        if (digits.empty() || error != std::errc{} || stop != digits.data() + digits.size() || seconds > 999) return;
        constexpr std::size_t kOther = kResumeWhyNames.size() - 2;
        const auto known = std::find(kResumeWhyNames.begin(), kResumeWhyNames.begin() + kOther, item.substr(0, dot));
        why = static_cast<int>(known - kResumeWhyNames.begin());
        silence = seconds;
    }

    int api_route(Conn& conn, std::string_view rest, std::string_view query) {
        const auto& request = conn.request;
        conn.foreign = false;
        std::string token;
        if (rest == "api/v1/ws") {
            conn.v2 = false;
            conn.ws_ack = 0;
            conn.ws_rotation = false;
            conn.stripe = false;
            conn.ws_knows_gone = false;
            conn.ws_rtc_api = -1;
            conn.ws_rtc_end = -1;
            conn.ws_rtc_end_silence = 0;
            conn.ws_resume_why = -1;
            conn.ws_resume_silence = 0;
            conn.ws_protocol.clear();
            for (const auto& [hdr_name, hdr_value] : request.headers) {
                if (hdr_name != "sec-websocket-protocol") continue;
                std::string_view list = hdr_value;
                while (!list.empty()) {
                    const auto comma = list.find(',');
                    std::string_view item = list.substr(0, comma);
                    while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.remove_prefix(1);
                    while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) item.remove_suffix(1);
                    if (token.empty() && item.substr(0, 10) == "tproxy-v1.") {
                        token = std::string(item.substr(10));
                        conn.v2 = false;
                        conn.ws_protocol = std::string(item);
                    } else if (token.empty() && item.substr(0, 10) == "tproxy-v2." &&
                               item.size() > 10 + 43 + 1 && item[10 + 43] == '.') {
                        // tproxy-v2.<token>.<last downlink batch received>[.r|.s]
                        // (".r": a planned rotation, not a lost socket; ".s": one
                        // more socket of a striped session)
                        std::string_view digits = item.substr(10 + 43 + 1);
                        const bool rotation = digits.size() > 2 && digits.substr(digits.size() - 2) == ".r";
                        const bool stripe = digits.size() > 2 && digits.substr(digits.size() - 2) == ".s";
                        if (rotation || stripe) digits.remove_suffix(2);
                        std::uint64_t ack = 0;
                        const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), ack);
                        if (error == std::errc{} && end == digits.data() + digits.size() && digits.size() <= 20) {
                            token = std::string(item.substr(10, 43));
                            conn.v2 = true;
                            conn.ws_ack = ack;
                            conn.ws_rotation = rotation;
                            conn.stripe = stripe;
                            conn.ws_protocol = std::string(item);
                        }
                    } else if (item == "tproxy-gone") {
                        // A bridge that handles close code 4404 offers this item too.
                        conn.ws_knows_gone = true;
                    } else if (item.starts_with("tproxy-rtc.") && item.size() >= 12 &&
                               (item[11] == '0' || item[11] == '1')) {
                        // A bridge offered WebRTC says whether its document has the API.
                        const auto tail = item.substr(12);
                        if (tail.empty() || tail == "l") {
                            conn.ws_rtc_api = (item[11] - '0') + (tail == "l" ? 2 : 0);
                        }
                    } else if (item.starts_with("tproxy-rtc-end.")) {
                        // ...and, after leaving a channel, why.
                        parse_rtc_end(item.substr(15), conn.ws_rtc_end, conn.ws_rtc_end_silence);
                    } else if (item.starts_with("tproxy-re.")) {
                        // A resume after a lost carrier says why (never echoed).
                        parse_resume_why(item.substr(10), conn.ws_resume_why, conn.ws_resume_silence);
                    }
                    if (comma == std::string_view::npos) break;
                    list.remove_prefix(comma + 1);
                }
            }
        } else if (const std::string* auth = request.header("authorization");
                   auth && auth->size() > 7 && auth->compare(0, 7, "Bearer ") == 0) {
            token = auth->substr(7);
        }
        if (token.size() != 43) return kDecoy;
        const auto raw = base64url_decode(token);
        if (!raw) return kDecoy;
        const auto info = signer.verify(*raw);
        if (!info) return kDecoy;
        conn.token = token;
        // Another node of the cluster issued it (same token key, its own
        // web.node_id): the balancer moved its client here, where the session
        // never was. Answered as an ended session on this loop, whatever its
        // owner byte (the other node may run more loops). Node 0: a token
        // without a node id, taken for this node's.
        conn.foreign = info->node != 0 && web.node_id != 0 && info->node != web.node_id;
        if (info->owner != index && !conn.foreign) {
            // Another loop owns this session or bootstrap: the connection
            // moves there with the bytes read so far. An owner beyond the
            // loops (a run with more of them) has nothing here: ended.
            if (info->owner < shared.loops.size()) {
                conn.handoff = info->owner;
                return kHandoff;
            }
        }
        conn.miss = Miss::bad_request;
        if (!query.empty()) return kLocal404;
        if (rest == "api/v1/session") {
            if (request.method == "POST" && info->kind == TokenKind::bootstrap) {
                if (bootstraps.count(token)) return kCreate;
                conn.miss = Miss::bootstrap_spent;
                return kLocal404;
            }
            if (request.method == "DELETE" && info->kind == TokenKind::session) {
                if (sessions.count(token)) return kDelete;
                conn.miss = Miss::session_gone;
                return kLocal404;
            }
            return kLocal404;
        }
        if (info->kind != TokenKind::session) return kLocal404;
        const auto session = sessions.find(token);
        if (session == sessions.end()) {
            conn.miss = Miss::session_gone;
            // A browser hides a refused upgrade's status, so a v2 bridge
            // learns of the end from a close code instead of retrying.
            // Only a bridge that says it knows 4404 gets it: an older one
            // would take the 101 for a working socket and retry at once.
            if (rest == "api/v1/ws" && conn.v2 && conn.ws_knows_gone && request.method == "GET") return kWsGone;
            return kLocal404;
        }
#ifdef MTDD_WEBRTC
        // A v2 request of a new HTTPS run takes the session back from a
        // channel (take_over_http); nothing else uses HTTPS meanwhile.
        if ((rest == "api/v1/up" || rest == "api/v1/down") && !carrier_v2(conn) &&
            session->second->rtc_state && session->second->rtc_state->active) return kLocal404;
#endif
        if (rest == "api/v1/up") return request.method == "POST" || request.method == "PUT" ? kUp : kLocal404;
        if (rest == "api/v1/down") return request.method == "POST" || request.method == "PUT" ? kDown : kLocal404;
        if (rest == "api/v1/rtc") return request.method == "POST" ? kRtc : kLocal404;
        return request.method == "GET" ? kWs : kLocal404;
    }

    // An authentic capability or live token anywhere in the request head
    // (percent-decoded) never reaches the site.
    bool leaks_credential_bytes(std::span<const std::uint8_t> data) {
        if (data.size() < 43) return false;
        const bool has_creds = !credential_strings.empty();
        const bool has_tokens = shared.token_count.load(std::memory_order_acquire) != 0;
        if (!has_creds && !has_tokens) return false;
        std::string_view scan(reinterpret_cast<const char*>(data.data()), data.size());
        std::string decoded;
        if (scan.find('%') != std::string_view::npos) {
            decoded.reserve(scan.size());
            for (std::size_t i = 0; i < scan.size(); ++i) {
                if (scan[i] == '%' && i + 2 < scan.size() && hex(scan[i + 1]) >= 0 && hex(scan[i + 2]) >= 0) {
                    decoded.push_back(static_cast<char>(hex(scan[i + 1]) * 16 + hex(scan[i + 2])));
                    i += 2;
                } else {
                    decoded.push_back(scan[i]);
                }
            }
            scan = decoded;
        }
        std::size_t run = 0;
        std::shared_lock<std::shared_mutex> lock;
        for (std::size_t i = 0; i < scan.size(); ++i) {
            run = url_char(scan[i]) ? run + 1 : 0;
            if (run < 43) continue;
            const std::string_view window(scan.data() + i + 1 - 43, 43);
            const std::size_t idx = prefix12(window);
            if (has_creds && (cred_prefix_bits[idx >> 6] & (std::uint64_t{1} << (idx & 63))) != 0 &&
                credential_strings.find(window) != credential_strings.end()) {
                return true;
            }
            if (has_tokens && shared.token_prefix_counts[idx].load(std::memory_order_acquire) != 0) {
                if (!lock.owns_lock()) lock = std::shared_lock<std::shared_mutex>{shared.tokens_mutex};
                if (shared.tokens.find(window) != shared.tokens.end()) return true;
            }
        }
        return false;
    }

    bool leaks_credential(const Conn& conn) {
        return leaks_credential_bytes(std::span<const std::uint8_t>(conn.in).first(conn.head_bytes));
    }

    // --- users and capabilities ----------------------------------------------

    void refresh_users(Clock::time_point now) {
        last_user_refresh = now;
        const auto snapshot = deps.users ? deps.users->snapshot() : nullptr;
        if (snapshot == users_snapshot && !users_dirty) return;
        users_snapshot = snapshot;
        users_dirty = false;
        capabilities.clear();
        user_generations.clear();
        if (snapshot) {
            for (const auto& user : snapshot->users) {
                if (!user.enabled || user.secret_hex.size() != 32) continue;
                if (!allowed_users.empty() && !allowed_users.count(user.name)) continue;
                // A user whose own modes leave out "web" (sessions of one
                // already open end below: no generation for them).
                if (user.policy.modes != 0 && (user.policy.modes & kModeWeb) == 0) continue;
                Bytes secret;
                for (std::size_t i = 0; i < 32; i += 2) {
                    const int high = hex(user.secret_hex[i]);
                    const int low = hex(user.secret_hex[i + 1]);
                    if (high < 0 || low < 0) {
                        secret.clear();
                        break;
                    }
                    secret.push_back(static_cast<std::uint8_t>(high * 16 + low));
                }
                if (secret.size() != 16) continue;
                Bytes dd{0xdd};
                dd.insert(dd.end(), secret.begin(), secret.end());
                for (const auto& host : hosts) {
                    capabilities[host + "\n" + base64url(derive_capability(secret, host, web.base_path))] =
                        Capability{user.name, WebSecretMode::plain};
                    capabilities[host + "\n" + base64url(derive_capability(dd, host, web.base_path))] =
                        Capability{user.name, WebSecretMode::dd};
                }
                protocol::crypto::secure_zero(secret);
                protocol::crypto::secure_zero(dd);
                user_generations[user.name] = user.generation;
            }
        }
        rebuild_credential_strings();
        // Sessions of users that left (disabled, deleted, rotated) end now.
        std::vector<std::string> revoked;
        for (const auto& [token, session] : sessions) {
            const auto found = user_generations.find(session->user);
            if (found == user_generations.end() || found->second != session->generation) revoked.push_back(token);
        }
        for (const auto& token : revoked) close_session(token, SessionEnd::revoked);
    }

    void rebuild_credential_strings() {
        credential_strings.clear();
        cred_prefix_bits.fill(0);
        for (const auto& [key, cap] : capabilities) {
            const auto value = key.substr(key.find('\n') + 1);
            if (value.size() >= 2) {
                const std::size_t idx = prefix12(value);
                cred_prefix_bits[idx >> 6] |= std::uint64_t{1} << (idx & 63);
            }
            credential_strings.insert(value);
        }
    }

    // --- local responses -------------------------------------------------------

    void respond(Conn& conn, HttpResponse response, bool keep_alive) {
        keep_alive = keep_alive && conn.request.keep_alive;
        response.headers.emplace_back("Cache-Control", "no-store");
        const auto wire = response.serialize(keep_alive);
        conn.out.insert(conn.out.end(), wire.begin(), wire.end());
        conn.state = keep_alive ? Conn::State::head : Conn::State::closing;
        if (keep_alive) conn.started = Clock::now();
        conn.close_after_write = !keep_alive;
        conn.route = 0;
        flush(conn);
    }

    void local_404(Conn& conn, bool keep_alive, Miss why = Miss::bad_request) {
        HttpResponse response;
        if (why == Miss::session_gone) {
            const std::string_view path = conn.request.target;
            GoneRequest kind = GoneRequest::other;
            if (path.ends_with("/api/v1/ws")) kind = GoneRequest::ws_404;
            else if (path.ends_with("/api/v1/up")) kind = GoneRequest::up;
            else if (path.ends_with("/api/v1/down")) kind = GoneRequest::down;
            else if (conn.request.method == "DELETE" && path.ends_with("/api/v1/session"))
                kind = GoneRequest::delete_session;
            counters.session_gone[static_cast<std::size_t>(kind)].fetch_add(1, std::memory_order_relaxed);
            count_gone(conn, kind);
            // Only a verified session token can reach this branch. A late
            // request of a superseded HTTPS run also gets 404, but can recover.
            if (kind == GoneRequest::up || kind == GoneRequest::down)
                response.headers.emplace_back("X-Session-Gone", "1");
        }
        counters.local_404.fetch_add(1, std::memory_order_relaxed);
        counters.misses[static_cast<std::size_t>(why)].fetch_add(1, std::memory_order_relaxed);
        response.status = 404;
        if (conn.state == Conn::State::head || conn.state == Conn::State::body) {
            // The rest of a refused request (its body) is not read.
            keep_alive = keep_alive && !conn.request.chunked && conn.request.content_length.value_or(0) == 0;
            conn.in.erase(conn.in.begin(), conn.in.begin() + static_cast<std::ptrdiff_t>(
                                                              std::min(conn.head_bytes, conn.in.size())));
            shrink_if_empty(conn.in);
            conn.head_bytes = 0;
            conn.body.reset();
        }
        respond(conn, std::move(response), keep_alive);
    }

    void serve_bridge(Conn& conn, const std::string& host, const Capability& who, Clock::time_point now) {
        if (conn.request.chunked || conn.request.content_length.value_or(0) > 0) {
            local_404(conn, false);
            return;
        }
        purge_bootstraps(now);
        conn.in.erase(conn.in.begin(), conn.in.begin() + static_cast<std::ptrdiff_t>(conn.head_bytes));
        shrink_if_empty(conn.in);
        conn.head_bytes = 0;
        if (bootstraps.size() >= kMaxBootstraps) {
            HttpResponse busy;
            busy.status = 503;
            busy.headers.emplace_back("Retry-After", "1");
            respond(conn, std::move(busy), true);
            return;
        }
        const auto token =
            base64url(signer.issue(TokenKind::bootstrap, static_cast<std::uint8_t>(index), random, web.node_id));
        const auto expires = now + kBootstrapTtl;
        bootstraps[token] = Bootstrap{who, expires, {}};
        bootstrap_order.emplace_back(expires, token);
        shared.add_token(token);
        std::array<std::uint8_t, 18> nonce_bytes{};
        random(nonce_bytes);
        BridgeOptions options;
        options.long_poll_seconds = static_cast<int>(web.long_poll.count());
        options.rotate_kib_min = web.rotate_kib_min;
        options.rotate_kib_max = web.rotate_kib_max;
        options.rotate_seconds_min = static_cast<std::uint64_t>(web.rotate_seconds_min.count());
        options.rotate_seconds_max = static_cast<std::uint64_t>(web.rotate_seconds_max.count());
        options.pad_bucket_max = web.pad_bucket_max;
        options.coalesce_ms = static_cast<std::uint64_t>(web.coalesce.count());
        options.stall_seconds = static_cast<std::uint64_t>(web.stall.count());
        options.stall_rotate_seconds_min = static_cast<std::uint64_t>(web.stall_rotate_seconds_min.count());
        options.stall_rotate_seconds_max = static_cast<std::uint64_t>(web.stall_rotate_seconds_max.count());
        if (web.stripes >= 2) {
            options.stripes = web.stripes;
            options.stripe_kib_min = web.stripe_kib_min;
            options.stripe_kib_max = web.stripe_kib_max;
            options.stripe_resend_ms = static_cast<std::uint64_t>(web.stripe_resend.count());
        }
#ifdef MTDD_WEBRTC
        options.rtc = !rtc_sockets.empty();
        options.rtc_delay_ms = std::chrono::milliseconds(web.rtc_delay).count();
        options.rtc_probe_ms = web.rtc_probe.count();
        options.rtc_retry_ms = std::chrono::milliseconds(web.rtc_retry).count();
        options.rtc_attempts = web.rtc_attempts;
        options.rtc_return_ms = std::chrono::milliseconds(web.rtc_return).count();
        options.rtc_fallback = web.rtc_fallback;
#endif
        options.https_fallback = web.https_fallback;
        options.carrier = web.carrier;
        const auto page = bridge_page(token, base, host, base64url(nonce_bytes), options);
        HttpResponse response;
        response.status = 200;
        response.headers = {
            {"Content-Type", "text/html; charset=utf-8"},
            {"Content-Security-Policy", page.csp},
            {"Referrer-Policy", "no-referrer"},
            {"X-Content-Type-Options", "nosniff"},
            {"X-DNS-Prefetch-Control", "off"},
            {"Permissions-Policy",
             "accelerometer=(), autoplay=(), camera=(), clipboard-read=(), clipboard-write=(), "
             "display-capture=(), geolocation=(), gyroscope=(), hid=(), magnetometer=(), "
             "microphone=(), payment=(), screen-wake-lock=(), serial=(), usb=()"},
        };
        response.body.assign(page.html.begin(), page.html.end());
        counters.bridge_pages.fetch_add(1, std::memory_order_relaxed);
        respond(conn, std::move(response), true);
    }

    void purge_bootstraps(Clock::time_point now) {
        while (!bootstrap_order.empty() && bootstrap_order.front().first <= now) {
            const auto token = std::move(bootstrap_order.front().second);
            bootstrap_order.pop_front();
            const auto it = bootstraps.find(token);
            if (it == bootstraps.end()) continue;
            const bool session_alive = !it->second.session.empty() && sessions.count(it->second.session);
            if (session_alive) continue;
            shared.remove_token(it->first);
            bootstraps.erase(it);
        }
    }

    // --- authenticated requests -------------------------------------------------

    void handle(Conn& conn, Clock::time_point now) {
        switch (conn.route) {
            case kCreate: create_session(conn, now); return;
            case kDelete: {
                close_session(conn.token, SessionEnd::deleted);
                HttpResponse done;
                done.status = 204;
                respond(conn, std::move(done), true);
                return;
            }
            case kUp: uplink(conn, now); return;
            case kDown: downlink(conn, now); return;
            case kWs: upgrade(conn, now); return;
            case kRtc:
#ifdef MTDD_WEBRTC
                rtc_offer(conn, now);
#else
                local_404(conn, false);
#endif
                return;
            case kWsGone: ws_gone(conn); return;
            default: local_404(conn, false); return;
        }
    }

    void create_session(Conn& conn, Clock::time_point now) {
        auto found = bootstraps.find(conn.token);
        if (found == bootstraps.end()) {
            local_404(conn, true);
            return;
        }
        FrameView hello;
        std::size_t used = 0;
        if (parse_frame(conn.body_bytes, hello, used) != FrameStatus::ok || hello.type != FrameType::hello ||
            used != conn.body_bytes.size()) {
            local_404(conn, true);
            return;
        }
        Bootstrap& bootstrap = found->second;
        SessionEntry* entry = nullptr;
        if (!bootstrap.session.empty()) {
            // A retried create whose response was lost: the same session.
            const auto existing = sessions.find(bootstrap.session);
            if (existing == sessions.end()) {
                local_404(conn, true);
                return;
            }
            entry = existing->second.get();
        } else {
            if (bootstrap.expires <= now) {
                local_404(conn, true);
                return;
            }
            const auto generation = user_generations.find(bootstrap.who.user);
            if (generation == user_generations.end()) {
                local_404(conn, true);
                return;
            }
            if (!shared.reserve_session(bootstrap.who.user, index)) {
                HttpResponse busy;
                busy.status = 503;
                busy.headers.emplace_back("Retry-After", "1");
                respond(conn, std::move(busy), true);
                return;
            }
            auto session = std::make_unique<SessionEntry>();
            session->token =
                base64url(signer.issue(TokenKind::session, static_cast<std::uint8_t>(index), random, web.node_id));
            session->bootstrap = found->first;
            session->user = bootstrap.who.user;
            session->generation = generation->second;
            session->mode = bootstrap.who.mode;
            client_address(conn, session->peer_ip, session->peer_port);
            session->last_seen = now;
            session->created = now;
            SessionLimits limits;
            limits.max_streams = web.max_streams_per_session;
            limits.batch_bytes = web.batch_bytes;
            limits.pad_bucket_max = web.pad_bucket_max;
#ifdef MTDD_WEBRTC
            if (!rtc_sockets.empty() && web.rtc_attempts > 0) {
                limits.batch_bytes = std::min(limits.batch_bytes, kRtcBatch);
                const std::size_t rtc_frame =
                    limits.batch_bytes > 1024 ? limits.batch_bytes - 1024 : limits.batch_bytes;
                limits.data_frame = std::min(limits.data_frame, rtc_frame);
            }
#endif
            if (web.stripes >= 2) {
                limits.data_frame = kStripeDataFrame;
                limits.reorder_bytes = kStripeReorderBytes;
            }
            SessionEntry* raw = session.get();
            session->logic = std::make_unique<Session>(
                limits, Session::Hooks{[this, raw](std::uint32_t id) { return open_stream(*raw, id); },
                                       [this, raw](std::uint32_t id) { drop_stream(*raw, id); },
                                       [this, raw](std::uint32_t id, std::span<const std::uint8_t> data) {
                                           return write_direct(*raw, id, data);
                                       }});
            bootstrap.session = session->token;
            shared.add_token(session->token);
            entry = raw;
            sessions.emplace(session->token, std::move(session));
            counters.sessions_created.fetch_add(1, std::memory_order_relaxed);
        }
        entry->last_seen = now;
        HttpResponse response;
        response.status = 200;
        response.headers = {{"Content-Type", "application/octet-stream"},
                            {"X-Session-Token", entry->token},
                            {"X-Down-Cursor", "0"},
                            {"X-Carrier-Mode", web.carrier}};
        append_frame(response.body, FrameType::welcome, 0);
        respond(conn, std::move(response), true);
    }

    void client_address(const Conn& conn, std::string& ip, std::uint16_t& port) const {
        ip = conn.peer_ip;
        port = conn.peer_port == 0 ? 1 : conn.peer_port;
        const bool trusted_front = std::any_of(trusted.begin(), trusted.end(),
                                               [&](const Net& net) { return net_contains(net, conn.peer_ip); });
        if (!trusted_front || conn.request.count("x-forwarded-for") != 1) return;
        const std::string forwarded = *conn.request.header("x-forwarded-for");
        if (forwarded.find(',') != std::string::npos || !numeric_ip(forwarded)) return;
        ip = forwarded;
    }

    SessionEntry* session_of(const Conn& conn) {
        const auto found = sessions.find(conn.token);
        return found == sessions.end() ? nullptr : found->second.get();
    }

    // "X-Carrier: v2.<run>": v2 over HTTPS, in the bridge's run <run> (from 1).
    static std::optional<std::uint64_t> carrier_v2(const Conn& conn) {
        const std::string* carrier = conn.request.header("x-carrier");
        if (carrier == nullptr || carrier->size() < 4 || carrier->compare(0, 3, "v2.") != 0) return std::nullopt;
        const char* end = carrier->data() + carrier->size();
        std::uint64_t run = 0;
        const auto [stop, error] = std::from_chars(carrier->data() + 3, end, run);
        if (error != std::errc{} || stop != end || run == 0) return std::nullopt;
        return run;
    }

    void uplink(Conn& conn, Clock::time_point now) {
        SessionEntry* session = session_of(conn);
        if (const auto run = carrier_v2(conn); session != nullptr && run) {
            uplink_v2(conn, *session, *run, now);
            return;
        }
        const auto seq = parse_u64(conn.request.header("x-up-seq"));
        if (session == nullptr || !seq) {
            local_404(conn, true);
            return;
        }
        // The sequence belongs to v2 even between carriers and in a shell.
        // A late v1 request must not advance it or end the session.
        if (session->resumable) {
            local_404(conn, true, Miss::ws_taken);
            return;
        }
        if (!session->http_v1) {
            session->logic->set_batch_limits(web.batch_bytes, kMaxRelayData);
        }
        session->http_v1 = true;
        session->last_seen = now;
        const auto result = session->logic->apply_sequenced(*seq, conn.body_bytes);
        if (result == Session::Uplink::retry) {
            HttpResponse busy;
            busy.status = 503;
            busy.headers.emplace_back("Retry-After", "1");
            respond(conn, std::move(busy), true);
            return;
        }
        if (result == Session::Uplink::fail) {
            close_session(session->token, SessionEnd::protocol_error);
            local_404(conn, false);
            return;
        }
        HttpResponse done;
        done.status = 204;
        done.headers.emplace_back("X-Up-Ack", std::to_string(*seq));
        respond(conn, std::move(done), true);
        pump(*session);
    }

    void downlink(Conn& conn, Clock::time_point now) {
        SessionEntry* session = session_of(conn);
        if (const auto run = carrier_v2(conn); session != nullptr && run) {
            downlink_v2(conn, *session, *run, now);
            return;
        }
        const auto cursor = parse_u64(conn.request.header("x-down-cursor"));
        if (session == nullptr || !cursor) {
            local_404(conn, true);
            return;
        }
        if (session->resumable) {
            local_404(conn, true, Miss::ws_taken);
            return;
        }
        if (!session->http_v1) {
            session->logic->set_batch_limits(web.batch_bytes, kMaxRelayData);
        }
        session->http_v1 = true;
        session->last_seen = now;
        // The newest poll wins; the older one completes empty.
        release_parked(*session);
        const auto down = session->logic->poll_down(*cursor);
        if (down.kind == Session::Down::Kind::bad) {
            close_session(session->token, SessionEnd::protocol_error);
            local_404(conn, false);
            return;
        }
        if (down.kind == Session::Down::Kind::batch) {
            answer_down(conn, down);
            pump(*session);
            return;
        }
        conn.state = Conn::State::parked;
        conn.session = session;
        conn.cursor = *cursor;
        conn.deadline = now + web.long_poll;
        session->parked = &conn;
        update(conn);
    }

    void answer_down(Conn& conn, const Session::Down& down) {
        const bool was_parked = conn.state == Conn::State::parked;
        HttpResponse response;
        response.status = 200;
        response.headers = {{"Content-Type", "application/octet-stream"},
                            {"X-Down-Cursor", std::to_string(down.cursor)}};
        response.body.assign(down.body.begin(), down.body.end());
        conn.state = Conn::State::head;
        respond(conn, std::move(response), true);
        if (was_parked && conn.state == Conn::State::head && !conn.in.empty()) process(conn, Clock::now());
    }

    void answer_down_empty(Conn& conn, std::uint64_t cursor) {
        HttpResponse response;
        response.status = 204;
        response.headers.emplace_back("X-Down-Cursor", std::to_string(cursor));
        conn.state = Conn::State::head;
        respond(conn, std::move(response), true);
        if (conn.state == Conn::State::head && !conn.in.empty()) process(conn, Clock::now());
    }

    // Ends the session's parked poll without data: v1 with 204 and its
    // cursor, v2 with an ACK (where the uplink stands).
    void release_parked(SessionEntry& session) {
        Conn* conn = std::exchange(session.parked, nullptr);
        if (conn == nullptr) return;
        conn->session = nullptr;
        if (!conn->http_v2) {
            answer_down_empty(*conn, conn->cursor);
            return;
        }
        answer_down_v2(*conn, session, false);
        if (conn->state == Conn::State::head && !conn->in.empty()) process(*conn, Clock::now());
    }

    // --- v2 over HTTPS --------------------------------------------------------
    // A bridge whose WebSockets keep failing goes on with requests in the
    // same session ("X-Carrier: v2.<run>"): the v2 messages of the WebSocket,
    // each behind its length (u32, big-endian), in request and response
    // bodies. /up carries the client's unacknowledged batches, oldest first
    // (the applied ones are skipped) and gets an ACK; /down names the last
    // batch received ("X-Down-Ack") and gets every batch after it the server
    // still holds, then new ones, or, after web.long_poll, an ACK alone.
    // Every HTTPS run of the bridge has a new number: a request of a new run
    // takes the session over, one of a run that has ended (the bridge went
    // back to a WebSocket) is refused, so a late request cannot take it back.

    static void append_framed_head(std::vector<std::uint8_t>& out, std::size_t& at) {
        at = out.size();
        out.resize(at + 4);
    }

    static void finish_framed(std::vector<std::uint8_t>& out, std::size_t at) {
        const auto len = static_cast<std::uint32_t>(out.size() - at - 4);
        out[at] = static_cast<std::uint8_t>(len >> 24);
        out[at + 1] = static_cast<std::uint8_t>(len >> 16);
        out[at + 2] = static_cast<std::uint8_t>(len >> 8);
        out[at + 3] = static_cast<std::uint8_t>(len);
    }

    // The first request of a run takes the session over from its WebSocket,
    // which is dead from the bridge's side whatever the server still holds.
    // Not for a v1 session, a striped one or one on v1 requests.
    enum class Takeover { ok, refused, gone };
    Takeover take_over_http(Conn& conn, SessionEntry& session, std::uint64_t run, Clock::time_point now) {
        if (!web.https_fallback || session.striped || session.http_v1 ||
            (!session.resumable && session.ws != nullptr)) {
            return Takeover::refused;
        }
        if (run < session.http_run || (run == session.http_run && !session.http_v2)) return Takeover::refused;  // ended
        if (!wake_shell(session, 1)) {
            refuse_shell(conn, session);
            return Takeover::gone;
        }
        const Clock::time_point carrier_lost = session.last_seen;  // with no carrier since then
        session.last_seen = now;
        if (run == session.http_run) return Takeover::ok;
        session.http_run = run;
        // From a WebSocket (a channel's end counts as its fallback instead).
        bool from_socket = session.resumable && !session.http_v2;
#ifdef MTDD_WEBRTC
        if ((session.rtc_state && session.rtc_state->active) || session.rtc_end_pending) from_socket = false;
        // Back from a channel, the bridge says why it left it (X-Rtc-End).
        int why = -1;
        std::uint32_t silence = 0;
        if (const std::string* end = conn.request.header("x-rtc-end")) parse_rtc_end(*end, why, silence);
        rtc_fall_back(session, why, silence, now);
#else
        (void)conn;
#endif
        const bool held = session.ws != nullptr;
        if (session.ws != nullptr) {
            Conn& old = *session.ws;
            carrier_left(old, kCarrierReplaced, now);
            old.session = nullptr;
            session.ws = nullptr;
            drop(old);
        }
        if (from_socket) {
            counters.https_resumes.fetch_add(1, std::memory_order_relaxed);
            // The bridge says why it left its WebSocket (X-Resume-Why).
            int left_why = -1;
            std::uint32_t left_silence = 0;
            if (const std::string* said = conn.request.header("x-resume-why")) {
                parse_resume_why(*said, left_why, left_silence);
            }
            count_resume(1, left_why, left_silence, held ? Clock::duration{} : now - carrier_lost);
        }
        session.resumable = true;
        session.http_v2 = true;
        return Takeover::ok;
    }

    void uplink_v2(Conn& conn, SessionEntry& session, std::uint64_t run, Clock::time_point now) {
        if (const auto taken = take_over_http(conn, session, run, now); taken != Takeover::ok) {
            if (taken == Takeover::refused) local_404(conn, true, Miss::ws_taken);
            return;
        }
        const std::span<const std::uint8_t> body(conn.body_bytes);
        bool busy = false;
        for (std::size_t pos = 0; pos < body.size();) {
            const std::size_t left = body.size() - pos;
            const std::size_t len = left < 4 ? 0
                                             : (std::size_t{body[pos]} << 24) | (std::size_t{body[pos + 1]} << 16) |
                                                   (std::size_t{body[pos + 2]} << 8) | body[pos + 3];
            const auto result = len == 0 || len > left - 4 ? Session::Uplink::fail
                                                           : session.logic->apply_message(body.subspan(pos + 4, len));
            if (result == Session::Uplink::fail) {
                close_session(session.token, SessionEnd::protocol_error);
                local_404(conn, false);
                return;
            }
            if (result == Session::Uplink::retry) {
                // No room: the client sends them all again, and the ones
                // applied by now are skipped.
                busy = true;
                break;
            }
            pos += 4 + len;
        }
        HttpResponse response;
        if (busy) {
            response.status = 503;
            response.headers.emplace_back("Retry-After", "1");
        } else {
            response.status = 200;
            response.headers.emplace_back("Content-Type", "application/octet-stream");
            std::size_t at = 0;
            append_framed_head(response.body, at);
            session.logic->append_ack(response.body);
            finish_framed(response.body, at);
        }
        respond(conn, std::move(response), true);
        pump(session);
    }

    void downlink_v2(Conn& conn, SessionEntry& session, std::uint64_t run, Clock::time_point now) {
        const auto ack = parse_u64(conn.request.header("x-down-ack"));
        if (!ack) {
            local_404(conn, true);
            return;
        }
        if (const auto taken = take_over_http(conn, session, run, now); taken != Takeover::ok) {
            if (taken == Takeover::refused) local_404(conn, true, Miss::ws_taken);
            return;
        }
        // The newest poll wins; the older one completes with an ACK.
        release_parked(session);
        const bool had_journal = session.logic->journal_size() != 0;
        if (!session.logic->resume(*ack)) {
            // Acknowledges a batch never sent: nothing consistent to resume.
            close_session(session.token, SessionEnd::protocol_error);
            local_404(conn, false);
            return;
        }
        if (session.logic->journal_size() > 0 || (session.logic->has_downlink() && !coalesce_hold(session))) {
            answer_down_v2(conn, session, true);
            pump(session);
            return;
        }
        conn.state = Conn::State::parked;
        conn.session = &session;
        conn.http_v2 = true;
        conn.deadline = now + web.long_poll;
        session.parked = &conn;
        update(conn);
        // The ACK emptied the journal. A backend waiting for that room
        // may be the only source of new data for this poll.
        if (had_journal) queue_pump(session);
    }

    // What the client has not acknowledged, then new batches, about
    // kHttpDownBytes at most; an ACK alone without `data` or with nothing to
    // send.
    void answer_down_v2(Conn& conn, SessionEntry& session, bool data) {
        HttpResponse response;
        response.status = 200;
        response.headers.emplace_back("Content-Type", "application/octet-stream");
        auto& out = response.body;
        std::size_t at = 0;
        if (data) {
            for (std::size_t i = 0; i < session.logic->journal_size() && out.size() < kHttpDownBytes; ++i) {
                const auto message = session.logic->journal(i);
                append_framed_head(out, at);
                out.insert(out.end(), message.begin(), message.end());
                finish_framed(out, at);
            }
            while (out.size() < kHttpDownBytes && session.logic->has_downlink()) {
                append_framed_head(out, at);
                session.logic->append_message(out);
                finish_framed(out, at);
            }
        }
        if (out.empty()) {
            append_framed_head(out, at);
            session.logic->append_ack(out);
            finish_framed(out, at);
        }
        session.hold_until = {};
        const bool was_parked = conn.state == Conn::State::parked;
        conn.state = Conn::State::head;
        respond(conn, std::move(response), true);
        if (was_parked && conn.state == Conn::State::head && !conn.in.empty()) process(conn, Clock::now());
    }

    void upgrade(Conn& conn, Clock::time_point now) {
        SessionEntry* session = session_of(conn);
        const auto& request = conn.request;
        const std::string* key = request.header("sec-websocket-key");
        const std::string* version = request.header("sec-websocket-version");
        const std::string* upgrade_header = request.header("upgrade");
        if (session == nullptr || key == nullptr || version == nullptr || *version != "13" ||
            upgrade_header == nullptr || lower(*upgrade_header) != "websocket") {
            local_404(conn, false);
            return;
        }
        if (conn.v2 && session->http_v1) {
            local_404(conn, false, Miss::ws_taken);
            return;
        }
        // Striped: one more socket next to the others (up to web.stripes plus
        // room for replacements, capped at 2 * web.stripes total including retiring).
        // Never mixed with a single-socket carrier.
        if (conn.stripe) {
            const std::size_t active_stripes = static_cast<std::size_t>(std::count_if(
                session->stripes.begin(), session->stripes.end(),
                [](const Conn* s) { return !s->retired; }));
            // A detached single-socket journal needs a full replay. Stripes
            // resend only batches orphaned by a previous stripe.
            if (web.stripes < 2 || session->ws != nullptr || (session->resumable && !session->striped) ||
                active_stripes >= web.stripes + 2 || session->stripes.size() >= 2 * web.stripes) {
                local_404(conn, false, Miss::ws_taken);
                return;
            }
            if (!session->logic->resume(conn.ws_ack)) {
                local_404(conn, false);
                close_session(session->token, SessionEnd::protocol_error);
                return;
            }
            // Every socket was lost and the bridge came back.
            if (session->striped && session->stripes.empty()) {
                counters.ws_resumes.fetch_add(1, std::memory_order_relaxed);
                count_resume(0, conn.ws_resume_why, conn.ws_resume_silence, now - session->last_seen);
            }
            counters.stripe_sockets.fetch_add(1, std::memory_order_relaxed);
            session->striped = true;
            session->resumable = true;
        } else if (session->striped) {
            local_404(conn, false, Miss::ws_taken);
            return;
        }
        // v1: one WebSocket per session, ever. v2: a new one replaces the
        // current one (the client saw it die first); the versions never mix.
        if (!conn.stripe && session->ws != nullptr && (!conn.v2 || !session->resumable)) {
            local_404(conn, false, Miss::ws_taken);
            return;
        }
        if (!conn.v2 && session->resumable) {
            local_404(conn, false);
            return;
        }
        if (conn.v2 && !conn.stripe) {
            if (!wake_shell(*session, 0)) {
                refuse_shell(conn, *session);
                return;
            }
            if (!session->logic->resume(conn.ws_ack)) {
                // The client claims batches it was never sent: nothing
                // consistent to resume.
                local_404(conn, false);
                close_session(session->token, SessionEnd::protocol_error);
                return;
            }
            // A resume (the counts below): why the bridge left (tproxy-re)
            // and how long the session had no carrier here. A socket the
            // server still holds is replaced.
            if (!session->http_v2 && session->resumable && !conn.ws_rotation) {
                count_resume(0, conn.ws_resume_why, conn.ws_resume_silence,
                             has_carrier(*session) ? Clock::duration{} : now - session->last_seen);
            }
            if (session->ws != nullptr) carrier_left(*session->ws, kCarrierReplaced, now);
#ifdef MTDD_WEBRTC
            rtc_fall_back(*session, conn.ws_rtc_end, conn.ws_rtc_end_silence, now);
#endif
            const bool from_http = session->http_v2;
            if (from_http) {
                // Back from HTTPS: the run ends. Its parked poll gets its ACK
                // once the bridge uses the socket (ws_input) or after
                // kParkedHandover, not before the 101: a bridge that saw the
                // poll end first would send one more, refused with a 404
                // (which an older bridge takes for a failure).
                session->http_v2 = false;
                if (session->parked != nullptr)
                    session->parked->deadline = std::min(session->parked->deadline, now + kParkedHandover);
            }
            if (session->ws != nullptr) {
                Conn& old = *session->ws;
                old.session = nullptr;
                session->ws = nullptr;
                drop(old);
            }
            if (from_http) {
                counters.https_returns.fetch_add(1, std::memory_order_relaxed);
            } else if (session->resumable) {
                (conn.ws_rotation ? counters.ws_rotations : counters.ws_resumes)
                    .fetch_add(1, std::memory_order_relaxed);
            }
            session->resumable = true;
        }
        if (conn.ws_rtc_api >= 0 && session->rtc_bridge < 0) {
            session->rtc_bridge = conn.ws_rtc_api;
            const auto kind = static_cast<std::size_t>(session->rtc_bridge);
            counters.rtc_bridges[kind].fetch_add(1, std::memory_order_relaxed);
            counters.rtc_bridges_live[kind].fetch_add(1, std::memory_order_relaxed);
            if ((conn.ws_rtc_api == 0 || conn.ws_rtc_api == 2) && !session->striped) {
                session->logic->set_batch_limits(web.batch_bytes, kMaxRelayData);
            }
        }
        HttpResponse response;
        response.status = 101;
        response.headers = {{"Upgrade", "websocket"},
                            {"Connection", "Upgrade"},
                            {"Sec-WebSocket-Accept", websocket_accept(*key)},
                            {"Sec-WebSocket-Protocol", conn.ws_protocol}};
        const auto wire = response.serialize(true);
        conn.out.insert(conn.out.end(), wire.begin(), wire.end());
        conn.state = Conn::State::websocket;
        if (conn.via_h2) {
            counters.websockets_h2.fetch_add(1, std::memory_order_relaxed);
            counters.websockets_h2_live.fetch_add(1, std::memory_order_relaxed);
            conn.ws_h2_live = true;
        } else {
            counters.websockets_h1.fetch_add(1, std::memory_order_relaxed);
        }
        conn.ws.emplace(kWsMaxMessage);
        conn.session = session;
        conn.last_rx = now;
        conn.last_tx = now;
        session->last_seen = now;
        if (conn.stripe) {
            // Only where the uplink stands: unacknowledged batches of lost
            // sockets are orphans and go out with the next pump, on whichever
            // socket has room.
            conn.stripe_limit = draw_stripe_limit();
            conn.last_assign = now;
            session->stripes.push_back(&conn);
            const auto start = begin_ws_binary(conn.out);
            session->logic->append_ack(conn.out);
            finish_ws_binary(conn.out, start);
            queue_pump(*session);  // before any input: that may end the session
            flush(conn);
            if (conn.state == Conn::State::websocket && !conn.in.empty()) ws_input(conn, now);
            return;
        }
        session->ws = &conn;
        conn.carrier_since = now;
        if (conn.v2) {
            // Everything the client has not acknowledged, in order, then
            // where the uplink stands, so it can drop what was applied.
            for (std::size_t i = 0; i < session->logic->journal_size(); ++i) {
                append_ws_frame(conn.out, WsOpcode::binary, session->logic->journal(i));
            }
            const auto start = begin_ws_binary(conn.out);
            session->logic->append_ack(conn.out);
            finish_ws_binary(conn.out, start);
        }
        queue_pump(*session);  // before flush/ws_input: either may end the session
        flush(conn);
        if (conn.state == Conn::State::websocket && !conn.in.empty()) ws_input(conn, now);
    }

    // The session behind this v2 WebSocket has ended: accept the upgrade and
    // close at once with 4404, which the bridge reports as a failed session.
    void ws_gone(Conn& conn) {
        const auto& request = conn.request;
        const std::string* key = request.header("sec-websocket-key");
        const std::string* version = request.header("sec-websocket-version");
        const std::string* upgrade_header = request.header("upgrade");
        if (key == nullptr || version == nullptr || *version != "13" || upgrade_header == nullptr ||
            lower(*upgrade_header) != "websocket") {
            local_404(conn, false, Miss::session_gone);
            return;
        }
        counters.local_404.fetch_add(1, std::memory_order_relaxed);
        counters.misses[static_cast<std::size_t>(Miss::session_gone)].fetch_add(1, std::memory_order_relaxed);
        counters.session_gone[static_cast<std::size_t>(GoneRequest::ws_4404)].fetch_add(1, std::memory_order_relaxed);
        count_gone(conn, GoneRequest::ws_4404);
        HttpResponse response;
        response.status = 101;
        response.headers = {{"Upgrade", "websocket"},
                            {"Connection", "Upgrade"},
                            {"Sec-WebSocket-Accept", websocket_accept(*key)},
                            {"Sec-WebSocket-Protocol", conn.ws_protocol}};
        const auto wire = response.serialize(true);
        conn.out.insert(conn.out.end(), wire.begin(), wire.end());
        const std::array<std::uint8_t, 2> gone{0x11, 0x34};  // 4404
        append_ws_frame(conn.out, WsOpcode::close, gone);
        conn.close_after_write = true;
        conn.state = Conn::State::closing;
        flush(conn);
    }

#ifdef MTDD_WEBRTC
    // --- WebRTC carrier ------------------------------------------------------

    void rtc_timer_armed(bool armed) {
        itimerspec spec{};
        if (armed) spec.it_value.tv_nsec = spec.it_interval.tv_nsec = 20'000'000;
        (void)::timerfd_settime(rtc_timer.get(), 0, &spec, nullptr);
    }

    void rtc_offer(Conn& conn, Clock::time_point now) {
        auto* session = session_of(conn);
        const auto* type = conn.request.header("content-type");
        // From a v2 WebSocket or an HTTPS run of a v2 session.
        if (rtc_sockets.empty() || !session || !((session->ws && session->ws->v2) || session->http_v2) ||
            session->striped || session->shell ||
            !type || *type != "application/sdp" || conn.body_bytes.empty()) {
            local_404(conn, false);
            return;
        }
        if (session->rtc_state || session->rtc_attempts >= web.rtc_attempts || now < session->rtc_retry) {
            HttpResponse response;
            response.status = 429;
            response.headers.emplace_back("Cache-Control", "no-store");
            // When the bridge may try again; none: not in this session.
            if (!session->rtc_state && session->rtc_attempts < web.rtc_attempts) {
                const auto wait = std::chrono::ceil<std::chrono::seconds>(session->rtc_retry - now);
                response.headers.emplace_back("Retry-After", std::to_string(std::max<std::int64_t>(wait.count(), 1)));
            }
            respond(conn, std::move(response), true);
            return;
        }
        // A temporary backlog must not spend an RTC attempt on either side.
        if (shared.queue_pressure() || shared.budget_full(index)) {
            HttpResponse busy;
            busy.status = 429;
            busy.headers.emplace_back("Retry-After", "1");
            respond(conn, std::move(busy), true);
            return;
        }
        const auto body = std::string_view(reinterpret_cast<const char*>(conn.body_bytes.data()),
                                           conn.body_bytes.size());
        const auto offer = rtc::parse_offer(body);
        if (!offer) {
            session->rtc_retry = now + web.rtc_retry;
            local_404(conn, false);
            return;
        }
        if (!shared.reserve_rtc(session->user)) {
            HttpResponse busy;
            busy.status = 429;
            busy.headers.emplace_back("Retry-After", "5");
            respond(conn, std::move(busy), true);
            return;
        }
        std::string answer;
        std::string inserted_ufrag;
        try {
            auto state = std::make_unique<RtcState>();
            state->peer = std::make_unique<rtc::Peer>(*shared.rtc_context, rtc_sockets, *offer, index, now);
            state->deadline = now + kRtcSetupTimeout + web.rtc_probe;
            std::vector<std::uint16_t> ports;
            ports.reserve(rtc_sockets.size());
            for (const auto* socket : rtc_sockets) ports.push_back(socket->port());
            answer = rtc::make_answer(*offer, web.rtc_public_ip, ports, state->peer->ufrag(),
                                      state->peer->password(), state->peer->fingerprint());
            if (!rtc_sessions.try_emplace(state->peer->ufrag(), session).second)
                throw std::runtime_error("WebRTC ICE credential collision");
            inserted_ufrag = state->peer->ufrag();
            session->rtc_state = std::move(state);
            rtc_wake(*session);
        } catch (const std::exception&) {
            if (!inserted_ufrag.empty()) rtc_sessions.erase(inserted_ufrag);
            if (session->rtc_state) {
                rtc_unschedule(*session, *session->rtc_state);
                session->rtc_state.reset();
            }
            shared.release_rtc(session->user);
            local_404(conn, false);
            return;
        }
        ++session->rtc_attempts;
        session->rtc_retry = now + web.rtc_retry;
        if (rtc_sessions.size() == 1) rtc_timer_armed(true);
        counters.rtc_offers.fetch_add(1, std::memory_order_relaxed);
        HttpResponse response;
        response.status = 200;
        response.headers = {{"Content-Type", "application/sdp"}, {"Cache-Control", "no-store"}};
        response.body.assign(answer.begin(), answer.end());
        respond(conn, std::move(response), true);
    }

    void count_rtc_end(RtcEnd why) {
        counters.rtc_ends[static_cast<std::size_t>(why)].fetch_add(1, std::memory_order_relaxed);
    }

    static RtcEnd rtc_reason(rtc::Peer::Failure failure, RtcEnd otherwise) {
        switch (failure) {
            case rtc::Peer::Failure::no_udp: return RtcEnd::no_udp;
            case rtc::Peer::Failure::ice: return RtcEnd::ice;
            case rtc::Peer::Failure::dtls: return RtcEnd::dtls;
            case rtc::Peer::Failure::sctp: return RtcEnd::sctp;
            case rtc::Peer::Failure::consent: return RtcEnd::consent;
            case rtc::Peer::Failure::closed: return RtcEnd::closed;
            case rtc::Peer::Failure::none: break;
        }
        return otherwise;
    }

    // The association goes. Before activation `why` is a setup failure. An
    // active channel's end counts once its outcome is known: at once when
    // the session resumed or ended, otherwise (rtc_end_pending) when it does.
    // The session goes on over a new WebSocket or HTTPS run. The bridge may
    // say why it left its channel (`bridge`: kRtcBridgeEndNames index, -1
    // unsaid); the server's view is the pending end, a channel still open
    // (resumed) or none. A channel that ended before, or one still open:
    // either way it is over.
    void rtc_fall_back(SessionEntry& session, int bridge, std::uint32_t silence, Clock::time_point now) {
        if (bridge >= 0) {
            const auto server = session.rtc_end_pending ? static_cast<std::size_t>(*session.rtc_end_pending)
                                : session.rtc_state && session.rtc_state->active
                                    ? static_cast<std::size_t>(RtcEnd::resumed)
                                    : static_cast<std::size_t>(RtcEnd::count);
            const auto kind = static_cast<std::size_t>(bridge);
            counters.rtc_bridge_ends[kind][server].fetch_add(1, std::memory_order_relaxed);
            counters.rtc_bridge_silence_ms[kind].add(kRtcSilenceMs, std::uint64_t{silence} * 1000);
        }
        if (session.rtc_end_pending) {
            count_rtc_end(*session.rtc_end_pending);
            counters.rtc_fallbacks.fetch_add(1, std::memory_order_relaxed);
            session.rtc_end_pending.reset();
        }
        rtc_reset(session, RtcEnd::resumed, now);
    }

    void rtc_reset(SessionEntry& session, RtcEnd why, Clock::time_point now) {
        if (!session.rtc_state) return;
        auto state = std::move(session.rtc_state);
        if (state->active) {
            counters.sessions_webrtc.fetch_sub(1, std::memory_order_relaxed);
            if (session.rtc_bridge >= 0)
                counters.rtc_channels_live[static_cast<std::size_t>(session.rtc_bridge)].fetch_sub(1, std::memory_order_relaxed);
            const auto ms = [](Clock::duration d) {
                return static_cast<std::uint64_t>(
                    std::max<std::int64_t>(0, std::chrono::duration_cast<std::chrono::milliseconds>(d).count()));
            };
            auto& shape = counters.rtc_channel_ends[static_cast<std::size_t>(why)];
            shape.lifetime_ms.add(kRtcLifetimeMs, ms(now - state->active_since));
            shape.down_bytes.add(kRtcDownBytes, state->down_bytes);
            shape.silence_ms.add(kRtcSilenceMs, ms(now - state->last_heard));
            // The next try: soon after a channel that worked, later after
            // one that kept failing early.
            const Clock::duration lived = now - state->active_since;
            const Clock::duration ret = web.rtc_return, cap = web.rtc_retry;
            session.rtc_backoff = lived >= kRtcHealthy ? ret : std::min(std::max(session.rtc_backoff * 2, ret), cap);
            session.rtc_retry = now + session.rtc_backoff - std::min<Clock::duration>(session.rtc_backoff, kRtcSlack);
            if (why == RtcEnd::resumed) {
                count_rtc_end(why);
                counters.rtc_fallbacks.fetch_add(1, std::memory_order_relaxed);
            } else if (why == RtcEnd::session_end) {
                count_rtc_end(why);
            } else {
                session.rtc_end_pending = why;
            }
        } else {
            counters.rtc_setup_failures[static_cast<std::size_t>(why)].fetch_add(1, std::memory_order_relaxed);
        }
        rtc_sessions.erase(state->peer->ufrag());
        rtc_unschedule(session, *state);
        const auto paths = state->peer->paths().all();
        if (!paths.empty()) {
            const std::lock_guard lock{shared.rtc_paths_mutex};
            for (const auto& path : paths) rtc_forget_path(path);
        }
        shared.release_rtc(session.user);
        if (rtc_sessions.empty()) rtc_timer_armed(false);
    }

    // Caller holds shared.rtc_paths_mutex.
    void rtc_forget_path(const rtc::Path& path) {
        const auto key = path.key();
        const auto owner = shared.rtc_path_owners.find(key);
        if (owner != shared.rtc_path_owners.end() && owner->second == index) shared.rtc_path_owners.erase(owner);
        rtc_paths.erase(key);
    }

    void rtc_fail(SessionEntry& session, Clock::time_point now, RtcEnd why) {
        const bool active = session.rtc_state->active;
        rtc_reset(session, why, now);
        if (!active) return;
        session.last_seen = now;
        // A standby socket has not received the RTC journal. A new upgrade
        // names the bridge's last downlink sequence before replay starts.
        if (session.ws) drop(*session.ws);
    }

    struct RtcPacket {
        rtc::Path from{};
        Bytes data;
        std::size_t integrity_offset{0};
        std::size_t username_offset{0};
        std::size_t username_length{0};
        bool nominated{false};
    };

    void post_rtc_batch(std::vector<RtcPacket>& dtls_batch, std::vector<RtcPacket>& stun_batch) {
        if (dtls_batch.empty() && stun_batch.empty()) return;
        bool pushed = false;
        {
            const std::lock_guard lock{adopt_mutex};
            if (shut || stopping.load(std::memory_order_relaxed)) {
                dtls_batch.clear();
                stun_batch.clear();
                return;
            }
            for (auto& pkt : dtls_batch) {
                if (rtc_dtls_packets.size() >= kMaxRtcDtlsQueue) break;
                rtc_dtls_packets.push_back(std::move(pkt));
                pushed = true;
            }
            for (auto& pkt : stun_batch) {
                if (rtc_stun_packets.size() >= kMaxRtcStunQueue) break;
                rtc_stun_packets.push_back(std::move(pkt));
                pushed = true;
            }
        }
        dtls_batch.clear();
        stun_batch.clear();
        if (pushed) {
            const std::uint64_t one = 1;
            (void)::write(wake.get(), &one, sizeof(one));
        }
    }

    void take_rtc_packets(Clock::time_point now) {
        std::vector<RtcPacket> dtls_batch;
        std::vector<RtcPacket> stun_batch;
        {
            const std::lock_guard lock{adopt_mutex};
            dtls_batch.swap(rtc_dtls_packets);
            stun_batch.swap(rtc_stun_packets);
        }
        // Drain established DTLS before unauthenticated STUN.
        for (const auto& pkt : dtls_batch) handle_rtc_dtls(pkt.from, pkt.data, now);
        for (const auto& pkt : stun_batch) {
            if (pkt.username_offset + pkt.username_length > pkt.data.size()) continue;
            const rtc::Binding request{
                {reinterpret_cast<const char*>(pkt.data.data() + pkt.username_offset), pkt.username_length},
                pkt.integrity_offset,
                pkt.nominated,
            };
            handle_rtc_stun(pkt.from, pkt.data, request, now);
        }
    }

    void rtc_input(std::uint8_t socket, Clock::time_point now) {
        if (rtc_rx_batch.size() < 64) rtc_rx_batch.resize(64);
        const std::size_t got = rtc_sockets[socket]->receive_batch(rtc_rx_batch);
        if (got == 0) return;
        const std::size_t loop_count = shared.loops.size();
        if (rtc_staged_dtls.size() < loop_count) rtc_staged_dtls.resize(loop_count);
        if (rtc_staged_stun.size() < loop_count) rtc_staged_stun.resize(loop_count);
        std::array<std::size_t, 64> dtls_indices{};
        std::array<std::size_t, 64> dtls_owners{};
        std::size_t dtls_count = 0;
        for (std::size_t i = 0; i < got; ++i) {
            const auto& item = rtc_rx_batch[i];
            if (item.size == 0 || item.size > item.data.size()) continue;
            const auto packet = std::span{item.data}.first(item.size);
            const rtc::Path from{item.from, socket};
            if (packet[0] <= 3) {
                const auto request = rtc::parse_binding(packet);
                if (!request) continue;
                const std::size_t owner = rtc::kOwnerCharacters.find(request->username.front());
                if (owner == index) {
                    handle_rtc_stun(from, packet, *request, now);
                } else if (owner < loop_count) {
                    RtcPacket pkt;
                    pkt.from = from;
                    pkt.data.assign(packet.begin(), packet.end());
                    pkt.integrity_offset = request->integrity_offset;
                    pkt.username_offset = static_cast<std::size_t>(
                        reinterpret_cast<const std::uint8_t*>(request->username.data()) - packet.data());
                    pkt.username_length = request->username.size();
                    pkt.nominated = request->nominated;
                    rtc_staged_stun[owner].push_back(std::move(pkt));
                }
            } else if (packet[0] >= 20 && packet[0] <= 63) {
                dtls_indices[dtls_count++] = i;
            }
        }
        if (dtls_count != 0) {
            {
                const std::lock_guard lock{shared.rtc_paths_mutex};
                for (std::size_t k = 0; k < dtls_count; ++k) {
                    const rtc::Path from{rtc_rx_batch[dtls_indices[k]].from, socket};
                    const auto found = shared.rtc_path_owners.find(from.key());
                    dtls_owners[k] = found != shared.rtc_path_owners.end() ? found->second : loop_count;
                }
            }
            for (std::size_t k = 0; k < dtls_count; ++k) {
                const std::size_t owner = dtls_owners[k];
                const auto& item = rtc_rx_batch[dtls_indices[k]];
                const auto packet = std::span{item.data}.first(item.size);
                const rtc::Path from{item.from, socket};
                if (owner == index) {
                    handle_rtc_dtls(from, packet, now);
                } else if (owner < loop_count) {
                    RtcPacket pkt;
                    pkt.from = from;
                    pkt.data.assign(packet.begin(), packet.end());
                    rtc_staged_dtls[owner].push_back(std::move(pkt));
                }
            }
        }
        for (std::size_t owner = 0; owner < loop_count; ++owner) {
            if (owner == index) continue;
            if (!rtc_staged_dtls[owner].empty() || !rtc_staged_stun[owner].empty()) {
                shared.loops[owner]->post_rtc_batch(rtc_staged_dtls[owner], rtc_staged_stun[owner]);
            }
        }
    }

    void rtc_path_change(const rtc::Paths::Change& change, rtc::Path from) {
        if (change.selected && from.socket < kMaxRtcSockets)
            counters.rtc_paths[from.socket].fetch_add(1, std::memory_order_relaxed);
        if (change.moved) counters.rtc_path_moves.fetch_add(1, std::memory_order_relaxed);
    }

    void handle_rtc_stun(rtc::Path from, std::span<const std::uint8_t> packet, const rtc::Binding& request,
                         Clock::time_point now) {
        const auto name = request.username.substr(0, request.username.find(':'));
        if (name.size() != 16) return;
        const auto found = rtc_sessions.find(std::string(name));
        if (found == rtc_sessions.end()) return;
        auto& peer = *found->second->rtc_state->peer;
        // A path is one association's: another session's address and
        // port is answered but not taken.
        const std::lock_guard lock{shared.rtc_paths_mutex};
        const bool may_add = peer.paths().known(from) || !shared.rtc_path_owners.contains(from.key());
        const auto checked = peer.binding(packet, request, from, may_add, now);
        if (!checked.answered) return;
        found->second->rtc_state->last_heard = now;
        if (checked.change.added) {
            rtc_paths.emplace(from.key(), found->second);
            shared.rtc_path_owners.emplace(from.key(), index);
        }
        if (checked.change.evicted) rtc_forget_path(*checked.change.evicted);
        rtc_path_change(checked.change, from);
    }

    void handle_rtc_dtls(rtc::Path from, std::span<const std::uint8_t> packet, Clock::time_point now) {
        const auto found = rtc_paths.find(from.key());
        if (found == rtc_paths.end()) return;
        auto& session = *found->second;
        const auto change = session.rtc_state->peer->datagram(packet, from, now);
        if (change) {
            rtc_path_change(*change, from);
            session.rtc_state->last_heard = now;
            rtc_uplink(session, now);
            rtc_wake(session);  // SCTP state moved (acks, window): look again
        } else if (session.rtc_state->peer->failed()) {
            rtc_uplink(session, now);
            rtc_wake(session);
        }
    }

    static std::uint64_t rtc_read_seq(std::span<const std::uint8_t> message, std::size_t offset) {
        std::uint64_t result = 0;
        for (auto byte : message.subspan(offset, 8)) result = (result << 8) | byte;
        return result;
    }

    bool rtc_activate(SessionEntry& session, RtcState& state, Clock::time_point now) {
        const auto& message = state.incoming;
        if (message.size() != kMessageAckHeader || message.front() != kMessageAck ||
            message[9] != 0 || message[10] != 0) return false;
        if (!state.probed) {
            const std::array<std::uint8_t, kMessageAckHeader> probe{kMessageAck};
            if (state.peer->send(probe) != rtc::Peer::Send::sent) return false;
            state.probed = true;
            return true;
        }
        const auto ack = rtc_read_seq(message, 1);
        if (!session.logic->resume(ack)) return false;
        state.last_sent = state.last_acked = ack;
        state.active = true;
        state.active_since = now;
        counters.rtc_established.fetch_add(1, std::memory_order_relaxed);
        counters.sessions_webrtc.fetch_add(1, std::memory_order_relaxed);
        if (session.rtc_bridge >= 0)
            counters.rtc_channels_live[static_cast<std::size_t>(session.rtc_bridge)].fetch_add(1, std::memory_order_relaxed);
        if (session.rtc_had_channel) counters.rtc_returns.fetch_add(1, std::memory_order_relaxed);
        session.rtc_had_channel = true;
        // A channel that works costs no attempt, and the next try after it
        // follows the return schedule (rtc_reset), not web.rtc_retry.
        if (session.rtc_attempts != 0) --session.rtc_attempts;
        session.rtc_retry = now;
        state.standby = now + web.rtc_standby;
        state.last_progress = now;
        if (session.ws) {
            session.ws->ws_has_pending = false;
            session.ws->ws_pending.clear();
            shrink_if_empty(session.ws->ws_pending);
            if (web.rtc_standby.count() == 0) drop(*session.ws);
        }
        if (session.http_v2) {
            // From HTTPS: the run ends (a later request of it is refused), a
            // parked poll with an ACK.
            session.http_v2 = false;
            release_parked(session);
        }
        return true;
    }

    void rtc_uplink(SessionEntry& session, Clock::time_point now) {
        auto& state = *session.rtc_state;
        bool applied = false;
        for (int i = 0; i < 64; ++i) {
            if (state.incoming.empty() && !state.peer->receive(state.incoming)) break;
            if (!state.active) {
                if (!rtc_activate(session, state, now)) {
                    rtc_fail(session, now, rtc_reason(state.peer->failure(), RtcEnd::protocol));
                    return;
                }
            } else {
                const auto result = session.logic->apply_message(state.incoming);
                if (result == Session::Uplink::retry) break;
                if (result == Session::Uplink::fail) {
                    rtc_fail(session, now, RtcEnd::protocol);
                    return;
                }
                const std::size_t offset = state.incoming.front() == kMessageAck ? 1 : 9;
                const auto ack = rtc_read_seq(state.incoming, offset);
                if (ack > state.last_acked) {
                    state.last_acked = ack;
                    state.last_progress = now;
                }
            }
            state.incoming.clear();
            applied = true;
        }
        if (state.peer->failed()) {
            rtc_fail(session, now, rtc_reason(state.peer->failure(), RtcEnd::sctp));
        } else if (state.active &&
                   (applied || !state.incoming.empty() || !state.ack.empty() ||
                    session.logic->has_downlink() || session.logic->last_down_seq() > state.last_sent ||
                    session.logic->ack_due(0) || now - state.last_tx >= web.long_poll)) {
            queue_pump(session);
        }
    }

    void rtc_down(SessionEntry& session, Clock::time_point now) {
        auto& state = *session.rtc_state;
        auto& logic = *session.logic;
        std::size_t i = 0;
        if (logic.journal_size() != 0 && state.last_sent >= logic.journal_sequence(0)) {
            // Sequence numbers in the journal are contiguous; only its prefix
            // is removed on ACK. Skip the portion already accepted by SCTP.
            i = static_cast<std::size_t>(std::min<std::uint64_t>(
                logic.journal_size(), state.last_sent - logic.journal_sequence(0) + 1));
        }
        for (std::size_t sent = 0; sent < 64; ++sent, ++i) {
            if (i == logic.journal_size()) {
                if (!logic.has_downlink()) break;
                logic.journal_message();
            }
            const auto seq = logic.journal_sequence(i);
            const auto result = state.peer->send(logic.journal(i));
            if (result == rtc::Peer::Send::blocked) return;
            if (result == rtc::Peer::Send::failed) {
                rtc_fail(session, now, rtc_reason(state.peer->failure(), RtcEnd::sctp));
                return;
            }
            if (state.last_sent <= state.last_acked) state.last_progress = now;
            state.down_bytes += logic.journal(i).size();
            state.last_sent = seq;
            state.last_tx = now;
        }
        if (state.ack.empty() && (logic.ack_due(0) || now - state.last_tx >= web.long_poll))
            logic.append_ack(state.ack);
        if (state.ack.empty()) return;
        const auto result = state.peer->send(state.ack);
        if (result == rtc::Peer::Send::failed) {
            rtc_fail(session, now, rtc_reason(state.peer->failure(), RtcEnd::sctp));
        } else if (result == rtc::Peer::Send::sent) {
            state.last_tx = now;
            state.ack.clear();
        }
    }

    // The channel may have work: visit it at the next tick.
    void rtc_wake(SessionEntry& session) {
        auto* state = session.rtc_state.get();
        if (state == nullptr || state->hot) return;
        if (state->idle_until != Clock::time_point{}) {
            rtc_idle.erase({state->idle_until, &session});
            state->idle_until = {};
        }
        rtc_hot.push_back(&session);
        state->hot = true;
    }

    // The channel goes (rtc_reset): no tick may reach it any more.
    void rtc_unschedule(SessionEntry& session, RtcState& state) {
        std::erase(rtc_hot, &session);
        std::replace(rtc_visiting.begin(), rtc_visiting.end(), &session, static_cast<SessionEntry*>(nullptr));
        if (state.idle_until != Clock::time_point{}) rtc_idle.erase({state.idle_until, &session});
        state.hot = false;
        state.idle_until = {};
    }

    // After a visit: hot again while anything is in flight or due, otherwise
    // idle until the earliest deadline only a tick notices.
    void rtc_settle(SessionEntry& session, Clock::time_point now) {
        auto& state = *session.rtc_state;
        const auto& logic = *session.logic;
        // Setup (DTLS retransmits, the deadline), uplink waiting for room,
        // unsent or unacknowledged downlink (the stall check), an ACK owed.
        const bool busy = !state.active || !state.incoming.empty() || !state.ack.empty() ||
                          state.last_sent > state.last_acked || logic.has_downlink() ||
                          logic.last_down_seq() > state.last_sent || logic.ack_due(0);
        auto until = std::min(now + kRtcIdleVisit, state.last_tx + web.long_poll);  // the keepalive ACK
        if (session.ws) until = std::min(until, state.standby);
        if (busy || until <= now) {
            rtc_hot.push_back(&session);
            state.hot = true;
            return;
        }
        rtc_idle.emplace(until, &session);
        state.idle_until = until;
    }

    void rtc_visit(SessionEntry& session, Clock::time_point now) {
        auto& state = *session.rtc_state;
        state.peer->tick(now);
        const bool stalled = state.active && web.stall.count() != 0 && state.last_sent > state.last_acked &&
            now - state.last_progress > web.stall + std::chrono::milliseconds(
                static_cast<std::int64_t>(session.logic->journal_head_bytes() / 32));
        if (state.peer->failed()) {
            rtc_fail(session, now, rtc_reason(state.peer->failure(), RtcEnd::sctp));
            return;
        }
        if (stalled || (!state.active && now >= state.deadline)) {
            rtc_fail(session, now, stalled ? RtcEnd::stalled : RtcEnd::timeout);
            return;
        }
        if (state.active && session.ws && now >= state.standby) drop(*session.ws);
        rtc_uplink(session, now);
    }

    // Every 20 ms while channels exist: the SCTP timers of all associations,
    // then a visit of each channel that has work. An idle channel costs
    // nothing here until its deadline, an SCTP timer queues a packet of it
    // (take_ready) or an event wakes it (rtc_wake).
    void rtc_tick(Clock::time_point now) {
        shared.rtc_context->tick(now);
        shared.rtc_context->take_ready(index, rtc_ready);
        for (const auto* peer : rtc_ready) {
            const auto found = rtc_sessions.find(peer->ufrag());
            if (found != rtc_sessions.end()) rtc_wake(*found->second);
        }
        while (!rtc_idle.empty() && rtc_idle.begin()->first <= now) rtc_wake(*rtc_idle.begin()->second);
        rtc_visiting.swap(rtc_hot);
        rtc_hot.clear();
        counters.rtc_visits.fetch_add(rtc_visiting.size(), std::memory_order_relaxed);
        for (std::size_t i = 0; i < rtc_visiting.size(); ++i) {
            SessionEntry* session = rtc_visiting[i];
            if (session == nullptr) continue;
            session->rtc_state->hot = false;
            rtc_visit(*session, now);
            // A reset during the visit cleared the slot (rtc_unschedule).
            if (rtc_visiting[i] != nullptr && session->rtc_state && !session->rtc_state->hot)
                rtc_settle(*session, now);
        }
        rtc_visiting.clear();
    }
#endif

    // --- WebSocket carrier -------------------------------------------------------

    void ws_input(Conn& conn, Clock::time_point now) {
        SessionEntry* session = conn.session;
        if (session == nullptr) {
            drop(conn);
            return;
        }
        if (conn.ws_has_pending) {
            const auto result = conn.v2 ? session->logic->apply_message(conn.ws_pending)
                                        : session->logic->apply(conn.ws_pending);
            if (result == Session::Uplink::retry) return;  // still no room
            conn.ws_has_pending = false;
            conn.ws_pending.clear();
            shrink_if_empty(conn.ws_pending);
            if (result == Session::Uplink::fail) {
                close_session(session->token, SessionEnd::protocol_error);
                return;
            }
        }
        std::size_t pos = 0;
        while (pos < conn.in.size()) {
            WsMessage message;
            std::size_t used = 0;
            const auto status =
                conn.ws->feed(std::span<const std::uint8_t>(conn.in).subspan(pos), message, used);
            pos += used;
            if (status == WsReader::Status::need_more) break;
            if (status != WsReader::Status::ok) {
                ws_close(conn, status == WsReader::Status::too_big ? 1009 : 1002, SessionEnd::ws_protocol);
                return;
            }
            session->last_seen = now;
            conn.ping_sent = false;
            // The bridge has the socket: the ended run's poll goes at the
            // next tick (housekeeping), never from inside this input.
            if (session->parked != nullptr && conn.v2 && !conn.stripe && !session->http_v2 &&
                session->parked->deadline > now)
                session->parked->deadline = now;
            if (message.opcode == WsOpcode::ping) {
                if (conn.out.size() - conn.out_offset < kWsOutLimit) {
                    append_ws_frame(conn.out, WsOpcode::pong, message.payload);
                }
                continue;
            }
            if (message.opcode == WsOpcode::pong) continue;
            if (message.opcode == WsOpcode::close && conn.v2) {
                // v2: the session waits for the next WebSocket (or DELETE).
                ws_detach(conn, SessionEnd::ws_closed);
                return;
            }
            if (message.opcode != WsOpcode::binary) {
                ws_close(conn, message.opcode == WsOpcode::close ? 1000 : 1003,
                         message.opcode == WsOpcode::close ? SessionEnd::ws_closed : SessionEnd::ws_protocol);
                return;
            }
#ifdef MTDD_WEBRTC
            if (session->rtc_state && session->rtc_state->active) continue;
#endif
            const auto result =
                conn.v2 ? session->logic->apply_message(message.payload) : session->logic->apply(message.payload);
            if (result == Session::Uplink::fail) {
                ws_close(conn, 1002, SessionEnd::protocol_error);
                return;
            }
            if (result == Session::Uplink::retry) {
                // Backpressure: hold the message and stop reading until the
                // backends drain.
                conn.ws_pending = std::move(message.payload);
                conn.ws_has_pending = true;
                break;
            }
        }
        conn.in.erase(conn.in.begin(), conn.in.begin() + static_cast<std::ptrdiff_t>(pos));
        shrink_if_empty(conn.in);
        pump(*session);
    }

    // v2: answers the client's close and lets the session wait for a resume.
    void ws_detach(Conn& conn, SessionEnd why) {
        const std::array<std::uint8_t, 2> payload{0x03, 0xe8};  // 1000
        append_ws_frame(conn.out, WsOpcode::close, payload);
        conn.close_after_write = true;
        if (SessionEntry* session = conn.session) {
            if (conn.stripe) {
                stripe_detach(*session, conn, why);
            } else {
                conn.session = nullptr;
                session->ws = nullptr;
                carrier_left(conn, static_cast<std::size_t>(why), Clock::now());
                session->carrier_end = why;
                session->last_seen = Clock::now();
            }
        }
        conn.state = Conn::State::closing;
        flush(conn);
    }

    void ws_close(Conn& conn, std::uint16_t code, SessionEnd why) {
        const std::array<std::uint8_t, 2> payload{static_cast<std::uint8_t>(code >> 8),
                                                  static_cast<std::uint8_t>(code)};
        append_ws_frame(conn.out, WsOpcode::close, payload);
        conn.close_after_write = true;
        SessionEntry* session = conn.session;
        conn.session = nullptr;
        if (session) {
            if (conn.stripe) {
                std::erase(session->stripes, &conn);
            } else {
                session->ws = nullptr;
                carrier_left(conn, static_cast<std::size_t>(why), Clock::now());
            }
            close_session(session->token, why);
        }
        conn.state = Conn::State::closing;
        flush(conn);
    }

    // --- striping (web.stripes) ---------------------------------------------------

    std::uint64_t draw_stripe_limit() {
        const std::uint64_t low = web.stripe_kib_min * 1024U;
        const std::uint64_t high = std::max(web.stripe_kib_max * 1024U, low);
        std::array<std::uint8_t, 8> bytes{};
        random(bytes);
        std::uint64_t value = 0;
        for (const auto byte : bytes) value = (value << 8) | byte;
        return low + value % (high - low + 1);
    }

    // Bytes the socket has carried or holds for sending (both directions).
    static std::uint64_t volume(const Conn& conn) {
        return conn.stripe_rx + conn.stripe_tx + (conn.out.size() - conn.out_offset);
    }

    static bool stripe_live(const SessionEntry& session, const Conn& conn) {
        return conn.state == Conn::State::websocket && conn.session == &session;
    }

    bool session_alive(const std::string& token, const SessionEntry& session) const {
        const auto found = sessions.find(token);
        return found != sessions.end() && found->second.get() == &session && !session.closing;
    }

    // Where the next batch goes: a live socket below its volume limit with
    // room in its queue, the least in flight first, then the one used least
    // lately (so a busy session keeps every socket in use). A message of a
    // known size (`need`, an orphan) goes where it fits if it can.
    Conn* pick_stripe(SessionEntry& session, std::uint64_t need = 0) {
        Conn* best = nullptr;
        Conn* fits = nullptr;
        const auto better = [&](Conn* than, Conn* conn) {
            if (than == nullptr) return true;
            const std::size_t a = session.logic->inflight(conn->id);
            const std::size_t b = session.logic->inflight(than->id);
            return a < b || (a == b && conn->last_assign < than->last_assign);
        };
        for (Conn* conn : session.stripes) {
            if (!stripe_live(session, *conn) || conn->retired) continue;
            if (conn->out.size() - conn->out_offset >= kWsOutLimit || volume(*conn) >= conn->stripe_limit) continue;
            if (better(best, conn)) best = conn;
            if (volume(*conn) + need <= conn->stripe_limit && better(fits, conn)) fits = conn;
        }
        return fits != nullptr ? fits : best;
    }

    // Where an ACK goes: the socket heard from last (its path works), a
    // live one before a retired one.
    Conn* ack_stripe(SessionEntry& session) {
        Conn* best = nullptr;
        for (Conn* conn : session.stripes) {
            if (!stripe_live(session, *conn)) continue;
            if (best == nullptr || (best->retired && !conn->retired) ||
                (best->retired == conn->retired && conn->last_rx > best->last_rx)) {
                best = conn;
            }
        }
        return best;
    }

    void stripe_ack(SessionEntry& session, std::vector<Conn*>& touched, Clock::time_point now) {
        Conn* conn = ack_stripe(session);
        if (conn == nullptr) return;
        const auto start = begin_ws_binary(conn->out);
        session.logic->append_ack(conn->out);
        finish_ws_binary(conn->out, start);
        conn->last_tx = now;
        if (std::find(touched.begin(), touched.end(), conn) == touched.end()) touched.push_back(conn);
    }

    // The socket leaves the session: its unacknowledged batches are orphans
    // for the others. With none left the session waits web.reconnect_grace.
    void stripe_detach(SessionEntry& session, Conn& conn, SessionEnd why) {
        conn.session = nullptr;
        std::erase(session.stripes, &conn);
        session.logic->orphan(conn.id);
        if (session.stripes.empty()) {
            session.carrier_end = why;
            session.ws_error = conn.ws_error;
            session.last_seen = Clock::now();
        }
        queue_pump(session);
    }

    void retire(Conn& conn, Clock::time_point now) {
        if (conn.retired) return;
        conn.retired = true;
        conn.retired_at = now;
        counters.stripe_retired.fetch_add(1, std::memory_order_relaxed);
    }

    // A retired socket closes (code 4001) once the client has acknowledged
    // what went on it, or after web.stripe_resend (the rest goes again
    // elsewhere). The bridge opens a replacement on the close.
    void close_retired(SessionEntry& session, Clock::time_point now) {
        for (Conn* conn : std::vector<Conn*>(session.stripes)) {
            if (!stripe_live(session, *conn) || !conn->retired) continue;
            if (session.logic->inflight(conn->id) != 0 && now - conn->retired_at < web.stripe_resend) continue;
            const std::array<std::uint8_t, 2> payload{static_cast<std::uint8_t>(kStripeRetiredCode >> 8),
                                                      static_cast<std::uint8_t>(kStripeRetiredCode & 0xff)};
            append_ws_frame(conn->out, WsOpcode::close, payload);
            conn->close_after_write = true;
            stripe_detach(session, *conn, SessionEnd::ws_closed);
            conn->state = Conn::State::closing;
            flush(*conn);
        }
    }

    // A small downlink waits web.coalesce to grow (true while it waits).
    bool coalesce_hold(SessionEntry& session) {
        bool holding = false;
        if (web.coalesce.count() > 0 && session.logic->has_downlink() &&
            session.logic->downlink_pending() < kCoalesceBytes) {
            const auto now = Clock::now();
            if (session.hold_until == Clock::time_point{}) {
                session.hold_until = now + web.coalesce;
                hold(session);
            }
            holding = now < session.hold_until;
        }
        if (!holding) session.hold_until = {};
        return holding;
    }

    void pump_stripes(SessionEntry& session) {
        const auto now = Clock::now();
        PumpGuard guard(active_pumps, &session);
        // Uplink held for room on any socket, then batches kept ahead of a gap.
        for (Conn* conn : std::vector<Conn*>(session.stripes)) {
            if (!conn->ws_has_pending || conn->session != &session) continue;
            ws_input(*conn, now);
            if (!guard.alive() || session.closing) return;
            // Room again: read the socket now, not at the next tick (the
            // single-socket pump does the same through flush()).
            if (!conn->ws_has_pending && conn->state == Conn::State::websocket) update(*conn);
        }
        if (session.logic->drain_early() == Session::Uplink::fail) {
            close_session(session.token, SessionEnd::protocol_error);
            return;
        }
        // A socket over its limit (uplink counts too) takes no more and
        // closes once drained, so the bridge brings a fresh one.
        for (Conn* conn : session.stripes) {
            if (stripe_live(session, *conn) && volume(*conn) >= conn->stripe_limit) retire(*conn, now);
        }
        // Orphans go at once; new batches may wait for coalescing.
        const bool holding = coalesce_hold(session);
        std::vector<Conn*> touched;
        while (session.logic->has_orphans() || (!holding && session.logic->has_downlink())) {
            Conn* conn = pick_stripe(session, session.logic->next_orphan_bytes());
            if (conn == nullptr) break;  // every socket full or retiring: the bridge brings new ones
            const auto start = begin_ws_binary(conn->out);
            if (session.logic->has_orphans()) {
                session.logic->resend_orphan(conn->out, conn->id, now);
            } else {
                const std::uint64_t used = volume(*conn);
                const std::uint64_t left = conn->stripe_limit > used ? conn->stripe_limit - used : 0;
                session.logic->append_message(
                    conn->out, conn->id, now,
                    static_cast<std::size_t>(std::clamp<std::uint64_t>(left, kStripeMinMessage, kStripeMaxMessage)));
            }
            finish_ws_binary(conn->out, start);
            conn->last_assign = now;
            conn->last_tx = now;
            if (std::find(touched.begin(), touched.end(), conn) == touched.end()) touched.push_back(conn);
            if (volume(*conn) >= conn->stripe_limit) retire(*conn, now);
        }
        if (session.logic->ack_due(kAckBytes)) stripe_ack(session, touched, now);
        for (Conn* conn : touched) {
            if (conn->state == Conn::State::websocket) flush(*conn);
        }
        if (guard.alive() && !session.closing) close_retired(session, now);
    }

    // --- streams -----------------------------------------------------------------

    bool open_stream(SessionEntry& session, std::uint32_t id) {
        StreamIo stream;
        stream.port = std::make_unique<Port>(*this, session, id);
        if (deps.open) {
            stream.port->stream = deps.open(index, *stream.port, io::Endpoint{session.peer_ip, session.peer_port},
                                            session.user, session.mode);
        }
        if (stream.port->stream == nullptr) {
            counters.stream_refused.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        session.streams.emplace(id, std::move(stream));
        counters.streams_live.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    // The session forgets the stream (client CLOSE, session end): the core
    // ends it too.
    void drop_stream(SessionEntry& session, std::uint32_t id) {
        const auto found = session.streams.find(id);
        if (found == session.streams.end()) return;
        auto port = std::move(found->second.port);
        session.streams.erase(found);
        counters.streams_live.fetch_sub(1, std::memory_order_relaxed);
        if (WebStream* stream = std::exchange(port->stream, nullptr)) stream->close();
    }

    // The core ended the stream (Port::closed): CLOSE goes to the client.
    void stream_ended(SessionEntry& session, std::uint32_t id) {
        ended_streams.emplace_back(session.token, id);
    }

    std::size_t downlink_room(SessionEntry& session, std::uint32_t id) const {
        if (session.closing || !session.logic->live(id)) return 0;
        return session.logic->downlink_room(id);
    }

    void push_downlink(SessionEntry& session, std::uint32_t id, std::span<const std::uint8_t> data) {
        if (session.closing || data.empty()) return;
        session.logic->push_downlink(id, data);
        queue_pump(session);
    }

    void queue_pump(SessionEntry& session) {
        if (session.closing) return;
#ifdef MTDD_WEBRTC
        // Whatever moves the session may give its channel work (downlink,
        // room for a held uplink message, a new WebSocket in standby).
        rtc_wake(session);
#endif
        if (session.pump_queued) return;
        session.pump_queued = true;
        pending_pumps.push_back(&session);
    }

    // Client DATA straight into the core while nothing is queued before it
    // (no copy into the session); the rest is queued.
    std::size_t write_direct(SessionEntry& session, std::uint32_t id, std::span<const std::uint8_t> data) {
        const auto found = session.streams.find(id);
        if (found == session.streams.end() || found->second.port->stream == nullptr) return 0;
        return found->second.port->stream->input(data);
    }

    // Queued client DATA into the core, as much as it takes now.
    void write_stream(SessionEntry& session, std::uint32_t id) {
        auto& port = *session.streams.at(id).port;
        while (port.stream != nullptr) {
            const auto pending = session.logic->uplink(id);
            if (pending.empty()) return;
            const std::size_t taken = port.stream->input(pending);
            if (taken == 0) return;  // paused: want_input() follows
            session.logic->uplink_written(id, taken);
        }
    }

    // After any change: move pending uplink into the core, let it send
    // relay output that waited for room, and move queued downlink to the
    // carrier.
    void pump(SessionEntry& session) {
        if (session.closing) return;
        for (auto& [id, stream] : session.streams) {
            if (stream.port->stream != nullptr && !session.logic->uplink(id).empty()) write_stream(session, id);
        }
        PumpGuard guard(active_pumps, &session);
#ifdef MTDD_WEBRTC
        if (session.rtc_state && session.rtc_state->active) {
            rtc_down(session, Clock::now());
        } else
#endif
        if (session.striped) {
            pump_stripes(session);
        } else if (session.ws != nullptr) {
            Conn& conn = *session.ws;
            if (conn.ws_has_pending) ws_input(conn, Clock::now());
            if (conn.state == Conn::State::websocket && conn.session == &session) {
                bool sent = false;
                bool holding = false;
                if (conn.v2 && web.coalesce.count() > 0 && session.logic->has_downlink() &&
                    session.logic->downlink_pending() < kCoalesceBytes) {
                    // Little to send: give it web.coalesce to grow.
                    const auto now = Clock::now();
                    if (session.hold_until == Clock::time_point{}) {
                        session.hold_until = now + web.coalesce;
                        hold(session);
                    }
                    holding = now < session.hold_until;
                }
                if (!holding) session.hold_until = {};
                while (!holding && session.logic->has_downlink() && conn.out.size() - conn.out_offset < kWsOutLimit) {
                    const auto start = begin_ws_binary(conn.out);
                    if (conn.v2) {
                        session.logic->append_message(conn.out);
                    } else {
                        session.logic->append_batch(conn.out);
                    }
                    finish_ws_binary(conn.out, start);
                    sent = true;
                }
                // Uplink acknowledgments ride on downlink batches; a busy
                // upload with no downlink gets a standalone ACK now and then
                // (the tick acknowledges the rest).
                if (conn.v2 && session.logic->ack_due(kAckBytes)) {
                    const auto start = begin_ws_binary(conn.out);
                    session.logic->append_ack(conn.out);
                    finish_ws_binary(conn.out, start);
                    sent = true;
                }
                if (sent) conn.last_tx = Clock::now();
                flush(conn);
            }
        } else if (session.http_v2) {
            if (session.parked != nullptr && session.logic->has_downlink() && !coalesce_hold(session)) {
                Conn& conn = *std::exchange(session.parked, nullptr);
                conn.session = nullptr;
                session.last_seen = Clock::now();
                answer_down_v2(conn, session, true);
            }
        } else if (session.parked != nullptr && !session.parked->http_v2 && session.logic->has_downlink()) {
            // (A v2 poll held over a run's end waits for its ACK: upgrade().)
            Conn& conn = *session.parked;
            const auto down = session.logic->poll_down(conn.cursor);
            if (down.kind == Session::Down::Kind::batch) {
                session.parked = nullptr;
                conn.session = nullptr;
                session.last_seen = Clock::now();
                answer_down(conn, down);
            }
        }
        // The carrier may have ended the session; otherwise the downlink just
        // moved, so the core may send what waited for room.
        if (!guard.alive() || session.closing) return;
        for (auto& [id, stream] : session.streams) {
            Port& port = *stream.port;
            if (port.starved && port.stream != nullptr && session.logic->downlink_room(id) > 0) {
                port.starved = false;
                port.stream->output_ready();
            }
        }
    }

    // Coalescing deadlines, in time order (they all wait web.coalesce).
    void hold(const SessionEntry& session) {
        holds.emplace_back(session.hold_until, session.token);
        if (holds.size() == 1) arm_timer(Clock::now());
    }

    void arm_timer(Clock::time_point now) {
        if (holds.empty()) return;
        const auto wait = std::max<Clock::duration>(holds.front().first - now, std::chrono::microseconds(1));
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(wait).count();
        itimerspec spec{};
        spec.it_value.tv_sec = static_cast<time_t>(ns / 1'000'000'000);
        spec.it_value.tv_nsec = static_cast<long>(ns % 1'000'000'000);
        (void)::timerfd_settime(timer.get(), 0, &spec, nullptr);
    }

    void release_holds(Clock::time_point now) {
        while (!holds.empty() && holds.front().first <= now) {
            const auto found = sessions.find(holds.front().second);
            if (found != sessions.end()) queue_pump(*found->second);
            holds.pop_front();
        }
        arm_timer(now);
    }

    // --- session telemetry -------------------------------------------------------

    static std::uint64_t to_ms(Clock::duration duration) {
        return static_cast<std::uint64_t>(
            std::max<std::int64_t>(0, std::chrono::duration_cast<std::chrono::milliseconds>(duration).count()));
    }

    // Tombstones of this loop's sessions are keyed by a hash of the token
    // (FNV-1a: tokens are random, and only authentic ones are looked up).
    static std::uint64_t tomb_key(std::string_view token) noexcept {
        std::uint64_t hash = 14695981039346656037ULL;
        for (const char c : token) {
            hash ^= static_cast<unsigned char>(c);
            hash *= 1099511628211ULL;
        }
        return hash;
    }

    // Remembers a session's end for kTombstoneTtl, at most kMaxTombstones
    // (the oldest go first).
    void bury(const std::string& token, SessionEnd why, Clock::time_point now) {
        while (!tomb_order.empty() &&
               (tomb_order.size() >= kMaxTombstones || now - tomb_order.front().first > kTombstoneTtl)) {
            const auto [ended, key] = tomb_order.front();
            tomb_order.pop_front();
            const auto found = tombstones.find(key);
            if (found != tombstones.end() && found->second.ended == ended) tombstones.erase(found);
        }
        const auto key = tomb_key(token);
        tombstones[key] = Tombstone{now, why, false};
        tomb_order.emplace_back(now, key);
    }

    // A request for a session that is not here, by origin and tombstone;
    // the first one after a remembered end also counts how long after it.
    void count_gone(const Conn& conn, GoneRequest kind) {
        std::size_t tomb = 1;  // unknown
        if (!conn.foreign) {
            const auto now = Clock::now();
            const auto found = tombstones.find(tomb_key(conn.token));
            if (found != tombstones.end() && now - found->second.ended <= kTombstoneTtl) {
                tomb = 0;
                if (!found->second.returned) {
                    found->second.returned = true;
                    counters.gone_age_ms[static_cast<std::size_t>(found->second.why)].add(
                        kRtcLifetimeMs, to_ms(now - found->second.ended));
                }
            }
        }
        counters.session_gone_origin[static_cast<std::size_t>(kind)][conn.foreign ? 1 : 0][tomb].fetch_add(
            1, std::memory_order_relaxed);
    }

    // The session's single WebSocket stops carrying it (once per socket):
    // a SessionEnd reason or kCarrierReplaced.
    void carrier_left(Conn& conn, std::size_t why, Clock::time_point now) {
        if (conn.carrier_since == Clock::time_point{}) return;
        counters.ws_carrier_ms[why].add(kRtcLifetimeMs, to_ms(now - conn.carrier_since));
        conn.carrier_since = {};
    }

    // The session goes on over a new carrier (0 WebSocket, 1 HTTPS) after a
    // loss: why the bridge left the old one (kResumeWhyNames index, -1
    // unsaid), its silence there, and the gap without a carrier here.
    void count_resume(std::size_t carrier, int why, std::uint32_t silence, Clock::duration gap) {
        const std::size_t reason = why < 0 ? kResumeWhyNames.size() - 1 : static_cast<std::size_t>(why);
        counters.resumes[carrier][reason].fetch_add(1, std::memory_order_relaxed);
        if (why >= 0) counters.resume_silence_ms[reason].add(kRtcSilenceMs, std::uint64_t{silence} * 1000);
        counters.resume_gap_ms[carrier].add(kWebResumeGapMs, to_ms(gap));
    }

    // A WebSocket, a striped socket or an active channel carries the session.
    static bool has_carrier(const SessionEntry& session) {
        if (session.ws != nullptr || !session.stripes.empty()) return true;
#ifdef MTDD_WEBRTC
        if (session.rtc_state && session.rtc_state->active) return true;
#endif
        return false;
    }

    // --- idle phase (web.idle_grace_seconds) ---------------------------------
    // A resumable session without a carrier for web.reconnect_grace becomes
    // a shell: its streams end, its queues and session slot go, and only the
    // token and sequence state stay until web.idle_grace after the loss. A
    // bridge that returns gets the batches it misses (now empty) and CLOSE
    // for the old streams, and goes on in the same session.

    // v2 single-carrier sessions only: v1 and striped ones end as before.
    bool can_shell(const SessionEntry& session) const {
        return web.idle_grace > web.reconnect_grace && session.resumable && !session.striped &&
               !session.http_v1 && !session.closing && !session.shell;
    }

    // Why a session no carrier came back for ends (a shell's end too).
    static SessionEnd idle_end(const SessionEntry& session) {
        return session.resumable && !session.http_v2 ? session.carrier_end : SessionEnd::https_idle;
    }

    // False: the session ends instead (too many unacknowledged batches or CLOSE ids).
    bool enter_shell(SessionEntry& session, Clock::time_point now) {
        if (!session.logic->shed(kShellJournal)) return false;  // drops the streams through the hook
        decltype(session.streams)().swap(session.streams);
#ifdef MTDD_WEBRTC
        // Not a live channel (housekeeping skips those): a pending offer.
        if (session.rtc_state && !session.rtc_state->active) rtc_reset(session, RtcEnd::session_end, now);
#endif
        session.hold_until = {};
        session.shell = true;
        session.shell_since = session.last_seen;  // the carrier's loss
        session.shell_end = kShellOther;
        shells.emplace(session.shell_since, session.token);
        shared.release_session(session.user);
        counters.shells_entered.fetch_add(1, std::memory_order_relaxed);
        const std::size_t cap = web.max_sessions != 0 ? std::min(web.max_sessions, kMaxShells) : kMaxShells;
        while (shells.size() > cap) end_shell(shells.begin()->second, kShellEvicted);
        (void)now;
        return true;
    }

    void end_shell(std::string token, std::uint8_t why) {
        const auto found = sessions.find(token);
        if (found == sessions.end()) return;
        found->second->shell_end = why;
        close_session(token, idle_end(*found->second));
    }

    // A carrier returns (kResumeCarrierNames): the shell takes a session
    // slot again. False when none is free; the caller ends it (refuse_shell).
    bool wake_shell(SessionEntry& session, std::size_t carrier) {
        if (!session.shell) return true;
        if (!shared.reserve_session(session.user, index)) return false;
        shells.erase({session.shell_since, session.token});
        session.shell = false;
        counters.shell_returns[carrier].fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    // The shell ends; the request learns the session is gone (as after its end).
    void refuse_shell(Conn& conn, SessionEntry& session) {
        end_shell(session.token, kShellRefused);
        conn.session = nullptr;
        if (conn.request.target.ends_with("/api/v1/ws") && conn.v2 && conn.ws_knows_gone) {
            ws_gone(conn);
        } else {
            local_404(conn, false, Miss::session_gone);
        }
    }

    void close_session(const std::string& token, SessionEnd why) {
        const auto found = sessions.find(token);
        if (found == sessions.end()) return;
        SessionEntry& session = *found->second;
        if (session.closing) return;
        session.closing = true;
        if (session.shell) {
            shells.erase({session.shell_since, session.token});
            counters.shell_ends[session.shell_end].fetch_add(1, std::memory_order_relaxed);
        }
#ifdef MTDD_WEBRTC
        if (session.rtc_end_pending) {
            count_rtc_end(RtcEnd::session_end);
            session.rtc_end_pending.reset();
        }
        rtc_reset(session, RtcEnd::session_end, Clock::now());
#endif
        if (session.rtc_bridge >= 0)
            counters.rtc_bridges_live[static_cast<std::size_t>(session.rtc_bridge)].fetch_sub(1, std::memory_order_relaxed);
        if (why == SessionEnd::ws_error) {
            counters.ws_errors[static_cast<std::size_t>(session.ws_error)].fetch_add(1, std::memory_order_relaxed);
        }
        counters.session_ends[static_cast<std::size_t>(why)].fetch_add(1, std::memory_order_relaxed);
        const auto ended = Clock::now();
        counters.session_ms[static_cast<std::size_t>(why)].add(kWebSessionMs, to_ms(ended - session.created));
        if (session.ws != nullptr) carrier_left(*session.ws, static_cast<std::size_t>(why), ended);
        if (why != SessionEnd::shutdown) bury(token, why, ended);
        session.logic->close_all();  // drops every stream through the hook
        if (session.parked != nullptr) {
            Conn* conn = session.parked;
            conn->session = nullptr;
            session.parked = nullptr;
            local_404(*conn, false);
        }
        std::vector<Conn*> sockets = std::exchange(session.stripes, {});
        if (session.ws != nullptr) sockets.push_back(std::exchange(session.ws, nullptr));
        for (Conn* conn : sockets) {
            conn->session = nullptr;
            const std::array<std::uint8_t, 2> going{0x03, 0xe9};  // 1001
            append_ws_frame(conn->out, WsOpcode::close, going);
            conn->close_after_write = true;
            conn->state = Conn::State::closing;
            flush(*conn);
        }
        shared.remove_token(token);
        if (!session.shell) shared.release_session(session.user);
        if (const auto bootstrap = bootstraps.find(session.bootstrap); bootstrap != bootstraps.end()) {
            shared.remove_token(bootstrap->first);
            bootstraps.erase(bootstrap);
        }
        if (session.pump_queued) {
            std::replace(pending_pumps.begin(), pending_pumps.end(), &session,
                         static_cast<SessionEntry*>(nullptr));
            for (std::vector<SessionEntry*>* batch : active_reaps) {
                std::replace(batch->begin(), batch->end(), &session,
                             static_cast<SessionEntry*>(nullptr));
            }
        }
        for (ActivePump* guard : active_pumps) {
            if (guard->session == &session) guard->alive = false;
        }
        sessions.erase(found);
    }

    // --- decoy -------------------------------------------------------------------

    // Hands the connection to the site: the request bytes as received (the
    // head with "Connection: close" added unless it is an upgrade, so the
    // site ends the exchange and no later request of this connection is ever
    // judged by the site), then a byte splice both ways.
    void start_decoy(Conn& conn, std::size_t head_bytes, Clock::time_point now, bool parsed_ok) {
        counters.decoy_requests.fetch_add(1, std::memory_order_relaxed);
        auto connected = io::connect_tcp(web.decoy_host, web.decoy_port);
        if (!connected.ok()) {
            HttpResponse bad;
            bad.status = 502;
            respond(conn, std::move(bad), false);
            return;
        }
        conn.decoy = std::move(connected.fd);
        conn.decoy_connecting = connected.in_progress;
        // The site's answers are small and interactive, as on the client side.
        (void)io::set_tcp_nodelay(conn.decoy.get());
        const bool parsed = parsed_ok && head_bytes >= 4 && head_bytes <= conn.in.size() &&
                            std::equal(conn.in.begin() + static_cast<std::ptrdiff_t>(head_bytes - 4),
                                       conn.in.begin() + static_cast<std::ptrdiff_t>(head_bytes),
                                       "\r\n\r\n") &&
                            conn.state != Conn::State::closing;
        const bool upgrade = parsed && conn.request.header("upgrade") != nullptr;
        if (parsed && !upgrade) {
            conn.to_decoy.assign(conn.in.begin(), conn.in.begin() + static_cast<std::ptrdiff_t>(head_bytes - 2));
            static constexpr std::string_view kClose = "Connection: close\r\n\r\n";
            conn.to_decoy.insert(conn.to_decoy.end(), kClose.begin(), kClose.end());
            conn.to_decoy.insert(conn.to_decoy.end(), conn.in.begin() + static_cast<std::ptrdiff_t>(head_bytes),
                                 conn.in.end());
        } else {
            conn.to_decoy = std::move(conn.in);
        }
        conn.in.clear();
        shrink_if_empty(conn.in);
        conn.to_decoy_offset = 0;
        conn.state = Conn::State::decoy;
        conn.last_io = now;
        add(conn.decoy.get(), tag(kDecoyKind, conn.id), EPOLLOUT | EPOLLIN | EPOLLRDHUP);
        conn.decoy_armed = EPOLLOUT | EPOLLIN | EPOLLRDHUP;
        decoy_update(conn);
    }

    void on_decoy(Conn& conn, std::uint32_t events, Clock::time_point now) {
        conn.last_io = now;
        // A reset cannot accept the rest of the upload. Leaving the failed
        // socket registered would keep reporting ERR/HUP throughout the grace.
        if ((events & EPOLLERR) != 0) {
            drop(conn);
            return;
        }
        if (conn.decoy_connecting) {
            if ((events & (EPOLLOUT | EPOLLHUP)) == 0) return;
            int error = 0;
            socklen_t length = sizeof(error);
            if (::getsockopt(conn.decoy.get(), SOL_SOCKET, SO_ERROR, &error, &length) != 0 || error != 0) {
                drop(conn);
                return;
            }
            conn.decoy_connecting = false;
        }
        if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 && !conn.decoy_eof) {
            auto& chunk = scratch;
            while (conn.out.size() - conn.out_offset < kSpliceBuffer) {
                const ssize_t got = ::recv(conn.decoy.get(), chunk.data(), chunk.size(), 0);
                if (got > 0) {
                    conn.out.insert(conn.out.end(), chunk.begin(), chunk.begin() + got);
                    continue;
                }
                if (got == 0) {
                    conn.decoy_eof = true;
                } else if (errno == EINTR) {
                    continue;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    drop(conn);
                    return;
                }
                break;
            }
        }
        decoy_update(conn);
    }

    void on_decoy_client(Conn& conn, std::uint32_t events, Clock::time_point now) {
        conn.last_io = now;
        if ((events & EPOLLERR) != 0) {
            drop(conn);
            return;
        }
        if ((events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0 && !conn.read_eof && !conn.decoy_write_shut) {
            auto& chunk = scratch;
            while (conn.to_decoy.size() - conn.to_decoy_offset < kSpliceBuffer) {
                const ssize_t got = recv_from(conn, chunk);
                if (got > 0) {
                    conn.to_decoy.insert(conn.to_decoy.end(), chunk.begin(), chunk.begin() + got);
                    continue;
                }
                if (got == 0) {
                    conn.read_eof = true;
                } else if (errno == EINTR) {
                    continue;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    drop(conn);
                    return;
                }
                break;
            }
        }
        decoy_update(conn);
    }

    void decoy_update(Conn& conn) {
        // Client -> site.
        if (!conn.decoy_connecting) {
            while (conn.to_decoy_offset < conn.to_decoy.size()) {
                const ssize_t sent = ::send(conn.decoy.get(), conn.to_decoy.data() + conn.to_decoy_offset,
                                            conn.to_decoy.size() - conn.to_decoy_offset, MSG_NOSIGNAL);
                if (sent > 0) {
                    conn.to_decoy_offset += static_cast<std::size_t>(sent);
                } else if (sent < 0 && errno == EINTR) {
                    continue;
                } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                } else if (sent < 0 && errno == EPIPE) {
                    // The decoy closed its read half (e.g. early error response):
                    // stop sending the upload and keep draining the response.
                    conn.to_decoy.clear();
                    conn.to_decoy_offset = 0;
                    shrink_if_empty(conn.to_decoy);
                    conn.decoy_write_shut = true;
                    break;
                } else {
                    drop(conn);
                    return;
                }
            }
            detail::compact_sent(conn.to_decoy, conn.to_decoy_offset);
            if (conn.to_decoy.empty() && conn.read_eof && !conn.decoy_write_shut) {
                (void)::shutdown(conn.decoy.get(), SHUT_WR);
                conn.decoy_write_shut = true;
            }
        }
        // Site -> client.
        while (conn.out_offset < conn.out.size()) {
            const ssize_t sent = ::send(conn.fd.get(), conn.out.data() + conn.out_offset,
                                        conn.out.size() - conn.out_offset, MSG_NOSIGNAL);
            if (sent > 0) {
                conn.out_offset += static_cast<std::size_t>(sent);
                conn.stall_settled = false;
            } else if (sent < 0 && errno == EINTR) {
                continue;
            } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                drop(conn);
                return;
            }
        }
        detail::compact_sent(conn.out, conn.out_offset);
        if (conn.out.empty() && conn.decoy_eof && !conn.client_write_shut) {
            (void)::shutdown(conn.fd.get(), SHUT_WR);
            conn.client_write_shut = true;
            conn.stall_settled = false;  // the FIN is in flight
            // A response FIN doesn't acknowledge the upload. Bound the
            // remaining drain even if the client keeps sending.
            conn.deadline = Clock::now() + kDecoyUploadGrace;
        }
        if (conn.client_write_shut && conn.decoy_write_shut) {
            drop(conn);
            return;
        }
        std::uint32_t client = 0;
        if (!conn.read_eof && !conn.decoy_write_shut &&
            conn.to_decoy.size() - conn.to_decoy_offset < kSpliceBuffer) client |= EPOLLIN | EPOLLRDHUP;
        if (conn.out_offset < conn.out.size()) client |= EPOLLOUT;
        // A fully shut socket reports level-triggered HUP even with no interests.
        if (client == 0) client = EPOLLET;
        set(conn, conn.fd.get(), tag(kConnKind, conn.id), conn.armed, client);
        std::uint32_t site = 0;
        if (conn.decoy_connecting) {
            site = EPOLLOUT;
        } else {
            if (!conn.decoy_eof && conn.out.size() - conn.out_offset < kSpliceBuffer) site |= EPOLLIN | EPOLLRDHUP;
            if (conn.to_decoy_offset < conn.to_decoy.size()) site |= EPOLLOUT;
        }
        if (site == 0) site = EPOLLET;
        set(conn, conn.decoy.get(), tag(kDecoyKind, conn.id), conn.decoy_armed, site);
    }

    // --- output and lifetime ---------------------------------------------------

    void flush(Conn& conn) {
        while (conn.out_offset < conn.out.size()) {
            const ssize_t sent = ::send(conn.fd.get(), conn.out.data() + conn.out_offset,
                                        conn.out.size() - conn.out_offset, MSG_NOSIGNAL);
            if (sent > 0) {
                conn.out_offset += static_cast<std::size_t>(sent);
                conn.stall_settled = false;
                if (conn.stripe) conn.stripe_tx += static_cast<std::uint64_t>(sent);
                continue;
            }
            if (sent < 0 && errno == EINTR) continue;
            if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            conn.ws_error = socket_error(conn, sent < 0 ? errno : 0, WsError::write);
            drop(conn);
            return;
        }
        detail::compact_sent(conn.out, conn.out_offset);
        if (conn.out.empty()) {
            if (conn.close_after_write) {
                drop(conn);
                return;
            }
            // Room again on the WebSocket: more downlink may follow.
            if (conn.state == Conn::State::websocket && conn.session &&
                (conn.session->logic->has_downlink() || conn.session->logic->has_orphans())) {
                queue_pump(*conn.session);
            }
        }
        update(conn);
    }

    void update(Conn& conn) {
        if (conn.state == Conn::State::closing && !conn.close_after_write) return;
        if (conn.state == Conn::State::decoy || !conn.fd.valid()) return;
        std::uint32_t desired = 0;
        const bool h2_reading =
            conn.state == Conn::State::h2 && !conn.h2_more && (conn.out.size() - conn.out_offset) < kH2OutLimit;
        const bool reading = conn.state == Conn::State::head || conn.state == Conn::State::body ||
                             conn.state == Conn::State::parked || h2_reading ||
                             (conn.state == Conn::State::websocket && !conn.ws_has_pending);
        if (reading && !conn.read_eof && conn.in.size() < kMaxConnBuffer) desired |= EPOLLIN | EPOLLRDHUP;
        if (conn.out_offset < conn.out.size() || conn.h2_more) desired |= EPOLLOUT;
        set(conn, conn.fd.get(), tag(kConnKind, conn.id), conn.armed, desired);
    }

    void drop(Conn& conn) {
        if (conn.h2) {
            (void)::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, conn.h2->watch_fd(), nullptr);
            conn.h2.reset();
            counters.h2_live.fetch_sub(1, std::memory_order_relaxed);
        }
        if (conn.ws_h2_live) {
            conn.ws_h2_live = false;
            counters.websockets_h2_live.fetch_sub(1, std::memory_order_relaxed);
        }
        if (conn.session != nullptr) {
            SessionEntry* session = conn.session;
            conn.session = nullptr;
            if (session->parked == &conn) {
                // The grace for the next poll counts from now.
                session->parked = nullptr;
                session->last_seen = Clock::now();
            }
            if (conn.stripe) {
                conn.session = session;  // stripe_detach clears it again
                stripe_detach(*session, conn, conn.end);
            } else if (session->ws == &conn) {
                session->ws = nullptr;
                // A standby socket of an active channel was replaced by it.
                carrier_left(conn, has_carrier(*session) ? kCarrierReplaced : static_cast<std::size_t>(conn.end),
                             Clock::now());
                session->ws_error = conn.ws_error;
                if (session->resumable) {
                    // v2: the bridge reconnects within web.reconnect_grace.
                    session->carrier_end = conn.end;
                    session->last_seen = Clock::now();
                } else {
                    close_session(session->token, conn.end);  // a v1 WebSocket loss ends the session
                }
            }
        }
        if (conn.fd.valid()) {
            (void)::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, conn.fd.get(), nullptr);
            // TCP_USER_TIMEOUT (arm_user_timeout) also governs the orphaned
            // socket after close(): restore the kernel default so a peer that
            // never ACKs our FIN is bounded by tcp_orphan_retries, as the relay
            // does. A peer that sent its FIN is alive and ACKs ours promptly.
            if (!conn.via_h2 && web.stall.count() != 0 && !conn.read_eof)
                (void)io::set_tcp_user_timeout(conn.fd.get(), 0);
            conn.fd.close();
        }
        if (conn.decoy.valid()) {
            (void)::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, conn.decoy.get(), nullptr);
            conn.decoy.close();
        }
        conn.state = Conn::State::closing;
        dead.push_back(conn.id);
    }

    void reap() {
        // A pump can queue more (the core answers at once): a few rounds.
        for (int round = 0; round < 4 && (!pending_pumps.empty() || !ended_streams.empty()); ++round) {
            std::vector<std::pair<std::string, std::uint32_t>> ended;
            ended.swap(ended_streams);
            for (const auto& [token, id] : ended) {
                const auto found = sessions.find(token);
                if (found == sessions.end()) continue;
                SessionEntry& session = *found->second;
                const auto stream = session.streams.find(id);
                if (stream == session.streams.end()) continue;
                session.streams.erase(stream);
                counters.streams_live.fetch_sub(1, std::memory_order_relaxed);
                session.logic->backend_closed(id);
                queue_pump(session);
            }
            std::vector<SessionEntry*> batch;
            batch.swap(pending_pumps);
            active_reaps.push_back(&batch);
            for (SessionEntry* session : batch) {
                if (session == nullptr) continue;
                session->pump_queued = false;
                pump(*session);
            }
            active_reaps.pop_back();
        }
        // Dropping one carrier can flush another, so consume by value.
        while (!failed_watches.empty()) {
            const auto id = failed_watches.back();
            failed_watches.pop_back();
            const auto found = conns.find(id);
            if (found != conns.end() && found->second->fd.valid()) drop(*found->second);
        }
        for (const auto id : dead) conns.erase(id);
        dead.clear();
    }

    // Backstop for a frozen path: the kernel gives up on data unacknowledged
    // for three stall periods (the check below usually acts first).
    void arm_user_timeout(int fd) const {
        if (web.stall.count() == 0) return;
        const auto ms = static_cast<unsigned>(std::chrono::duration_cast<std::chrono::milliseconds>(3 * web.stall).count());
        (void)::setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, sizeof(ms));
    }

    // A frozen path: TCP has backed off (retransmissions or zero-window
    // probes) and no ACK has come for web.stall. Some mobile networks freeze a connection this
    // way, silently and in both directions; a v2 bridge resumes on a new
    // socket, which reaches us while this one would still look alive.
    bool stalled(Conn& conn, Clock::time_point now) {
        if (conn.via_h2 || conn.stall_settled) return false;
        tcp_info info{};
        socklen_t length = sizeof(info);
        counters.stall_probes.fetch_add(1, std::memory_order_relaxed);
        if (::getsockopt(conn.fd.get(), IPPROTO_TCP, TCP_INFO, &info, &length) != 0) return false;
        const TcpProgress progress{info.tcpi_backoff, info.tcpi_last_ack_recv, info.tcpi_unacked,
                                   info.tcpi_notsent_bytes,
                                   length >= offsetof(tcp_info, tcpi_notsent_bytes) + sizeof(info.tcpi_notsent_bytes)};
        if (stall_step(progress, now, conn.stall_since, web.stall)) return true;
        conn.stall_settled = stall_settled(progress, conn.stall_since);
        return false;
    }

    void drop_stalled(Clock::time_point now) {
        if (web.stall.count() == 0 || now < next_stall_check) return;
        next_stall_check = now + std::chrono::seconds(1);
        for (auto& [id, conn_ptr] : conns) {
            Conn& conn = *conn_ptr;
            // Every carrier state: a WebSocket, a held /down, and an HTTPS
            // connection between or inside requests. The decoy site's
            // connections keep their own timing.
            if (conn.state == Conn::State::decoy || conn.state == Conn::State::closing) continue;
            if (!conn.fd.valid() || !stalled(conn, now)) continue;
            counters.stalled.fetch_add(1, std::memory_order_relaxed);
            if (conn.state == Conn::State::websocket) conn.end = SessionEnd::ws_stalled;
            drop(conn);
        }
    }

    // Sample on the existing sweeps, never on a packet or stream callback.
    void publish_queue_bytes(std::uint64_t bytes) {
        if (bytes > sampled_bytes) shared.queue_bytes.fetch_add(bytes - sampled_bytes, std::memory_order_relaxed);
        if (bytes < sampled_bytes) shared.queue_bytes.fetch_sub(sampled_bytes - bytes, std::memory_order_relaxed);
        sampled_bytes = bytes;
    }

    void housekeeping(Clock::time_point now) {
        refresh_users(now);
        drop_stalled(now);
        purge_bootstraps(now);
        std::vector<std::string> expired;
        std::vector<std::string> striped;
        std::vector<std::string> to_shell;
        std::vector<std::string> shells_due;
        for (auto& [token, session] : sessions) {
#ifdef MTDD_WEBRTC
            if (session->rtc_state && session->rtc_state->active) continue;
#endif
            if (session->shell) {
                if (now - session->shell_since > web.idle_grace) shells_due.push_back(token);
                continue;
            }
            // A parked poll keeps its session (web.long_poll may exceed the grace).
            if (session->ws == nullptr && session->stripes.empty() && session->parked == nullptr &&
                now - session->last_seen > web.reconnect_grace) {
                (can_shell(*session) ? to_shell : expired).push_back(token);
            } else if (session->striped && !session->closing) {
                striped.push_back(token);
            }
        }
        for (const auto& token : striped) stripe_housekeeping(token, now);
        for (const auto& token : shells_due) end_shell(token, kShellExpired);
        for (const auto& token : to_shell) {
            const auto found = sessions.find(token);
            if (found != sessions.end() && !enter_shell(*found->second, now)) expired.push_back(token);
        }
        // Under memory pressure shells go first, oldest first.
        for (std::size_t n = 0; n < kShellEvictPerTick && !shells.empty() &&
                                (shared.queue_pressure() || shared.budget_full(index));
             ++n) {
            end_shell(shells.begin()->second, kShellEvicted);
        }
        std::uint64_t queued = 0;
        for (const auto& token : expired) {
            const auto found = sessions.find(token);
            if (found == sessions.end()) continue;
            // v2 HTTPS is resumable too. Its inactivity is not a failure of
            // the WebSocket it replaced (there may never have been one).
            close_session(token, idle_end(*found->second));
        }
        for (auto& [id, conn_ptr] : conns) {
            Conn& conn = *conn_ptr;
            if (conn.state == Conn::State::closing) continue;
            if (conn.state == Conn::State::websocket && conn.session) {
                queued += conn.out.size() - conn.out_offset + conn.ws_pending.size() + conn.in.size();
                if (conn.ws) queued += conn.ws->buffered_bytes();
            }
            if (conn.state == Conn::State::parked && now >= conn.deadline) {
                SessionEntry* session = conn.session;
                if (session != nullptr && session->parked == &conn) {
                    session->last_seen = now;
                    release_parked(*session);
                } else {
                    conn.session = nullptr;
                    answer_down_empty(conn, conn.cursor);
                }
                continue;
            }
            if (conn.state == Conn::State::head &&
                (now - conn.last_io > kHeadTimeout || now - conn.started > kHeadTimeout)) {
                drop(conn);
                continue;
            }
            if (conn.state == Conn::State::body &&
                (now - conn.last_io > kHeadTimeout || now - conn.started > kBodyTimeout)) {
                drop(conn);
                continue;
            }
            if (conn.state == Conn::State::decoy &&
                (now - conn.last_io > kDecoyIdle || (conn.client_write_shut && now >= conn.deadline))) {
                drop(conn);
                continue;
            }
            if (conn.state == Conn::State::h2) {
                if (!conn.h2->tick(now)) drop(conn);
                else drive_h2(conn);
                continue;
            }
            if (conn.state == Conn::State::websocket && conn.v2 && conn.session != nullptr && !conn.retired) {
                // Owed acknowledgments, and a heartbeat the bridge's watchdog
                // waits for: a silent WebSocket is a dead one to the bridge.
                // (A striped session's owed ACK goes on one socket, above.)
                SessionEntry& session = *conn.session;
                const bool data_carrier =
#ifdef MTDD_WEBRTC
                    !(session.rtc_state && session.rtc_state->active);
#else
                    true;
#endif
                // While its uplink waits for room (EPOLLIN off) the bridge
                // sees neither its send buffer drain nor an ACK: a pulse every
                // max(1 s, web.stall / 2) keeps its stall watchdog off a
                // working path (a repeated ACK only confirms again).
                const bool held = conn.ws_has_pending && web.stall.count() != 0 &&
                                  now - conn.last_tx >= std::max<Clock::duration>(
                                      std::chrono::seconds(1),
                                      std::chrono::duration_cast<std::chrono::milliseconds>(web.stall) / 2);
                if (data_carrier && ((!conn.stripe && session.logic->ack_due(0)) ||
                                     now - conn.last_tx >= web.long_poll || held)) {
                    const auto start = begin_ws_binary(conn.out);
                    session.logic->append_ack(conn.out);
                    finish_ws_binary(conn.out, start);
                    conn.last_tx = now;
                    flush(conn);
                    if (conn.state != Conn::State::websocket) continue;
                }
            }
            if (conn.state == Conn::State::websocket) {
                const auto idle = now - conn.last_rx;
                if (idle > 2 * web.long_poll) {
                    conn.end = SessionEnd::ws_ping_timeout;
                    drop(conn);
                } else if (idle > web.long_poll && !conn.ping_sent) {
                    append_ws_frame(conn.out, WsOpcode::ping, {});
                    conn.ping_sent = true;
                    flush(conn);
                }
            }
        }
        live_sessions.store(sessions.size() - std::min(sessions.size(), shells.size()), std::memory_order_relaxed);
        live_shells.store(shells.size(), std::memory_order_relaxed);
        std::uint64_t websocket = 0;
        for (const auto& [token, session] : sessions) {
            queued += session->logic->queue_bytes();
#ifdef MTDD_WEBRTC
            if (session->rtc_state) queued += session->rtc_state->incoming.size() + session->rtc_state->ack.size();
            if (session->rtc_state && session->rtc_state->active) continue;
#endif
            websocket += session->ws != nullptr || !session->stripes.empty();
        }
        publish_queue_bytes(queued);
        live_websocket.store(websocket, std::memory_order_relaxed);
    }

    // Per tick for a striped session: a socket that holds the batch the
    // client waits for first, unacknowledged past web.stripe_resend (plus
    // its bytes in flight at 32 KB/s), is taken for frozen and left; its
    // batches go again on the others. Then the owed ACK and retired sockets.
    void stripe_housekeeping(const std::string& token, Clock::time_point now) {
        const auto found = sessions.find(token);
        if (found == sessions.end()) return;
        SessionEntry& session = *found->second;
        if (const auto head = session.logic->oldest_unacked(); head && head->carrier != 0) {
            const auto inflight = static_cast<std::int64_t>(session.logic->inflight(head->carrier));
            const auto grace = web.stripe_resend + std::chrono::milliseconds(inflight * 1000 / 32768);
            if (now - head->at > grace) {
                for (Conn* conn : session.stripes) {
                    if (conn->id != head->carrier) continue;
                    counters.stripe_frozen.fetch_add(1, std::memory_order_relaxed);
                    conn->end = SessionEnd::ws_stalled;
                    drop(*conn);  // orphans its batches and queues a pump
                    break;
                }
            }
        }
        if (!session_alive(token, session)) return;
        if (session.logic->ack_due(0)) {
            std::vector<Conn*> touched;
            stripe_ack(session, touched, now);
            for (Conn* conn : touched) {
                if (conn->state == Conn::State::websocket) flush(*conn);
            }
        }
        if (session_alive(token, session)) close_retired(session, now);
    }

    Shared& shared;
    const WebConfig& web;
    GatewayDeps& deps;
    RandomBytes& random;
    TokenSigner& signer;
    const std::string& base;
    const std::vector<Net>& trusted;
    const std::unordered_set<std::string>& hosts;
    const std::unordered_set<std::string>& allowed_users;
    AtomicCounters& counters;
    std::atomic<bool>& stopping;
    const std::size_t index;
    io::UniqueFd listener;
    io::UniqueFd epoll;
    io::UniqueFd wake;
    io::UniqueFd timer;  // coalescing deadlines (web.coalesce only)
#ifdef MTDD_WEBRTC
    std::vector<rtc::Udp*> rtc_sockets;  // web.rtc_listen order; reactor 0 reads them
    io::UniqueFd rtc_timer;
    std::unordered_map<std::string, SessionEntry*> rtc_sessions;
    // rtc_tick() scheduling (see RtcState::hot): channels to visit at the
    // next tick, the ones being visited now, idle ones by deadline.
    std::vector<SessionEntry*> rtc_hot;
    std::vector<SessionEntry*> rtc_visiting;
    std::set<std::pair<Clock::time_point, SessionEntry*>> rtc_idle;
    std::vector<rtc::Peer*> rtc_ready;  // scratch for Context::take_ready
    std::unordered_map<std::uint64_t, SessionEntry*> rtc_paths;
    std::vector<RtcPacket> rtc_dtls_packets;  // guarded by adopt_mutex
    std::vector<RtcPacket> rtc_stun_packets;  // guarded by adopt_mutex
    std::vector<rtc::Udp::ReceivedPacket> rtc_rx_batch;
    std::vector<std::vector<RtcPacket>> rtc_staged_dtls;
    std::vector<std::vector<RtcPacket>> rtc_staged_stun;
#endif
    std::deque<std::pair<Clock::time_point, std::string>> holds;
    std::deque<std::pair<Clock::time_point, std::string>> bootstrap_order;
    std::uint16_t bound_port{0};
    Clock::time_point next_tick{};
    Clock::time_point next_stall_check{};
    Clock::time_point last_user_refresh{};
    bool shut{false};  // guarded by adopt_mutex for post()
    std::atomic<std::uint64_t> live_sessions{0};
    std::atomic<std::uint64_t> live_shells{0};
    // Idle-phase shells of this loop, oldest first (by shell_since).
    std::set<std::pair<Clock::time_point, std::string>> shells;
    std::uint64_t sampled_bytes{0};
    std::atomic<std::uint64_t> live_websocket{0};
    std::uint64_t next_id{16};
    std::unordered_map<std::uint64_t, std::unique_ptr<Conn>> conns;
    std::vector<std::uint64_t> dead;
    std::vector<std::uint64_t> failed_watches;
    struct ActivePump {
        SessionEntry* session;
        bool alive{true};
    };
    struct PumpGuard {
        std::vector<ActivePump*>& stack;
        ActivePump entry;
        PumpGuard(std::vector<ActivePump*>& stack_in, SessionEntry* target)
            : stack(stack_in), entry{target, true} {
            stack.push_back(&entry);
        }
        ~PumpGuard() { stack.pop_back(); }
        PumpGuard(const PumpGuard&) = delete;
        PumpGuard& operator=(const PumpGuard&) = delete;
        bool alive() const noexcept { return entry.alive; }
    };
    std::vector<ActivePump*> active_pumps;
    std::vector<std::vector<SessionEntry*>*> active_reaps;
    std::vector<SessionEntry*> pending_pumps;
    std::unordered_map<std::string, std::unique_ptr<SessionEntry>> sessions;
    // Ended sessions (bury()): ~70 bytes each, so a full table of
    // kMaxTombstones is about 1.2 MiB per loop.
    struct Tombstone {
        Clock::time_point ended{};
        SessionEnd why{SessionEnd::shutdown};
        bool returned{false};  // a gone request found it (gone_age_ms counts the first)
    };
    std::unordered_map<std::uint64_t, Tombstone> tombstones;
    std::deque<std::pair<Clock::time_point, std::uint64_t>> tomb_order;  // oldest first
    std::vector<std::pair<std::string, std::uint32_t>> ended_streams;
    std::unordered_map<std::string, Bootstrap> bootstraps;
    std::shared_ptr<const control::UserSnapshot> users_snapshot;
    bool users_dirty{true};
    std::unordered_map<std::string, Capability> capabilities;  // host "\n" capability
    std::unordered_map<std::string, std::uint64_t> user_generations;
    StringSet credential_strings;  // this host's capabilities (live tokens are in Shared)
    std::array<std::uint64_t, 64> cred_prefix_bits{};
    // Receive scratch, never zeroed: every read fills only what it returns.
    std::vector<std::uint8_t> scratch = std::vector<std::uint8_t>(std::max(kReadChunk, kMaxRelayData));
    std::mutex adopt_mutex;
    std::vector<Adopted> adopted;
};

struct Gateway::Impl {
    Impl(const Config& config, GatewayDeps deps) : shared(config, std::move(deps)) {
        std::size_t count = shared.deps.loops;
        if (count == 0) count = config.workers != 0 ? config.workers : std::thread::hardware_concurrency();
        count = std::clamp<std::size_t>(count, 1, 64);
        std::uint16_t port = config.web.listen_port;
        for (std::size_t i = 0; i < count; ++i) {
            shared.loops.push_back(std::make_unique<Loop>(shared, i, port));
            port = shared.loops.front()->bound_port;  // every loop on the first one's port
        }
    }
    Loop* loop(std::size_t index) { return index < shared.loops.size() ? shared.loops[index].get() : nullptr; }
    Shared shared;
};

Gateway::Gateway(const Config& config, GatewayDeps deps)
    : impl_(std::make_unique<Impl>(config, std::move(deps))) {}

Gateway::~Gateway() { stop(); }

WebLoopDriver Gateway::driver() {
    Impl* impl = impl_.get();
    WebLoopDriver driver;
    driver.fd = [impl](std::size_t index) {
        Loop* loop = impl->loop(index);
        return loop != nullptr ? loop->epoll.get() : -1;
    };
    driver.ready = [impl](std::size_t index) {
        if (Loop* loop = impl->loop(index); loop != nullptr && !loop->shut) loop->poll(Clock::now());
    };
    driver.tick = [impl](std::size_t index) {
        if (Loop* loop = impl->loop(index); loop != nullptr && !loop->shut) loop->tick(Clock::now());
    };
    driver.flush = [impl](std::size_t index) {
        if (Loop* loop = impl->loop(index); loop != nullptr && !loop->shut) loop->reap();
    };
    driver.stop = [impl](std::size_t index) {
        if (Loop* loop = impl->loop(index)) loop->shutdown();
    };
    driver.queued = [impl](std::size_t index) -> std::uint64_t {
        const Loop* loop = impl->loop(index);
        return loop != nullptr ? loop->sampled_bytes : 0;
    };
    return driver;
}

void Gateway::stop() noexcept {
    if (!impl_) return;
    impl_->shared.stopping.store(true);
}
std::uint16_t Gateway::port() const noexcept { return impl_->shared.loops.front()->bound_port; }

void Gateway::adopt(io::UniqueFd fd, io::Endpoint peer, bool h2) {
    auto& loops = impl_->shared.loops;
    const std::size_t pick = impl_->shared.next_adopt.fetch_add(1, std::memory_order_relaxed) % loops.size();
    Loop::Adopted item;
    item.fd = std::move(fd);
    item.peer = std::move(peer);
    item.native = true;
    item.h2 = h2;
    (void)loops[pick]->post(std::move(item));
}

GatewayCounters Gateway::counters() const {
    const auto& c = impl_->shared.counters;
    GatewayCounters out;
    out.bridge_pages = c.bridge_pages.load(std::memory_order_relaxed);
    out.sessions_created = c.sessions_created.load(std::memory_order_relaxed);
    out.queue_bytes = impl_->shared.queue_bytes.load(std::memory_order_relaxed);
    for (const auto& loop : impl_->shared.loops) {
        out.sessions_live += loop->live_sessions.load(std::memory_order_relaxed);
        out.shells_live += loop->live_shells.load(std::memory_order_relaxed);
        out.sessions_websocket += loop->live_websocket.load(std::memory_order_relaxed);
    }
    out.streams_live = c.streams_live.load(std::memory_order_relaxed);
    out.decoy_requests = c.decoy_requests.load(std::memory_order_relaxed);
    out.local_404 = c.local_404.load(std::memory_order_relaxed);
    out.stream_refused = c.stream_refused.load(std::memory_order_relaxed);
    out.native_tls = c.native_tls.load(std::memory_order_relaxed);
    out.h2_connections = c.h2_connections.load(std::memory_order_relaxed);
    out.h2_live = c.h2_live.load(std::memory_order_relaxed);
    out.websockets_h1 = c.websockets_h1.load(std::memory_order_relaxed);
    out.websockets_h2 = c.websockets_h2.load(std::memory_order_relaxed);
    out.websockets_h2_live = c.websockets_h2_live.load(std::memory_order_relaxed);
    out.handoffs = c.handoffs.load(std::memory_order_relaxed);
    out.ws_resumes = c.ws_resumes.load(std::memory_order_relaxed);
    out.ws_rotations = c.ws_rotations.load(std::memory_order_relaxed);
    out.https_resumes = c.https_resumes.load(std::memory_order_relaxed);
    out.https_returns = c.https_returns.load(std::memory_order_relaxed);
    out.shells_entered = c.shells_entered.load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < out.shell_returns.size(); ++i)
        out.shell_returns[i] = c.shell_returns[i].load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < out.shell_ends.size(); ++i)
        out.shell_ends[i] = c.shell_ends[i].load(std::memory_order_relaxed);
    out.sessions_webrtc = c.sessions_webrtc.load(std::memory_order_relaxed);
    out.rtc_offers = c.rtc_offers.load(std::memory_order_relaxed);
    out.rtc_established = c.rtc_established.load(std::memory_order_relaxed);
    out.rtc_visits = c.rtc_visits.load(std::memory_order_relaxed);
    out.rtc_fallbacks = c.rtc_fallbacks.load(std::memory_order_relaxed);
    out.rtc_returns = c.rtc_returns.load(std::memory_order_relaxed);
    out.rtc_path_moves = c.rtc_path_moves.load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < out.rtc_bridges.size(); ++i) {
        out.rtc_bridges[i] = c.rtc_bridges[i].load(std::memory_order_relaxed);
        out.rtc_bridges_live[i] = c.rtc_bridges_live[i].load(std::memory_order_relaxed);
        out.rtc_channels_live[i] = c.rtc_channels_live[i].load(std::memory_order_relaxed);
    }
    for (std::size_t i = 0; i < out.rtc_ends.size(); ++i) {
        out.rtc_setup_failures[i] = c.rtc_setup_failures[i].load(std::memory_order_relaxed);
        out.rtc_ends[i] = c.rtc_ends[i].load(std::memory_order_relaxed);
    }
#ifdef MTDD_WEBRTC
    const auto& sockets = impl_->shared.rtc_sockets;
    for (std::size_t i = 0; i < sockets.size() && i < kMaxRtcSockets; ++i) {
        out.rtc_ports[i] = sockets[i]->port();
        out.rtc_paths[i] = c.rtc_paths[i].load(std::memory_order_relaxed);
    }
#endif
    for (std::size_t i = 0; i < out.rtc_bridge_ends.size(); ++i) {
        for (std::size_t j = 0; j < out.rtc_bridge_ends[i].size(); ++j)
            out.rtc_bridge_ends[i][j] = c.rtc_bridge_ends[i][j].load(std::memory_order_relaxed);
        c.rtc_bridge_silence_ms[i].load(out.rtc_bridge_silence_ms[i]);
    }
    for (std::size_t i = 0; i < out.rtc_channel_ends.size(); ++i) {
        c.rtc_channel_ends[i].lifetime_ms.load(out.rtc_channel_ends[i].lifetime_ms);
        c.rtc_channel_ends[i].down_bytes.load(out.rtc_channel_ends[i].down_bytes);
        c.rtc_channel_ends[i].silence_ms.load(out.rtc_channel_ends[i].silence_ms);
    }
    out.stalled = c.stalled.load(std::memory_order_relaxed);
    out.stall_probes = c.stall_probes.load(std::memory_order_relaxed);
    out.stripe_sockets = c.stripe_sockets.load(std::memory_order_relaxed);
    out.stripe_retired = c.stripe_retired.load(std::memory_order_relaxed);
    out.stripe_frozen = c.stripe_frozen.load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < out.session_ends.size(); ++i) {
        out.session_ends[i] = c.session_ends[i].load(std::memory_order_relaxed);
    }
    for (std::size_t i = 0; i < out.misses.size(); ++i) out.misses[i] = c.misses[i].load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < out.ws_errors.size(); ++i)
        out.ws_errors[i] = c.ws_errors[i].load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < out.session_gone.size(); ++i)
        out.session_gone[i] = c.session_gone[i].load(std::memory_order_relaxed);
    for (std::size_t i = 0; i < out.session_gone_origin.size(); ++i) {
        for (std::size_t j = 0; j < out.session_gone_origin[i].size(); ++j) {
            for (std::size_t k = 0; k < out.session_gone_origin[i][j].size(); ++k)
                out.session_gone_origin[i][j][k] = c.session_gone_origin[i][j][k].load(std::memory_order_relaxed);
        }
    }
    for (std::size_t i = 0; i < out.resumes.size(); ++i) {
        for (std::size_t j = 0; j < out.resumes[i].size(); ++j)
            out.resumes[i][j] = c.resumes[i][j].load(std::memory_order_relaxed);
        c.resume_gap_ms[i].load(out.resume_gap_ms[i]);
    }
    for (std::size_t i = 0; i < out.resume_silence_ms.size(); ++i) c.resume_silence_ms[i].load(out.resume_silence_ms[i]);
    for (std::size_t i = 0; i < out.session_ms.size(); ++i) {
        c.session_ms[i].load(out.session_ms[i]);
        c.gone_age_ms[i].load(out.gone_age_ms[i]);
    }
    for (std::size_t i = 0; i < out.ws_carrier_ms.size(); ++i) c.ws_carrier_ms[i].load(out.ws_carrier_ms[i]);
    return out;
}

bool stall_step(const TcpProgress& progress, std::chrono::steady_clock::time_point now,
                std::chrono::steady_clock::time_point& since, std::chrono::seconds stall) {
    if (progress.backoff == 0 || progress.last_ack_ms < 1000) {
        since = {};
        return false;
    }
    if (since == std::chrono::steady_clock::time_point{}) {
        since = now;
        return false;
    }
    return now - since >= stall;
}

bool stall_settled(const TcpProgress& progress, std::chrono::steady_clock::time_point since) {
    return progress.has_notsent && progress.backoff == 0 && progress.unacked == 0 && progress.notsent == 0 &&
           since == std::chrono::steady_clock::time_point{};
}

}  // namespace mtdd::web
