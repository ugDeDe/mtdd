// mtload: multi-threaded FakeTLS/obfuscated2 client load for mtdd benchmarks.
//
// Built on tools/loadgen's wire/crypto (the same protocol code the verified
// single-threaded loadgen uses) and talks to loadgen_fake_me through mtdd in
// ME mode. One epoll loop per thread; every thread owns its sessions, each
// connection binds its own loopback source address from a pool (127.x.y.z),
// so per-address limits behave as with real clients.
//
// Modes:
//   hs        connect -> ClientHello -> verify ServerHello flight -> obfuscated2
//             init + one echo RPC (through the fake ME) -> verify -> close.
//             Closed loop (--conns in flight per thread) or open loop (--rate).
//   download  --conns sessions; each keeps --inflight download requests of
//             --size bytes outstanding (bulk server -> client).
//   upload    same with upload requests of --size bytes (ME answers an ack).
//   echo      --conns sessions, open-loop --rate echo requests/s in total of
//             --size bytes each; latency percentiles.
//   idle      open --conns sessions (handshake + one echo), then hold them.
//   mixed     sessions split echo/download/upload with think time, plus
//             --reconnect-rate session replacements per second.
//
// Verification: every response's header (magic, kind, session id, request id,
// body length) is checked; the full body is compared with the deterministic
// expected bytes every --verify-every responses (1 = all). Bulk modes reuse a
// fixed (seed, request id) per session; identical bulk replies cannot detect
// reordering. Echo requests use increasing IDs.
//
// Output: one JSON line per second ("tick") on stdout and a final "summary".
#include "loadgen/crypto.hpp"
#include "loadgen/wire.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cinttypes>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace loadgen;
using Bytes = std::vector<std::uint8_t>;

namespace {

enum class Mode { hs, download, upload, echo, idle, mixed };
enum class Kind : std::uint8_t { echo, download, upload };

struct Options {
    std::string host{"127.0.0.1"};
    std::uint16_t port{0};
    std::string domain{"loadgen.invalid"};
    std::string secret_file;
    Mode mode{Mode::hs};
    unsigned threads{1};
    std::size_t conns{64};
    double rate{0};
    double duration{10};
    double warmup{2};
    std::uint32_t size{64};
    unsigned inflight{1};
    std::uint32_t src_base{0x7f100001U};  // 127.16.0.1
    std::uint32_t src_count{4096};
    std::uint32_t verify_every{1};
    double reconnect_rate{0};
    double ramp{0};
    std::int16_t dc{2};
    unsigned dc_count{1};
    std::size_t max_inflight_conns{0};  // hs open loop cap per thread (0 = 4096)
};

Options g_opt;
std::array<std::uint8_t, 16> g_secret{};
std::atomic<bool> g_stop{false};
std::atomic<bool> g_measure{false};
std::atomic<bool> g_failed{false};

std::uint64_t now_ns() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<std::uint64_t>(ts.tv_nsec);
}

struct Counters {
    std::atomic<std::uint64_t> hs_ok{0}, hs_fail{0}, connect_fail{0}, timeouts{0};
    std::atomic<std::uint64_t> integrity{0}, closed_early{0}, dropped{0};
    std::atomic<std::uint64_t> rx_payload{0}, tx_payload{0}, responses{0}, requests{0};
    std::atomic<std::uint64_t> sessions_ready{0}, full_verified{0}, reconnects{0};
};

struct alignas(64) ThreadState {
    Counters c;
    std::vector<std::uint32_t> lat_us;  // samples inside the measure window
    std::string last_error;
    std::mutex error_mutex;
};

std::vector<std::unique_ptr<ThreadState>> g_threads;

void note_error(ThreadState& ts, const std::string& what) {
    std::lock_guard lock(ts.error_mutex);
    ts.last_error = what;
}

struct Buffer {
    Bytes data;
    std::size_t head{0};
    std::size_t size() const { return data.size() - head; }
    bool empty() const { return size() == 0; }
    std::span<const std::uint8_t> view() const {
        return std::span<const std::uint8_t>(data).subspan(head);
    }
    void consume(std::size_t n) {
        head += n;
        if (head == data.size()) {
            data.clear();
            head = 0;
        } else if (head > 65536 && head * 2 > data.size()) {
            data.erase(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(head));
            head = 0;
        }
    }
    void append(std::span<const std::uint8_t> bytes) { data.insert(data.end(), bytes.begin(), bytes.end()); }
};

struct Pending {
    std::uint32_t rid;
    std::uint64_t sent_ns;
    Kind kind;
};

struct Session {
    enum class State { connecting, hello, ready, closed } state{State::connecting};
    int fd{-1};
    std::size_t slot{0};
    Kind kind{Kind::echo};
    Buffer in, plain, out;
    std::array<std::uint8_t, 32> digest{};
    std::optional<wire::ClientObfuscation> obf;
    std::uint64_t session_id{0};
    std::uint64_t seed{0};
    std::uint32_t next_rid{1};
    std::deque<Pending> pending;
    std::uint64_t start_ns{0};
    std::uint64_t deadline_ns{0};
    std::uint64_t next_send_ns{0};
    bool want_out{false};
    bool ready_counted{false};
    std::uint64_t verify_counter{0};
};

constexpr std::size_t kMaxRecord = 16384;

class Worker {
public:
    Worker(unsigned index, ThreadState& ts) : index_(index), ts_(ts) {
        epfd_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (epfd_ < 0) throw std::runtime_error(std::strerror(errno));
        rng_ = 0x9e3779b97f4a7c15ULL * (index + 1);
        src_cursor_ = index * 7919U;
    }
    ~Worker() {
        for (auto& session : sessions_) {
            if (session && session->fd >= 0) ::close(session->fd);
        }
        ::close(epfd_);
    }

    void run() {
        const std::uint64_t t0 = now_ns();
        const bool hs = g_opt.mode == Mode::hs;
        const std::size_t per_thread = hs ? g_opt.conns
                                          : g_opt.conns / g_opt.threads +
                                                (index_ < g_opt.conns % g_opt.threads ? 1 : 0);
        const double thread_rate = g_opt.rate / g_opt.threads;
        std::vector<epoll_event> events(512);
        std::uint64_t started_open = 0;   // hs open loop
        std::uint64_t echo_sent = 0;      // echo open loop
        std::uint64_t reconnect_done = 0;
        std::size_t rr = 0;
        while (!g_stop.load(std::memory_order_relaxed)) {
            const std::uint64_t now = now_ns();
            const double elapsed = static_cast<double>(now - t0) / 1e9;
            if (hs) {
                if (g_opt.rate > 0) {
                    const auto due = static_cast<std::uint64_t>(elapsed * thread_rate);
                    const std::size_t cap = g_opt.max_inflight_conns ? g_opt.max_inflight_conns : 4096;
                    while (started_open < due) {
                        ++started_open;
                        if (live_ >= cap) {
                            ts_.c.dropped.fetch_add(1, std::memory_order_relaxed);
                            continue;
                        }
                        open_session(Kind::echo, now);
                    }
                } else {
                    // Bound retries even when socket() or bind() keeps failing.
                    const auto missing = per_thread - live_;
                    for (std::size_t i = 0; i < missing; ++i) open_session(Kind::echo, now);
                }
            } else {
                // Ramp sessions in.
                std::size_t want = per_thread;
                if (g_opt.ramp > 0 && elapsed < g_opt.ramp) {
                    want = static_cast<std::size_t>(static_cast<double>(per_thread) * elapsed / g_opt.ramp);
                }
                std::size_t opened_now = 0;
                while (live_ < want && opened_now < 256) {
                    open_session(kind_for(opened_total_), now);
                    ++opened_now;
                }
                if (g_opt.mode == Mode::mixed && g_opt.reconnect_rate > 0) {
                    const auto due = static_cast<std::uint64_t>(elapsed * g_opt.reconnect_rate / g_opt.threads);
                    while (reconnect_done < due) {
                        ++reconnect_done;
                        // Replace a random ready session.
                        if (!sessions_.empty()) {
                            auto& victim = sessions_[next_rand() % sessions_.size()];
                            if (victim && victim->state == Session::State::ready && victim->pending.empty()) {
                                ts_.c.reconnects.fetch_add(1, std::memory_order_relaxed);
                                close_session(*victim);
                            }
                        }
                    }
                }
                if (g_opt.mode == Mode::echo && g_opt.rate > 0) {
                    const auto due = static_cast<std::uint64_t>(elapsed * thread_rate);
                    std::size_t guard = 0;
                    while (echo_sent < due && !sessions_.empty()) {
                        ++echo_sent;
                        bool sent = false;
                        for (std::size_t tries = 0; tries < sessions_.size() && !sent; ++tries) {
                            rr = (rr + 1) % sessions_.size();
                            auto& candidate = sessions_[rr];
                            if (candidate && candidate->state == Session::State::ready &&
                                candidate->pending.size() < 64) {
                                send_request(*candidate, Kind::echo, now);
                                flush(*candidate);
                                sent = true;
                            }
                        }
                        if (!sent) ts_.c.dropped.fetch_add(1, std::memory_order_relaxed);
                        if (++guard > 100000) break;
                    }
                }
                if (g_opt.mode == Mode::mixed) service_mixed(now);
            }
            if (now - last_timeout_scan_ > 200000000ULL) {
                last_timeout_scan_ = now;
                scan_timeouts(now);
            }
            const int timeout = (g_opt.rate > 0 || g_opt.mode == Mode::mixed) ? 1 : 50;
            const int n = ::epoll_wait(epfd_, events.data(), static_cast<int>(events.size()), timeout);
            if (n < 0 && errno != EINTR) throw std::runtime_error(std::strerror(errno));
            for (int i = 0; i < n; ++i) {
                auto* session = static_cast<Session*>(events[static_cast<std::size_t>(i)].data.ptr);
                const std::uint32_t ev = events[static_cast<std::size_t>(i)].events;
                if (session->state == Session::State::closed) continue;
                if (session->state == Session::State::connecting) {
                    if (ev & (EPOLLOUT | EPOLLERR | EPOLLHUP)) on_connected(*session);
                    continue;
                }
                if (ev & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) on_readable(*session);
                if (session->state != Session::State::closed && (ev & EPOLLOUT)) flush(*session);
            }
            reap();
        }
    }

private:
    std::uint64_t next_rand() {
        rng_ ^= rng_ << 13;
        rng_ ^= rng_ >> 7;
        rng_ ^= rng_ << 17;
        return rng_;
    }

    Kind kind_for(std::uint64_t n) const {
        switch (g_opt.mode) {
            case Mode::download: return Kind::download;
            case Mode::upload: return Kind::upload;
            case Mode::mixed: {
                const auto k = n % 10;
                if (k < 5) return Kind::echo;
                if (k < 8) return Kind::download;
                return Kind::upload;
            }
            default: return Kind::echo;
        }
    }

    std::uint32_t next_source() {
        const std::uint32_t offset = src_cursor_++ % g_opt.src_count;
        std::uint32_t address = g_opt.src_base + offset;
        // Avoid x.y.z.0 and x.y.z.255.
        if ((address & 0xff) == 0) address += 1;
        if ((address & 0xff) == 255) address -= 1;
        return address;
    }

    void open_session(Kind kind, std::uint64_t now) {
        auto session = std::make_unique<Session>();
        session->kind = kind;
        session->start_ns = now;
        session->deadline_ns = now + 10000000000ULL;
        session->session_id = (static_cast<std::uint64_t>(index_) << 48) ^ (++session_counter_) ^ 0x5a5a000000000000ULL;
        session->seed = 0x1234567ULL + (static_cast<std::uint64_t>(kind) << 8);
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            ts_.c.connect_fail.fetch_add(1, std::memory_order_relaxed);
            note_error(ts_, std::string("socket: ") + std::strerror(errno));
            return;
        }
        const int one = 1;
        ::setsockopt(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &one, sizeof(one));
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(next_source());
        sockaddr_in remote{};
        remote.sin_family = AF_INET;
        remote.sin_port = htons(g_opt.port);
        ::inet_pton(AF_INET, g_opt.host.c_str(), &remote.sin_addr);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
            ts_.c.connect_fail.fetch_add(1, std::memory_order_relaxed);
            note_error(ts_, std::string("bind: ") + std::strerror(errno));
            ::close(fd);
            return;
        }
        const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&remote), sizeof(remote));
        if (rc != 0 && errno != EINPROGRESS) {
            ts_.c.connect_fail.fetch_add(1, std::memory_order_relaxed);
            note_error(ts_, std::string("connect: ") + std::strerror(errno));
            ::close(fd);
            return;
        }
        session->fd = fd;
        Session* raw = session.get();
        raw->slot = place(std::move(session));
        Session& s = *raw;
        epoll_event event{};
        event.events = EPOLLOUT | EPOLLIN | EPOLLRDHUP;
        event.data.ptr = &s;
        if (::epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &event) != 0)
            throw std::runtime_error(std::strerror(errno));
        s.want_out = true;
        ++live_;
        ++opened_total_;
    }

    std::size_t place(std::unique_ptr<Session> session) {
        std::size_t slot;
        if (!free_.empty()) {
            slot = free_.back();
            free_.pop_back();
            sessions_[slot] = std::move(session);
        } else {
            slot = sessions_.size();
            sessions_.push_back(std::move(session));
        }
        return slot;
    }

    void set_interest(Session& s, bool want_out) {
        if (s.want_out == want_out) return;
        s.want_out = want_out;
        epoll_event event{};
        event.events = EPOLLIN | EPOLLRDHUP | (want_out ? EPOLLOUT : 0U);
        event.data.ptr = &s;
        if (::epoll_ctl(epfd_, EPOLL_CTL_MOD, s.fd, &event) != 0)
            throw std::runtime_error(std::strerror(errno));
    }

    void on_connected(Session& s) {
        int error = 0;
        socklen_t length = sizeof(error);
        if (::getsockopt(s.fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0 || error != 0) {
            ts_.c.connect_fail.fetch_add(1, std::memory_order_relaxed);
            note_error(ts_, std::string("connect completion: ") + std::strerror(error));
            fail(s);
            return;
        }
        s.state = Session::State::hello;
        const wire::RandomFn random = [](std::span<std::uint8_t> out) { crypto::random_bytes(out); };
        auto hello = wire::build_client_hello(
            g_opt.domain, g_secret,
            static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                           std::chrono::system_clock::now().time_since_epoch())
                                           .count()),
            random, false);
        s.digest = hello.masked_digest;
        s.out.append(hello.wire);
        flush(s);
    }

    void flush(Session& s) {
        while (!s.out.empty()) {
            const auto view = s.out.view();
            const ssize_t n = ::send(s.fd, view.data(), view.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n > 0) {
                s.out.consume(static_cast<std::size_t>(n));
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                set_interest(s, true);
                return;
            }
            note_error(ts_, std::string("send: ") + std::strerror(errno));
            ts_.c.closed_early.fetch_add(1, std::memory_order_relaxed);
            fail(s);
            return;
        }
        set_interest(s, false);
    }

    void wrap_records(Session& s, Bytes& frame) {
        s.obf->send.apply(frame);
        for (std::size_t offset = 0; offset < frame.size(); offset += kMaxRecord) {
            const std::size_t chunk = std::min(kMaxRecord, frame.size() - offset);
            const std::uint8_t header[5] = {0x17, 0x03, 0x03, static_cast<std::uint8_t>(chunk >> 8),
                                            static_cast<std::uint8_t>(chunk)};
            s.out.append(header);
            s.out.append(std::span<const std::uint8_t>(frame).subspan(offset, chunk));
        }
    }

    void send_request(Session& s, Kind kind, std::uint64_t now) {
        Bytes payload;
        const std::uint32_t rid = kind != Kind::echo ? 1U : s.next_rid++;
        switch (kind) {
            case Kind::echo:
                payload = wire::make_message(wire::MsgKind::echo_request, rid, s.seed,
                                             g_opt.mode == Mode::echo ? g_opt.size - wire::kPayloadHeaderSize : 24U,
                                             0, s.session_id);
                break;
            case Kind::download:
                payload = wire::make_message(wire::MsgKind::download_request, rid, s.seed, 0,
                                             g_opt.mode == Mode::mixed ? 65536U : g_opt.size, s.session_id);
                break;
            case Kind::upload: {
                const std::uint32_t len = g_opt.mode == Mode::mixed ? 16384U : g_opt.size;
                if (upload_template_.size() != wire::kPayloadHeaderSize + len) {
                    upload_template_ = wire::make_message(wire::MsgKind::upload_request, rid, s.seed, len, 0, 0);
                }
                payload = upload_template_;
                // Patch session id (bytes 32..39 little/big endian as wire writes it).
                Bytes with_id = wire::make_message(wire::MsgKind::ack, rid, s.seed, 0, 0, s.session_id);
                std::copy(with_id.begin() + 32, with_id.begin() + 40, payload.begin() + 32);
                break;
            }
        }
        Bytes frame;
        frame.reserve(payload.size() + 32);
        wire::append_transport_message(frame, payload);
        wrap_records(s, frame);
        s.pending.push_back(Pending{rid, now, kind});
        ts_.c.requests.fetch_add(1, std::memory_order_relaxed);
    }

    void on_readable(Session& s) {
        std::uint8_t buffer[65536];
        for (int rounds = 0; rounds < 16; ++rounds) {
            const ssize_t n = ::recv(s.fd, buffer, sizeof(buffer), MSG_DONTWAIT);
            if (n > 0) {
                s.in.append(std::span<const std::uint8_t>(buffer, static_cast<std::size_t>(n)));
                process(s);
                if (s.state == Session::State::closed) return;
                continue;
            }
            if (n == 0) {
                if (s.state != Session::State::closed) {
                    ts_.c.closed_early.fetch_add(1, std::memory_order_relaxed);
                    if (g_opt.mode == Mode::hs) ts_.c.hs_fail.fetch_add(1, std::memory_order_relaxed);
                    note_error(ts_, "proxy closed the connection");
                    fail(s);
                }
                return;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            ts_.c.closed_early.fetch_add(1, std::memory_order_relaxed);
            if (g_opt.mode == Mode::hs) ts_.c.hs_fail.fetch_add(1, std::memory_order_relaxed);
            note_error(ts_, std::string("recv: ") + std::strerror(errno));
            fail(s);
            return;
        }
    }

    void process(Session& s) {
        const std::uint64_t now = now_ns();
        if (s.state == Session::State::hello) {
            std::string error;
            std::size_t consumed = 0;
            const auto result = wire::verify_server_hello(g_secret, s.digest, s.in.view(), consumed, error);
            if (result == wire::HelloResult::NeedMore) return;
            if (result == wire::HelloResult::Error) {
                ts_.c.integrity.fetch_add(1, std::memory_order_relaxed);
                if (g_opt.mode == Mode::hs) ts_.c.hs_fail.fetch_add(1, std::memory_order_relaxed);
                note_error(ts_, "server hello: " + error);
                fail(s);
                return;
            }
            s.in.consume(consumed);
            const wire::RandomFn random = [](std::span<std::uint8_t> out) { crypto::random_bytes(out); };
            const auto dc = static_cast<std::int16_t>(g_opt.dc + (s.slot + index_) % g_opt.dc_count);
            s.obf.emplace(wire::make_client_obfuscation(g_secret, dc, random));
            const std::uint8_t header[5] = {0x17, 0x03, 0x03, 0x00,
                                            static_cast<std::uint8_t>(s.obf->header.size())};
            s.out.append(header);
            s.out.append(s.obf->header);
            s.state = Session::State::ready;
            // First request: one echo for every session (hs measures it; the
            // others use it to confirm the ME path before their real work).
            send_request(s, Kind::echo, now);
            flush(s);
            if (s.state == Session::State::closed) return;
        }
        while (s.state == Session::State::ready) {
            const auto view = s.in.view();
            if (view.size() < 5) return;
            const std::size_t length = (static_cast<std::size_t>(view[3]) << 8) | view[4];
            if (view.size() < 5 + length) return;
            const std::uint8_t type = view[0];
            if (type == 0x17) {
                const std::size_t old = s.plain.data.size();
                s.plain.data.insert(s.plain.data.end(), view.begin() + 5,
                                    view.begin() + static_cast<std::ptrdiff_t>(5 + length));
                s.obf->recv.apply(std::span<std::uint8_t>(s.plain.data).subspan(old));
            } else if (type == 0x15) {
                ts_.c.closed_early.fetch_add(1, std::memory_order_relaxed);
                note_error(ts_, "TLS alert");
                fail(s);
                return;
            } else if (type != 0x14) {
                ts_.c.integrity.fetch_add(1, std::memory_order_relaxed);
                note_error(ts_, "unexpected record type");
                fail(s);
                return;
            }
            s.in.consume(5 + length);
            if (type != 0x17) continue;
            std::size_t position = 0;
            const auto plain = s.plain.view();
            while (s.state == Session::State::ready) {
                Bytes message;
                std::string error;
                const auto parsed = wire::parse_transport_message(plain, position, message, 4U << 20, error);
                if (parsed == wire::ParseResult::NeedMore) break;
                if (parsed == wire::ParseResult::Error) {
                    ts_.c.integrity.fetch_add(1, std::memory_order_relaxed);
                    note_error(ts_, "transport: " + error);
                    fail(s);
                    return;
                }
                handle_message(s, message, now);
            }
            if (s.state != Session::State::ready) return;
            s.plain.consume(position);
        }
    }

    void handle_message(Session& s, std::span<const std::uint8_t> payload, std::uint64_t now) {
        wire::MessageHeader header;
        std::span<const std::uint8_t> body;
        std::string error;
        // mtdd pads server->client frames (s2c_padding_max_bytes, up to 15
        // bytes); the payload header carries the real length.
        if (payload.size() >= wire::kPayloadHeaderSize) {
            const std::size_t real = wire::kPayloadHeaderSize + wire::rd32(payload, 12);
            if (real <= payload.size() && payload.size() - real < 16) payload = payload.first(real);
        }
        if (!wire::parse_message(payload, header, body, error) || header.session_id != s.session_id ||
            header.seed != s.seed ||
            s.pending.empty() || header.request_id != s.pending.front().rid) {
            ts_.c.integrity.fetch_add(1, std::memory_order_relaxed);
            if (g_opt.mode == Mode::hs) ts_.c.hs_fail.fetch_add(1, std::memory_order_relaxed);
            note_error(ts_, "response mismatch: " + error);
            fail(s);
            return;
        }
        const Pending pending = s.pending.front();
        s.pending.pop_front();
        bool ok = true;
        const bool check_full = g_opt.verify_every <= 1 || (s.verify_counter++ % g_opt.verify_every) == 0;
        std::uint64_t useful_rx = 0, useful_tx = 0;
        switch (pending.kind) {
            case Kind::echo:
                ok = header.kind == wire::MsgKind::echo_request &&
                     payload.size() == (g_opt.mode == Mode::echo ? g_opt.size : 64U);
                if (ok && check_full) {
                    Bytes expected(body.size());
                    wire::fill_payload_body(expected, header.seed, header.request_id);
                    ok = std::equal(expected.begin(), expected.end(), body.begin());
                }
                useful_rx = useful_tx = payload.size();
                break;
            case Kind::download: {
                const std::uint32_t want = g_opt.mode == Mode::mixed ? 65536U : g_opt.size;
                ok = header.kind == wire::MsgKind::download_response && header.body_len == want &&
                     body.size() == want;
                if (ok && check_full) {
                    if (expected_download_.size() != want || expected_seed_ != header.seed) {
                        expected_download_.assign(want, 0);
                        wire::fill_payload_body(expected_download_, header.seed, header.request_id);
                        expected_seed_ = header.seed;
                    }
                    ok = std::equal(expected_download_.begin(), expected_download_.end(), body.begin());
                    if (ok) ts_.c.full_verified.fetch_add(1, std::memory_order_relaxed);
                }
                useful_rx = body.size();
                break;
            }
            case Kind::upload: {
                const std::uint32_t want = g_opt.mode == Mode::mixed ? 16384U : g_opt.size;
                ok = header.kind == wire::MsgKind::ack && header.aux == want;
                useful_tx = want;
                break;
            }
        }
        if (!ok) {
            ts_.c.integrity.fetch_add(1, std::memory_order_relaxed);
            if (g_opt.mode == Mode::hs) ts_.c.hs_fail.fetch_add(1, std::memory_order_relaxed);
            note_error(ts_, "payload verification failed");
            fail(s);
            return;
        }
        const bool measuring = g_measure.load(std::memory_order_relaxed);
        ts_.c.responses.fetch_add(1, std::memory_order_relaxed);
        ts_.c.rx_payload.fetch_add(useful_rx, std::memory_order_relaxed);
        ts_.c.tx_payload.fetch_add(useful_tx, std::memory_order_relaxed);
        if (g_opt.mode == Mode::hs) {
            ts_.c.hs_ok.fetch_add(1, std::memory_order_relaxed);
            if (measuring && (lat_tick_++ & 7) == 0) {
                ts_.lat_us.push_back(static_cast<std::uint32_t>((now - s.start_ns) / 1000));
            }
            close_session(s);
            return;
        }
        if (!s.ready_counted) {
            s.ready_counted = true;
            ts_.c.sessions_ready.fetch_add(1, std::memory_order_relaxed);
            s.next_send_ns = now;
        } else if (measuring && pending.kind == Kind::echo && g_opt.mode == Mode::echo) {
            ts_.lat_us.push_back(static_cast<std::uint32_t>((now - pending.sent_ns) / 1000));
        }
        // Bulk modes keep the pipe full.
        if (g_opt.mode == Mode::download || g_opt.mode == Mode::upload) {
            while (s.pending.size() < g_opt.inflight) send_request(s, s.kind, now);
            flush(s);
        }
    }

    void service_mixed(std::uint64_t now) {
        for (auto& session : sessions_) {
            if (!session || session->state != Session::State::ready || !session->ready_counted) continue;
            if (!session->pending.empty() || now < session->next_send_ns) continue;
            const std::uint64_t think = session->kind == Kind::echo ? 100000000ULL : 500000000ULL;
            session->next_send_ns = now + think;
            send_request(*session, session->kind, now);
            flush(*session);
        }
    }

    void scan_timeouts(std::uint64_t now) {
        for (auto& session : sessions_) {
            if (!session || session->state == Session::State::closed) continue;
            const bool hs_stuck = session->state != Session::State::ready && now > session->deadline_ns;
            const bool rpc_stuck = !session->pending.empty() && now - session->pending.front().sent_ns > 10000000000ULL;
            const bool hs_mode_stuck = g_opt.mode == Mode::hs && now > session->deadline_ns;
            if (hs_stuck || rpc_stuck || hs_mode_stuck) {
                ts_.c.timeouts.fetch_add(1, std::memory_order_relaxed);
                if (g_opt.mode == Mode::hs) ts_.c.hs_fail.fetch_add(1, std::memory_order_relaxed);
                note_error(ts_, "timeout");
                fail(*session);
            }
        }
    }

    void fail(Session& s) { close_session(s); }

    void close_session(Session& s) {
        if (s.state == Session::State::closed) return;
        s.state = Session::State::closed;
        if (s.ready_counted) ts_.c.sessions_ready.fetch_sub(1, std::memory_order_relaxed);
        ::epoll_ctl(epfd_, EPOLL_CTL_DEL, s.fd, nullptr);
        ::close(s.fd);
        s.fd = -1;
        reap_list_.push_back(s.slot);
        --live_;
    }

    void reap() {
        for (const auto slot : reap_list_) {
            sessions_[slot].reset();
            free_.push_back(slot);
        }
        reap_list_.clear();
    }

    unsigned index_;
    ThreadState& ts_;
    int epfd_{-1};
    std::uint64_t rng_;
    std::uint32_t src_cursor_;
    std::vector<std::unique_ptr<Session>> sessions_;
    std::vector<std::size_t> free_;
    std::vector<std::size_t> reap_list_;
    std::size_t live_{0};
    std::uint64_t opened_total_{0};
    std::uint64_t session_counter_{0};
    std::uint64_t last_timeout_scan_{0};
    std::uint64_t lat_tick_{0};
    Bytes upload_template_;
    Bytes expected_download_;
    std::uint64_t expected_seed_{0};
};

std::uint32_t parse_ipv4(const std::string& text) {
    in_addr address{};
    if (::inet_pton(AF_INET, text.c_str(), &address) != 1) throw std::invalid_argument("bad IPv4: " + text);
    return ntohl(address.s_addr);
}

void usage() {
    std::cerr << "mtload --port P --secret-file F --mode hs|download|upload|echo|idle|mixed\n"
                 "  [--host 127.0.0.1] [--domain D] [--threads T] [--conns N] [--rate R]\n"
                 "  [--duration S] [--warmup S] [--size B] [--inflight K] [--src-base IP]\n"
                 "  [--src-count N] [--verify-every N] [--reconnect-rate R] [--ramp S]\n"
                 "  [--max-inflight-conns N] [--dc N]\n";
}

std::array<std::uint8_t, 16> read_secret(const std::string& path) {
    std::ifstream file(path);
    std::string text;
    std::getline(file, text);
    if (text.size() != 32) throw std::invalid_argument("secret must be 32 hex chars");
    std::array<std::uint8_t, 16> out{};
    for (std::size_t i = 0; i < 16; ++i) out[i] = static_cast<std::uint8_t>(std::stoi(text.substr(i * 2, 2), nullptr, 16));
    return out;
}

struct Totals {
    std::uint64_t hs_ok, hs_fail, connect_fail, timeouts, integrity, closed_early, dropped;
    std::uint64_t rx, tx, responses, requests, ready, full_verified, reconnects;
};

Totals snapshot() {
    Totals t{};
    for (auto& ts : g_threads) {
        auto& c = ts->c;
        t.hs_ok += c.hs_ok.load();
        t.hs_fail += c.hs_fail.load();
        t.connect_fail += c.connect_fail.load();
        t.timeouts += c.timeouts.load();
        t.integrity += c.integrity.load();
        t.closed_early += c.closed_early.load();
        t.dropped += c.dropped.load();
        t.rx += c.rx_payload.load();
        t.tx += c.tx_payload.load();
        t.responses += c.responses.load();
        t.requests += c.requests.load();
        t.ready += c.sessions_ready.load();
        t.full_verified += c.full_verified.load();
        t.reconnects += c.reconnects.load();
    }
    return t;
}

double self_cpu() {
    rusage usage{};
    ::getrusage(RUSAGE_SELF, &usage);
    return static_cast<double>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) +
           static_cast<double>(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
}

void print_totals(const char* kind, double t, const Totals& d, double seconds, double cpu) {
    std::printf(
        "{\"type\":\"%s\",\"t\":%.3f,\"seconds\":%.3f,\"hs_ok\":%" PRIu64 ",\"hs_fail\":%" PRIu64
        ",\"connect_fail\":%" PRIu64 ",\"timeouts\":%" PRIu64 ",\"integrity\":%" PRIu64
        ",\"closed_early\":%" PRIu64 ",\"dropped\":%" PRIu64 ",\"rx_bytes\":%" PRIu64 ",\"tx_bytes\":%" PRIu64
        ",\"responses\":%" PRIu64 ",\"requests\":%" PRIu64 ",\"sessions_ready\":%" PRIu64
        ",\"full_verified\":%" PRIu64 ",\"reconnects\":%" PRIu64
        ",\"hs_per_s\":%.1f,\"rx_gbps\":%.3f,\"tx_gbps\":%.3f,\"resp_per_s\":%.1f,\"gen_cpu_s\":%.3f",
        kind, t, seconds, d.hs_ok, d.hs_fail, d.connect_fail, d.timeouts, d.integrity, d.closed_early,
        d.dropped, d.rx, d.tx, d.responses, d.requests, d.ready, d.full_verified, d.reconnects,
        seconds > 0 ? static_cast<double>(d.hs_ok) / seconds : 0.0,
        seconds > 0 ? static_cast<double>(d.rx) * 8 / seconds / 1e9 : 0.0,
        seconds > 0 ? static_cast<double>(d.tx) * 8 / seconds / 1e9 : 0.0,
        seconds > 0 ? static_cast<double>(d.responses) / seconds : 0.0, cpu);
}

Totals diff(const Totals& a, const Totals& b) {
    return Totals{a.hs_ok - b.hs_ok, a.hs_fail - b.hs_fail, a.connect_fail - b.connect_fail,
                  a.timeouts - b.timeouts, a.integrity - b.integrity, a.closed_early - b.closed_early,
                  a.dropped - b.dropped, a.rx - b.rx, a.tx - b.tx, a.responses - b.responses,
                  a.requests - b.requests, a.ready, a.full_verified - b.full_verified,
                  a.reconnects - b.reconnects};
}

}  // namespace

int main(int argc, char** argv) {
    try {
        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];
            auto need = [&]() -> std::string {
                if (i + 1 >= argc) throw std::invalid_argument("missing value for " + arg);
                return argv[++i];
            };
            if (arg == "--host") g_opt.host = need();
            else if (arg == "--port") g_opt.port = static_cast<std::uint16_t>(std::stoul(need()));
            else if (arg == "--domain") g_opt.domain = need();
            else if (arg == "--secret-file") g_opt.secret_file = need();
            else if (arg == "--mode") {
                const auto m = need();
                if (m == "hs") g_opt.mode = Mode::hs;
                else if (m == "download") g_opt.mode = Mode::download;
                else if (m == "upload") g_opt.mode = Mode::upload;
                else if (m == "echo") g_opt.mode = Mode::echo;
                else if (m == "idle") g_opt.mode = Mode::idle;
                else if (m == "mixed") g_opt.mode = Mode::mixed;
                else throw std::invalid_argument("unknown mode " + m);
            } else if (arg == "--threads") g_opt.threads = static_cast<unsigned>(std::stoul(need()));
            else if (arg == "--conns") g_opt.conns = std::stoul(need());
            else if (arg == "--rate") g_opt.rate = std::stod(need());
            else if (arg == "--duration") g_opt.duration = std::stod(need());
            else if (arg == "--warmup") g_opt.warmup = std::stod(need());
            else if (arg == "--size") g_opt.size = static_cast<std::uint32_t>(std::stoul(need()));
            else if (arg == "--inflight") g_opt.inflight = static_cast<unsigned>(std::stoul(need()));
            else if (arg == "--src-base") g_opt.src_base = parse_ipv4(need());
            else if (arg == "--src-count") g_opt.src_count = static_cast<std::uint32_t>(std::stoul(need()));
            else if (arg == "--verify-every") g_opt.verify_every = static_cast<std::uint32_t>(std::stoul(need()));
            else if (arg == "--reconnect-rate") g_opt.reconnect_rate = std::stod(need());
            else if (arg == "--ramp") g_opt.ramp = std::stod(need());
            else if (arg == "--max-inflight-conns") g_opt.max_inflight_conns = std::stoul(need());
            else if (arg == "--dc") g_opt.dc = static_cast<std::int16_t>(std::stoi(need()));
            else if (arg == "--dc-count") g_opt.dc_count = static_cast<unsigned>(std::stoul(need()));
            else {
                usage();
                return 2;
            }
        }
        if (g_opt.port == 0 || g_opt.secret_file.empty() || g_opt.threads == 0 ||
            g_opt.conns == 0 || g_opt.inflight == 0 || !g_opt.src_count || !g_opt.dc_count ||
            g_opt.dc_count > 6 || (parse_ipv4(g_opt.host) >> 24) != 127 ||
            (g_opt.src_base >> 24) != 127 || g_opt.src_count > 0x80000000U - g_opt.src_base ||
            !std::isfinite(g_opt.warmup) || g_opt.warmup < 0 ||
            !std::isfinite(g_opt.ramp) || g_opt.ramp < 0 ||
            !std::isfinite(g_opt.reconnect_rate) || g_opt.reconnect_rate < 0 ||
            g_opt.size > (3U << 20) || (g_opt.mode == Mode::echo && g_opt.size < wire::kPayloadHeaderSize) ||
            !std::isfinite(g_opt.duration) || g_opt.duration <= 0 ||
            !std::isfinite(g_opt.rate) || g_opt.rate < 0 || g_opt.rate > 1e7) {
            usage();
            return 2;
        }
        if (g_opt.size % 4 != 0) g_opt.size = (g_opt.size + 3) & ~3U;
        g_secret = read_secret(g_opt.secret_file);
    } catch (const std::exception& error) {
        std::cerr << "mtload: " << error.what() << "\n";
        return 2;
    }
    rlimit limit{};
    ::getrlimit(RLIMIT_NOFILE, &limit);
    limit.rlim_cur = limit.rlim_max;
    ::setrlimit(RLIMIT_NOFILE, &limit);
    std::signal(SIGPIPE, SIG_IGN);
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);

    for (unsigned i = 0; i < g_opt.threads; ++i) g_threads.push_back(std::make_unique<ThreadState>());
    std::vector<std::thread> threads;
    for (unsigned i = 0; i < g_opt.threads; ++i) {
        threads.emplace_back([i] {
            try {
                Worker worker(i, *g_threads[i]);
                worker.run();
            } catch (const std::exception& error) {
                std::cerr << "worker " << i << ": " << error.what() << "\n";
                g_failed.store(true);
                g_stop.store(true);
            }
        });
    }
    const std::uint64_t t0 = now_ns();
    auto elapsed = [&] { return static_cast<double>(now_ns() - t0) / 1e9; };
    Totals last = snapshot();
    double last_t = 0, last_cpu = self_cpu();
    Totals window_start{};
    double window_t = 0, window_cpu = 0;
    bool measuring = false;
    const double end = g_opt.warmup + g_opt.duration;
    timespec wait{0, 50000000};
    while (true) {
        siginfo_t info{};
        const int got = sigtimedwait(&signals, &info, &wait);
        const double t = elapsed();
        if (got > 0 || g_failed.load()) break;
        if (!measuring && t >= g_opt.warmup) {
            measuring = true;
            window_start = snapshot();
            window_t = t;
            window_cpu = self_cpu();
            for (auto& ts : g_threads) ts->lat_us.reserve(1 << 20);
            g_measure.store(true);
        }
        if (t - last_t >= 1.0) {
            const Totals now = snapshot();
            const double cpu = self_cpu();
            print_totals("tick", t, diff(now, last), t - last_t, cpu - last_cpu);
            std::printf("}\n");
            std::fflush(stdout);
            last = now;
            last_t = t;
            last_cpu = cpu;
        }
        if (g_opt.duration > 0 && t >= end) break;
    }
    g_measure.store(false);
    const Totals final_totals = snapshot();
    const double t_end = elapsed();
    const double cpu_end = self_cpu();
    g_stop.store(true);
    for (auto& thread : threads) thread.join();
    std::vector<std::uint32_t> lat;
    for (auto& ts : g_threads) lat.insert(lat.end(), ts->lat_us.begin(), ts->lat_us.end());
    std::sort(lat.begin(), lat.end());
    auto pct = [&](double p) -> double {
        if (lat.empty()) return 0;
        const auto index = static_cast<std::size_t>(p * static_cast<double>(lat.size() - 1));
        return lat[index];
    };
    if (!measuring) {
        window_start = Totals{};
        window_t = 0;
        window_cpu = 0;
    }
    print_totals("summary", t_end, diff(final_totals, window_start), t_end - window_t, cpu_end - window_cpu);
    std::string last_error;
    for (auto& ts : g_threads) {
        std::lock_guard lock(ts->error_mutex);
        if (!ts->last_error.empty()) last_error = ts->last_error;
    }
    for (auto& c : last_error) if (c == '"' || c == '\\') c = '\'';
    std::printf(",\"lat_samples\":%zu,\"p50_us\":%.0f,\"p95_us\":%.0f,\"p99_us\":%.0f,\"p999_us\":%.0f,"
                "\"threads\":%u,\"last_error\":\"%s\"}\n",
                lat.size(), pct(0.5), pct(0.95), pct(0.99), pct(0.999), g_opt.threads, last_error.c_str());
    std::fflush(stdout);
    return g_failed.load() ? 1 : 0;
}
