#include "internal.hpp"
#include "random.hpp"

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#ifndef TCP_SAVE_SYN
#define TCP_SAVE_SYN 27  // Linux 4.2+
#endif
#ifndef TCP_SAVED_SYN
#define TCP_SAVED_SYN 28
#endif

namespace mtdd {
namespace {

bool ascii_iequals(std::string_view left, std::string_view right) {
    if (left.size() != right.size()) return false;
    for (std::size_t i = 0; i < left.size(); ++i) {
        const auto lower = [](char value) {
            return static_cast<char>(value >= 'A' && value <= 'Z' ? value - 'A' + 'a' : value);
        };
        if (lower(left[i]) != lower(right[i])) return false;
    }
    return true;
}

// Hello SNI as grouped for the key prefilter: ASCII lowercase, one trailing
// dot dropped. Writes into `out` to reuse its storage.
void normalize_sni(std::string_view name, std::string& out) {
    if (!name.empty() && name.back() == '.') name.remove_suffix(1);
    out.assign(name);
    for (auto& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
}

// Close reason for EPOLLERR/EPOLLHUP on a client socket, named after the
// pending socket error as recv()/send() failures are: ETIMEDOUT means the
// keepalive or TCP_USER_TIMEOUT found a dead peer, any other error a reset.
control::RelayCloseReason hangup_close_reason(int fd) noexcept {
    int error = 0;
    socklen_t length = sizeof(error);
    if (fd < 0 || ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0) error = 0;
    if (error == ETIMEDOUT) return control::RelayCloseReason::client_timeout;
    if (error != 0) return control::RelayCloseReason::client_error;
    return control::RelayCloseReason::other;
}

std::uint64_t user_name_hash(std::string_view name) noexcept {
    std::uint64_t hash = 0xcbf29ce484222325ULL;
    for (const char c : name) {
        hash ^= static_cast<std::uint8_t>(c);
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

int hex_value(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

bool parse_user_secret(std::string_view hex, std::array<std::uint8_t, 16>& out) {
    if (hex.size() != 32) return false;
    for (std::size_t i = 0; i < 16; ++i) {
        const int high = hex_value(hex[i * 2]);
        const int low = hex_value(hex[i * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return true;
}

std::int64_t unix_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Hot-path scratch reset shared by the client TLS feed path. A per-record shrink
// would malloc/free (mmap/munmap above 128 KiB) for every media response; only
// >256 KiB capacity is released, down to 64 KiB kept warm. Interior buffers
// are charged to the relay budget by capacity.
// detail::trim_scratch() lives in internal.hpp, shared with the ME path.

} // namespace

namespace detail {

ClientLifecycleTelemetry& client_lifecycle_telemetry() noexcept {
    static ClientLifecycleTelemetry telemetry;
    return telemetry;
}

} // namespace detail

std::unique_ptr<Runtime::Impl::Client> Runtime::Impl::acquire_client() {
    auto& telemetry = detail::client_lifecycle_telemetry();
    if (!free_clients_.empty()) {
        Client* recycled = free_clients_.back();
        free_clients_.pop_back();
        telemetry.reuses.add(worker_index_, 1);
        if (telemetry.last_reused.load(std::memory_order_relaxed) == 0) {
            telemetry.last_reused.store(reinterpret_cast<std::uintptr_t>(recycled),
                                        std::memory_order_relaxed);
        }
        // Every reactor owns its own freelist; the published depth is the
        // process-wide sum, maintained per worker.
        telemetry.pooled.sub(worker_index_, 1);
        // recycle_client() reset this object to a fresh Client, so no reset
        // is needed here.
        return std::unique_ptr<Client>(recycled);
    }
    telemetry.allocations.add(worker_index_, 1);
    return std::make_unique<Client>();
}

void Runtime::Impl::recycle_client(std::unique_ptr<Client> client) noexcept {
    Client* raw = client.get();
    if (raw == nullptr) return;
    auto& telemetry = detail::client_lifecycle_telemetry();
    if (free_clients_.size() < client_pool_limit_) {
        try {
            // Reset to exactly a freshly constructed Client: assignment from a
            // default-constructed value destroys every owned buffer (releasing
            // vector capacity), disengages every optional, drops metrics/user
            // state and zeroes every flag. If the reset itself or the freelist
            // push throws, `raw` remains a valid Client and the unique_ptr
            // below still deletes it, so the strong guarantee is preserved.
            // Keep Client::out allocated (cleared and idle-trimmed) to avoid
            // reallocating io::ByteQueue on every accepted connection.
            LazyByteQueue kept_out;
            if (raw->out && raw->out->max_bytes() == config_.connection_queue_bytes) {
                raw->out->clear();
                raw->out->release_idle();
                kept_out = std::move(raw->out);
            }
            *raw = Client{};
            raw->out = std::move(kept_out);
            free_clients_.push_back(raw);
            client.release();
            telemetry.releases.add(worker_index_, 1);
            if (telemetry.last_recycled.load(std::memory_order_relaxed) == 0) {
                telemetry.last_recycled.store(reinterpret_cast<std::uintptr_t>(raw),
                                              std::memory_order_relaxed);
            }
            telemetry.pooled.add(worker_index_, 1);
            return;
        } catch (...) {
            // Fall through and delete instead of pooling.
        }
    }
    telemetry.discards.add(worker_index_, 1);
}

void Runtime::Impl::release_client_pool() noexcept {
    const std::size_t released = free_clients_.size();
    for (Client* client : free_clients_) delete client;
    free_clients_.clear();
    if (released != 0) {
        detail::client_lifecycle_telemetry().pooled.sub(worker_index_, released);
    }
}

void Runtime::Impl::accept_clients(Time now) {
    // Adaptive burst: the listener is level-triggered and the loop turns over
    // far more often than connections arrive, so normally one accept per event
    // is enough and the EAGAIN-only probe is skipped. A burst that fills the
    // limit doubles it for the next event once there is a backlog; a drained
    // backlog (EAGAIN) shrinks it back to one. A burst of one fills on every
    // lone connection, so it grows only on signs of a backlog: the listener
    // was ready again on the very next epoll round, and that round's
    // epoll_wait() found its events pending instead of sleeping for them.
    // Doubling it on every lone connection made every other accept4 an
    // EAGAIN-only probe at ordinary connection rates.
    const std::size_t burst = accept_burst_;
    bool drained = false;
    std::size_t accepted_now = 0;
    for (std::size_t iteration = 0; iteration < burst; ++iteration) {
        if (config_.max_connections != 0 &&
            (clients_.size() >= static_cast<std::size_t>(config_.max_connections) ||
             shared_->connections.load(std::memory_order_relaxed) >=
                 config_.max_connections)) {
            break;
        }
        // Do not accept a socket that make_client() would immediately reject
        // for lack of budget. Accept-then-close churn under a rejection storm
        // creates orphan sockets; leaving the connection in the listen backlog
        // is bounded by the listener backlog.
        if (!budget_allows(detail::kBudgetHeadroom + 8192)) break;
        sockaddr_storage address{};
        socklen_t length = sizeof(address);
        const int fd = ::accept4(listener_.get(), reinterpret_cast<sockaddr*>(&address), &length,
                                 SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            const int error = errno;
            if (error == EINTR) continue;
            if (error == EMFILE || error == ENFILE) {
                accept_fd_paused_until_ = now + std::chrono::milliseconds(100);
                break;
            }
            drained = error == EAGAIN || error == EWOULDBLOCK;
            if (drained) {
                detail::reactor_syscall_telemetry().accept_eagain.add(worker_index_, 1);
            }
            break;
        }
        ++accepted_now;
        // A backlog often already has data. Limit eager handshakes per turn
        // so a connect burst cannot monopolize an established relay's reactor.
        constexpr std::size_t kEagerReads = 8;
        io::UniqueFd owned{fd};
        auto peer = io::endpoint_from_address(&address, static_cast<std::size_t>(length));
        if (!adopt_socket(std::move(owned), std::move(peer), now, accepted_now <= kEagerReads)) break;
    }
    if (drained) {
        accept_burst_ = 1;
    } else if (accepted_now == burst) {
        if (burst > 1 || (accept_full_round_ + 1 == wait_round_ && !wait_slept_)) {
            accept_burst_ = std::min(burst * 2, detail::kAcceptBatch);
        }
        accept_full_round_ = wait_round_;
    }
    update_listener_interest();
}

bool Runtime::Impl::adopt_socket(io::UniqueFd fd, std::optional<io::Endpoint> peer,
                                 Time now, bool eager) {
    // Both accept paths share the same process-wide reservation and accounting.
    if (!shared_->try_connection(config_.max_connections)) {
        stats_.connection_rejected(control::RejectReason::overload);
        return false;
    }
    stats_.connection_accepted(worker_index_);
    auto& accepted = shared_->accepted_per_worker[worker_index_];
    accepted.store(accepted.load(std::memory_order_relaxed) + 1U, std::memory_order_relaxed);
    Client* client = nullptr;
    try {
        control::RejectReason failure = control::RejectReason::overload;
        client = make_client(std::move(fd), now, failure, std::move(peer));
        if (!client) stats_.connection_rejected(failure);
    } catch (const std::exception&) {
        // make_client unwinds the handshake slot; we still own the connection.
    }
    if (!client) {
        stats_.connection_closed(worker_index_);
        shared_->release_connection();
        return true;
    }
    client->connection_counted = true;
    if (client->hello_hold || !eager) return true;
    const auto token = client->token;
    try {
        handle_client(*client, EPOLLIN, now);
    } catch (const std::exception&) {
        close_client(token);
    }
    return true;
}

Runtime::Impl::Client* Runtime::Impl::make_client(io::UniqueFd fd, Time now,
                                                 control::RejectReason& failure,
                                                 std::optional<io::Endpoint> accepted_peer,
                                                 bool web_stream) {
    if (!budget_allows(detail::kBudgetHeadroom + 8192)) {
        failure = control::RejectReason::buffer_budget;
        return nullptr;
    }
    const auto peer = accepted_peer ? std::move(accepted_peer) : io::peer_endpoint(fd.get());
    if (!peer || peer->port == 0) {
        failure = control::RejectReason::other;
        return nullptr;
    }
    const auto protocol_peer = to_protocol_endpoint(*peer);
    if (!protocol_peer || protocol_peer->port == 0) {
        failure = control::RejectReason::other;
        return nullptr;
    }
    // With PROXY protocol only the configured fronts may connect: anyone else
    // could name an arbitrary client address in the header.
    if (config_.proxy_protocol && !web_stream &&
        std::none_of(proxy_allow_.begin(), proxy_allow_.end(), [&](const detail::WatchNet& net) {
            return detail::watch_net_contains(net, *protocol_peer);
        })) {
        failure = control::RejectReason::invalid_request;
        return nullptr;
    }
    // Reserve one process-wide handshake slot. Released by record_handshake()
    // or by close_client() when the pending flag is cleared without a result.
    if (!shared_->try_handshake(config_.max_handshakes)) {
        failure = control::RejectReason::overload;
        return nullptr;
    }
    bool handshake_reserved = true;
    const auto release_handshake = [&] {
        if (handshake_reserved) {
            handshake_reserved = false;
            shared_->release_handshake();
        }
    };

    std::unique_ptr<Client> owned;
    try {
        owned = acquire_client();
        if (!web_stream) {
            auto& hello = acquire_hs(*owned).hello;
            if (!spare_hellos_.empty()) {
                hello.swap(spare_hellos_.back());
                spare_hellos_.pop_back();
                const std::size_t cap = hello.capacity();
                spare_hellos_bytes_ = cap > spare_hellos_bytes_ ? 0 : spare_hellos_bytes_ - cap;
                reaccount_shared();
            }
            hello.reserve(512);
        }
    } catch (...) {
        release_handshake();
        throw;
    }
    owned->fd = std::move(fd);
    // Client-facing FakeTLS records are latency-sensitive and often small.
    // TCP_NODELAY, TCP_NOTSENT_LOWAT, keepalive and TCP_USER_TIMEOUT are set
    // once on the listener (setup()) and inherited by every accepted socket:
    // no per-connection setsockopt calls on the accept path.
    owned->peer = *protocol_peer;
    owned->peer_wire = owned->peer.wire20();
    owned->web_stream = web_stream;
    // Behind a PROXY-protocol front the saved SYN is the front's, not the
    // client's: no TCP fingerprint then (nor on a WEB stream's socketpair).
    if (config_.fingerprint && !config_.proxy_protocol && !web_stream) {
        std::array<std::uint8_t, 128> syn{};
        socklen_t length = sizeof(syn);
        if (::getsockopt(owned->fd.get(), IPPROTO_TCP, TCP_SAVED_SYN, syn.data(), &length) == 0) {
            acquire_hs(*owned).syn = detail::parse_saved_syn(std::span<const std::uint8_t>(syn.data(), length));
        }
    }
    owned->accepted_at = now;
    // A WEB stream has no ClientHello: its obfuscated2 init is the first byte.
    owned->phase = web_stream             ? Client::Phase::tls_handshake
                   : config_.proxy_protocol ? Client::Phase::proxy_header
                                            : Client::Phase::tls_hello;
    if (!owned->out || owned->out->max_bytes() != config_.connection_queue_bytes) {
        owned->out.emplace(config_.connection_queue_bytes);
    }
    owned->last_activity = now;
    owned->handshake_pending = true;
    // A socketless WEB stream has no TCP segments of its own to chop.
    owned->chop_left = web_stream                                    ? 0
                       : config_.server_hello_split != Config::ServerHelloSplit::off ? detail::kChopUndecided
                       : config_.server_hello_chop_bytes != 0        ? config_.server_hello_chop_limit_bytes
                                                                     : 0;

    std::uint64_t token = 0;
    Client* raw = owned.get();
    owned->deadline_kind = Client::DeadlineKind::handshake;
    try {
        token = add_target(Target{Kind::client, owned.get()});
        owned->token = token;
        clients_.emplace(token, std::move(owned));
    } catch (...) {
        if (token != 0) remove_target(token);
        release_handshake();
        throw;
    }
    ++client_count_;
    ++handshake_count_;
    handshake_reserved = false;
    try {
        const auto hold = config_.proxy_protocol || web_stream ? std::chrono::milliseconds{0}
                                                               : hello_hold_delay();
        if (web_stream) {
            // Nothing to mask: a stream that never completes its init closes
            // at handshake_timeout.
            raw->deadline_kind = Client::DeadlineKind::handshake;
            deadlines_.set(token, now + config_.handshake_timeout);
        } else if (hold.count() > 0) {
            raw->hello_hold = true;
            raw->deadline_kind = Client::DeadlineKind::hello_hold;
            deadlines_.set(token, now + hold);
        } else {
            // A zero draw from a configured range still inherited the
            // listener's minimal buffer: open the window now, without a pause
            // (left as is, the whole connection would crawl at ~1 KB per RTT).
            if (config_.hello_hold_max.count() > 0 && !config_.proxy_protocol) open_hello_window(*raw);
            arm_hello_deadlines(*raw, now);
        }
        reaccount(*raw);
        // The first receive may read ahead only where the normal ClientHello
        // parser permits it. PROXY and native TLS require exact boundaries.
        if (ring_ && !web_stream && !raw->hello_hold && !config_.proxy_protocol &&
            !shared_->web_tls && !shared_->own_tls && ring_->reading < io::ReactorRing::buffer_count &&
            budget_allows(detail::kClientReadReservation)) {
            ring_->io.receive(raw->fd.get(), token);
            ++ring_->reading;
            raw->ring_read = true;
        } else {
            update_client_interest(*raw);
        }
        if (!config_.proxy_protocol || web_stream) admit_client_peer(*raw, now);
    } catch (...) {
        // close_client() is safe here: handshake accounting is still pending and
        // no user metrics have been attached yet.
        close_client(token);
        throw;
    }
    return raw;
}

void Runtime::Impl::arm_hello_deadlines(Client& client, Time now) {
    if (masking_enabled() && config_.hello_masking_timeout.count() > 0 &&
        config_.hello_masking_timeout < config_.handshake_timeout) {
        client.deadline_kind = Client::DeadlineKind::hello_masking;
        deadlines_.set(client.token, now + config_.hello_masking_timeout);
    } else {
        client.deadline_kind = Client::DeadlineKind::handshake;
        deadlines_.set(client.token, now + config_.handshake_timeout);
    }
}

std::chrono::milliseconds Runtime::Impl::hello_hold_delay() {
    const auto low = config_.hello_hold_min.count();
    const auto high = config_.hello_hold_max.count();
    if (high <= 0) return std::chrono::milliseconds{0};
    if (high <= low) return config_.hello_hold_max;
    const auto span = static_cast<std::uint64_t>(high - low) + 1U;
    return std::chrono::milliseconds(
        low + static_cast<std::chrono::milliseconds::rep>(detail::random_u32(random_) % span));
}

void Runtime::Impl::open_hello_window(Client& client) {
    // The listener's minimal receive buffer (and the window clamp it set at
    // the handshake) were inherited; lift both so the window opens. With
    // window scale 0 the advertised window cannot exceed 64 KiB anyway.
    const int rcvbuf = 128 * 1024;
    const int clamp = 65535;
    (void)::setsockopt(client.fd.get(), SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    (void)::setsockopt(client.fd.get(), IPPROTO_TCP, TCP_WINDOW_CLAMP, &clamp, sizeof(clamp));
}

void Runtime::Impl::release_hello_hold(Client& client, Time now) {
    client.hello_hold = false;
    open_hello_window(client);
    if (client.watched) {
        watch_log(client, "hello_hold",
                  "held_ms=" + std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                  now - client.accepted_at)
                                                  .count()));
    }
    arm_hello_deadlines(client, now);
    // Level-triggered: bytes queued during the pause raise EPOLLIN at once,
    // and reading them sends the window update.
    update_client_interest(client);
}

void Runtime::Impl::admit_client_peer(Client& client, Time now) {
    for (const auto& net : watch_) {
        if (detail::watch_net_contains(net, client.peer)) {
            client.watched = true;
            break;
        }
    }
    bool repeat_visit = false;
    if (config_.suspects && !client.front_peer && !client.web_stream) {
        const auto seen = shared_->suspects.accept(client.peer, now);
        if (seen.known && config_.suspect_watch_score != 0 &&
            seen.score >= static_cast<double>(config_.suspect_watch_score) &&
            shared_->suspects.watch_budget(now)) {
            client.watched = true;  // known suspect: per-stage log (rate-limited)
        }
        repeat_visit = seen.repeat_visit;
    }
    if (client.watched) watch_accept(client, now);
    if (repeat_visit) suspect(client, control::SuspectSignal::repeat_visits);
}

void Runtime::Impl::handle_client(Client& client, std::uint32_t events, Time now) {
    if (client.phase == Client::Phase::fallback) {
        handle_fallback_client(client, events, now);
        return;
    }
    const std::uint64_t token = client.token;
    // A reset or a fully closed socket is terminal; a half-close is not.
    if ((events & (EPOLLERR | EPOLLHUP)) != 0) {
        // Linux hands out the receive queue before the error (recv returns
        // the queued bytes, then ECONNRESET/ETIMEDOUT): the last request of
        // a relayed client that came with its reset still goes upstream. A
        // paused client (EPOLLIN not armed) keeps its pause and loses it.
        if ((events & EPOLLIN) != 0 && client.phase == Client::Phase::relay) {
            read_client(client, now);
            if (find_client(token) == nullptr) return;  // read error: classified
            if (client.route == Client::Route::direct &&
                client.direct_view().flush.pending()) {
                pump_direct_c2s(client);
                if (find_client(token) == nullptr) return;
            }
        }
        close_client(token, hangup_close_reason(client.fd.get()));
        return;
    }
    if ((events & EPOLLIN) != 0) {
        read_client(client, now);
        if (find_client(token) == nullptr) return;
        if (client.phase == Client::Phase::fallback) {
            // Classification happened during this read; continue the event in
            // the fallback handler so RDHUP/OUT are not interpreted by the
            // FakeTLS drain list. EPOLLIN is spent: the hello was forwarded
            // and the masking backend is still connecting, so another
            // read would only return EAGAIN; later bytes raise EPOLLIN again.
            handle_fallback_client(client, events & ~static_cast<std::uint32_t>(EPOLLIN), now);
            return;
        }
        if (client.route == Client::Route::direct &&
            client.direct_view().flush.pending()) {
            pump_direct_c2s(client);
            if (find_client(token) == nullptr) return;
        }
    }
    if ((events & EPOLLRDHUP) != 0) {
        Client* live = find_client(token);
        if (live == nullptr) return;
        // RDHUP only says a FIN is queued. Do not latch EOF and do not disable
        // EPOLLIN until recv()==0, or a buffered tail (e.g. while budget-paused)
        // would be discarded.
        latch_fin_pending(*live, now);
    }
    if ((events & EPOLLOUT) != 0) {
        Client* live = find_client(token);
        if (live == nullptr) return;
        pump_client_out(*live, now);
        Client* after = find_client(token);
        if (after == nullptr) return;
        if (after->phase == Client::Phase::tls_front &&
            after->tls_front_done && !client_wants_write(*after)) {
            finish_tls_front(*after, now);
            return;
        }
        pump_c2s(*after, now);
        if (find_client(token) == nullptr) return;
        enqueue_ready(*after);
    }
}

bool Runtime::Impl::client_may_read(Client& client, Time now) {
    if (client.draining || client.budget_paused || client.read_eof || client.close_requested) return false;
    if (client.tls_front_done) return false;  // waiting for client.out to drain before kTLS
    if (!client.held_server_hello_empty()) {
        // Released by its deadline. Stop the level-triggered EPOLLIN that
        // update_client_interest() left armed while the client was quiet.
        if (!client.held_input_seen) {
            client.held_input_seen = true;
            update_client_interest(client);
        }
        return false;
    }
    if (client.hello_hold) return false;  // released by its deadline
    if (client.c2s_backpressured) return false;  // resumed by flush_direct()/pump_c2s()
    if (client.rate_pause_c2s) return false;  // resumed by process_rate_resumes()
    if (client.rate_pause_s2c && client.route != Client::Route::direct) return false;
    if (client.phase == Client::Phase::relay && client.rate_up() != 0 &&
        rate_gate(client, control::Direction::client_to_server, now)) {
        return false;
    }
    const bool fits = client.pipe ? budget_allows_without_web(detail::kClientReadReservation)
                                  : budget_allows(detail::kClientReadReservation);
    if (!fits) {
        client.budget_paused = true;
        if (client.phase != Client::Phase::relay) client.handshake_budget_stalled = true;
        paused_clients_.push_back(client.token);
        stats_.add_backpressure(control::Direction::client_to_server);
        note_budget_refusal(control::BudgetRefusal::client_read);
        update_client_interest(client);
        return false;
    }
    return true;
}

void Runtime::Impl::read_client(Client& client, Time now) {
    // The event was collected before the ring took over this socket, whose
    // read may already hold the bytes in front of those left in the kernel.
    if (client.ring_read) return;
    if (!client_may_read(client, now)) return;
    const std::uint64_t token = client.token;
    std::size_t read_batch = client_relay_read_batch(client);
    if (read_batch > detail::kReadBatch) {
        const std::size_t need = read_batch + detail::kBudgetHeadroom / 2 + 8U * 1024U;
        if (!(client.pipe ? budget_allows_without_web(need) : budget_allows(need))) {
            read_batch = detail::kReadBatch;
        }
    }
    std::size_t total = 0;
    while (total < read_batch) {
        std::size_t limit = read_batch - total;
        if (client.phase == Client::Phase::proxy_header) {
            // v2 is read exactly; v1 at most up to kProxyHeaderV1Max bytes,
            // which is less than the shortest header plus ClientHello, so a
            // v1 over-read never passes the end of the ClientHello.
            const auto scan = protocol::scan_proxy_header(client.hello_view());
            limit = scan.status == protocol::ProxyHeaderScan::Status::NeedMoreData
                        ? std::min(limit, scan.want)
                        : 0;
            if (limit == 0) break;
        } else if (client.phase == Client::Phase::tls_front) {
            // Never past the end of a record: when the handshake completes
            // no client byte may be left outside the kernel's record layer.
            const std::size_t want = detail::tls_record_want(client.hello_view());
            if (want == 0) {
                if (client.tls_front_own) {
                    stats_.own_tls(control::WebTlsResult::tls_failed);
                } else {
                    stats_.web_tls(control::WebTlsResult::tls_failed);
                }
                close_client(token, false);
                return;
            }
            limit = std::min(limit, want);
        } else if (client.phase == Client::Phase::tls_hello) {
            // Read up to a full ClientHello in one recv() instead of a 5-byte
            // record header followed by its body. Any trailing pipelined bytes
            // (e.g. CCS/AppData) are split off in process_client_hello().
            const auto& hello = client.hello_view();
            const auto scan = protocol::scan_client_hello(hello);
            if (scan.status == protocol::HelloStatus::NeedMoreData) {
                constexpr std::size_t kHelloCap =
                    protocol::kFakeTlsMaxClientHello + 5U * protocol::kFakeTlsMaxHelloRecords;
                // Native TLS needs exact record boundaries for routing and
                // the later handoff of the socket to kTLS.
                const auto want = shared_->web_tls || shared_->own_tls
                                      ? scan.want : kHelloCap - hello.size();
                limit = std::min(limit, want);
            } else if (scan.status == protocol::HelloStatus::NotTls &&
                       (config_.modes & kModeDd) != 0 &&
                       hello.size() < protocol::kObfuscationHandshakeSize &&
                       protocol::may_be_obfuscation_handshake(hello)) {
                // Mode dd: not TLS, so up to the end of the obfuscated2 header
                // (unless its first bytes already rule one out).
                limit = std::min(detail::kReadBatch - total,
                                 protocol::kObfuscationHandshakeSize - hello.size());
            } else {
                limit = 0;
            }
            if (limit == 0) break;
        }
        if (limit > read_buffer_.size()) limit = read_buffer_.size();
        const ssize_t received = ::recv(client.fd.get(), read_buffer_.data(), limit, MSG_DONTWAIT);
        if (received > 0) {
            const auto bytes = static_cast<std::size_t>(received);
            total += bytes;
            touch(client, now);
            const bool reading_hello = client.phase == Client::Phase::tls_hello ||
                                       client.phase == Client::Phase::proxy_header;
            consume_client_bytes(client, std::span<const std::uint8_t>(read_buffer_).first(bytes),
                                 now);
            if (find_client(token) == nullptr) return;
            if (client.phase == Client::Phase::fallback) return;
            // The ClientHello was classified and answered: the client waits
            // for that answer, so probing on would only return EAGAIN. Bytes
            // it sent anyway raise EPOLLIN again (level-triggered).
            if (reading_hello && client.phase != Client::Phase::tls_hello &&
                client.phase != Client::Phase::proxy_header) {
                break;
            }
            // The ServerHello is held back or TLS front handshake finished: read nothing more.
            if (!client.held_server_hello_empty() || client.tls_front_done) break;
            // Leave the rest in the kernel once the upstream queue is full or closing.
            if (client.rate_pause_c2s || client.c2s_backpressured || client.close_requested) break;
            // A short read drained the socket. The listener is level-triggered
            // and EPOLLIN stays armed until recv()==0, so new bytes or a FIN
            // raise another event; probing again only returned EAGAIN (~40% of
            // all recv calls under load).
            if (bytes < limit) break;
        } else if (received == 0) {
            latch_read_eof(client, now);
            return;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            detail::reactor_syscall_telemetry().recv_eagain.add(worker_index_, 1);
            break;
        } else {
            close_client(token, errno == ETIMEDOUT ? control::RelayCloseReason::client_timeout
                                                   : control::RelayCloseReason::client_error);
            return;
        }
    }
    (void)ring_goes_quiet(client, total);
    reaccount(client);
    update_client_interest(client);
}

void Runtime::Impl::consume_client_bytes(Client& client,
                                         std::span<const std::uint8_t> wire, Time now) {
    if (client.phase == Client::Phase::proxy_header) {
        auto& hello = acquire_hs(client).hello;
        hello.insert(hello.end(), wire.begin(), wire.end());
        consume_proxy_header(client, now);
        return;
    }
    if (client.phase == Client::Phase::tls_hello) {
        auto& hello = acquire_hs(client).hello;
        hello.insert(hello.end(), wire.begin(), wire.end());
        classify_client_hello(client, now);
        return;
    }
    if (client.phase == Client::Phase::tls_front) {
        auto& hello = acquire_hs(client).hello;
        hello.insert(hello.end(), wire.begin(), wire.end());
        feed_tls_front(client, now);
        return;
    }
    feed_client_tls(client, wire, now);
}

void Runtime::Impl::consume_proxy_header(Client& client, Time now) {
    auto& hello = acquire_hs(client).hello;
    const auto scan = protocol::scan_proxy_header(hello);
    if (scan.status == protocol::ProxyHeaderScan::Status::NeedMoreData) {
        reaccount(client);
        return;
    }
    if (scan.status == protocol::ProxyHeaderScan::Status::Invalid) {
        reject_close(client, control::RejectReason::invalid_request,
                     control::HandshakeResult::failure);
        return;
    }
    if (scan.source) {
        client.peer = *scan.source;
        client.peer_wire = client.peer.wire20();
    } else {
        client.front_peer = true;  // LOCAL / UNKNOWN: keep the socket peer
    }
    hello.erase(hello.begin(), hello.begin() + static_cast<std::ptrdiff_t>(scan.length));
    client.phase = Client::Phase::tls_hello;
    const std::uint64_t token = client.token;
    admit_client_peer(client, now);
    if (find_client(token) == nullptr) return;
    if (client.hello_empty()) {
        reaccount(client);
        return;
    }
    classify_client_hello(client, now);
}

void Runtime::Impl::classify_client_hello(Client& client, Time now) {
    hello_last_revoked_ = kNoRevoked;
    auto& hello = acquire_hs(client).hello;
    const auto scan = protocol::scan_client_hello_prefix(hello);
    // Mode dd: a plain obfuscated2 client sends its 64-byte header at once. A
    // start no Telegram client sends (an HTTP request, say) goes to the site
    // right away, as it does without dd, instead of waiting for 64 bytes
    // until hello_masking_timeout: a real site answers such a probe at once.
    if (scan.status == protocol::HelloStatus::NotTls && (config_.modes & kModeDd) != 0 &&
        protocol::may_be_obfuscation_handshake(hello)) {
        if (hello.size() < protocol::kObfuscationHandshakeSize) {
            reaccount(client);
            return;
        }
        if (accept_raw_client(client, now)) return;
    }
    if (scan.status == protocol::HelloStatus::NotTls ||
        scan.status == protocol::HelloStatus::Invalid) {
        // Not a ClientHello, split or not. Masking gets the bytes exactly
        // as they arrived; the SNI target comes from the reassembly.
        const bool tls = scan.status == protocol::HelloStatus::Invalid;
        const auto reassembled = protocol::reassemble_client_hello(hello);
        if (client.watched) watch_hello(client, tls ? reassembled : hello);
        if (tls) {
            suspect(client, control::SuspectSignal::junk);  // malformed record(s)
        } else if (hello_last_revoked_ == kNoRevoked) {
            suspect_first_bytes(client);  // (a revoked dd secret is a former user)
        }
        if (masking_enabled()) {
            const auto original = std::move(hello);
            hello.clear();
            start_fallback(client, original, now, reassembled);
            return;
        }
        reject_close(client, control::RejectReason::auth_failed,
                     control::HandshakeResult::failure);
        return;
    }
    if (scan.status == protocol::HelloStatus::Ok) {
        const std::uint64_t token = client.token;
        process_client_hello(client, now, scan);
        reaccount_shared();
        if (clients_.find(token) == clients_.end()) return;
    }
    reaccount(client);
}

void Runtime::Impl::process_client_hello(Client& client, Time now,
                                         const protocol::ClientHelloScan& scan) {
    // Keep ownership local even if a callback closes/recycles this client.
    // Retain at most one ordinary hello per reactor for the next accept.
    auto& hello = acquire_hs(client).hello;
    auto original = std::move(hello);
    struct ReturnHello {
        Impl& impl;
        protocol::Bytes& bytes;
        ~ReturnHello() {
            const std::size_t cap = bytes.capacity();
            if (cap != 0 && cap <= protocol::kFakeTlsMaxClientHello &&
                impl.spare_hellos_.size() < kMaxSpareHellos) {
                try {
                    bytes.clear();
                    impl.spare_hellos_.push_back(std::move(bytes));
                    impl.spare_hellos_bytes_ += cap;
                    impl.reaccount_shared();
                } catch (...) {
                }
            }
        }
    } return_hello{*this, original};
    hello.clear();
    const std::uint64_t token = client.token;
    // A ClientHello split over several records is authenticated, replay-keyed
    // and served as the single record the client signed. Masking still gets
    // `original` exactly as it arrived.
    std::vector<std::uint8_t> reassembled;
    const std::span<const std::uint8_t> wire(original);
    auto record = wire.first(scan.wire_size);
    if (scan.records > 1) {
        reassembled = protocol::reassemble_client_hello(record);
        record = reassembled;
    }

    if (record.size() < 5 || record[0] != 0x16 || record[1] != 0x03 ||
        (record[2] != 0x01 && record[2] != 0x03)) {
        if (masking_enabled()) {
            start_fallback(client, original, now, record);
            return;
        }
        reject_close(client, control::RejectReason::auth_failed,
                     control::HandshakeResult::failure);
        return;
    }
    const std::size_t record_length =
        (static_cast<std::size_t>(record[3]) << 8) | record[4];
    if (record_length < 100 || record_length > protocol::kFakeTlsMaxClientHello) {
        if (masking_enabled()) {
            start_fallback(client, original, now, record);
            return;
        }
        reject_close(client, control::RejectReason::auth_failed,
                     control::HandshakeResult::failure);
        return;
    }

    if (client.watched) watch_hello(client, record);
    protocol::ClientHelloInfo info;
    const control::UserRecord* user = nullptr;
    const protocol::crypto::HmacSha256Key* matched_hmac_key = nullptr;
    std::shared_ptr<control::UserMetrics> matched_metrics;
    // A refused replay gets what any unauthenticated visitor gets (the real
    // site), with the same accounting as a close. The replay result is recorded
    // first: start_fallback() records a pending handshake as failure.
    const auto refuse_replay = [&](control::RejectReason reason) {
        if (!masking_enabled()) {
            reject_close(client, reason, control::HandshakeResult::replay);
            return;
        }
        record_handshake(client, control::HandshakeResult::replay);
        stats_.connection_rejected(reason);
        if (client.watched) {
            watch_log(client, "reject", std::string("reason=") + control::to_string(reason));
        }
        start_fallback(client, original, now, record);
    };
    std::optional<std::int64_t> clock_skew;
    if (!authenticate_hello(client, record, now, info, user, matched_hmac_key, matched_metrics,
                            clock_skew)) {
        std::array<std::uint8_t, 32> digest{};
        if (clock_skew) std::copy_n(record.begin() + 11, digest.size(), digest.begin());
        if (clock_skew && !shared_->skew_seen.insert(digest, now)) {
            // The same signed random again, outside the window: a stale replay
            // (older than the replay cache), refused like an in-window one.
            if (client.watched) watch_log(client, "auth", "result=replay");
            record_ja4(client, record, control::Ja4Outcome::replay);
            suspect(client, control::SuspectSignal::junk);
            shared_->replay_rejected_per_worker[worker_index_].fetch_add(
                1, std::memory_order_relaxed);
            refuse_replay(control::RejectReason::auth_failed);
            return;
        }
        // A revoked secret: a former user's device (counted and logged by
        // note_revoked_hello), never scored as a suspect.
        const bool revoked = hello_last_revoked_ != kNoRevoked;
        // JA4 after the HMAC outcome is known, never before: a failed hello
        // is fingerprinted only within the sampling budget (record_ja4).
        record_ja4(client, record,
                   clock_skew              ? control::Ja4Outcome::clock_skew
                   : hello_last_throttled_ ? control::Ja4Outcome::throttled
                                           : control::Ja4Outcome::unauthenticated);
        if (clock_skew) {
            // The secret matched, only the client clock is off: a mis-clocked
            // user, not a guess. Counted by skew, never scored as suspect.
            stats_.hello_clock_skew(*clock_skew);
            if (client.watched) {
                watch_log(client, "auth", "result=clock_skew skew=" + std::to_string(*clock_skew) +
                                              "s user=" + user->name);
            }
        } else if (client.watched && !revoked) {
            watch_log(client, "auth", "result=bad_secret");
        }
        std::optional<std::string> matched_domain;
        if (config_.suspects && !clock_skew && !revoked && !web_host_hello(record)) {
            // E: someone who knows our domain but not a valid secret. (A WEB
            // host's ordinary TLS clients are the WEB proxy's users.)
            const auto sni = protocol::client_hello_sni(record);
            matched_domain = sni ? domain_for_sni(*sni) : std::string{};
            const bool ours = !matched_domain->empty();
            client.tls_template = detail::classify_client_hello(record);
            if (config_.fingerprint) {
                client.platform = detail::classify_platform(
                    client.hs ? client.hs->syn : detail::SynPrint{}, client.tls_template);
            }
            suspect(client, ours ? control::SuspectSignal::wrong_secret : control::SuspectSignal::junk,
                    sni ? std::string_view(*sni) : std::string_view{});
        }
        if (masking_enabled()) {
            start_fallback(client, original, now, record, std::move(matched_domain));
            return;
        }
        reject_close(client, control::RejectReason::auth_failed,
                     control::HandshakeResult::failure);
        return;
    }
    // Shadow ban: a known checker gets what any unauthenticated visitor gets
    // (the real site), so its list marks this proxy dead. No RST, no refusal.
    if (suspect_shadow_ban(client, now)) {
        record_ja4(client, record, control::Ja4Outcome::unauthenticated);
        if (masking_enabled()) {
            start_fallback(client, original, now, record);
            return;
        }
        reject_close(client, control::RejectReason::auth_failed,
                     control::HandshakeResult::failure);
        return;
    }

    // The replay cache starts empty on every start: a hello signed before
    // this process started (still inside the clock-skew window right after a
    // restart) may be a capture replayed against the fresh cache. It gets the
    // real site, like any replay. Only hellos from the skew window before the
    // start are affected, i.e. at most the first client_clock_skew_seconds of
    // uptime, and a client then simply reconnects.
    if (config_.client_clock_skew_seconds != 0 &&
        static_cast<std::int64_t>(info.timestamp) < shared_->started_unix) {
        if (client.watched) watch_log(client, "auth", "result=replay_before_start");
        record_ja4(client, record, control::Ja4Outcome::replay);
        shared_->replay_rejected_per_worker[worker_index_].fetch_add(
            1, std::memory_order_relaxed);
        refuse_replay(control::RejectReason::auth_failed);
        return;
    }
    // Replay is checked on the authenticated canonical HMAC before any
    // ServerHello bytes are produced or the ClientHello reaches FakeTLS. The
    // cache is shared by all reactors, so a hello observed by one reactor is
    // rejected by every other one.
    // A full bucket evicts its soonest-expiring entry instead of refusing the
    // handshake, so a flood of valid hellos cannot lock other users out.
    const auto outcome = shared_->replay.insert(info.canonical_hmac, now);
    if (outcome == detail::ReplayCache::Outcome::evicted) stats_.replay_cache_evicted();
    if (outcome == detail::ReplayCache::Outcome::duplicate) {
        if (client.watched) watch_log(client, "auth", "result=replay");
        record_ja4(client, record, control::Ja4Outcome::replay);
        suspect(client, control::SuspectSignal::junk);
        shared_->replay_rejected_per_worker[worker_index_].fetch_add(
            1, std::memory_order_relaxed);
        refuse_replay(control::RejectReason::auth_failed);
        return;
    }
    note_hello_success(client, *user);
    record_ja4(client, record, control::Ja4Outcome::authenticated);

    if (client.phase != Client::Phase::tls_hello) return;
    if (config_.fingerprint || config_.suspects) {
        client.tls_template = detail::classify_client_hello(record);
    }
    if (config_.fingerprint) {
        client.platform = detail::classify_platform(
            client.hs ? client.hs->syn : detail::SynPrint{}, client.tls_template);
    }
    client.user_name = user->name;
    client.auth_at = now;
    client.canary = user->policy.canary;
    if (client.canary) {
        const auto sni = protocol::client_hello_sni(record);
        suspect(client, control::SuspectSignal::canary,
                sni ? std::string_view(*sni) : std::string_view{});
    }
    if (client.watched) {
        watch_log(client, "auth", "result=ok user=" + user->name +
                                      " platform=" + detail::platform_name(client.platform));
    }
    if (!admit_user(client, *user, now, std::move(matched_metrics))) return;
    begin_client_tls(client, *user, std::move(info), matched_hmac_key, record, now);
    const auto trailing = wire.subspan(scan.wire_size);
    if (!trailing.empty() && find_client(token) && client.phase == Client::Phase::tls_handshake) {
        if (client.held_server_hello_empty()) {
            feed_client_tls(client, trailing, now);
        } else {
            // Reuse the now-empty, budget-accounted hello buffer until release.
            client.ensure_hs().hello.assign(trailing.begin(), trailing.end());
            client.held_input_seen = true;
            update_client_interest(client);
        }
    }
    if (clients_.find(token) != clients_.end()) reaccount(client);
}

bool Runtime::Impl::accept_raw_client(Client& client, Time now) {
    std::shared_ptr<const control::UserSnapshot> fetched;
    const auto& snapshot = users_snapshot_ ? users_snapshot_ : (fetched = users_.snapshot());
    if (!snapshot) return false;
    if (hello_keys_snapshot_ != snapshot) rebuild_hello_keys(snapshot);
    if (raw_keys_.empty() && revoked_raw_keys_.empty()) return false;
    const bool throttled = hello_limited_to_hints(client, now);
    const auto& raw_hello = client.hello_view();
    const std::span<const std::uint8_t> header(raw_hello.data(), protocol::kObfuscationHandshakeSize);
    // key = SHA-256(header[8..40] || secret), iv = header[40..56]; the
    // decrypted bytes 56..60 carry the transport tag, dd for this mode.
    std::array<std::uint8_t, 48> material{};
    std::copy_n(header.begin() + 8, 32, material.begin());
    const auto try_key = [&](const auto& key) {
        std::copy(key.secret.begin(), key.secret.end(), material.begin() + 32);
        auto aes_key = protocol::crypto::sha256(material);
        std::array<std::uint8_t, protocol::kObfuscationHandshakeSize> plain{};
        std::copy(header.begin(), header.end(), plain.begin());
        protocol::crypto::AesCtr(aes_key, header.subspan<40, 16>()).apply(plain);
        protocol::crypto::secure_zero(aes_key);
        const bool secure = plain[56] == 0xdd && plain[57] == 0xdd && plain[58] == 0xdd && plain[59] == 0xdd;
        protocol::crypto::secure_zero(plain);
        return secure;
    };
    const RawKey* match = nullptr;
    // The users hinted for the address, then for its prefix, each once.
    std::array<std::size_t, 2 * detail::kHelloHintUsers> tried{};
    std::size_t tried_count = 0;
    const auto was_tried = [&](std::size_t index) {
        return std::find(tried.begin(), tried.begin() + static_cast<std::ptrdiff_t>(tried_count),
                         index) != tried.begin() + static_cast<std::ptrdiff_t>(tried_count);
    };
    const detail::IpKey ip = detail::hello_ip_key(client.peer_wire);
    for (const auto* hint : {hello_ip_hints_.find(ip),
                             hello_prefix_hints_.find(detail::hello_prefix_key(ip))}) {
        if (hint == nullptr || match != nullptr) continue;
        for (const std::uint64_t hinted : hint->users) {
            if (hinted == 0) break;
            const auto found = raw_key_by_name_.find(hinted);
            if (found == raw_key_by_name_.end() || was_tried(found->second)) continue;
            const std::size_t index = found->second;
            tried[tried_count++] = index;
            if (try_key(raw_keys_[index])) {
                match = &raw_keys_[index];
                break;
            }
        }
    }
    std::uint32_t revoked = kNoRevoked;
    if (match == nullptr) {
        if (throttled) {
            stats_.hello_throttled();
        } else {
            for (std::size_t i = 0; i < raw_keys_.size(); ++i) {
                if (was_tried(i)) continue;
                if (try_key(raw_keys_[i])) {
                    match = &raw_keys_[i];
                    break;
                }
            }
            for (std::size_t i = 0; match == nullptr && i < revoked_raw_keys_.size(); ++i) {
                if (try_key(revoked_raw_keys_[i])) {
                    revoked = revoked_raw_keys_[i].owner;
                    break;
                }
            }
        }
    }
    protocol::crypto::secure_zero(material);
    if (match == nullptr) {
        if (revoked != kNoRevoked) {
            note_revoked_hello(client, revoked);
        } else {
            note_hello_failure(client, now, !throttled);
        }
        return false;
    }
    const control::UserRecord& user = *match->user;
    if (client.watched) watch_log(client, "auth", "result=ok dd user=" + user.name);

    // The random part of the header is single-use, as a FakeTLS hello is: a
    // captured header replayed gets what any stranger gets.
    const auto digest = protocol::crypto::sha256(header.subspan(8, 48));
    const auto outcome = shared_->replay.insert(digest, now);
    if (outcome == detail::ReplayCache::Outcome::evicted) stats_.replay_cache_evicted();
    if (outcome == detail::ReplayCache::Outcome::duplicate) {
        if (client.watched) watch_log(client, "auth", "result=replay dd");
        shared_->replay_rejected_per_worker[worker_index_].fetch_add(1, std::memory_order_relaxed);
        if (!masking_enabled()) {
            reject_close(client, control::RejectReason::auth_failed, control::HandshakeResult::replay);
            return true;
        }
        record_handshake(client, control::HandshakeResult::replay);
        stats_.connection_rejected(control::RejectReason::auth_failed);
        const auto original = std::move(client.ensure_hs().hello);
        client.hs->hello.clear();
        start_fallback(client, original, now, original);
        return true;
    }
    note_hello_success(client, user);
    client.user_name = user.name;
    client.auth_at = now;
    client.canary = user.policy.canary;
    if (client.canary) suspect(client, control::SuspectSignal::canary, {});
    const std::uint64_t token = client.token;
    if (!admit_user(client, user, now, match->metrics)) return true;
    protocol::FakeTlsConnection::Config tls_config;
    tls_config.secret = match->secret;
    tls_config.random = random_;
    tls_config.raw_obfuscation = true;
    tls_config.allow_intermediate = false;
    tls_config.max_pending_plaintext = detail::kReadBatch + 2U * protocol::kFakeTlsMaxRecordBody;
    tls_config.secure_max_padding = config_.s2c_padding_max_bytes;
    client.tls.emplace(std::move(tls_config));
    if (!admit_user_ip(client, user)) return true;
    if (clients_.find(token) == clients_.end()) return true;
    client.phase = Client::Phase::tls_handshake;
    std::vector<std::uint8_t> bytes = std::move(client.ensure_hs().hello);
    client.hs->hello.clear();
    feed_client_tls(client, bytes, now);
    if (clients_.find(token) == clients_.end()) return true;
    update_client_interest(client);
    reaccount(client);
    return true;
}

bool Runtime::Impl::admit_user(Client& client, const control::UserRecord& user, Time now,
                               std::shared_ptr<control::UserMetrics> cached_metrics) {
    (void)now;
    client.generation = user.generation;
    client.metrics = cached_metrics ? std::move(cached_metrics) : stats_.user(user.name);
    if (!client.metrics) {
        reject_close(client, control::RejectReason::overload,
                     control::HandshakeResult::failure);
        return false;
    }
    // Policy gates run after auth and replay, before any slot is reserved, so a
    // rejected user never holds a connection slot.
    if (user.policy.expires_at && *user.policy.expires_at <= unix_now()) {
        reject_close(client, control::RejectReason::user_expired,
                     control::HandshakeResult::failure);
        return false;
    }
    // Live connections' batched payload (detail::PayloadBatch) is not yet in
    // this total; it trails by at most one flush per connection.
    if (user.policy.data_quota_bytes &&
        client.metrics->quota_used_bytes() >= *user.policy.data_quota_bytes) {
        reject_close(client, control::RejectReason::user_quota_exceeded,
                     control::HandshakeResult::failure);
        return false;
    }
    // Reserve the per-user connection slot atomically: checking the count and
    // then opening would let two reactors both pass at the limit. On any later
    // failure close_client() rolls the reservation back because
    // metrics_counted is already true.
    if (user.max_connections) {
        if (!client.metrics->try_connection_open(*user.max_connections)) {
            reject_close(client, control::RejectReason::user_connection_limit,
                         control::HandshakeResult::failure);
            return false;
        }
    } else {
        client.metrics->connection_opened();
    }
    client.metrics_counted = true;
    load_client_policy(client, user);
    return true;
}

bool Runtime::Impl::admit_user_ip(Client& client, const control::UserRecord& user) {
    const auto ip_result = count_client_unique_ip(client, user.policy.max_unique_ips);
    if (ip_result != IpCountResult::ok) {
        reject_close(client,
                     ip_result == IpCountResult::limit ? control::RejectReason::user_ip_limit
                                                       : control::RejectReason::overload,
                     control::HandshakeResult::failure);
        return false;
    }
    refresh_ip_history();
    stats_.observe_ip_history(client.ip_key);
    stats_.pool().observe(client.user_name, client.ip_key, false);
    note_ip_payload(client, 0);  // unique_ip_min_bytes == 0: active at handshake
    return true;
}

bool Runtime::Impl::post_web_stream(WebStreamHandoff handoff) {
    {
        const std::lock_guard lock{inbox_mutex_};
        // Bounded: a reactor that stopped draining must not queue without end.
        if (inbox_closed_ || inbox_.size() >= detail::kWebInboxLimit) return false;
        inbox_.push_back(std::move(handoff));
    }
    const std::uint64_t one = 1;
    ssize_t written = 0;
    do {
        written = ::write(inbox_fd_.get(), &one, sizeof(one));
    } while (written < 0 && errno == EINTR);
    return true;
}

void Runtime::Impl::drain_inbox(Time now) {
    std::vector<WebStreamHandoff> batch;
    {
        const std::lock_guard lock{inbox_mutex_};
        batch.swap(inbox_);
    }
    for (auto& handoff : batch) {
        try {
            start_web_stream(std::move(handoff), now);
        } catch (const std::exception&) {
            // The descriptor is closed with the hand-off; the stream reconnects.
        }
    }
}

void Runtime::Impl::start_web_stream(WebStreamHandoff handoff, Time now) {
    (void)adopt_web_client(std::move(handoff.fd), handoff.peer, handoff.user, handoff.mode, now);
}

Runtime::Impl::Client* Runtime::Impl::adopt_web_client(io::UniqueFd fd, const io::Endpoint& peer,
                                                       const std::string& user_name, WebSecretMode mode,
                                                       Time now) {
    if (stopping_) return nullptr;
    if (!shared_->try_connection(config_.max_connections)) {
        stats_.connection_rejected(control::RejectReason::overload);
        return nullptr;
    }
    stats_.connection_accepted(worker_index_);
    Client* client = nullptr;
    try {
        control::RejectReason failure = control::RejectReason::overload;
        client = make_client(std::move(fd), now, failure, peer, true);
        if (client == nullptr) {
            stats_.connection_rejected(failure);
            stats_.connection_closed(worker_index_);
            shared_->release_connection();
            return nullptr;
        }
        client->connection_counted = true;
    } catch (...) {
        stats_.connection_closed(worker_index_);
        shared_->release_connection();
        throw;
    }
    const std::uint64_t token = client->token;
    std::shared_ptr<const control::UserSnapshot> fetched;
    const auto& snapshot = users_snapshot_ ? users_snapshot_ : (fetched = users_.snapshot());
    const control::UserRecord* user = snapshot ? snapshot->find(user_name) : nullptr;
    std::array<std::uint8_t, 16> secret{};
    // Streams come only from the gateway, which runs only with WEB on: the
    // user's own modes are what is left to check.
    if (user == nullptr || !user->enabled ||
        (user->policy.modes != 0 && (user->policy.modes & kModeWeb) == 0) ||
        !parse_user_secret(user->secret_hex, secret)) {
        if (client->watched) watch_log(*client, "auth", "result=web_unknown_user");
        reject_close(*client, control::RejectReason::auth_failed,
                     control::HandshakeResult::failure);
        return nullptr;
    }
    client->user_name = user->name;
    client->auth_at = now;
    if (client->watched) {
        watch_log(*client, "auth",
                  std::string("result=ok web=") +
                      (mode == WebSecretMode::dd ? "dd" : "plain") + " user=" + user->name);
    }
    if (!admit_user(*client, *user, now)) {
        protocol::crypto::secure_zero(secret);
        return nullptr;
    }
    protocol::FakeTlsConnection::Config tls_config;
    tls_config.secret = secret;
    protocol::crypto::secure_zero(secret);
    tls_config.random = random_;
    tls_config.raw_obfuscation = true;
    tls_config.allow_intermediate = mode == WebSecretMode::plain;
    tls_config.max_pending_plaintext = detail::kReadBatch + 2U * protocol::kFakeTlsMaxRecordBody;
    // Nobody but the WEB client sees this stream, so random padding would only
    // cost bytes: 0 is a valid secure padding length.
    tls_config.secure_max_padding = 0;
    client->tls.emplace(std::move(tls_config));
    if (!admit_user_ip(*client, *user)) return nullptr;
    if (clients_.find(token) == clients_.end()) return nullptr;
    update_client_interest(*client);
    reaccount(*client);
    return client;
}

void Runtime::Impl::rebuild_hello_keys(
    const std::shared_ptr<const control::UserSnapshot>& snapshot) {
    // Parse and pre-key every enabled secret once per user snapshot, not once
    // per user for every ClientHello, and group the keys by the SNI they can
    // authenticate on.
    hello_keys_.clear();
    hello_key_ptrs_.clear();
    hello_key_users_.clear();
    hello_key_metrics_.clear();
    hello_key_domain_.clear();
    hello_key_name_.clear();
    hello_key_dup_first_.clear();
    hello_key_dup_next_.clear();
    hello_domain_keys_.clear();
    hello_any_domain_keys_.clear();
    hello_key_by_name_.clear();
    for (auto& key : raw_keys_) protocol::crypto::secure_zero(key.secret);
    raw_keys_.clear();
    raw_key_by_name_.clear();
    for (auto& key : revoked_raw_keys_) protocol::crypto::secure_zero(key.secret);
    revoked_raw_keys_.clear();
    revoked_keys_.clear();
    revoked_hello_keys_.clear();
    revoked_hello_owner_.clear();
    revoked_hello_domain_.clear();
    hello_revoked_candidates_.clear();
    hello_keys_snapshot_.reset();
    hello_keys_.reserve(snapshot->users.size());
    hello_key_metrics_.reserve(snapshot->users.size());
    std::vector<std::pair<std::array<std::uint8_t, 16>, std::uint32_t>> secrets;
    secrets.reserve(snapshot->users.size());
    for (const auto& candidate : snapshot->users) {
        if (!candidate.enabled) continue;
        std::array<std::uint8_t, 16> secret{};
        if (!parse_user_secret(candidate.secret_hex, secret)) continue;
        // Modes: the server's, narrowed by the user's own list.
        const std::uint8_t modes = user_modes(config_.modes, candidate.policy.modes);
        const std::uint64_t name = user_name_hash(candidate.name);
        auto metrics = stats_.user(candidate.name);
        if ((modes & kModeDd) != 0) {
            const std::size_t raw_index = raw_keys_.size();
            raw_keys_.push_back(RawKey{secret, &candidate, metrics, name});
            raw_key_by_name_.emplace(name, raw_index);
        }
        if ((modes & kModeEe) == 0) {
            protocol::crypto::secure_zero(secret);
            continue;
        }
        const auto index = static_cast<std::uint32_t>(hello_keys_.size());
        hello_keys_.emplace_back(secret);
        secrets.emplace_back(secret, index);
        protocol::crypto::secure_zero(secret);
        hello_key_users_.push_back(&candidate);
        hello_key_metrics_.push_back(std::move(metrics));
        // A user with a personal tls_domain authenticates only on that SNI;
        // the others on the global one (any SNI when none is configured).
        std::string domain;
        normalize_sni(candidate.policy.tls_domain.empty() ? config_.tls_domain
                                                          : candidate.policy.tls_domain,
                      domain);
        if (domain.empty()) {
            hello_any_domain_keys_.push_back(index);
        } else {
            hello_domain_keys_[domain].push_back(index);
        }
        hello_key_domain_.push_back(std::move(domain));
        hello_key_name_.push_back(name);
        hello_key_by_name_.emplace(name, index);
    }
    for (const auto& key : hello_keys_) hello_key_ptrs_.push_back(&key);
    // Duplicate secrets: identical keys give identical HMACs, so whichever
    // copy matched, the winner is the first in snapshot order that may use
    // the hello's SNI (as when every key was tried in snapshot order).
    const std::size_t count = hello_keys_.size();
    hello_key_dup_first_.resize(count);
    hello_key_dup_next_.assign(count, UINT32_MAX);
    std::stable_sort(secrets.begin(), secrets.end(),
                     [](const auto& left, const auto& right) { return left.first < right.first; });
    for (std::size_t i = 0; i < secrets.size(); ++i) {
        const bool same = i > 0 && secrets[i].first == secrets[i - 1].first;
        hello_key_dup_first_[secrets[i].second] =
            same ? hello_key_dup_first_[secrets[i - 1].second] : secrets[i].second;
        if (same) hello_key_dup_next_[secrets[i - 1].second] = secrets[i].second;
    }
    for (auto& [secret, index] : secrets) protocol::crypto::secure_zero(secret);
    rebuild_revoked_keys(*snapshot);
    hello_key_mark_.assign(count, 0);
    hello_mark_generation_ = 0;
    hello_candidates_.reserve(count + revoked_hello_keys_.size());
    hello_candidate_index_.reserve(count);
    hello_revoked_candidates_.reserve(revoked_hello_keys_.size());
    hello_keys_snapshot_ = snapshot;
}

void Runtime::Impl::rebuild_revoked_keys(const control::UserSnapshot& snapshot) {
    // Disabled users' secrets and the store's deleted and rotated ones, newest
    // first; each secret once, and none that an enabled user has now.
    struct Source {
        const std::string* name;
        const std::string* secret;
        const std::string* domain;
        std::uint8_t modes;
        control::RevokedReason reason;
        std::uint64_t revision;
    };
    std::vector<Source> sources;
    sources.reserve(snapshot.revoked.size());
    std::unordered_set<std::string_view> taken;
    for (const auto& user : snapshot.users) {
        if (user.enabled) {
            taken.insert(user.secret_hex);
        } else {
            sources.push_back(Source{&user.name, &user.secret_hex, &user.policy.tls_domain,
                                     user.policy.modes, control::RevokedReason::disabled,
                                     user.generation});
        }
    }
    for (const auto& entry : snapshot.revoked) {
        sources.push_back(Source{&entry.name, &entry.secret_hex, &entry.tls_domain, entry.modes,
                                 entry.reason, entry.revision});
    }
    std::stable_sort(sources.begin(), sources.end(), [](const Source& a, const Source& b) {
        return a.revision > b.revision;
    });
    for (const auto& source : sources) {
        if (revoked_keys_.size() >= detail::kMaxRevokedKeys) break;
        if (!taken.insert(*source.secret).second) continue;
        std::array<std::uint8_t, 16> secret{};
        if (!parse_user_secret(*source.secret, secret)) continue;
        const std::uint8_t modes = user_modes(config_.modes, source.modes);
        const auto owner = static_cast<std::uint32_t>(revoked_keys_.size());
        revoked_keys_.push_back(RevokedKey{*source.name, source.reason, source.revision});
        if ((modes & kModeDd) != 0) revoked_raw_keys_.push_back(RevokedRawKey{secret, owner});
        if ((modes & kModeEe) != 0) {
            revoked_hello_keys_.emplace_back(secret);
            revoked_hello_owner_.push_back(owner);
            std::string domain;
            normalize_sni(source.domain->empty() ? config_.tls_domain : *source.domain, domain);
            revoked_hello_domain_.push_back(std::move(domain));
        }
        protocol::crypto::secure_zero(secret);
    }
}

void Runtime::Impl::note_revoked_hello(const Client& client, std::uint32_t owner) {
    hello_last_revoked_ = owner;
    const RevokedKey& key = revoked_keys_[owner];
    stats_.hello_revoked(key.reason, key.name, key.revision, unix_now());
    if (client.watched) {
        watch_log(client, "auth",
                  std::string("result=revoked reason=") + control::to_string(key.reason) +
                      " user=" + key.name);
    }
}

void Runtime::Impl::note_hello_success(const Client& client, const control::UserRecord& user) {
    const detail::IpKey ip = detail::hello_ip_key(client.peer_wire);
    const std::uint64_t name = user_name_hash(user.name);
    hello_ip_hints_.upsert(ip).note(name);
    hello_prefix_hints_.upsert(detail::hello_prefix_key(ip)).note(name);
}

namespace {

std::uint64_t throttle_window(std::chrono::steady_clock::time_point now) noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count() /
        detail::kHelloThrottleWindow.count());
}

std::int64_t steady_ms(std::chrono::steady_clock::time_point now) noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
}

}  // namespace

bool Runtime::Impl::hello_limited_to_hints(const Client& client, Time now) {
    if (!hello_throttled(client, now)) return false;
    const auto interval = config_.hello_throttle_scan_interval.count();
    auto* entry = hello_failures_.find(detail::hello_ip_key(client.peer));
    if (interval <= 0 || entry == nullptr) return true;
    // A throttled address keeps sending failures, each after a full scan
    // until now; its next full scan comes one interval after the last.
    const std::int64_t now_ms = steady_ms(now);
    if (entry->scanned_ms != 0 && now_ms - entry->scanned_ms < interval) return true;
    const std::int64_t second = now_ms / 1000;
    if (second != hello_scan_second_) {
        hello_scan_second_ = second;
        hello_scans_ = 0;
    }
    if (hello_scans_ >= detail::kHelloThrottledScansPerSecond) return true;
    ++hello_scans_;
    entry->scanned_ms = now_ms;
    stats_.hello_throttled_scan();
    return false;
}

bool Runtime::Impl::hello_throttled(const Client& client, Time now) {
    const auto* entry = hello_failures_.find(detail::hello_ip_key(client.peer));
    if (entry == nullptr) return false;
    const std::uint64_t window = throttle_window(now);
    if (entry->window + 1 < window || entry->window > window) return false;
    const std::int64_t span = detail::kHelloThrottleWindow.count();
    const std::int64_t into =
        std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count() % span;
    // Sliding estimate: this window's count plus the share of the previous
    // window that still overlaps the last kHelloThrottleWindow.
    const std::uint64_t current = entry->window == window ? entry->current : 0;
    const std::uint64_t previous = entry->window == window ? entry->previous : entry->current;
    const std::uint64_t estimate =
        current + previous * static_cast<std::uint64_t>(span - into) / static_cast<std::uint64_t>(span);
    return estimate >= detail::kHelloThrottleFailures;
}

void Runtime::Impl::note_hello_failure(const Client& client, Time now, bool scanned) {
    auto& entry = hello_failures_.upsert(detail::hello_ip_key(client.peer));
    const std::uint64_t window = throttle_window(now);
    if (entry.window != window) {
        entry.previous = entry.window + 1 == window ? entry.current : 0;
        entry.current = 0;
        entry.window = window;
    }
    if (entry.current < UINT32_MAX) ++entry.current;
    if (scanned) entry.scanned_ms = steady_ms(now);
}

bool Runtime::Impl::authenticate_hello(Client& client, std::span<const std::uint8_t> record,
                                       Time now, protocol::ClientHelloInfo& info,
                                       const control::UserRecord*& user,
                                       const protocol::crypto::HmacSha256Key*& hmac_key,
                                       std::shared_ptr<control::UserMetrics>& metrics,
                                       std::optional<std::int64_t>& clock_skew) {
    hello_last_throttled_ = false;
    hello_last_revoked_ = kNoRevoked;
    std::shared_ptr<const control::UserSnapshot> fetched;
    const auto& snapshot = users_snapshot_ ? users_snapshot_ : (fetched = users_.snapshot());
    if (!snapshot) return false;
    if (hello_keys_snapshot_ != snapshot) rebuild_hello_keys(snapshot);

    // Only keys whose user may authenticate on the hello's SNI are tried: a
    // foreign or missing SNI costs no HMAC. Keys hinted for the client's
    // address and prefix go first; an address over the failed-probe threshold
    // gets those only, so a scanner sharing a CGNAT address with a user can
    // neither burn reactor CPU nor lock that user out.
    struct Selection {
        const Client& client;
        bool throttled;
        bool selected;
    } selection{client, hello_limited_to_hints(client, now), false};
    hello_last_throttled_ = selection.throttled;
    const auto allowed = [this](std::uint32_t index) {
        return hello_key_domain_[index].empty() || hello_key_domain_[index] == hello_sni_;
    };
    // Two pointers: fits std::function's local storage, no allocation.
    const protocol::HelloKeySelector select = [this, &selection](std::string_view server_name) {
        const auto allowed_here = [this](std::uint32_t index) {
            return hello_key_domain_[index].empty() || hello_key_domain_[index] == hello_sni_;
        };
        selection.selected = true;
        normalize_sni(server_name, hello_sni_);
        hello_candidates_.clear();
        hello_candidate_index_.clear();
        hello_revoked_candidates_.clear();
        if (++hello_mark_generation_ == 0) {
            std::fill(hello_key_mark_.begin(), hello_key_mark_.end(), 0U);
            hello_mark_generation_ = 1;
        }
        const auto add = [&](std::uint32_t index) {
            if (hello_key_mark_[index] == hello_mark_generation_) return;
            hello_key_mark_[index] = hello_mark_generation_;
            hello_candidates_.push_back(&hello_keys_[index]);
            hello_candidate_index_.push_back(index);
        };
        const detail::IpKey ip = detail::hello_ip_key(selection.client.peer_wire);
        for (const auto* hint : {hello_ip_hints_.find(ip),
                                 hello_prefix_hints_.find(detail::hello_prefix_key(ip))}) {
            if (hint == nullptr) continue;
            for (const std::uint64_t hinted : hint->users) {
                if (hinted == 0) break;
                const auto found = hello_key_by_name_.find(hinted);
                if (found != hello_key_by_name_.end() && allowed_here(found->second)) {
                    add(found->second);
                }
            }
        }
        if (selection.throttled) {
            stats_.hello_throttled();
        } else {
            // The SNI group and the any-SNI keys, merged in snapshot order.
            static const std::vector<std::uint32_t> kNone;
            const auto group = hello_sni_.empty() ? hello_domain_keys_.end()
                                                  : hello_domain_keys_.find(hello_sni_);
            const auto& named = group == hello_domain_keys_.end() ? kNone : group->second;
            std::size_t left = 0;
            std::size_t right = 0;
            while (left < named.size() || right < hello_any_domain_keys_.size()) {
                if (right >= hello_any_domain_keys_.size() ||
                    (left < named.size() && named[left] < hello_any_domain_keys_[right])) {
                    add(named[left++]);
                } else {
                    add(hello_any_domain_keys_[right++]);
                }
            }
            // Revoked secrets last: only a hello every active key missed
            // reaches them.
            for (std::uint32_t i = 0; i < revoked_hello_keys_.size(); ++i) {
                const auto& domain = revoked_hello_domain_[i];
                if (!domain.empty() && domain != hello_sni_) continue;
                hello_candidates_.push_back(&revoked_hello_keys_[i]);
                hello_revoked_candidates_.push_back(i);
            }
        }
        return std::span<const protocol::crypto::HmacSha256Key* const>(hello_candidates_);
    };

    protocol::ClientHelloInfo found;
    std::size_t matched = 0;
    const std::int64_t now_unix = unix_now();
    const auto status = protocol::validate_client_hello(
        record, select, now_unix, config_.client_clock_skew_seconds, found, matched);
    const bool signed_by_key = (status == protocol::HelloStatus::Ok ||
                                status == protocol::HelloStatus::ClockSkew) &&
                               matched < hello_candidates_.size();
    const std::size_t active = hello_candidate_index_.size();
    const bool authenticated = signed_by_key && matched < active;
    if (selection.selected) {
        stats_.hello_hmac_attempts(worker_index_,
                                   signed_by_key ? matched + 1 : hello_candidates_.size());
    }
    if (signed_by_key && !authenticated) {
        // A revoked secret: a former user's device, masked like any failure
        // but not counted as a guess against its address.
        note_revoked_hello(client, revoked_hello_owner_[hello_revoked_candidates_[matched - active]]);
        return false;
    }
    if (status == protocol::HelloStatus::Unauthenticated &&
        (!hello_candidates_.empty() || selection.throttled)) {
        // Every candidate missed (or the address is already throttled): a
        // guess. A foreign SNI that cost nothing is not counted.
        note_hello_failure(client, now, !selection.throttled);
    }
    if (!authenticated) return false;
    // Resolve a duplicate secret to the first user, in snapshot order, that
    // may use this SNI (the matched key itself qualifies, so this ends).
    std::uint32_t index = hello_key_dup_first_[hello_candidate_index_[matched]];
    while (!allowed(index)) index = hello_key_dup_next_[index];
    const control::UserRecord* matched_user = hello_key_users_[index];
    if (status == protocol::HelloStatus::ClockSkew) {
        clock_skew = now_unix - static_cast<std::int64_t>(found.timestamp);
        user = matched_user;
        return false;
    }
    // The prefilter ignores a trailing dot; the SNI itself must still equal
    // the expected domain, as FakeTlsConnection checks it again.
    const std::string& expected_sni = matched_user->policy.tls_domain.empty()
                                          ? config_.tls_domain
                                          : matched_user->policy.tls_domain;
    if (!expected_sni.empty() && !ascii_iequals(found.server_name, expected_sni)) {
        return false;
    }
    info = std::move(found);
    user = matched_user;
    hmac_key = &hello_keys_[index];
    metrics = hello_key_metrics_[index];
    return true;
}

const detail::MaskingResolver::ServerProfile* Runtime::Impl::cached_server_profile(
    std::string_view domain) {
    if (masking_dns_ == nullptr || domain.empty()) return nullptr;
    const std::uint64_t ver = masking_dns_->profiles_version();
    if (ver != server_profiles_version_) {
        server_profiles_cache_.clear();
        for (auto& [name, profile] : masking_dns_->server_profiles()) {
            server_profiles_cache_.emplace(std::move(name), std::move(profile));
        }
        server_profiles_version_ = ver;
    }
    if (server_profiles_cache_.empty()) return nullptr;
    if (!domain.empty() && domain.back() == '.') domain.remove_suffix(1);
    if (domain.size() <= 255) {
        std::array<char, 256> lower{};
        for (std::size_t i = 0; i < domain.size(); ++i) {
            const char c = domain[i];
            lower[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
        }
        const auto found = server_profiles_cache_.find(std::string_view(lower.data(), domain.size()));
        return found == server_profiles_cache_.end() ? nullptr : &found->second;
    }
    std::string key(domain);
    for (char& c : key) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    const auto found = server_profiles_cache_.find(key);
    return found == server_profiles_cache_.end() ? nullptr : &found->second;
}

void Runtime::Impl::begin_client_tls(Client& client, const control::UserRecord& user,
                                     protocol::ClientHelloInfo&& info,
                                     const protocol::crypto::HmacSha256Key* hmac_key,
                                     std::span<const std::uint8_t> record, Time now) {
    (void)record;
    protocol::FakeTlsConnection::Config tls_config;
    tls_config.secret = info.secret;
    tls_config.random = random_;
    tls_config.skew_seconds = config_.client_clock_skew_seconds;
    tls_config.max_client_hello = protocol::kFakeTlsMaxClientHello;
    tls_config.max_record_body = protocol::kFakeTlsMaxRecordBody;
    tls_config.max_pending_plaintext =
        detail::kClientRelayReadBatch + 2U * protocol::kFakeTlsMaxRecordBody;
    tls_config.secure_max_padding = config_.s2c_padding_max_bytes;
    // authenticate_hello() already verified exact SNI match, so skip copying
    // expected_server_name into FakeTlsConnection::Config.
    const std::string_view expected_sni = !user.policy.tls_domain.empty()
                                              ? std::string_view(user.policy.tls_domain)
                                              : std::string_view(config_.tls_domain);
    // The real server of the user's domain sized this flight and chose this
    // suite, extension order and group (measured off the reactor); unmeasured,
    // the protocol layer draws a fallback length and echoes the client.
    std::optional<detail::ServerTiming> server_timing;
    if (!expected_sni.empty() && masking_dns_) {
        if (const auto* profile = cached_server_profile(expected_sni)) {
            server_timing = profile->timing;
            auto& options = tls_config.server_hello;
            const auto& shape = profile->for_client(info.cert_compression);
            options.app_data_min = shape.min - detail::kServerFlightJitter;
            options.app_data_max = shape.max + detail::kServerFlightJitter;
            options.cipher = shape.cipher;
            options.key_share_first = shape.key_share_first;
            options.decline_pq = shape.decline_pq;
        }
    }
    if (x25519_pool_.empty()) {
        try {
            constexpr std::size_t kBatch = detail::kX25519PoolSize;
            std::array<std::array<std::uint8_t, 32>, kBatch> privs{};
            std::array<std::array<std::uint8_t, 32>, kBatch> pubs{};
            for (auto& p : privs) random_(p);
            protocol::crypto::x25519_public_key_batch(privs, pubs);
            for (auto& p : privs) protocol::crypto::secure_zero(p);
            x25519_pool_.reserve(kBatch);
            x25519_pool_.insert(x25519_pool_.end(), pubs.begin(), pubs.end());
        } catch (...) {
            // Fall through: build_server_hello() derives one key directly.
        }
    }
    if (!x25519_pool_.empty()) {
        tls_config.server_hello.x25519_public = x25519_pool_.back();
        x25519_pool_.pop_back();
    }
    client.tls.emplace(std::move(tls_config));

    wire_buffer_.clear();
    const auto status = client.tls->accept_validated_hello(std::move(info), wire_buffer_, hmac_key);
    if (status == protocol::Status::ProtocolError || status == protocol::Status::Closed) {
        reject_close(client, control::RejectReason::auth_failed,
                     control::HandshakeResult::failure);
        return;
    }
    // A real server answers after its own key exchange and signature; with
    // server_hello_delay_* (or the processing time measured on the real
    // server, server_hello_delay_auto) the flight is held (and the client not
    // read) until the per-client server_hello_delay deadline releases it.
    const auto choice = server_hello_delay(server_timing);
    auto delay = choice.delay;
    if (!pace_server_hello(client, now, delay)) {
        // Counted in mtdd_hello_paced_total only: no reject, no failed handshake.
        close_client(client.token, false);
        return;
    }
    if (!client.paced_drop && !admit_user_ip(client, user)) return;
    bool direct_sent_all = false;
    bool direct_blocked = false;
    if (delay.count() > 0) {
        acquire_hs(client).held_server_hello.assign(wire_buffer_.begin(), wire_buffer_.end());
    } else if (client.chop_left == 0 && !client.pipe && client.out && client.out->empty() &&
               !client.has_s2c_wire() && !wire_buffer_.empty()) {
        // Fast path: write ServerHello straight from wire_buffer_ without
        // allocating a 16 KiB ByteQueue chunk. Only any unsent tail is queued.
        std::span<const std::uint8_t> pending(wire_buffer_);
        const ssize_t sent = ::send(client.fd.get(), pending.data(), pending.size(),
                                    MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sent > 0) {
            pending = pending.subspan(static_cast<std::size_t>(sent));
            touch(client, now);
            if (pending.empty()) {
                direct_sent_all = true;
            } else {
                direct_blocked = true;
            }
        } else if (sent == 0 || errno == EAGAIN || errno == EWOULDBLOCK) {
            direct_blocked = true;
        } else if (errno != EINTR) {
            const int error = errno;
            detail::trim_buffer(wire_buffer_);
            close_client(client.token, error == ETIMEDOUT
                                           ? control::RelayCloseReason::client_timeout
                                           : control::RelayCloseReason::client_error);
            return;
        }
        if (!pending.empty() && !push_client_wire(client, pending, false)) {
            stats_.add_backpressure(control::Direction::server_to_client);
            reject_close(client, control::RejectReason::overload,
                         control::HandshakeResult::failure);
            return;
        }
    } else if (!push_client_wire(client, wire_buffer_, false)) {
        stats_.add_backpressure(control::Direction::server_to_client);
        reject_close(client, control::RejectReason::overload,
                     control::HandshakeResult::failure);
        return;
    }
    client.phase = Client::Phase::tls_handshake;
    // Counted once the hello is certain to go out (held or already queued).
    if (choice.automatic && !client.paced_drop) stats_.server_hello_auto_delay(choice.delay);
    if (!client.held_server_hello_empty()) {
        client.deadline_kind = Client::DeadlineKind::server_hello_delay;
        deadlines_.set(client.token, now + delay);
        if (client.watched) {
            watch_log(client, "server_hello",
                      choice.automatic
                          ? "delay_us=" + std::to_string(delay.count()) + " auto=1"
                          : "delay_ms=" +
                                std::to_string(
                                    std::chrono::duration_cast<std::chrono::milliseconds>(delay)
                                        .count()));
        }
    } else {
        client.deadline_kind = Client::DeadlineKind::handshake;
        deadlines_.set(client.token, now + config_.handshake_timeout);
    }
    detail::trim_buffer(wire_buffer_);
    reaccount(client);
    if (direct_sent_all) {
        if ((client.armed & EPOLLOUT) != 0) update_client_interest(client);
    } else if (direct_blocked || !client.held_server_hello_empty()) {
        update_client_interest(client);
    } else {
        // Chopped/split/pipe/EINTR path: write now via flush_client_out().
        pump_client_out(client, now);
    }
}

detail::ServerHelloDelayChoice Runtime::Impl::server_hello_delay(
    const std::optional<detail::ServerTiming>& timing) {
    const bool manual = config_.server_hello_delay_max.count() > 0 ||
                        config_.server_hello_delay_min.count() > 0;
    const bool varies = manual ? config_.server_hello_delay_min != config_.server_hello_delay_max
                               : config_.server_hello_delay_auto && timing &&
                                     timing->high > timing->low;
    std::uint32_t value = 0;
    if (varies) {
        std::array<std::uint8_t, 4> draw{};
        random_(draw);
        value = (static_cast<std::uint32_t>(draw[0]) << 24) |
                (static_cast<std::uint32_t>(draw[1]) << 16) |
                (static_cast<std::uint32_t>(draw[2]) << 8) | draw[3];
    }
    return detail::pick_server_hello_delay(config_, timing, value);
}

bool Runtime::Impl::pace_server_hello(Client& client, Time now, std::chrono::microseconds& delay) {
    if (config_.hello_pace_burst == 0) return true;
    const auto pace = shared_->hello_pacer.admit(detail::collapse_ip_key(detail::hello_ip_key(client.peer)), now,
                                                 config_.hello_pace_burst, config_.hello_pace_refill,
                                                 config_.hello_pace_wait_max);
    if (pace.verdict == detail::HelloPacer::Verdict::drop) {
        stats_.hello_paced(true);
        if (client.watched) watch_log(client, "server_hello", "paced=drop");
        if (config_.hello_pace_wait_max.count() == 0) return false;
        client.paced_drop = true;
        delay = std::chrono::duration_cast<std::chrono::microseconds>(config_.hello_pace_wait_max);
    } else if (pace.verdict == detail::HelloPacer::Verdict::wait) {
        stats_.hello_paced(false);
        delay = std::max(delay, std::chrono::ceil<std::chrono::microseconds>(pace.wait));
        if (client.watched) {
            watch_log(client, "server_hello",
                      "paced_ms=" + std::to_string(
                          std::chrono::duration_cast<std::chrono::milliseconds>(pace.wait).count()));
        }
    }
    return true;
}

void Runtime::Impl::release_server_hello(Client& client, Time now) {
    std::vector<std::uint8_t> wire;
    if (client.hs) wire.swap(client.hs->held_server_hello);
    const std::uint64_t token = client.token;
    bool attempted_write = false;
    std::span<const std::uint8_t> pending(wire);
    if (client.chop_left == 0 && !client.pipe && client.out && client.out->empty() &&
        !client.has_s2c_wire() && !pending.empty()) {
        // Fast path: write the delayed ServerHello straight from `wire`
        // without allocating a 16 KiB ByteQueue chunk.
        const ssize_t sent = ::send(client.fd.get(), pending.data(), pending.size(),
                                    MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sent > 0) {
            pending = pending.subspan(static_cast<std::size_t>(sent));
            touch(client, now);
            attempted_write = true;
        } else if (sent == 0 || errno == EAGAIN || errno == EWOULDBLOCK) {
            attempted_write = true;
        } else if (errno != EINTR) {
            const int error = errno;
            reaccount(client);
            close_client(token, error == ETIMEDOUT
                                    ? control::RelayCloseReason::client_timeout
                                    : control::RelayCloseReason::client_error);
            return;
        }
    }
    if (!pending.empty() && !push_client_wire(client, pending, false)) {
        stats_.add_backpressure(control::Direction::server_to_client);
        reaccount(client);
        if (client.phase == Client::Phase::tls_front) {
            if (client.tls_front_own) {
                stats_.own_tls(control::WebTlsResult::tls_failed);
            } else {
                stats_.web_tls(control::WebTlsResult::tls_failed);
            }
            close_client(token, false);
            return;
        }
        reject_close(client, control::RejectReason::overload,
                     control::HandshakeResult::failure);
        return;
    }
    client.deadline_kind = Client::DeadlineKind::handshake;
    deadlines_.set(token, now + config_.handshake_timeout);
    reaccount(client);
    if (attempted_write) {
        update_client_interest(client);
    } else {
        // Chopped/split/pipe/EINTR path: write now and re-arm EPOLLIN.
        pump_client_out(client, now);
    }
    if (!find_client(token) || client.phase != Client::Phase::tls_handshake ||
        client.hello_empty()) return;
    std::vector<std::uint8_t> trailing;
    trailing.swap(client.hs->hello);
    feed_client_tls(client, trailing, now);
    if (!find_client(token)) return;
    if (client.route == Client::Route::direct && client.direct_view().flush.pending()) {
        pump_direct_c2s(client);
        if (!find_client(token)) return;
    }
    reaccount(client);
    update_client_interest(client);
}

void Runtime::Impl::feed_client_tls(Client& client, std::span<const std::uint8_t> wire, Time now) {
    if (!client.tls) return;
    const std::uint64_t token = client.token;
    wire_buffer_.clear();
    plain_buffer_.clear();
    const auto status = client.tls->feed(wire, wire_buffer_, plain_buffer_);
    if (!wire_buffer_.empty() && !push_client_wire(client, wire_buffer_)) {
        stats_.add_backpressure(control::Direction::server_to_client);
        reject_close(client, control::RejectReason::overload,
                     client.handshake_pending ? std::optional{control::HandshakeResult::failure}
                                              : std::nullopt);
        return;
    }
    if (status == protocol::Status::ProtocolError || status == protocol::Status::Closed) {
        reject_close(client, control::RejectReason::auth_failed,
                     client.handshake_pending ? std::optional{control::HandshakeResult::failure}
                                              : std::nullopt);
        return;
    }
    if (client.phase != Client::Phase::relay && client.tls->state() ==
                                                   protocol::FakeTlsConnection::State::Ready) {
        client_tls_ready(client, now);
        if (find_client(token) == nullptr) return;
    }
    if (!plain_buffer_.empty() && client.phase == Client::Phase::relay &&
        client.route == Client::Route::direct) {
        // Relay the authenticated padded-intermediate transport bytes verbatim.
        // Decoding and re-framing here would strip only 0..3 padding bytes and
        // corrupt encrypted MTProto lengths/CRC for padding 4..15.
        if (client.device_scan_left != 0 && !scan_direct_auth_key(client, plain_buffer_, now)) {
            return;
        }
        try {
            client.direct_view().encrypt->apply(plain_buffer_);
        } catch (const std::exception&) {
            close_client(token);
            return;
        }
        if (!client.direct_view().out || !client.direct_view().fd.valid()) {
            close_client(token);
            return;
        }
        if (!send_direct_bytes(client, plain_buffer_)) return;
        if (client.metrics) {
            add_payload(client, control::Direction::client_to_server, plain_buffer_.size());
            note_ip_payload(client, plain_buffer_.size());
            note_activity(client, plain_buffer_.size());
            if (client.rate_up() != 0) {
                charge_rate(client, control::Direction::client_to_server,
                            plain_buffer_.size(), now);
            }
        }
        client.note_forward(now);
        reaccount(client);
        update_c2s_backpressure(client);
        detail::trim_scratch(plain_buffer_);
        return;
    }
    if (!plain_buffer_.empty() && client.phase == Client::Phase::relay) {
        // Zero-copy C2S fast path: decode frames in place via feed_each() and
        // encode straight into me_encode_buffer_ -> me.out when the ME writer
        // is ready and client.c2s is empty. Allocates a queued Message only on
        // backpressure/rate-pause/not-ready. Closures are deferred until after
        // feed_each() returns so client.decoder always outlives the call.
        const std::size_t cap_limit =
            std::max(config_.connection_queue_bytes, config_.max_frame_bytes + 4096);
        bool aborted = false;
        bool close_now = false;
        std::optional<control::RelayCloseReason> close_reason;
        bool fail_me_now = false;
        bool direct_forwarded = false;
        bool queued_any = false;
        MeConn* forwarded_me = nullptr;

        const auto decoded = client.decoder->feed_each(
            plain_buffer_, [&](std::span<const std::uint8_t> payload, bool quick_ack) {
                if (aborted) return;
                if (client.watched) watch_frame(client, payload, payload.size());
                if (client.device_scan_left != 0) {
                    --client.device_scan_left;
                    if (payload.size() >= 8) {
                        std::uint64_t key = 0;
                        for (int i = 7; i >= 0; --i) {
                            key = (key << 8) | payload[static_cast<std::size_t>(i)];
                        }
                        if (key != 0 && !register_device(client, key, now)) {
                            aborted = true;
                            return;
                        }
                        if (key == 0) {
                            if (client.zero_key_frames != 255) ++client.zero_key_frames;
                            if (payload.size() >= 24) {
                                std::uint32_t constructor = 0;
                                for (int i = 23; i >= 20; --i) {
                                    constructor =
                                        (constructor << 8) | payload[static_cast<std::size_t>(i)];
                                }
                                if (constructor == 0xd712e4beU || constructor == 0xf5045f1fU) {
                                    client.saw_req_dh = true;
                                    if (config_.suspects) {
                                        shared_->suspects.mark_real(client.peer, now);
                                    }
                                }
                            }
                        }
                    }
                }
                const std::size_t estimate = payload.size() + detail::kMeEncodeOverhead;
                if (client.c2s_capacity + payload.size() > cap_limit ||
                    !budget_allows(payload.size() + detail::kMeEncodeOverhead)) {
                    stats_.add_backpressure(control::Direction::client_to_server);
                    close_now = true;
                    aborted = true;
                    return;
                }
                add_payload(client, control::Direction::client_to_server, payload.size());
                note_ip_payload(client, payload.size());
                note_activity(client, payload.size());
                if (client.rate_up() != 0) {
                    charge_rate(client, control::Direction::client_to_server, payload.size(), now);
                }

                // Direct zero-copy encode into ME when nothing is queued ahead.
                MeConn* me = client.me;
                bool can_direct =
                    client.c2s.empty() && me != nullptr && me->state == MeConn::State::ready &&
                    me->session != nullptr && !me->failure_deferred && me->frames.empty() &&
                    !client.rate_pause_s2c && me->frame_bytes + estimate <= me_frame_capacity();
                if (can_direct && client.rate_down() != 0 &&
                    rate_gate(client, control::Direction::server_to_client, now)) {
                    can_direct = false;
                }
                if (can_direct) {
                    const bool use_fast_out = me->prepare_fast_out(estimate);
                    auto& output = use_fast_out ? me->fast_out : me_encode_buffer_;
                    if (!use_fast_out) output.clear();
                    try {
                        const auto st = me->session->encode_client_message(
                            client.conn_id, payload, client.peer_wire,
                            client.tls->proto_tag(), quick_ack, output,
                            client.active_ad_tag());
                        if (st != protocol::Status::Ok) {
                            if (use_fast_out) reaccount(*me);
                            if (me->session->state() == protocol::MiddleEndSession::State::Failed) {
                                fail_me_now = true;
                                forwarded_me = me;
                            } else {
                                close_now = true;
                            }
                            aborted = true;
                            return;
                        }
                    } catch (const std::exception&) {
                        if (use_fast_out) reaccount(*me);
                        fail_me_now = true;
                        forwarded_me = me;
                        aborted = true;
                        return;
                    }
                    if (!use_fast_out && !stage_me_bytes(*me, me_encode_buffer_)) {
                        defer_me_failure(*me);
                        aborted = true;
                        return;
                    }
                    note_staged_me_request(*me, client, now);
                    direct_forwarded = true;
                    forwarded_me = me;
                    schedule_me_flush(*me);
                    (void)precharge_media_request(client, now);
                    return;
                }

                // Fallback: queue into client.c2s (ME not ready / backpressured / rate-paused).
                protocol::TransportDecoder::Message msg;
                msg.data.assign(payload.begin(), payload.end());
                msg.quick_ack = quick_ack;
                const std::size_t bytes = msg.data.capacity();
                if (client.c2s_capacity + bytes > cap_limit ||
                    !budget_allows(bytes + detail::kMeEncodeOverhead)) {
                    stats_.add_backpressure(control::Direction::client_to_server);
                    close_now = true;
                    aborted = true;
                    return;
                }
                client.c2s_capacity += bytes;
                client.c2s.push_back(std::move(msg));
                queued_any = true;
            });

        if (me_encode_buffer_.capacity() > detail::kScratchShrinkBytes) {
            detail::trim_scratch(me_encode_buffer_);
            reaccount_shared();
        }
        if (direct_forwarded && forwarded_me != nullptr) reaccount(*forwarded_me);
        if (fail_me_now && forwarded_me != nullptr) {
            fail_me(*forwarded_me, now);
            return;
        }
        if (close_now) {
            if (close_reason) close_client(token, *close_reason);
            else close_client(token);
            return;
        }
        if (aborted) return;
        if (decoded == protocol::Status::ProtocolError) {
            close_client(token);
            return;
        }
        if (queued_any) {
            reaccount(client);
            pump_c2s(client, now);
            if (clients_.find(token) == clients_.end()) return;
            enqueue_ready(client);
            update_c2s_backpressure(client);
        } else if (client.c2s_backpressured) {
            update_c2s_backpressure(client);
        }
    }
    detail::trim_scratch(wire_buffer_);
    detail::trim_scratch(plain_buffer_);
}

void Runtime::Impl::client_tls_ready(Client& client, Time now) {
    const auto tag = client.tls->proto_tag();
    const std::int16_t dc = client.tls->dc_id();
    assign_media_classes(client, dc);
    // Devices are counted per signed DC: a device holds one current auth key
    // per DC, and Android uses a separate temporary key for media DCs.
    client.device_dc = dc;
    client.device_scan_left = detail::kDeviceScanFrames;
    if (client.watched) {
        watch_log(client, "tls_ready",
                  "dc=" + std::to_string(dc) + " proto=" +
                      (tag == protocol::ProtoTag::Secure ? "secure" : "other") +
                      " route=" + (direct_route_enabled(dc) ? "direct" : "me"));
    }
    // The share was first computed at authentication, before the DC (and so
    // the media classes) was known.
    if (client.media[0] || client.media[1]) recompute_rate_share(client);
    // FakeTLS only ever yields secure; a WEB stream in `plain` mode may also
    // use intermediate (the protocol layer enforced the secret mode).
    const bool tag_ok = tag == protocol::ProtoTag::Secure ||
                        (client.web_stream && tag == protocol::ProtoTag::Intermediate);
    if (!tag_ok || dc == 0) {
        reject_close(client, control::RejectReason::auth_failed,
                     client.handshake_pending ? std::optional{control::HandshakeResult::failure}
                                              : std::nullopt);
        return;
    }
    if (client.web_stream) {
        // A WEB stream has no ClientHello HMAC: its obfuscated2 init is the
        // replay key, in the same process-wide cache.
        const auto outcome = shared_->replay.insert(client.tls->replay_key(), now);
        if (outcome == detail::ReplayCache::Outcome::evicted) stats_.replay_cache_evicted();
        if (outcome == detail::ReplayCache::Outcome::duplicate) {
            if (client.watched) watch_log(client, "auth", "result=replay");
            shared_->replay_rejected_per_worker[worker_index_].fetch_add(
                1, std::memory_order_relaxed);
            reject_close(client, control::RejectReason::auth_failed,
                         control::HandshakeResult::replay);
            return;
        }
    }
    if (direct_route_enabled(dc)) {
        // Success is recorded only once the upstream connect is established
        // (on_direct_connected); a failed connect stays handshake-pending so
        // close_client records a truthful failure.
        if (!start_direct(client, dc, now)) return;
        const std::size_t hello_capacity = client.hs ? client.hs->hello.capacity() : 0;
        if (hello_capacity != 0) {
            client.hs->hello.clear();
            std::vector<std::uint8_t>().swap(client.hs->hello);
        }
        if (!client.watched && !config_.suspects) release_hs(client);
        auto& telemetry = detail::client_lifecycle_telemetry();
        telemetry.relay_transitions.add(worker_index_, 1);
        if (hello_capacity != 0) {
            telemetry.relay_with_hello_capacity.add(worker_index_, 1);
        }
        client.phase = Client::Phase::relay;
        client.max_age_at = draw_max_age(now);
        schedule_client_deadline(client, now);
        update_client_interest(client);
        reaccount(client);
        return;
    }
    std::size_t decoder_limit = config_.max_frame_bytes;
    if (decoder_limit > detail::kDecoderHeadroom) decoder_limit -= detail::kDecoderHeadroom;
    try {
        client.decoder.emplace(protocol::TransportDecoder::Config{tag, decoder_limit});
    } catch (const std::exception&) {
        reject_close(client, control::RejectReason::invalid_request,
                     client.handshake_pending ? std::optional{control::HandshakeResult::failure}
                                              : std::nullopt);
        return;
    }
    MeConn* me = ensure_me(dc, now, nullptr, true);
    if (me == nullptr) {
        // No exact signed-DC route in the current metadata snapshot. There is no
        // direct fallback and no silent DC substitution.
        reject_close(client, control::RejectReason::other,
                     client.handshake_pending ? std::optional{control::HandshakeResult::failure}
                                              : std::nullopt);
        return;
    }
    if (me->failure_deferred ||
        (me->state != MeConn::State::ready && me->clients >= config_.me_wait_limit)) {
        stats_.me_event(dc, control::MeEvent::wait_full);
        reject_close(client, control::RejectReason::me_unavailable,
                     control::HandshakeResult::failure);
        return;
    }
    record_handshake(client, control::HandshakeResult::success);
    attach_to_me(client, *me);
    // The ClientHello buffer is only read in Phase::tls_hello and is moved out
    // by process_client_hello(). A moved-from vector's capacity is unspecified,
    // so release it explicitly: a relay session must never carry handshake
    // buffer capacity, and telemetry asserts the invariant.
    const std::size_t hello_capacity = client.hs ? client.hs->hello.capacity() : 0;
    if (hello_capacity != 0) {
        client.hs->hello.clear();
        std::vector<std::uint8_t>().swap(client.hs->hello);
    }
    if (!client.watched && !config_.suspects) release_hs(client);
    auto& telemetry = detail::client_lifecycle_telemetry();
    telemetry.relay_transitions.add(worker_index_, 1);
    if (hello_capacity != 0) {
        telemetry.relay_with_hello_capacity.add(worker_index_, 1);
    }
    client.phase = Client::Phase::relay;
    client.max_age_at = draw_max_age(now);
    schedule_client_deadline(client, now);
    update_client_interest(client);
    reaccount(client);
}

} // namespace mtdd
