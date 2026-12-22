#include "internal.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <list>
#include <mutex>
#include <new>
#include <system_error>

namespace mtdd {

namespace {

std::atomic<int> ring_read_refusals_for_test{0};

bool consume_ring_read_refusal_for_test() noexcept {
    if (ring_read_refusals_for_test.load(std::memory_order_relaxed) <= 0) return false;
    return ring_read_refusals_for_test.fetch_sub(1, std::memory_order_relaxed) > 0;
}

bool env_flag(const char* name, bool fallback) noexcept {
    const char* value = std::getenv(name);
    if (!value || !*value) return fallback;
    if (std::strcmp(value, "1") == 0 || std::strcmp(value, "true") == 0) return true;
    if (std::strcmp(value, "0") == 0 || std::strcmp(value, "false") == 0) return false;
    return fallback;
}

std::uint64_t make_ring_tag(std::uint64_t base, std::uint32_t gen, std::uint32_t slot) noexcept {
    return base | (static_cast<std::uint64_t>(gen & 0x3fffffffU) << 32) | slot;
}

// Memory the kernel may still read or write after its ring is gone: a SEND_ZC
// keeps using its pages until the peer acknowledges them. Freed, they would be
// reused and the peer would get other bytes. Kept for the rest of the process.
void keep_for_kernel(protocol::UninitBytes&& buffer) noexcept {
    static std::mutex mutex;
    static auto* const kept = new (std::nothrow) std::list<protocol::UninitBytes>;
    try {
        const std::lock_guard lock{mutex};
        if (kept) kept->push_back(std::move(buffer));
    } catch (...) {
    }
}

}  // namespace

void detail::set_ring_read_refusals_for_test(int count) {
    ring_read_refusals_for_test.store(count, std::memory_order_relaxed);
}

Runtime::Impl::HybridReactor::~HybridReactor() {
    for (; ready_next < ready.size(); ++ready_next) {
        const auto& cqe = ready[ready_next];
        if (cqe.tag == Ring::accept_tag && cqe.result >= 0) io::UniqueFd dropped{cqe.result};
    }
    if (io.close()) return;
    for (auto& entry : sends) {
        if (entry.in_use) keep_for_kernel(std::move(entry.buf));
    }
    for (auto& entry : me_recvs) {
        if (entry.in_use) keep_for_kernel(std::move(entry.buf));
    }
}

void Runtime::Impl::start_ring() {
    if (config_.reactor_backend == ReactorBackend::epoll) return;
    try {
        if (!budget_allows(HybridReactor::buffer_bytes + detail::kBudgetHeadroom + 8192)) {
            throw std::system_error(ENOMEM, std::generic_category(), "io_uring worker buffer budget");
        }
        auto candidate = std::make_unique<HybridReactor>();
        candidate->retired.reserve(io::ReactorRing::buffer_count);
        candidate->paused.reserve(io::ReactorRing::buffer_count);
        candidate->resuming.reserve(io::ReactorRing::buffer_count);
        // Direct proactor relay (multishot client recv, client/ME async send,
        // ME 256 KiB recv, sparse fixed files) is opt-in: loopback A/B showed
        // hybrid beats epoll on hs1 (+4.5%) and matches tp100_1, whereas direct
        // send shifts more kernel work onto sys/softirq on lo. Test direct and
        // SEND_ZC directly on real NICs before enabling in production.
        candidate->direct_relay =
            candidate->io.has_send() && env_flag("MTDD_IO_URING_DIRECT_RELAY", false);
        candidate->send_zc =
            candidate->direct_relay && candidate->io.has_send_zc() &&
            env_flag("MTDD_IO_URING_SEND_ZC", false);
        if (candidate->direct_relay && env_flag("MTDD_IO_URING_FIXED_FILES", true) &&
            candidate->io.register_fixed_files(HybridReactor::kMaxFixedFiles)) {
            candidate->fixed_files = true;
            candidate->free_fixed_files.reserve(HybridReactor::kMaxFixedFiles);
            for (std::uint32_t slot = HybridReactor::kMaxFixedFiles; slot-- > 0;) {
                candidate->free_fixed_files.push_back(slot);
            }
        }
        candidate->io.poll_readable(epoll_.get(), HybridReactor::poll_tag);
        candidate->io.submit();
        candidate->poll_pending = true;
        ring_ = std::move(candidate);
    } catch (const std::system_error& error) {
        if (config_.reactor_backend != ReactorBackend::automatic) throw;
        std::fprintf(stderr, "worker %zu: %s; using epoll\n", worker_index_, error.what());
        return;
    }
    if (!set_interest(listener_token_, listener_.get(), listener_events_, 0)) {
        throw std::system_error(errno, std::generic_category(), "epoll_ctl remove listener");
    }
    reaccount_shared();
    update_listener_interest();
}

int Runtime::Impl::acquire_fixed_file(std::uint64_t owner_token, int fd) noexcept {
    if (!ring_ || !ring_->fixed_files || fd < 0) return -1;
    if (const auto found = ring_->fixed_file_slot.find(owner_token);
        found != ring_->fixed_file_slot.end()) {
        return static_cast<int>(found->second);
    }
    if (ring_->free_fixed_files.empty()) return -1;
    const std::uint32_t slot = ring_->free_fixed_files.back();
    if (!ring_->io.update_fixed_file(slot, fd)) return -1;
    ring_->free_fixed_files.pop_back();
    try {
        ring_->fixed_file_slot.emplace(owner_token, slot);
    } catch (...) {
        (void)ring_->io.update_fixed_file(slot, -1);
        ring_->free_fixed_files.push_back(slot);
        return -1;
    }
    return static_cast<int>(slot);
}

void Runtime::Impl::release_fixed_file(std::uint64_t owner_token) noexcept {
    if (!ring_ || !ring_->fixed_files) return;
    const auto found = ring_->fixed_file_slot.find(owner_token);
    if (found == ring_->fixed_file_slot.end()) return;
    const std::uint32_t slot = found->second;
    ring_->fixed_file_slot.erase(found);
    (void)ring_->io.update_fixed_file(slot, -1);
    ring_->free_fixed_files.push_back(slot);
}

void Runtime::Impl::sync_ring_accept() {
    auto& ring = *ring_;
    // The cancel CQE is not the lifetime boundary. Only the original accept's
    // final CQE (without MORE) allows us to reuse its tag.
    if (ring.want_accept && !ring.accepting) {
        ring.io.accept(listener_.get(), io::ReactorRing::accept_tag);
        ring.accepting = true;
    } else if (!ring.want_accept && ring.accepting && !ring.cancelling) {
        ring.io.cancel(io::ReactorRing::accept_tag);
        ring.cancelling = true;
    }
}

void Runtime::Impl::retire_ring_read(Client& client) {
    // Keep even a not-yet-submitted fd alive. A reused fd number must never
    // let the old SQE consume the next connection's first bytes.
    ring_->retired.push_back({client.token, 0, client.token, std::move(client.fd)});
    if (!client.ring_expiring) ring_->io.cancel(client.token);
}

void Runtime::Impl::retire_client_ring_ops(Client& client) {
    if (!ring_) return;
    std::uint64_t read_tag = client.ring_read ? client.token : 0;
    std::uint64_t send_tag = 0;
    if (client.ring_send_pending) {
        if (const auto found = ring_->client_send_tag.find(client.token);
            found != ring_->client_send_tag.end()) {
            send_tag = found->second;
            ring_->client_send_tag.erase(found);
        }
    }
    if (read_tag != 0 || send_tag != 0) {
        if (client.fd.valid()) {
            ring_->retired.push_back({read_tag, send_tag, client.token, std::move(client.fd)});
        }
        if (read_tag != 0 && !client.ring_expiring) ring_->io.cancel(read_tag);
        if (send_tag != 0) ring_->io.cancel(send_tag);
        return;
    }
    release_fixed_file(client.token);
}

void Runtime::Impl::retire_me_ring_ops(MeConn& me) {
    if (!ring_) return;
    std::uint64_t recv_tag = 0;
    std::uint64_t send_tag = 0;
    if (me.ring_recv_pending) {
        if (const auto found = ring_->me_recv_tag.find(me.token);
            found != ring_->me_recv_tag.end()) {
            recv_tag = found->second;
            ring_->me_recv_tag.erase(found);
        }
        me.ring_recv_pending = false;
    }
    if (me.ring_send_pending) {
        if (const auto found = ring_->me_send_tag.find(me.token);
            found != ring_->me_send_tag.end()) {
            send_tag = found->second;
            ring_->me_send_tag.erase(found);
        }
        me.ring_send_pending = false;
    }
    if (recv_tag != 0 || send_tag != 0) {
        if (me.fd.valid()) {
            ring_->retired.push_back({recv_tag, send_tag, me.token, std::move(me.fd)});
        }
        if (recv_tag != 0) ring_->io.cancel(recv_tag);
        if (send_tag != 0) ring_->io.cancel(send_tag);
        return;
    }
    release_fixed_file(me.token);
}

bool Runtime::Impl::start_ring_send(Client& client, Time now) {
    (void)now;
    // While stopping, writes are synchronous: nothing may wait for a later submit.
    if (!ring_ || !ring_->direct_relay || stopping_ || !client.burst ||
        client.burst->s2c_batch.empty()) {
        return false;
    }
    if (!client.fd.valid() || client.ring_send_pending) return false;
    auto& ring = *ring_;
    std::uint32_t slot = 0;
    try {
        if (!ring.free_sends.empty()) {
            slot = ring.free_sends.back();
            ring.free_sends.pop_back();
        } else {
            if (ring.sends.size() >= 65536U) return false;
            slot = static_cast<std::uint32_t>(ring.sends.size());
            ring.sends.emplace_back();
        }
    } catch (...) {
        return false;
    }
    auto& entry = ring.sends[slot];
    entry.gen = entry.gen == 0 ? 1 : (entry.gen + 1);
    if ((entry.gen & 0xc0000000U) != 0) entry.gen = 1;
    entry.tag = make_ring_tag(HybridReactor::kSendTagBase, entry.gen, slot);
    entry.client_token = client.token;
    entry.client_released = false;
    entry.is_me = false;
    entry.zc = ring.send_zc && client.burst->s2c_batch.size() >= (16U << 10);
    entry.in_use = true;
    entry.buf = std::move(client.burst->s2c_batch);
    client.burst->s2c_batch.clear();
    client.in_s2c_batch = false;
    ring.send_bytes += entry.buf.capacity();
    const int fixed_slot = acquire_fixed_file(client.token, client.fd.get());
    try {
        ring.client_send_tag[client.token] = entry.tag;
        ring.io.send_from(client.fd.get(), entry.buf.data(), entry.buf.size(),
                          entry.tag, entry.zc, fixed_slot);
    } catch (...) {
        ring.client_send_tag.erase(client.token);
        ring.send_bytes -= entry.buf.capacity();
        client.burst->s2c_batch = std::move(entry.buf);
        entry.in_use = false;
        ring.free_sends.push_back(slot);
        return false;
    }
    ++ring.pending_sends;
    client.ring_send_pending = true;
    if ((client.armed & EPOLLOUT) != 0) update_client_interest(client);
    return true;
}

bool Runtime::Impl::start_ring_me_send(MeConn& me) {
    if (!ring_ || !ring_->direct_relay || stopping_ || !me.fd.valid() || me.ring_send_pending) {
        return false;
    }
    auto& ring = *ring_;
    const bool from_fast = !me.fast_out.empty();
    if (!from_fast && (!me.out || me.out->empty())) return false;
    std::uint32_t slot = 0;
    try {
        if (!ring.free_sends.empty()) {
            slot = ring.free_sends.back();
            ring.free_sends.pop_back();
        } else {
            if (ring.sends.size() >= 65536U) return false;
            slot = static_cast<std::uint32_t>(ring.sends.size());
            ring.sends.emplace_back();
        }
    } catch (...) {
        return false;
    }
    auto& entry = ring.sends[slot];
    entry.buf.clear();
    if (entry.buf.capacity() == 0 && !s2c_batch_pool_.empty()) {
        entry.buf = std::move(s2c_batch_pool_.back());
        s2c_batch_pool_.pop_back();
        s2c_batch_pool_bytes_ -= entry.buf.capacity();
    }
    try {
        if (from_fast) {
            const auto tail = std::span<const std::uint8_t>(me.fast_out).subspan(me.fast_offset);
            entry.buf.insert(entry.buf.end(), tail.begin(), tail.end());
            me.fast_offset = 0;
            me.fast_out.clear();
        } else {
            me.out->drain_to([&](std::span<const std::uint8_t> chunk) {
                entry.buf.insert(entry.buf.end(), chunk.begin(), chunk.end());
                return chunk.size();
            }, std::max(detail::kWriteBatch, me.out->bytes()));
        }
    } catch (...) {
        ring.free_sends.push_back(slot);
        return false;
    }
    if (entry.buf.empty()) {
        ring.free_sends.push_back(slot);
        return false;
    }
    entry.gen = entry.gen == 0 ? 1 : (entry.gen + 1);
    if ((entry.gen & 0xc0000000U) != 0) entry.gen = 1;
    entry.tag = make_ring_tag(HybridReactor::kSendTagBase, entry.gen, slot);
    entry.client_token = me.token;
    entry.client_released = false;
    entry.is_me = true;
    entry.zc = false;
    entry.in_use = true;
    ring.send_bytes += entry.buf.capacity();
    const int fixed_slot = acquire_fixed_file(me.token, me.fd.get());
    try {
        ring.me_send_tag[me.token] = entry.tag;
        ring.io.send_from(me.fd.get(), entry.buf.data(), entry.buf.size(),
                          entry.tag, false, fixed_slot);
    } catch (...) {
        ring.me_send_tag.erase(me.token);
        ring.send_bytes -= entry.buf.capacity();
        if (from_fast) {
            me.fast_out.insert(me.fast_out.end(), entry.buf.begin(), entry.buf.end());
        } else if (me.out) {
            (void)me.out->append(entry.buf);
        }
        entry.in_use = false;
        ring.free_sends.push_back(slot);
        return false;
    }
    ++ring.pending_sends;
    me.ring_send_pending = true;
    return true;
}

// Puts the unsent bytes of a ring send back ahead of everything queued while
// it was in flight: those answers were encoded later in the same TLS stream.
// Every byte was already admitted, so the queue limits do not apply again.
bool Runtime::Impl::requeue_client_send(Client& client, std::span<const std::uint8_t> tail) {
    if (!client_wants_write(client)) return queue_me_tail(client, tail);
    if (!client.out) return false;
    std::vector<std::uint8_t> ahead;
    ahead.reserve(tail.size() + client.out->bytes());
    ahead.insert(ahead.end(), tail.begin(), tail.end());
    client.out->drain_to(
        [&ahead](std::span<const std::uint8_t> chunk) {
            ahead.insert(ahead.end(), chunk.begin(), chunk.end());
            return chunk.size();
        },
        client.out->bytes());
    const std::size_t fits = std::min(ahead.size(), client.out->max_bytes());
    if (client.out->append(std::span<const std::uint8_t>(ahead).first(fits)) != io::AppendStatus::ok) {
        return false;
    }
    auto& burst = acquire_burst(client);
    burst.me_output_shaping_revision = 0;
    if (fits != ahead.size()) {
        auto& staged = burst.s2c_wire;
        staged.erase(staged.begin(), staged.begin() + static_cast<std::ptrdiff_t>(burst.s2c_offset));
        burst.s2c_offset = 0;
        staged.insert(staged.begin(), ahead.begin() + static_cast<std::ptrdiff_t>(fits), ahead.end());
    }
    reaccount(client);
    return true;
}

// The kernel's answer to a client send: `data` is the whole buffer it was given.
void Runtime::Impl::settle_client_send(std::uint64_t token, std::uint64_t tag, int result,
                                       bool zero_copy, std::span<const std::uint8_t> data, Time now) {
    auto& ring = *ring_;
    Client* client = find_client(token);
    if (!client) return;
    if (const auto found = ring.client_send_tag.find(token);
        found != ring.client_send_tag.end() && found->second == tag) {
        ring.client_send_tag.erase(found);
    }
    client->ring_send_pending = false;
    try {
        if (result == static_cast<int>(data.size())) {
            touch(*client, now);
            if (client_wants_write(*client)) {
                pump_client_out(*client, now);
            } else {
                update_client_interest(*client);
            }
            return;
        }
        const bool unsupported = result == -EOPNOTSUPP && zero_copy;
        if (unsupported) ring.send_zc = false;
        if (result >= 0 || result == -EAGAIN || result == -EWOULDBLOCK || result == -EINTR ||
            unsupported) {
            if (result > 0) touch(*client, now);
            const auto sent = static_cast<std::size_t>(std::max(result, 0));
            if (!requeue_client_send(*client, data.subspan(std::min(sent, data.size())))) {
                // Now, not deferred: with these bytes gone nothing queued
                // behind them may be written any more.
                stats_.add_backpressure(control::Direction::server_to_client);
                close_client(token, control::RelayCloseReason::backpressure);
            } else {
                update_client_interest(*client);
            }
            return;
        }
        close_client(token, result == -ETIMEDOUT ? control::RelayCloseReason::client_timeout
                                                 : control::RelayCloseReason::client_error);
    } catch (const std::exception&) {
        close_client(token);
    }
}

void Runtime::Impl::finish_ring_send(std::uint64_t tag,
                                     const io::ReactorRing::Completion& completion, Time now) {
    auto& ring = *ring_;
    const std::uint32_t slot = static_cast<std::uint32_t>(tag & 0xffffffffULL);
    if (slot >= ring.sends.size()) return;
    auto& entry = ring.sends[slot];
    if (!entry.in_use || entry.tag != tag) return;

    auto retire_tag = [&]() {
        if (ring.retired.empty()) return;
        for (std::size_t i = ring.retired.size(); i-- > 0;) {
            auto& item = ring.retired[i];
            if (item.tag1 == tag) item.tag1 = 0;
            if (item.tag2 == tag) item.tag2 = 0;
            if (item.tag1 == 0 && item.tag2 == 0) {
                const std::uint64_t owner = item.owner_token;
                ring.retired[i] = std::move(ring.retired.back());
                ring.retired.pop_back();
                release_fixed_file(owner);
            }
        }
    };

    if (entry.zc && !completion.notif && completion.more) {
        // SEND_ZC answers twice: the result now, CQE_F_NOTIF once the kernel
        // drops the pages, which for a slow peer can be many RTTs later. Settle
        // the client on the result, so its next answer (or the unsent tail of
        // this one) does not wait, and keep entry.buf pinned in this slot until
        // the notification. The span stays valid if `sends` grows meanwhile.
        const std::uint64_t owner = entry.client_token;
        const std::span<const std::uint8_t> data(entry.buf.data(), entry.buf.size());
        entry.client_released = true;
        settle_client_send(owner, tag, completion.result, true, data, now);
        return;
    }

    const int result = completion.result;
    const std::uint64_t owner_token = entry.client_token;
    const bool was_zc = entry.zc;
    const bool is_me = entry.is_me;
    const bool already_released = entry.client_released;
    protocol::UninitBytes done = std::move(entry.buf);
    ring.send_bytes -= done.capacity();
    entry.in_use = false;
    entry.tag = 0;
    entry.client_token = 0;
    entry.client_released = false;
    entry.is_me = false;
    entry.zc = false;
    ring.free_sends.push_back(slot);
    if (ring.pending_sends > 0) --ring.pending_sends;
    retire_tag();

    if (is_me) {
        if (MeConn* me = find_me(owner_token)) {
            if (const auto tag_it = ring.me_send_tag.find(owner_token);
                tag_it != ring.me_send_tag.end() && tag_it->second == tag) {
                ring.me_send_tag.erase(tag_it);
            }
            me->ring_send_pending = false;
            const std::size_t expected = done.size();
            if (result == static_cast<int>(expected)) {
                me->tx_bytes += expected;
                if (me->first_reply_writes != 0) note_me_first_writes(*me);
                pump_me_out(*me);
            } else if (result > 0 && static_cast<std::size_t>(result) < expected) {
                const auto sent = static_cast<std::size_t>(result);
                me->tx_bytes += sent;
                if (me->first_reply_writes != 0) note_me_first_writes(*me);
                me->fast_out.insert(me->fast_out.begin(),
                                    done.begin() + static_cast<std::ptrdiff_t>(sent), done.end());
                me->fast_offset = 0;
                update_me_interest(*me);
            } else if (result == 0 || result == -EAGAIN || result == -EWOULDBLOCK ||
                       result == -EINTR) {
                me->fast_out.insert(me->fast_out.begin(), done.begin(), done.end());
                me->fast_offset = 0;
                update_me_interest(*me);
            } else {
                defer_me_failure(*me);
            }
        }
    } else if (!already_released) {
        settle_client_send(owner_token, tag, result, was_zc, done, now);
    }

    // Return buffer to the worker's s2c batch pool without freeing.
    if (done.capacity() != 0 && done.capacity() <= kS2cBatchPoolMaxBuf &&
        s2c_batch_pool_.size() < kS2cBatchPoolMax &&
        s2c_batch_pool_bytes_ + done.capacity() <= kS2cBatchPoolBytes) {
        done.clear();
        s2c_batch_pool_bytes_ += done.capacity();
        s2c_batch_pool_.push_back(std::move(done));
    }
}

bool Runtime::Impl::arm_ring_me_recv(MeConn& me) {
    if (!ring_ || !ring_->direct_relay || me.state != MeConn::State::ready ||
        me.budget_paused || me.failure_deferred || me.ring_recv_pending || !me.fd.valid()) {
        return false;
    }
    std::size_t limit = detail::kMeReadBatch;
    if (!budget_allows(limit + detail::kBudgetHeadroom / 2)) {
        limit = std::min(limit, detail::kReadBatch);
    }
    if (!budget_allows(limit + detail::kBudgetHeadroom / 2)) return false;

    auto& ring = *ring_;
    std::uint32_t slot = 0;
    try {
        if (!ring.free_me_recvs.empty()) {
            slot = ring.free_me_recvs.back();
            ring.free_me_recvs.pop_back();
        } else {
            slot = static_cast<std::uint32_t>(ring.me_recvs.size());
            ring.me_recvs.emplace_back();
        }
        auto& entry = ring.me_recvs[slot];
        if (entry.buf.capacity() < detail::kMeReadBatch) {
            ring.me_recv_bytes -= entry.buf.capacity();
            entry.buf.resize(detail::kMeReadBatch);
            ring.me_recv_bytes += entry.buf.capacity();
        } else if (entry.buf.size() < limit) {
            entry.buf.resize(limit);
        }
        entry.gen = entry.gen == 0 ? 1 : (entry.gen + 1);
        if ((entry.gen & 0xc0000000U) != 0) entry.gen = 1;
        entry.tag = make_ring_tag(HybridReactor::kMeRecvTagBase, entry.gen, slot);
        entry.me_token = me.token;
        entry.in_use = true;
        const int fixed_slot = acquire_fixed_file(me.token, me.fd.get());
        ring.me_recv_tag[me.token] = entry.tag;
        ring.io.receive_into(me.fd.get(), entry.buf.data(), limit, entry.tag, fixed_slot);
    } catch (...) {
        ring.me_recv_tag.erase(me.token);
        if (slot < ring.me_recvs.size()) {
            ring.me_recvs[slot].in_use = false;
            ring.free_me_recvs.push_back(slot);
        }
        return false;
    }
    ++ring.pending_me_recvs;
    me.ring_recv_pending = true;
    reaccount_shared();
    return true;
}

void Runtime::Impl::finish_ring_me_recv(std::uint64_t tag,
                                        const io::ReactorRing::Completion& completion, Time now) {
    auto& ring = *ring_;
    const std::uint32_t slot = static_cast<std::uint32_t>(tag & 0xffffffffULL);
    if (slot >= ring.me_recvs.size()) return;
    auto& entry = ring.me_recvs[slot];
    if (!entry.in_use || entry.tag != tag) return;
    const std::uint64_t me_token = entry.me_token;
    entry.in_use = false;
    entry.tag = 0;
    entry.me_token = 0;
    if (ring.pending_me_recvs > 0) --ring.pending_me_recvs;

    if (!ring.retired.empty()) {
        for (std::size_t i = ring.retired.size(); i-- > 0;) {
            auto& item = ring.retired[i];
            if (item.tag1 == tag) item.tag1 = 0;
            if (item.tag2 == tag) item.tag2 = 0;
            if (item.tag1 == 0 && item.tag2 == 0) {
                const std::uint64_t owner = item.owner_token;
                ring.retired[i] = std::move(ring.retired.back());
                ring.retired.pop_back();
                release_fixed_file(owner);
                ring.free_me_recvs.push_back(slot);
                return;
            }
        }
    }

    MeConn* me = find_me(me_token);
    if (!me) {
        ring.free_me_recvs.push_back(slot);
        return;
    }
    if (const auto tag_it = ring.me_recv_tag.find(me_token);
        tag_it != ring.me_recv_tag.end() && tag_it->second == tag) {
        ring.me_recv_tag.erase(tag_it);
    }
    me->ring_recv_pending = false;

    // Feed decoded data straight out of the ring slot buffer before recycling it.
    if (completion.result > 0 && me->session) {
        const Time saved_now = me_read_now_;
        me_read_now_ = now;
        struct S2cFlush {
            Impl& impl;
            Time event_now;
            Time previous_now;
            ~S2cFlush() {
                try {
                    impl.flush_s2c_batches(event_now);
                } catch (...) {
                }
                impl.me_read_now_ = previous_now;
            }
        } s2c_flush{*this, now, saved_now};

        const auto bytes = static_cast<std::size_t>(completion.result);
        me->rx_bytes += bytes;
        to_me_buffer_.clear();
        const auto status = me->session->feed(
            std::span<const std::uint8_t>(entry.buf.data(), bytes), to_me_buffer_);
        ring.free_me_recvs.push_back(slot);
        if (!to_me_buffer_.empty() && !push_me_bytes(*me, to_me_buffer_)) {
            fail_me(*me, now);
            return;
        }
        if (status == protocol::Status::ProtocolError || status == protocol::Status::Closed) {
            stats_.me_request(worker_index_, me->dc, control::MeResult::failure);
            fail_me(*me, now, control::MeEvent::protocol_error);
            return;
        }
        detail::trim_buffer(to_me_buffer_);
        const auto& control = me->session->control_counters();
        if (control.close_conn != me->control_close_conn ||
            control.close_ext != me->control_close_ext ||
            control.unknown != me->control_unknown ||
            control.malformed != me->control_malformed) {
            me->control_close_conn = control.close_conn;
            me->control_close_ext = control.close_ext;
            me->control_unknown = control.unknown;
            me->control_malformed = control.malformed;
            publish_me_control(me->dc);
        }
        reaccount(*me);
        if (me->state == MeConn::State::ready) flush_remote_closes(*me);
        if (me->state == MeConn::State::ready) pump_me_ready_queue(*me, now);
    } else {
        ring.free_me_recvs.push_back(slot);
        if (completion.result == 0) {
            fail_me(*me, now, control::MeEvent::peer_eof);
            return;
        }
        if (completion.result != -EAGAIN && completion.result != -EINTR &&
            completion.result != -ECANCELED) {
            fail_me(*me, now, control::MeEvent::socket_error);
            return;
        }
    }
    if (MeConn* live = find_me(me_token)) update_me_interest(*live);
}

// Reaps one batch behind the completions already waiting for dispatch, handing
// prepared SQEs to the kernel first.
std::size_t Runtime::Impl::pull_ring_completions(int timeout) {
    auto& ring = *ring_;
    ring.ready.reserve(ring.ready.size() + detail::kEpollBatch);
    std::array<io::ReactorRing::Completion, detail::kEpollBatch> entries;
    const auto count = ring.io.wait(entries, timeout);
    ring.ready.insert(ring.ready.end(), entries.begin(),
                      entries.begin() + static_cast<std::ptrdiff_t>(count));
    return count;
}

// Settles one ring send ahead of the completions before it, which stay queued
// in order. Sends are MSG_DONTWAIT, so the kernel answers at submission and
// this never sleeps. False if it did not take the request yet.
bool Runtime::Impl::settle_ring_send_now(std::uint64_t tag, Time now) {
    auto& ring = *ring_;
    std::size_t at = ring.ready_next;
    do {
        for (; at < ring.ready.size(); ++at) {
            if (ring.ready[at].tag != tag) continue;
            const auto cqe = ring.ready[at];
            ring.ready[at].tag = 0;  // skipped by the dispatch loop
            finish_ring_send(tag, cqe, now);
            return true;
        }
    } while (pull_ring_completions(0) != 0);
    return false;
}

// The event loop has ended. ME frames handed to the ring come back first, so
// that finalize() can write what is left of them.
void Runtime::Impl::stop_ring() noexcept {
    if (!ring_) return;
    try {
        ring_->direct_relay = false;
        ring_->io.submit();
        std::vector<std::uint64_t> tags;
        tags.reserve(ring_->me_send_tag.size());
        for (const auto& [token, tag] : ring_->me_send_tag) {
            (void)token;
            tags.push_back(tag);
        }
        const Time now = Clock::now();
        for (const std::uint64_t tag : tags) (void)settle_ring_send_now(tag, now);
    } catch (...) {
        // A broken ring: whatever it still holds is lost with it.
    }
    ring_.reset();
}

void Runtime::Impl::finish_ring_read(io::ReactorRing::Completion completion, Time now) {
    auto& ring = *ring_;
    const auto token = completion.tag;
    Client* client = find_client(token);
    if (client) {
        // A multishot read posts one completion per buffer: once one of them
        // waits for budget, the client's later ones, its EOF and errors
        // included, wait behind it. They are parts of one stream.
        const bool behind = std::any_of(ring.paused.begin(), ring.paused.end(),
                                        [token](const auto& cqe) { return cqe.tag == token; });
        const bool refused = !behind && completion.result > 0 &&
                             (!budget_allows(detail::kClientReadReservation) ||
                              consume_ring_read_refusal_for_test());
        if (refused && !client->handshake_budget_stalled) {
            note_budget_refusal(control::BudgetRefusal::client_read);
            client->handshake_budget_stalled = true;
        }
        if (behind || refused) {
            // Keep the selected buffer charged to the fixed ring, not an
            // unbounded per-client staging queue. Never submit two reads per token.
            ring.paused.push_back(completion);
            return;
        }
    }
    if (!completion.more) --ring.reading;
    if (!client) {
        if (!completion.more && !ring.retired.empty()) {
            for (std::size_t i = ring.retired.size(); i-- > 0;) {
                auto& item = ring.retired[i];
                if (item.tag1 == token) item.tag1 = 0;
                if (item.tag2 == token) item.tag2 = 0;
                if (item.tag1 == 0 && item.tag2 == 0) {
                    const std::uint64_t owner = item.owner_token;
                    ring.retired[i] = std::move(ring.retired.back());
                    ring.retired.pop_back();
                    release_fixed_file(owner);
                }
            }
        }
    } else {
        if (!completion.more) client->ring_read = false;
        try {
            if (completion.result > 0) {
                const auto bytes = ring.io.buffer(completion.buffer_id);
                const auto size = static_cast<std::size_t>(completion.result);
                if (size > bytes.size()) throw std::runtime_error("invalid ring receive");
                touch(*client, now);
                consume_client_bytes(*client, bytes.first(size), now);
            } else if (completion.result == 0) {
                latch_read_eof(*client, now);
            } else if (completion.result != -EAGAIN && completion.result != -EINTR &&
                       completion.result != -ENOBUFS && completion.result != -ECANCELED) {
                close_client(token, completion.result == -ETIMEDOUT
                                        ? control::RelayCloseReason::client_timeout
                                        : control::RelayCloseReason::client_error);
            }
            if (auto* live = find_client(token)) {
                if (completion.more) {
                    // Multishot stays armed in the kernel unless the client
                    // stopped wanting reads.
                    if (live->phase != Client::Phase::relay || live->read_eof ||
                        live->draining || live->close_requested || live->budget_paused ||
                        live->c2s_backpressured || live->rate_pause_c2s || live->rate_pause_s2c) {
                        ring.io.cancel(token);
                    }
                } else if (live->ring_expiring &&
                           live->deadline_kind == Client::DeadlineKind::hello_masking) {
                    live->ring_expiring = false;
                    deadlines_.erase(token);
                    on_client_deadline(*live, now);
                    if (auto* after = find_client(token)) {
                        reaccount(*after);
                        update_client_interest(*after);
                    }
                } else {
                    reaccount(*live);
                    update_client_interest(*live);
                }
            }
        } catch (const std::exception&) {
            close_client(token);
        }
    }
    if (completion.buffer_id >= 0) ring.io.recycle(completion.buffer_id);
}

int Runtime::Impl::wait_ring(std::span<epoll_event> events, int timeout) {
    auto& ring = *ring_;
    if (!ring.paused.empty()) {
        // Oldest first. What still finds no budget goes back in the same order.
        const auto now = Clock::now();
        ring.resuming.swap(ring.paused);
        for (const auto& cqe : ring.resuming) finish_ring_read(cqe, now);
        if (ring.paused.size() < ring.resuming.size()) timeout = 0;
        ring.resuming.clear();
    }
    sync_ring_accept();
    if (!ring.poll_pending) {
        ring.io.poll_readable(epoll_.get(), HybridReactor::poll_tag);
        ring.poll_pending = true;
    }
    if (ring.ready_next < ring.ready.size()) timeout = 0;  // left by settle_ring_send_now()
    (void)pull_ring_completions(timeout);
    const auto now = Clock::now();
    const bool dispatched = ring.ready_next < ring.ready.size();
    // Dispatch may append (settle_ring_send_now). If it throws, the reactor ends
    // and ~HybridReactor() closes the accepted sockets nobody received.
    while (ring.ready_next < ring.ready.size()) {
        const auto cqe = ring.ready[ring.ready_next++];
        if (cqe.tag == 0) continue;
        if (cqe.tag == HybridReactor::poll_tag) {
            ring.poll_pending = false;
            if (cqe.result < 0 && cqe.result != -EINTR) {
                throw std::system_error(-cqe.result, std::generic_category(), "ring poll epoll");
            }
        } else if (cqe.tag == io::ReactorRing::accept_tag) {
            if (!cqe.more) ring.accepting = ring.cancelling = false;
            if (cqe.result >= 0) {
                io::UniqueFd fd{cqe.result};
                if (ring.want_accept) adopt_socket(std::move(fd), std::nullopt, now, false);
                else stats_.connection_rejected(control::RejectReason::overload);
            } else if (ring.want_accept &&
                       (cqe.result == -EINVAL || cqe.result == -EOPNOTSUPP)) {
                throw std::system_error(-cqe.result, std::generic_category(), "ring accept");
            } else if (cqe.result != -ECANCELED && cqe.result != -EINTR &&
                       cqe.result != -EAGAIN && cqe.result != -ECONNABORTED) {
                accept_fd_paused_until_ = now + std::chrono::milliseconds(100);
            }
            update_listener_interest();
        } else if ((cqe.tag & HybridReactor::kTagKindMask) == HybridReactor::kSendTagBase) {
            finish_ring_send(cqe.tag, cqe, now);
        } else if ((cqe.tag & HybridReactor::kTagKindMask) == HybridReactor::kMeRecvTagBase) {
            finish_ring_me_recv(cqe.tag, cqe, now);
        } else {
            finish_ring_read(cqe, now);
        }
    }
    ring.ready.clear();
    ring.ready_next = 0;
    if (dispatched) reaccount_shared();
    if (ring.poll_pending) return 0;
    return ::epoll_wait(epoll_.get(), events.data(), static_cast<int>(events.size()), 0);
}

}  // namespace mtdd
