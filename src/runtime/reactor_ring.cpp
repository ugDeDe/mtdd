#include "internal.hpp"

#include <cerrno>
#include <cstdio>
#include <system_error>

namespace mtdd {

void Runtime::Impl::start_ring() {
    if (config_.reactor_backend == ReactorBackend::epoll) return;
    try {
        if (!budget_allows(HybridReactor::buffer_bytes + detail::kBudgetHeadroom + 8192)) {
            throw std::system_error(ENOMEM, std::generic_category(), "io_uring worker buffer budget");
        }
        auto candidate = std::make_unique<HybridReactor>();
        candidate->retired.reserve(io::ReactorRing::buffer_count);
        candidate->paused.reserve(io::ReactorRing::buffer_count);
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
    ring_->retired.emplace_back(client.token, std::move(client.fd));
    if (!client.ring_expiring) ring_->io.cancel(client.token);
}

void Runtime::Impl::finish_ring_read(io::ReactorRing::Completion completion, Time now) {
    auto& ring = *ring_;
    const auto token = completion.tag;
    Client* client = find_client(token);
    if (client && completion.result > 0 && !budget_allows(detail::kClientReadReservation)) {
        // Keep the selected buffer charged to the fixed ring, not an
        // unbounded per-client staging queue. Never submit two reads per token.
        if (!client->handshake_budget_stalled) {
            note_budget_refusal(control::BudgetRefusal::client_read);
            client->handshake_budget_stalled = true;
        }
        ring.paused.push_back(completion);
        return;
    }
    --ring.reading;
    if (!client) {
        std::erase_if(ring.retired, [token](const auto& entry) { return entry.first == token; });
    } else {
        client->ring_read = false;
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
                if (live->ring_expiring && live->deadline_kind == Client::DeadlineKind::hello_masking) {
                    live->ring_expiring = false;
                    deadlines_.erase(token);
                    on_client_deadline(*live, now);
                    // Ensure epoll registration if on_client_deadline stayed on
                    // the client path (e.g. masking turned off while expiring).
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
        const auto now = Clock::now();
        for (std::size_t i = ring.paused.size(); i-- > 0;) {
            const auto cqe = ring.paused[i];
            if (find_client(cqe.tag) && !budget_allows(detail::kClientReadReservation)) continue;
            ring.paused[i] = ring.paused.back();
            ring.paused.pop_back();
            finish_ring_read(cqe, now);
            timeout = 0;
        }
    }
    sync_ring_accept();
    if (!ring.poll_pending) {
        ring.io.poll_readable(epoll_.get(), HybridReactor::poll_tag);
        ring.poll_pending = true;
    }
    std::array<io::ReactorRing::Completion, detail::kEpollBatch> entries;
    const auto count = ring.io.wait(entries, timeout);
    const auto now = Clock::now();
    std::size_t next = 0;
    try {
        while (next < count) {
            const auto cqe = entries[next++];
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
                } else if (cqe.result == -EINVAL || cqe.result == -EOPNOTSUPP) {
                    throw std::system_error(-cqe.result, std::generic_category(), "ring accept");
                } else if (cqe.result != -ECANCELED && cqe.result != -EINTR &&
                           cqe.result != -EAGAIN && cqe.result != -ECONNABORTED) {
                    accept_fd_paused_until_ = now + std::chrono::milliseconds(100);
                }
                update_listener_interest();
            } else {
                finish_ring_read(cqe, now);
            }
        }
    } catch (...) {
        // wait() transferred ownership of the entire batch, even on failure
        // halfway through dispatch. The ring destructor only sees later CQEs.
        for (; next < count; ++next) {
            if (entries[next].tag == io::ReactorRing::accept_tag && entries[next].result >= 0) {
                io::UniqueFd dropped{entries[next].result};
            }
        }
        throw;
    }
    if (ring.poll_pending) return 0;
    return ::epoll_wait(epoll_.get(), events.data(), static_cast<int>(events.size()), 0);
}

}  // namespace mtdd
