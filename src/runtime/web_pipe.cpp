// Socketless WEB proxy streams (docs/web-proxy.md, stage 3). The gateway's
// event loops run on the reactors (WebLoopDriver), so a logical stream is a
// Client without a socket: client bytes come in through WebStream::input()
// and relay output goes straight into the session through WebStreamPort.

#include "internal.hpp"

#include <sys/epoll.h>

#include <algorithm>

namespace mtdd {

void Runtime::Impl::register_web_loop() {
    if (web_loop_token_ != 0 || !shared_->web_driver_set.load(std::memory_order_acquire)) return;
    const auto& driver = shared_->web_driver;
    if (!driver.fd) return;
    const int fd = driver.fd(worker_index_);
    if (fd < 0) return;
    web_loop_token_ = add_target(Target{Kind::web_loop, nullptr});
    epoll_event event{};
    event.events = EPOLLIN;
    event.data.u64 = web_loop_token_;
    if (::epoll_ctl(epoll_.get(), EPOLL_CTL_ADD, fd, &event) != 0) {
        ++loop_stats_.epoll_ctl_errors;
        remove_target(web_loop_token_);
        web_loop_token_ = 0;
        throw std::system_error(errno, std::generic_category(), "epoll_ctl add web loop");
    }
    web_loop_events_ = EPOLLIN;
}

WebStream* Runtime::Impl::open_pipe_stream(WebStreamPort& port, const io::Endpoint& peer,
                                                          const std::string& user, WebSecretMode mode) {
    Client* client = adopt_web_client(io::UniqueFd{}, peer, user, mode, Clock::now());
    if (client == nullptr) return nullptr;
    const std::uint64_t token = client->token;
    try {
        client->pipe = std::make_unique<PipeStream>(*this, token, port);
    } catch (...) {
        close_client(token, false);
        return nullptr;
    }
    return client->pipe.get();
}

std::size_t Runtime::Impl::pipe_input(std::uint64_t token, std::span<const std::uint8_t> data) {
    const auto found = clients_.find(token);
    if (found == clients_.end()) return 0;
    Client& client = *found->second;
    const Time now = Clock::now();
    std::size_t taken = 0;
    while (taken < data.size()) {
        if (!client_may_read(client, now)) {
            if (clients_.find(token) != clients_.end() && client.pipe) client.pipe->want_input = true;
            return taken;
        }
        const std::size_t size = std::min(data.size() - taken, detail::kReadBatch);
        touch(client, now);
        consume_client_bytes(client, data.subspan(taken, size), now);
        taken += size;
        if (clients_.find(token) == clients_.end()) return taken;
        if (client.route == Client::Route::direct &&
            client.direct_view().flush.pending()) {
            pump_direct_c2s(client);
            if (clients_.find(token) == clients_.end()) return taken;
        }
    }
    reaccount(client);
    update_client_interest(client);
    return taken;
}

void Runtime::Impl::pipe_output(std::uint64_t token) {
    const auto found = clients_.find(token);
    if (found == clients_.end()) return;
    Client& client = *found->second;
    const Time now = Clock::now();
    // As an EPOLLOUT on a socket: queued output moves, then whatever waited
    // for room in it.
    pump_client_out(client, now);
    if (clients_.find(token) == clients_.end()) return;
    // Room in `out` again: a Direct route reads its DC again.
    if (client.route == Client::Route::direct && client.direct_view().token != 0) {
        update_direct_interest(client);
    }
    pump_c2s(client, now);
    if (clients_.find(token) == clients_.end()) return;
    enqueue_ready(client);
}

void Runtime::Impl::pipe_close(std::uint64_t token) {
    if (clients_.find(token) == clients_.end()) return;
    close_client(token, control::RelayCloseReason::client_eof);
}

void Runtime::Impl::deliver_web_events() {
    if (web_loop_token_ == 0) return;
    const auto& driver = shared_->web_driver;
    // Output, wakeups, dead streams and gateway flush can feed each other
    // within one iteration; drain all of them together in a bounded loop, and
    // anything left goes immediately on the next iteration (wait_timeout_ms==0).
    for (int round = 0; round < 4; ++round) {
        if (!pipe_outputs_.empty()) {
            std::vector<std::uint64_t> tokens;
            tokens.swap(pipe_outputs_);
            for (const auto token : tokens) {
                const auto found = clients_.find(token);
                if (found == clients_.end() || !found->second->pipe) continue;
                found->second->pipe->output_queued = false;
                pipe_output(token);
            }
        }
        if (!pipe_wakeups_.empty()) {
            std::vector<std::uint64_t> tokens;
            tokens.swap(pipe_wakeups_);
            for (const auto token : tokens) {
                const auto found = clients_.find(token);
                if (found != clients_.end() && found->second->pipe) {
                    found->second->pipe->port->want_input();
                }
            }
        }
        if (!dead_pipes_.empty()) {
            std::vector<std::unique_ptr<PipeStream>> dead;
            dead.swap(dead_pipes_);
            for (auto& pipe : dead) {
                if (!pipe->closed_by_gateway) pipe->port->closed();
            }
        }
        if (driver.flush) driver.flush(worker_index_);
        if (pipe_outputs_.empty() && pipe_wakeups_.empty() && dead_pipes_.empty()) break;
    }
}

WebStream* Runtime::open_web_stream(std::size_t reactor, WebStreamPort& port, io::Endpoint peer,
                                    std::string user, WebSecretMode mode) {
    if (reactor >= state_->reactors.size()) return nullptr;
    return state_->reactors[reactor]->open_pipe_stream(port, peer, user, mode);
}

bool Runtime::web_budget_full(std::size_t reactor) {
    if (reactor >= state_->reactors.size()) return false;
    return state_->reactors[reactor]->web_budget_full();
}

void Runtime::set_web_driver(WebLoopDriver driver) {
    auto& shared = *state_->shared;
    if (shared.web_driver_set.load(std::memory_order_acquire)) return;  // once
    shared.web_driver = std::move(driver);
    shared.web_driver_set.store(true, std::memory_order_release);
}

}  // namespace mtdd
