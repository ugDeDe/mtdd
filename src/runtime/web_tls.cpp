// Native TLS front in the reactor (docs/web-proxy.md, stage 4).
//
// A ClientHello that FakeTLS did not authenticate, for a WEB host, without
// the ACME challenge ALPN, gets a real TLS 1.3 session from mtdd instead of
// masking. The reactor reads the client only up to the end of each record, so
// once the client's Finished verifies no byte is left over; the keys move
// into the kernel and the socket leaves the reactor as plain text for the WEB
// gateway. Everything else (other names, ACME, non-TLS) still goes to the
// masking target, which also issues the certificate.

#include "internal.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>

namespace mtdd {

namespace {

std::string address_text(const protocol::Endpoint& peer) {
    char text[INET6_ADDRSTRLEN] = {};
    ::inet_ntop(peer.ipv6 ? AF_INET6 : AF_INET, peer.address.data(), text, sizeof(text));
    return text;
}

// mtdd_web_tls_handshakes_total or mtdd_own_tls_handshakes_total.
void count_tls_front(control::Statistics& stats, bool own, control::WebTlsResult result) {
    if (own) {
        stats.own_tls(result);
    } else {
        stats.web_tls(result);
    }
}

}  // namespace

bool Runtime::Impl::web_host_hello(std::span<const std::uint8_t> record) const {
    if (!config_.web.enabled || config_.web.hosts.empty()) return false;
    const auto sni = protocol::client_hello_sni(record);
    if (!sni) return false;
    std::string name = *sni;
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (!name.empty() && name.back() == '.') name.pop_back();
    return std::find(config_.web.hosts.begin(), config_.web.hosts.end(), name) != config_.web.hosts.end();
}

bool Runtime::Impl::native_tls_target(std::span<const std::uint8_t> hello) const {
    const auto* front = shared_->web_tls.get();
    if (front == nullptr || !front->sink) return false;
    const auto scan = protocol::scan_client_hello(hello);
    if (scan.status != protocol::HelloStatus::Ok) return false;
    std::vector<std::uint8_t> reassembled;
    std::span<const std::uint8_t> record = hello;
    if (scan.records > 1) {
        reassembled = protocol::reassemble_client_hello(hello);
        record = reassembled;
    }
    // Without FakeTLS there is no other site to mask as: like a server with
    // one site, any name (or none, a scan by address) gets the WEB host's
    // certificate instead of a closed connection.
    const bool web_only = (config_.modes & kModeEe) == 0;
    const auto sni = protocol::client_hello_sni(record);
    if (!sni && !web_only) return false;
    if (sni && !web_only) {
        std::string name = *sni;
        std::transform(name.begin(), name.end(), name.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (!name.empty() && name.back() == '.') name.pop_back();
        if (std::find(front->hosts.begin(), front->hosts.end(), name) == front->hosts.end()) return false;
    }
    // The ACME TLS-ALPN challenge belongs to the certificate issuer behind
    // masking.
    const auto fields = protocol::parse_client_hello_fields(record);
    if (!fields) return false;
    return !(fields->has_alpn && fields->alpn_first == "acme-tls/1");
}

bool Runtime::Impl::own_tls_target(std::span<const std::uint8_t> hello) {
    if (!shared_->own_tls) return false;
    const auto scan = protocol::scan_client_hello(hello);
    if (scan.status != protocol::HelloStatus::Ok) return false;
    std::vector<std::uint8_t> reassembled;
    std::span<const std::uint8_t> record = hello;
    if (scan.records > 1) {
        reassembled = protocol::reassemble_client_hello(hello);
        record = reassembled;
    }
    const auto fields = protocol::parse_client_hello_fields(record);
    if (!fields) return false;
    // The ACME TLS-ALPN challenge belongs to the certificate issuer
    // (fallback_port), never to this certificate.
    if (fields->has_alpn && fields->alpn_first == "acme-tls/1") return false;
    // A user's personal tls_domain still masks as that user's real site.
    // tls_domain, its subdomains, any other name and no name at all get this
    // server's own site, like a server with one site.
    const auto sni = protocol::client_hello_sni(record);
    if (!sni) return true;
    const std::string domain = domain_for_sni(*sni);
    return domain.empty() || domain == config_.tls_domain;
}

bool Runtime::Impl::start_tls_front(Client& client, std::span<const std::uint8_t> records, Time now,
                                    bool own) {
    auto context = own ? shared_->own_tls->contexts->current() : shared_->web_tls->contexts->current();
    if (!context) return false;
    const std::uint64_t token = client.token;
    // Keep the bounded handshake slot until finish_tls_front() (or close) so
    // max_handshakes also caps concurrent OpenSSL handshakes. close_client()
    // releases it without recording a FakeTLS failure for Phase::tls_front.
    if (client.watched) watch_log(client, own ? "own_tls" : "web_tls", "start");
    client.tls_front = std::make_unique<detail::TlsFront>(std::move(context));
    client.tls_front_own = own;
    client.tls_front_done = false;
    client.phase = Client::Phase::tls_front;
    if (client.hs) client.hs->hello.clear();
    wire_buffer_.clear();
    const auto status = client.tls_front->feed(records, wire_buffer_);
    if (status == detail::TlsFront::Status::failed) {
        count_tls_front(stats_, client.tls_front_own, control::WebTlsResult::tls_failed);
        close_client(token, false);
        return true;
    }
    // hello_pace_*: the same per-address turn as FakeTLS. The flight waits
    // (the client is not read) until the server_hello_delay deadline.
    std::chrono::microseconds delay{0};
    if (!wire_buffer_.empty() && status == detail::TlsFront::Status::more &&
        !pace_server_hello(client, now, delay)) {
        close_client(token, false);
        return true;
    }
    if (delay.count() > 0) {
        client.ensure_hs().held_server_hello.assign(wire_buffer_.begin(), wire_buffer_.end());
        client.deadline_kind = Client::DeadlineKind::server_hello_delay;
        deadlines_.set(token, now + delay);
        detail::trim_scratch(wire_buffer_);
        update_client_interest(client);
        reaccount(client);
        return true;
    }
    if (!wire_buffer_.empty() && !push_client_wire(client, wire_buffer_, false)) {
        count_tls_front(stats_, client.tls_front_own, control::WebTlsResult::tls_failed);
        close_client(token, false);
        return true;
    }
    client.deadline_kind = Client::DeadlineKind::handshake;
    deadlines_.set(token, now + config_.handshake_timeout);
    detail::trim_scratch(wire_buffer_);
    if (status == detail::TlsFront::Status::done) {
        finish_tls_front(client, now);
        return true;
    }
    pump_client_out(client, now);
    return true;
}

void Runtime::Impl::feed_tls_front(Client& client, Time now) {
    const std::uint64_t token = client.token;
    auto& hello = client.ensure_hs().hello;
    const std::size_t complete = detail::tls_complete_records(hello);
    if (complete == 0) {
        if (detail::tls_record_want(hello) == 0) {
            count_tls_front(stats_, client.tls_front_own, control::WebTlsResult::tls_failed);
            close_client(token, false);
        }
        return;
    }
    wire_buffer_.clear();
    const auto status = client.tls_front->feed(std::span<const std::uint8_t>(hello).first(complete),
                                               wire_buffer_);
    hello.erase(hello.begin(), hello.begin() + static_cast<std::ptrdiff_t>(complete));
    if (status == detail::TlsFront::Status::failed ||
        (!wire_buffer_.empty() && !push_client_wire(client, wire_buffer_, false))) {
        count_tls_front(stats_, client.tls_front_own, control::WebTlsResult::tls_failed);
        close_client(token, false);
        return;
    }
    const bool has_output = !wire_buffer_.empty();
    detail::trim_scratch(wire_buffer_);
    if (status == detail::TlsFront::Status::done) {
        finish_tls_front(client, now);
        return;
    }
    if (has_output) {
        pump_client_out(client, now);
        if (clients_.find(token) == clients_.end()) return;
    }
    if (!client.hello_empty() && detail::tls_record_want(client.hello_view()) == 0) {
        count_tls_front(stats_, client.tls_front_own, control::WebTlsResult::tls_failed);
        close_client(token, false);
    }
}

void Runtime::Impl::start_own_site(Client& client, Time now) {
    // The socket now reads and writes plain HTTP through kernel TLS: the same
    // byte relay as masking, to the fixed local site.
    if (!client.fb().c2b) client.fb().c2b.emplace(config_.connection_queue_bytes);
    client.phase = Client::Phase::fallback;
    client.last_activity = now;
    reaccount(client);
    connect_masking_backend(client, config_.own_tls.site_host, config_.own_tls.site_port, now, false);
}

void Runtime::Impl::finish_tls_front(Client& client, Time now) {
    const std::uint64_t token = client.token;
    client.tls_front_done = true;
    // Nothing may remain buffered in user space when the kernel takes the
    // record layer: if outbound handshake bytes are still queued, drain them
    // first (waiting for EPOLLOUT if the socket would block) while keeping
    // EPOLLIN disarmed so post-Finished bytes stay in the kernel.
    if (!client.hello_empty()) {
        if (client.watched) watch_log(client, client.tls_front_own ? "own_tls" : "web_tls", "ktls_failed unread_bytes");
        count_tls_front(stats_, client.tls_front_own, control::WebTlsResult::ktls_failed);
        close_client(token, false);
        return;
    }
    if (client_wants_write(client)) {
        pump_client_out(client, now);
        if (clients_.find(token) == clients_.end()) return;
        if (client_wants_write(client)) return;
    }
    std::string error;
    if (!client.tls_front->enable_ktls(client.fd.get(), error)) {
        if (client.watched) watch_log(client, client.tls_front_own ? "own_tls" : "web_tls", "ktls_failed " + error);
        count_tls_front(stats_, client.tls_front_own, control::WebTlsResult::ktls_failed);
        close_client(token, false);
        return;
    }
    release_handshake_slot(client);
    if (client.watched) watch_log(client, client.tls_front_own ? "own_tls" : "web_tls", "ktls");
    count_tls_front(stats_, client.tls_front_own, control::WebTlsResult::done);
    if (client.tls_front_own) {
        client.tls_front.reset();
        client.tls_front_done = false;
        start_own_site(client, now);
        return;
    }
    // Never hand the gateway a socket still watched by this reactor.
    if (!set_interest(token, client.fd.get(), client.armed, 0)) {
        close_client(token, false);
        return;
    }
    io::UniqueFd fd = std::move(client.fd);
    const io::Endpoint peer{address_text(client.peer), client.peer.port};
    const bool h2 = client.tls_front->negotiated_h2();
    client.tls_front.reset();
    close_client(token, false);
    if (const auto* front = shared_->web_tls.get(); front != nullptr && front->sink) {
        front->sink(std::move(fd), peer, h2);
    }
}

}  // namespace mtdd
