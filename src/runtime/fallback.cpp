// Masking relay target selection (automatic SNI fronting), in priority
// order:
//   1. Explicitly configured destination (fallback_host/fallback_port) —
//      byte relay there, preserving the historical behavior for deployments
//      that pin a fixed backend.
//   2. Otherwise: a probe whose SNI matches a configured FakeTLS domain (or
//      a subdomain of it) is relayed to the real server of that configured
//      name on 443, so active probes receive a genuine certificate for the
//      covered name; any other probe goes to the global tls_domain.
//   3. Otherwise the probe is closed.
// This is deliberately a byte relay, not a TLS/HTTP implementation.
//
// Target names are resolved only by MaskingResolver's background thread; a
// reactor reads its cache and never calls getaddrinfo.
#include "internal.hpp"

#include <openssl/ssl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_set>
#include <utility>
#include <vector>

namespace mtdd {

namespace {

std::string to_lower(std::string_view text) {
    std::string out(text);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool domain_matches_lower(std::string_view name_lower, std::string_view covered_lower) noexcept {
    if (covered_lower.empty() || name_lower.size() < covered_lower.size()) return false;
    if (name_lower.size() == covered_lower.size()) return name_lower == covered_lower;
    const std::size_t dot = name_lower.size() - covered_lower.size() - 1;
    return name_lower[dot] == '.' && name_lower.substr(dot + 1) == covered_lower;
}

}  // namespace

namespace {
std::mutex g_masking_override_mutex;
std::optional<detail::DirectEndpointOverride> g_masking_override;

std::optional<detail::DirectEndpointOverride> masking_override() {
    std::lock_guard<std::mutex> lock(g_masking_override_mutex);
    return g_masking_override;
}
std::optional<detail::MaskingResolveHooks> g_masking_hooks;

std::optional<detail::MaskingResolveHooks> masking_hooks() {
    std::lock_guard<std::mutex> lock(g_masking_override_mutex);
    return g_masking_hooks;
}
}  // namespace

namespace detail {
void set_masking_endpoint_override(std::optional<DirectEndpointOverride> value) {
    std::lock_guard<std::mutex> lock(g_masking_override_mutex);
    g_masking_override = std::move(value);
}

void set_masking_resolve_hooks_for_test(std::optional<MaskingResolveHooks> hooks) {
    std::lock_guard<std::mutex> lock(g_masking_override_mutex);
    g_masking_hooks = std::move(hooks);
}

namespace {
// Cache key: DNS names compare case-insensitively, a trailing dot is noise.
std::string dns_key(std::string_view name) {
    auto key = to_lower(name);
    if (!key.empty() && key.back() == '.') key.pop_back();
    return key;
}

// Uniform in [0, span): spreads probes so restarts and refreshes do not form
// a fixed schedule towards the real server.
std::chrono::milliseconds random_below(std::chrono::milliseconds span) {
    if (span.count() <= 0) return {};
    std::array<std::uint8_t, 4> draw{};
    protocol::system_random()(draw);
    const std::uint32_t value = (static_cast<std::uint32_t>(draw[0]) << 24) |
                                (static_cast<std::uint32_t>(draw[1]) << 16) |
                                (static_cast<std::uint32_t>(draw[2]) << 8) | draw[3];
    return std::chrono::milliseconds(static_cast<std::int64_t>(
        value % static_cast<std::uint64_t>(span.count())));
}
}  // namespace

MaskingResolver::MaskingResolver(const Config& config, control::UserStore& users)
    : users_(users),
      tls_domain_(config.tls_domain),
      fallback_host_(config.fallback_host),
      fallback_port_(config.fallback_port),
      masking_(config.masking) {
    for (const auto& upstream : config.upstreams) {
        if (upstream.type != UpstreamConfig::Type::direct) continue;
        const bool match =
            config.masking_scope.empty()
                ? upstream.scopes.empty()
                : std::find(upstream.scopes.begin(), upstream.scopes.end(), config.masking_scope) !=
                      upstream.scopes.end();
        if (match) {
            probe_connect_options_.device = upstream.interface;
            probe_connect_options_.bind_address = upstream.bind_address;
            break;
        }
    }
    const auto hooks = masking_hooks();
    if (hooks && hooks->port != 0) probe_port_ = hooks->port;
    if (hooks) probe_delay_ = hooks->probe_delay;
    if (hooks && hooks->resolve) {
        auto single = hooks->resolve;
        resolve_ = [single = std::move(single)](const std::string& name) {
            std::vector<std::string> out;
            if (auto resolved = single(name); resolved && !resolved->empty()) {
                out.push_back(std::move(*resolved));
            }
            return out;
        };
        refresh_ = hooks->refresh;
    } else {
        resolve_ = [](const std::string& name) { return io::resolve_numeric_hosts(name); };
    }
    retry_min_ = std::min<std::chrono::milliseconds>(kMaskingResolveRetryMin, refresh_);
}

MaskingResolver::~MaskingResolver() { stop(); }

void MaskingResolver::set_self_probe(std::vector<std::string> hosts, std::uint16_t port) {
    self_hosts_.clear();
    for (const auto& host : hosts) self_hosts_.push_back(dns_key(host));
    self_port_ = port;
    names_valid_ = false;
}

bool MaskingResolver::needed() const {
    if (!self_hosts_.empty()) return true;
    if (fallback_port_ != 0) return !io::is_numeric_address(fallback_host_);
    return masking_ && !tls_domain_.empty();
}

void MaskingResolver::start() {
    if (thread_.joinable() || !needed()) return;
    thread_ = std::thread([this] { run(); });
}

void MaskingResolver::stop() noexcept {
    {
        const std::lock_guard lock{mutex_};
        stop_ = true;
    }
    cancel_.store(true);
    wake_.notify_all();
    // Bounded by the one lookup the thread may be inside.
    if (thread_.joinable()) {
        try {
            thread_.join();
        } catch (...) {
        }
    }
}

std::string MaskingResolver::address(std::string_view host) {
    const auto key = dns_key(host);
    {
        const std::lock_guard lock{mutex_};
        const auto found = entries_.find(key);
        if (found != entries_.end() && !found->second.addresses.empty()) {
            const auto& addrs = found->second.addresses;
            return addrs[found->second.next_index % addrs.size()];
        }
        kicked_ = true;
    }
    // A wake-up only: the thread re-reads the configured names (a personal
    // domain may have just been added) and still honours each name's backoff,
    // so a probe flood cannot become a DNS flood.
    wake_.notify_one();
    return {};
}

void MaskingResolver::note_connect_failure(std::string_view host, std::string_view failed_address) {
    if (host.empty() || failed_address.empty()) return;
    const auto key = dns_key(host);
    const std::lock_guard lock{mutex_};
    const auto found = entries_.find(key);
    if (found == entries_.end() || found->second.addresses.size() <= 1) return;
    auto& entry = found->second;
    const std::size_t current = entry.next_index % entry.addresses.size();
    if (entry.addresses[current] == failed_address) {
        entry.next_index = (current + 1) % entry.addresses.size();
    }
}

std::optional<MaskingResolver::ServerProfile> MaskingResolver::server_profile(
    std::string_view domain) {
    const auto key = dns_key(domain);
    const std::lock_guard lock{mutex_};
    const auto found = probes_.find(key);
    if (found == probes_.end()) return std::nullopt;
    return found->second.profile;
}

std::vector<std::pair<std::string, MaskingResolver::ServerProfile>>
MaskingResolver::server_profiles() {
    std::vector<std::pair<std::string, ServerProfile>> out;
    const std::lock_guard lock{mutex_};
    for (const auto& [name, probe] : probes_) {
        if (probe.profile) out.emplace_back(name, *probe.profile);
    }
    std::sort(out.begin(), out.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    return out;
}

std::optional<MaskingResolver::ServerProfile> MaskingResolver::probe_profile(
    const std::string& address, std::uint16_t port, const std::string& name,
    std::vector<std::chrono::microseconds>& processing,
    const io::ConnectOptions& connect_options) {
    using protocol::CertCompression;
    ServerProfile profile;
    // Share the existing five connections between profiles. Finish with a
    // baseline sample, and never mix compressed and plain lengths.
    std::array<CertCompression, kServerFlightSamples> offers{};
#if defined(SSL_OP_NO_RX_CERTIFICATE_COMPRESSION) && !defined(OPENSSL_NO_COMP)
#ifndef OPENSSL_NO_BROTLI
    offers[0] = offers[2] = CertCompression::brotli;
#endif
#ifndef OPENSSL_NO_ZLIB
    offers[1] = offers[3] = CertCompression::zlib;
#endif
#endif
    for (std::size_t i = 0; i < kServerFlightSamples; ++i) {
        const auto sample = probe_server(address, port, name, kServerFlightProbeTimeout,
                                         [this] { return cancel_.load(); }, true, connect_options,
                                         offers[i]);
        if (!sample) {
            if (offers[i] == CertCompression::none || cancel_.load()) return std::nullopt;
            continue;
        }
        if (sample->processing) processing.push_back(*sample->processing);
        ServerShape& shape = offers[i] == CertCompression::brotli ? profile.chrome :
                             offers[i] == CertCompression::zlib ? profile.safari : profile;
        profile.flight_records = std::max(profile.flight_records, sample->records);
        if (shape.min == 0) {
            shape.min = sample->flight;
            shape.cipher = sample->cipher;
            shape.key_share_first = sample->key_share_first;
            shape.decline_pq = sample->pq == PqAnswer::classical;
        }
        shape.min = std::min(shape.min, sample->flight);
        shape.max = std::max(shape.max, sample->flight);
    }
    return profile;
}

void MaskingResolver::run_probe(std::unique_lock<std::mutex>& lock, const std::string& name) {
    // The address the masking relay dials for this name: the test override,
    // else the cached DNS answer. Never resolved here.
    std::string address;
    std::uint16_t port = probe_port_;
    const bool self = std::find(self_hosts_.begin(), self_hosts_.end(), name) != self_hosts_.end();
    if (self) {
        // Measured on this process's own TLS front.
        address = "127.0.0.1";
        port = self_port_;
    } else if (const auto override_target = masking_override()) {
        address = override_target->host;
        port = override_target->port;
    } else if (const auto entry = entries_.find(name);
               entry != entries_.end() && !entry->second.addresses.empty()) {
        const auto& addrs = entry->second.addresses;
        address = addrs[entry->second.next_index % addrs.size()];
    }
    if (address.empty()) {
        // Unresolved yet: the DNS entry goes first; look again shortly.
        probes_.at(name).next_attempt = Clock::now() + kMaskingResolvePoll;
        return;
    }
    const io::ConnectOptions options = self ? io::ConnectOptions{} : probe_connect_options_;
    lock.unlock();
    std::optional<ServerProfile> profile;
    std::vector<std::chrono::microseconds> processing;
    try {
        processing.reserve(kServerFlightSamples);
        profile = probe_profile(address, port, name, processing, options);
    } catch (...) {
        profile.reset();
    }
    lock.lock();
    const auto found = probes_.find(name);
    if (found == probes_.end()) return;  // evicted meanwhile
    auto& probe = found->second;
    const auto now = Clock::now();
    if (profile) {
        // Timings of a failed probe are dropped with it: a handshake cut
        // short says nothing reliable about the server's processing.
        for (const auto sample : processing) probe.timing.add(sample);
        profile->timing = probe.timing.summary();
        probe.profile = profile;
        profiles_version_.fetch_add(1, std::memory_order_release);
        // This process's own TLS front packs its flight into one record; a
        // larger count there (a chain past 16 KiB) is not a choice of domain.
        if (!self && profile->flight_records > 1 && profile->flight_records != probe.warned_records) {
            probe.warned_records = profile->flight_records;
            // One write per line keeps it whole in the journal.
            std::cerr << ("mtdd: masking domain " + name + " sends its TLS 1.3 flight in " +
                          std::to_string(profile->flight_records) +
                          " ApplicationData records; FakeTLS can only send one, so an active "
                          "check comparing the proxy with the real server tells them apart. "
                          "Prefer a domain whose server packs the flight into one record "
                          "(mtdd_masking_server_flight_records)\n");
        } else if (profile->flight_records <= 1) {
            probe.warned_records = 0;
        }
        probe.backoff = {};
        probe.next_attempt = now + kServerFlightRefresh + random_below(kServerFlightProbeJitter);
    } else {
        if (!self) {
            if (const auto entry = entries_.find(name);
                entry != entries_.end() && entry->second.addresses.size() > 1) {
                const std::size_t current = entry->second.next_index % entry->second.addresses.size();
                if (entry->second.addresses[current] == address) {
                    entry->second.next_index = (current + 1) % entry->second.addresses.size();
                }
            }
        }
        // The last good measurement (if any) stays in use meanwhile.
        probe.backoff = probe.backoff.count() == 0
                            ? std::chrono::milliseconds(kServerFlightRetryMin)
                            : std::min<std::chrono::milliseconds>(probe.backoff * 2,
                                                                  kServerFlightRetryMax);
        probe.next_attempt = now + probe.backoff;
    }
}

std::optional<MaskingResolver::Names> MaskingResolver::configured_names() {
    const bool overridden = masking_override().has_value();
    std::shared_ptr<const control::UserSnapshot> snapshot;
    if (fallback_port_ == 0 && masking_) snapshot = users_.snapshot();
    if (names_valid_ && snapshot == names_snapshot_ && overridden == names_overridden_) {
        return std::nullopt;
    }
    Names names;
    std::unordered_set<std::string> seen_resolve;
    std::unordered_set<std::string> seen_probe;
    const auto add = [](std::vector<std::string>& list, std::unordered_set<std::string>& seen,
                        std::string_view name) {
        if (name.empty() || io::is_numeric_address(name)) return;
        auto key = dns_key(name);
        if (seen.insert(key).second) {
            list.push_back(std::move(key));
        }
    };
    std::unordered_set<std::string> self_set(self_hosts_.begin(), self_hosts_.end());
    // The native TLS front's hosts: probed on loopback, nothing to resolve.
    for (const auto& host : self_hosts_) add(names.probe, seen_probe, host);
    if (fallback_port_ != 0) {
        add(names.resolve, seen_resolve, fallback_host_);
    } else if (masking_ && !tls_domain_.empty()) {
        // Every automatically masked domain is also probed for its flight.
        add(names.probe, seen_probe, tls_domain_);
        if (snapshot) {
            for (const auto& user : snapshot->users) {
                add(names.probe, seen_probe, user.policy.tls_domain);
            }
        }
        // The test endpoint override replaces every automatic target, so
        // nothing needs resolving while it is installed.
        if (!overridden) {
            // This process's own TLS hosts are probed on loopback and never
            // dialled by masking: nothing to resolve.
            for (const auto& name : names.probe) {
                if (!self_set.contains(name)) {
                    names.resolve.push_back(name);
                }
            }
        }
    }
    names_snapshot_ = std::move(snapshot);
    names_overridden_ = overridden;
    names_valid_ = true;
    return names;
}

void MaskingResolver::run() {
    std::unique_lock lock{mutex_};
    while (!stop_) {
        kicked_ = false;
        lock.unlock();
        std::optional<Names> names;
        try {
            names = configured_names();
        } catch (...) {
            // Allocation failure: keep the current set, retry next wake-up.
        }
        lock.lock();
        if (stop_) break;
        auto now = Clock::now();
        if (names) {
            // Evict names no longer configured; new names are due at once.
            const auto& resolve = names->resolve;
            std::unordered_set<std::string> resolve_set(resolve.begin(), resolve.end());
            std::erase_if(entries_, [&resolve_set](const auto& item) {
                return !resolve_set.contains(item.first);
            });
            for (const auto& name : resolve) entries_.try_emplace(name, Entry{{}, 0, now, {}});
            // New domains are probed after the startup delay, not at once.
            const auto& probe = names->probe;
            std::unordered_set<std::string> probe_set(probe.begin(), probe.end());
            const auto erased = std::erase_if(probes_, [&probe_set](const auto& item) {
                return !probe_set.contains(item.first);
            });
            if (erased != 0) profiles_version_.fetch_add(1, std::memory_order_release);
            for (const auto& name : probe) {
                if (probes_.contains(name)) continue;
                const auto delay = probe_delay_ ? *probe_delay_
                                                : kServerFlightProbeDelayMin +
                                                      random_below(kServerFlightProbeJitter);
                probes_.emplace(name, Probe{now + delay, {}, {}, {}});
            }
        }
        std::string due;
        Clock::time_point next = now + kMaskingResolvePoll;
        for (const auto& [name, entry] : entries_) {
            if (entry.next_attempt <= now) {
                due = name;
                break;
            }
            next = std::min(next, entry.next_attempt);
        }
        if (due.empty()) {
            // DNS first; then at most one due server-flight probe.
            std::string probe_due;
            for (const auto& [name, probe] : probes_) {
                if (probe.next_attempt <= now) {
                    probe_due = name;
                    break;
                }
                next = std::min(next, probe.next_attempt);
            }
            if (!probe_due.empty()) {
                run_probe(lock, probe_due);
                continue;
            }
            wake_.wait_until(lock, next, [this] { return stop_ || kicked_; });
            continue;
        }
        // Never hold the lock across the lookup: reactors keep reading the
        // cache (and its stale addresses) meanwhile.
        lock.unlock();
        std::vector<std::string> resolved;
        try {
            resolved = resolve_(due);
        } catch (...) {
        }
        lock.lock();
        now = Clock::now();
        const auto found = entries_.find(due);
        if (found == entries_.end()) continue;  // evicted meanwhile
        auto& entry = found->second;
        if (!resolved.empty()) {
            entry.addresses = std::move(resolved);
            entry.next_index %= entry.addresses.size();
            entry.backoff = {};
            entry.next_attempt = now + refresh_;
        } else {
            // Stale-while-revalidate: the last good address stays served.
            entry.backoff = entry.backoff.count() == 0
                                ? retry_min_
                                : std::min<std::chrono::milliseconds>(entry.backoff * 2,
                                                                      kMaskingResolveRetryMax);
            entry.next_attempt = now + entry.backoff;
        }
    }
}
}  // namespace detail

bool Runtime::Impl::fallback_enabled() const noexcept { return config_.fallback_port != 0; }

bool Runtime::Impl::masking_enabled() const noexcept {
    // Explicit fixed target also arms the probe path, even with auto-SNI off.
    return config_.masking || fallback_enabled();
}

bool Runtime::Impl::append_fallback_bytes(Client& client, io::ByteQueue& queue,
                                          std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) return true;
    if (bytes.size() > queue.max_bytes() - queue.bytes()) return false;
    const auto status = queue.append(bytes);
    if (status != io::AppendStatus::ok) {
        const bool c2b = client.c2b() == &queue;
        stats_.add_backpressure(c2b ? control::Direction::client_to_server
                                    : control::Direction::server_to_client);
        reaccount(client);
        close_client(client.token);
        return false;
    }
    reaccount(client);
    return true;
}

void Runtime::Impl::refresh_personal_domains() {
    const auto snapshot = users_snapshot_ ? users_snapshot_ : users_.snapshot();
    if (!snapshot || snapshot == domains_snapshot_) return;
    personal_domains_.clear();
    for (const auto& user : snapshot->users) {
        const auto& domain = user.policy.tls_domain;
        if (domain.empty()) continue;
        std::string key = to_lower(domain);
        if (!key.empty() && key.back() == '.') key.pop_back();
        if (!key.empty()) personal_domains_.try_emplace(std::move(key), domain);
    }
    domains_snapshot_ = snapshot;
}

std::string Runtime::Impl::domain_for_sni(std::string_view sni) {
    std::string name = to_lower(sni);
    if (!name.empty() && name.back() == '.') name.pop_back();
    if (name.empty()) return {};
    if (!tls_domain_lower_.empty() && domain_matches_lower(name, tls_domain_lower_)) {
        return config_.tls_domain;
    }
    refresh_personal_domains();
    if (personal_domains_.empty()) return {};
    std::string_view suffix = name;
    while (!suffix.empty()) {
        if (const auto found = personal_domains_.find(suffix); found != personal_domains_.end()) {
            return found->second;
        }
        const std::size_t dot = suffix.find('.');
        if (dot == std::string_view::npos) break;
        suffix.remove_prefix(dot + 1);
    }
    return {};
}

std::string Runtime::Impl::fallback_address(std::string_view host) {
    // Literal addresses (the historical loopback backend) bypass DNS entirely.
    if (io::is_numeric_address(host)) return std::string(host);
    // Never resolves here: a cache miss closes the probe (as a failed
    // resolution always did) and asks the background resolver for the name.
    return masking_dns_ ? masking_dns_->address(host) : std::string{};
}

bool Runtime::Impl::start_fallback(Client& client, std::span<const std::uint8_t> prefetched,
                                   Time now, std::span<const std::uint8_t> client_hello,
                                   std::optional<std::string> matched_domain) {
    if (!masking_enabled()) return false;
    if (client.phase == Client::Phase::fallback) return true;
    // A WEB host's real TLS client: mtdd itself is the site (stage 4).
    if (client.phase == Client::Phase::tls_hello && native_tls_target(prefetched) &&
        start_tls_front(client, prefetched, now)) {
        return true;
    }
    // own_tls: mtdd is the site of tls_domain too.
    if (client.phase == Client::Phase::tls_hello && own_tls_target(prefetched) &&
        start_tls_front(client, prefetched, now, true)) {
        return true;
    }

    // Room for the largest ClientHello as received: the maximum body plus the
    // header of every fragment record.
    const std::size_t c2b_capacity =
        std::max(config_.connection_queue_bytes,
                 protocol::kFakeTlsMaxClientHello + 5U * protocol::kFakeTlsMaxHelloRecords + 64U);
    if (!client.fb().c2b) {
        client.fb().c2b.emplace(c2b_capacity);
    }
    if (config_.fallback_proxy_protocol && fallback_enabled()) {
        // The fixed local target learns the client address: PROXY v2 before
        // any client byte. Destination is the address the client connected to.
        const auto local = io::local_endpoint(client.fd.get());
        const auto destination = local ? to_protocol_endpoint(*local) : std::nullopt;
        const auto header =
            protocol::encode_proxy_v2(client.peer, destination ? *destination : client.peer);
        if (client.fb().c2b->append(header) != io::AppendStatus::ok) {
            reaccount(client);
            close_client(client.token);
            return true;
        }
    }
    if (!prefetched.empty()) {
        if (!budget_allows(prefetched.size() + 1024U) ||
            prefetched.size() > client.fb().c2b->max_bytes()) {
            close_client(client.token);
            return true;
        }
        const auto status = client.fb().c2b->append(prefetched);
        if (status != io::AppendStatus::ok) {
            reaccount(client);
            close_client(client.token);
            return true;
        }
    }
    reaccount(client); // account the c2b capacity before any failure close
    client.phase = Client::Phase::fallback;
    client.last_activity = now;
    // Fallback is not a FakeTLS success and never creates a user session. It
    // does release the bounded handshake slot exactly once.
    record_handshake(client, control::HandshakeResult::failure);
    if (client.hs) {
        client.hs->hello.clear();
        client.hs->hello.shrink_to_fit();
    }
    reaccount(client);

    if (fallback_enabled()) {
        connect_masking_backend(client, config_.fallback_host, config_.fallback_port, now, false);
        return true;
    }
    if (config_.masking && !config_.tls_domain.empty()) {
        // An engaged empty value is a known miss, not a request to parse again.
        if (!matched_domain) {
            const auto sni =
                protocol::client_hello_sni(client_hello.empty() ? prefetched : client_hello);
            matched_domain = sni ? domain_for_sni(*sni) : std::string{};
        }
        const auto& ours = *matched_domain;
        if (!ours.empty() && (!shared_->own_tls || ours != config_.tls_domain)) {
            // The configured name, also for a subdomain SNI: a name chosen by
            // the client is never resolved, so a probe cannot make the proxy
            // look up arbitrary names.
            connect_masking_backend(client, ours, 443, now, true);
            return true;
        } else if (!shared_->own_tls) {
            // A foreign or missing SNI, or bytes that are not TLS at all: the
            // real site of tls_domain answers, as it would if the probe had
            // reached it directly. Closing instead (an RST for the unread
            // bytes) would single this server out. The target is fixed, so
            // this never relays to an address chosen by the client.
            connect_masking_backend(client, config_.tls_domain, 443, now, true);
            return true;
        }
        // With own_tls this server is the site of tls_domain: what reaches
        // here (not TLS, the ACME challenge, a cut ClientHello) has no other
        // site to go to. Dialling tls_domain:443 would reach this listener
        // again, so it is closed (fallback_port can take it instead).
    }
    if (client.watched) watch_log(client, "masking", "target=none");
    close_client(client.token);
    return true;
}

void Runtime::Impl::connect_masking_backend(Client& client, const std::string& host,
                                             std::uint16_t port, Time now, bool automatic) {
    const auto override_target = automatic ? masking_override() : std::nullopt;
    auto address = override_target ? override_target->host : fallback_address(host);
    if (address.empty()) {
        close_client(client.token);
        return;
    }
    if (override_target) port = override_target->port;
    else if (automatic) {
        if (const auto hooks = masking_hooks(); hooks && hooks->port != 0) port = hooks->port;
    }
    auto dialed = dial(config_.masking_scope, address, port);
    auto& connected = dialed.connected;
    if (client.watched) {
        std::string via;
        if (dialed.upstream != nullptr && !dialed.upstream->name.empty()) {
            via = " via=" + dialed.upstream->name;
        }
        watch_log(client, "masking", "target=" + host + ":" + std::to_string(port) + via +
                                         (connected.ok() ? "" : " connect_failed"));
    }
    if (!connected.ok()) {
        if (masking_dns_ && !override_target && !io::is_numeric_address(host)) {
            masking_dns_->note_connect_failure(host, address);
        }
        close_client(client.token);
        return;
    }
    if (!override_target && !io::is_numeric_address(host)) {
        client.fb().target_host = host;
        client.fb().target_address = std::move(address);
    }
    client.fb().backend_token = add_target(Target{Kind::fallback_backend, nullptr, client.token});
    client.fb().backend.adopt(std::move(connected.fd), shared_->client_extra_fds[worker_index_]);
    client.fb().backend_socks = std::move(dialed.socks);
    client.fb().backend_connecting = true;
    deadlines_.erase(client.token);
    client.deadline_kind = Client::DeadlineKind::fallback_connect;
    deadlines_.set(client.fb().backend_token, now + config_.handshake_timeout);
    reaccount(client);
    if (!connected.in_progress && !client.fb().backend_socks) {
        on_fallback_connected(client, now);
        return;
    }
    update_fallback_client_interest(client);
    update_fallback_backend_interest(client);
    if (!connected.in_progress) on_fallback_connected(client, now);
}

void Runtime::Impl::update_fallback_client_interest(Client& client) {
    if (client.token == 0 || !client.fd.valid()) return;
    std::uint32_t desired = 0;
    const io::ByteQueue* c2b = client.c2b();
    const bool source_room = c2b && c2b->bytes() < c2b->max_bytes();
    if (!client.read_eof && !client.draining && !client.budget_paused &&
        !client.close_requested && source_room) {
        desired |= EPOLLIN;
    }
    if (!client.fin_pending && !client.read_eof) desired |= EPOLLRDHUP;
    if (client.out && !client.out->empty()) desired |= EPOLLOUT;
    if (!set_interest(client.token, client.fd.get(), client.armed, desired)) defer_close(client.token);
}

void Runtime::Impl::update_fallback_backend_interest(Client& client) {
    if (client.fb().backend_token == 0 || !client.fb().backend.valid()) return;
    std::uint32_t desired = 0;
    if (client.fb().backend_connecting) {
        // Through SOCKS5 the proxy's handshake reply is read after the connect;
        // nothing of c2b is written before the handshake is done.
        desired |= client.fb().backend_socks && client.fb().backend_socks->started() ? EPOLLIN
                                                                                     : EPOLLOUT;
    } else {
        const bool room = client.out && client.out->bytes() < client.out->max_bytes();
        if (!client.fb().backend_eof && !client.fb().backend_budget_paused && room) {
            desired |= EPOLLIN;
        }
        if (!client.fb().backend_fin_pending && !client.fb().backend_eof) desired |= EPOLLRDHUP;
        if (client.fb().c2b && !client.fb().c2b->empty()) desired |= EPOLLOUT;
    }
    if (!set_interest(client.fb().backend_token, client.fb().backend.get(), client.fb().backend_armed,
                      desired)) {
        defer_close(client.token);
    }
}

void Runtime::Impl::on_fallback_connected(Client& client, Time now) {
    if (!client.fb().backend.valid()) {
        close_client(client.token);
        return;
    }
    int error = 0;
    socklen_t length = sizeof(error);
    if (::getsockopt(client.fb().backend.get(), SOL_SOCKET, SO_ERROR, &error, &length) != 0 ||
        error != 0) {
        if (masking_dns_ && !client.fb().target_host.empty()) {
            masking_dns_->note_connect_failure(client.fb().target_host, client.fb().target_address);
        }
        close_client(client.token);
        return;
    }
    if (client.fb().backend_socks &&
        client.fb().backend_socks->status() != protocol::Socks5Client::Status::Done) {
        // Connected to the SOCKS5 proxy; entered again once its handshake is Done.
        if (client.fb().backend_socks->started()) return;
        if (socks_start(client.fb().backend.get(), *client.fb().backend_socks) ==
            SocksProgress::failed) {
            close_client(client.token);
            return;
        }
        update_fallback_backend_interest(client);
        return;
    }
    client.fb().backend_connecting = false;
    client.last_activity = now;
    // The fallback backend carries the same small MTProto records as the ME
    // route; Nagle would add the same avoidable latency here.
    (void)io::set_tcp_nodelay(client.fb().backend.get());
    (void)io::set_tcp_keepalive(client.fb().backend.get());
    client.deadline_kind = Client::DeadlineKind::fallback_idle;
    deadlines_.set(client.fb().backend_token, now + config_.idle_timeout);
    // pump_fallback_c2b() writes what the client sent so far and only then
    // sets both interest masks: arming EPOLLOUT for bytes written at once
    // would cost an epoll_ctl pair per masked connection.
    // The first flush may close and recycle the client. A fresh backend
    // has no reply to flush until its first readable event.
    const bool pending_reply = client.out && !client.out->empty();
    const auto token = client.token;
    pump_fallback_c2b(client, now);
    if (pending_reply) {
        const auto found = clients_.find(token);
        if (found != clients_.end()) pump_fallback_b2c(*found->second, now);
    }
}

std::size_t Runtime::Impl::fallback_read_batch() const {
    // Both directions forward bytes verbatim. Match one write batch when
    // possible, retaining the normal client reservation on tight workers.
    constexpr auto extra = detail::kWriteBatch - detail::kReadBatch;
    if (read_buffer_.size() >= detail::kWriteBatch &&
        budget_allows(detail::kClientReadReservation + extra)) {
        return detail::kWriteBatch;
    }
    return std::min(read_buffer_.size(), detail::kReadBatch);
}

void Runtime::Impl::read_fallback_client(Client& client, Time now) {
    if (client.draining || client.budget_paused || client.read_eof || client.close_requested) return;
    if (!client.fb().c2b) return;
    if (!budget_allows(detail::kClientReadReservation)) {
        client.budget_paused = true;
        paused_clients_.push_back(client.token);
        stats_.add_backpressure(control::Direction::client_to_server);
        update_fallback_client_interest(client);
        return;
    }
    const std::uint64_t token = client.token;
    std::size_t total = 0;
    bool fast_blocked = false;
    const auto batch = fallback_read_batch();
    while (total < batch) {
        const std::size_t room = client.fb().c2b->max_bytes() - client.fb().c2b->bytes();
        if (room == 0) {
            stats_.add_backpressure(control::Direction::client_to_server);
            break;
        }
        const std::size_t limit = std::min(batch - total, room);
        const ssize_t received = ::recv(client.fd.get(), read_buffer_.data(), limit, MSG_DONTWAIT);
        if (received > 0) {
            const auto bytes = static_cast<std::size_t>(received);
            total += bytes;
            touch(client, now);
            std::span<const std::uint8_t> pending(read_buffer_.data(), bytes);
            if (!client.fb().backend_connecting && client.fb().backend.valid() &&
                client.fb().c2b->empty()) {
                const ssize_t sent = ::send(client.fb().backend.get(), pending.data(),
                                            pending.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
                if (sent > 0) {
                    pending = pending.subspan(static_cast<std::size_t>(sent));
                    if (!pending.empty()) fast_blocked = true;
                } else if (sent == 0 || errno == EAGAIN || errno == EWOULDBLOCK) {
                    fast_blocked = true;
                } else if (errno != EINTR) {
                    close_client(token);
                    return;
                }
            }
            if (!pending.empty() && !append_fallback_bytes(client, *client.fb().c2b, pending)) {
                return;
            }
            // Short read: the socket is drained. EPOLLIN is level-triggered,
            // so later bytes or a FIN raise it again; probing on would only
            // return EAGAIN.
            if (bytes < limit) break;
        } else if (received == 0) {
            client.read_eof = true;
            client.read_eof_at = now;
            // Both streams drained: close drops the last epoll watch for free.
            if (client.fb().backend_eof && client.fb().c2b->empty() &&
                client.out && client.out->empty()) {
                close_client(token);
                return;
            }
            client.fin_pending = true;
            track_fallback_drain(client);
            update_fallback_client_interest(client);
            break;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            detail::reactor_syscall_telemetry().recv_eagain.add(worker_index_, 1);
            break;
        } else {
            close_client(token);
            return;
        }
    }
    const bool needs_pump =
        (!fast_blocked && !client.fb().backend_connecting &&
         (client.fb().backend_armed & EPOLLOUT) == 0 && !client.fb().c2b->empty()) ||
        (client.fb().c2b->empty() && client.read_eof && !client.fb().backend_write_shutdown);
    if (needs_pump) {
        pump_fallback_c2b(client, now);
    } else {
        reaccount(client);
        update_fallback_client_interest(client);
        update_fallback_backend_interest(client);
    }
}

void Runtime::Impl::read_fallback_backend(Client& client, Time now) {
    if (client.fb().backend_connecting || client.fb().backend_eof) return;
    if (!client.out) return;
    if (!budget_allows(detail::kClientReadReservation)) {
        if (!client.fb().backend_budget_paused) {
            client.fb().backend_budget_paused = true;
            paused_clients_.push_back(client.token);
        }
        stats_.add_backpressure(control::Direction::server_to_client);
        update_fallback_backend_interest(client);
        return;
    }
    const std::uint64_t token = client.token;
    std::size_t total = 0;
    bool fast_blocked = false;
    const auto batch = fallback_read_batch();
    while (total < batch) {
        const std::size_t room = client.out->max_bytes() - client.out->bytes();
        if (room == 0) {
            stats_.add_backpressure(control::Direction::server_to_client);
            break;
        }
        const std::size_t limit = std::min(batch - total, room);
        const ssize_t received = ::recv(client.fb().backend.get(), read_buffer_.data(), limit,
                                        MSG_DONTWAIT);
        if (received > 0) {
            const auto bytes = static_cast<std::size_t>(received);
            total += bytes;
            touch(client, now);
            std::span<const std::uint8_t> pending(read_buffer_.data(), bytes);
            if (client.fd.valid() && client.out->empty() && client.chop_left == 0) {
                const ssize_t sent = ::send(client.fd.get(), pending.data(), pending.size(),
                                            MSG_NOSIGNAL | MSG_DONTWAIT);
                if (sent > 0) {
                    pending = pending.subspan(static_cast<std::size_t>(sent));
                    if (!pending.empty()) fast_blocked = true;
                } else if (sent == 0 || errno == EAGAIN || errno == EWOULDBLOCK) {
                    fast_blocked = true;
                } else if (errno != EINTR) {
                    close_client(token);
                    return;
                }
            }
            if (!pending.empty() && !append_fallback_bytes(client, *client.out, pending)) {
                return;
            }
            if (bytes < limit) break;  // drained (see read_fallback_client)
        } else if (received == 0) {
            client.fb().backend_eof = true;
            if (client.read_eof && client.out->empty() &&
                client.fb().c2b && client.fb().c2b->empty()) {
                close_client(token);
                return;
            }
            client.fb().backend_fin_pending = true;
            track_fallback_drain(client);
            update_fallback_backend_interest(client);
            break;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            detail::reactor_syscall_telemetry().recv_eagain.add(worker_index_, 1);
            break;
        } else {
            close_client(token);
            return;
        }
    }
    const bool needs_pump =
        (!fast_blocked && (client.armed & EPOLLOUT) == 0 && !client.out->empty()) ||
        (client.out->empty() && client.fb().backend_eof && !client.fb().client_write_shutdown);
    if (needs_pump) {
        pump_fallback_b2c(client, now);
    } else {
        reaccount(client);
        update_fallback_client_interest(client);
        update_fallback_backend_interest(client);
    }
}

void Runtime::Impl::pump_fallback_c2b(Client& client, Time now) {
    const std::uint64_t token = client.token;
    if (client.fb().backend.valid() && !client.fb().backend_connecting && client.fb().c2b) {
        while (!client.fb().c2b->empty()) {
            const auto result =
                client.fb().c2b->flush_to(client.fb().backend.get(), detail::kWriteBatch);
            if (result.status == io::FlushStatus::error) {
                close_client(token);
                return;
            }
            if (result.bytes_written > 0) touch(client, now != Time{} ? now : Clock::now());
            if (result.status != io::FlushStatus::drained) break;
        }
        if (client.fb().c2b->empty() && client.read_eof && !client.fb().backend_write_shutdown) {
            ::shutdown(client.fb().backend.get(), SHUT_WR);
            client.fb().backend_write_shutdown = true;
        }
    }
    reaccount(client);
    update_fallback_client_interest(client);
    update_fallback_backend_interest(client);
}

void Runtime::Impl::pump_fallback_b2c(Client& client, Time now) {
    const std::uint64_t token = client.token;
    if (client.out && client.fd.valid()) {
        while (!client.out->empty()) {
            const auto result = flush_client_out(client);
            if (result.status == io::FlushStatus::error) {
                close_client(token);
                return;
            }
            if (result.bytes_written > 0) touch(client, now != Time{} ? now : Clock::now());
            if (result.status != io::FlushStatus::drained) break;
        }
        if (client.out->empty() && client.fb().backend_eof && !client.fb().client_write_shutdown) {
            ::shutdown(client.fd.get(), SHUT_WR);
            client.fb().client_write_shutdown = true;
        }
    }
    reaccount(client);
    update_fallback_client_interest(client);
    update_fallback_backend_interest(client);
}

void Runtime::Impl::handle_fallback_client(Client& client, std::uint32_t events, Time now) {
    const std::uint64_t token = client.token;
    if ((events & EPOLLERR) != 0) {
        close_client(token);
        return;
    }
    const bool client_hup = (events & EPOLLHUP) != 0;
    // HUP can arrive together with the last readable bytes. Drain first; a full
    // HUP means the client is gone, so the pair is closed after that drain.
    if ((events & (EPOLLIN | EPOLLHUP)) != 0) {
        read_fallback_client(client, now);
        if (clients_.find(token) == clients_.end()) return;
    }
    if (client_hup) {
        close_client(token);
        return;
    }
    if ((events & EPOLLRDHUP) != 0) {
        client.fin_pending = true;
        client.fin_at = now;
        track_fallback_drain(client);
        update_fallback_client_interest(client);
    }
    if ((events & EPOLLOUT) != 0) {
        pump_fallback_b2c(client, now);
        if (clients_.find(token) == clients_.end()) return;
        pump_fallback_c2b(client, now);
    }
}

void Runtime::Impl::handle_fallback_backend(Client& client, std::uint32_t events, Time now) {
    const std::uint64_t token = client.token;
    if ((events & EPOLLERR) != 0) {
        close_client(token);
        return;
    }
    if (client.fb().backend_connecting) {
        if ((events & EPOLLHUP) != 0) {
            close_client(token);
            return;
        }
        if (client.fb().backend_socks && client.fb().backend_socks->started()) {
            if ((events & (EPOLLIN | EPOLLRDHUP)) == 0) return;
            const auto progress = socks_read(client.fb().backend.get(), *client.fb().backend_socks);
            if (progress == SocksProgress::failed) {
                close_client(token);
            } else if (progress == SocksProgress::done) {
                on_fallback_connected(client, now);
            }
            return;
        }
        if ((events & EPOLLOUT) != 0) on_fallback_connected(client, now);
        return;
    }
    const bool backend_hup = (events & EPOLLHUP) != 0;
    if ((events & (EPOLLIN | EPOLLHUP)) != 0) {
        read_fallback_backend(client, now);
        if (clients_.find(token) == clients_.end()) return;
    }
    if (backend_hup) {
        // Backend fully closed: keep the client pair only long enough to flush
        // the already-read B2C bytes, then close. This avoids a level-triggered
        // HUP spin and an unbounded retained pair.
        client.fb().backend_eof = true;
        close_fallback_backend(client);
        track_fallback_drain(client);
        client.deadline_kind = Client::DeadlineKind::fallback_idle;
        deadlines_.set(client.token, now + config_.idle_timeout);
        pump_fallback_b2c(client, now);
        return;
    }
    if ((events & EPOLLRDHUP) != 0) {
        client.fb().backend_fin_pending = true;
        client.fb().backend_fin_at = now;
        track_fallback_drain(client);
        update_fallback_backend_interest(client);
    }
    if ((events & EPOLLOUT) != 0) pump_fallback_c2b(client, now);
}

void Runtime::Impl::close_fallback_backend(Client& client) {
    if (client.fb().backend_token == 0 && !client.fb().backend.valid()) return;
    deadlines_.erase(client.fb().backend_token);
    // The backend fd is never duplicated. close removes its epoll watch;
    // remove_target invalidates any event already in the current batch.
    remove_target(client.fb().backend_token);
    client.fb().backend.close();
    client.fb().backend_token = 0;
    client.fb().backend_armed = 0;
    client.fb().backend_connecting = false;
    client.fb().backend_eof = true;
}

void Runtime::Impl::on_fallback_deadline(Client& client, Time now) {
    if (client.deadline_kind == Client::DeadlineKind::fallback_connect) {
        close_client(client.token);
        return;
    }
    if (client.deadline_kind != Client::DeadlineKind::fallback_idle) return;
    const auto idle = config_.idle_timeout;
    if (now - client.last_activity >= idle) {
        close_client(client.token);
    } else {
        const std::uint64_t token =
            client.fb().backend_token != 0 ? client.fb().backend_token : client.token;
        deadlines_.set(token, client.last_activity + idle);
    }
}

void Runtime::Impl::track_fallback_drain(Client& client) {
    if (!client.fallback_link || client.fallback_link->fallback_tracked) return;
    fallback_clients_.push_back(client.token);
    client.fallback_link->fallback_tracked = true;
}

void Runtime::Impl::finish_fallback_pairs(Time now) {
    if (fallback_clients_.empty()) return;
    std::vector<std::uint64_t>& remaining = fallback_remaining_;
    remaining.clear();
    for (const std::uint64_t token : fallback_clients_) {
        auto found = clients_.find(token);
        if (found == clients_.end()) continue;
        Client* client = found->second.get();
        if (client->phase != Client::Phase::fallback) continue;
        if (client->fin_pending && !client->read_eof &&
            now >= client->fin_at + config_.shutdown_timeout) {
            stats_.add_backpressure(control::Direction::client_to_server);
            stats_.connection_rejected(control::RejectReason::other);
            close_client(token);
            continue;
        }
        if (client->fb().backend_fin_pending && !client->fb().backend_eof &&
            now >= client->fb().backend_fin_at + config_.shutdown_timeout) {
            stats_.add_backpressure(control::Direction::server_to_client);
            stats_.connection_rejected(control::RejectReason::other);
            close_client(token);
            continue;
        }
        const bool need_c2b =
            (client->fb().c2b && !client->fb().c2b->empty()) ||
            (client->read_eof && !client->fb().backend_write_shutdown);
        if (need_c2b) {
            pump_fallback_c2b(*client, now);
            found = clients_.find(token);
            if (found == clients_.end()) continue;
            client = found->second.get();
        }
        const bool need_b2c =
            (client->out && !client->out->empty()) ||
            (client->fb().backend_eof && !client->fb().client_write_shutdown);
        if (need_b2c) {
            pump_fallback_b2c(*client, now);
            found = clients_.find(token);
            if (found == clients_.end()) continue;
            client = found->second.get();
        }
        const bool c2b_empty = !client->fb().c2b || client->fb().c2b->empty();
        const bool b2c_empty = !client->out || client->out->empty();
        const bool backend_gone = !client->fb().backend.valid();
        const bool done =
            b2c_empty &&
            ((client->read_eof && client->fb().backend_eof && c2b_empty) || backend_gone);
        if (done || client->close_requested || (stopping_ && now >= shutdown_deadline_)) {
            close_client(token);
        } else {
            remaining.push_back(token);
        }
    }
    fallback_clients_.swap(remaining);
    remaining.clear();
}

} // namespace mtdd
