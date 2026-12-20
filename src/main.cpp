#include "mtdd/config.hpp"
#include "mtdd/control.hpp"
#include "mtdd/metadata.hpp"
#include "mtdd/runtime.hpp"
#include "mtdd/runtime_support.hpp"
#include "mtdd/web_gateway.hpp"
#include "shaping_override.hpp"

#include <curl/curl.h>
#include <pthread.h>
#include <signal.h>

#include <algorithm>
#include <condition_variable>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <tuple>

#ifndef MTDD_VERSION
#define MTDD_VERSION "development"
#endif

namespace {
struct Arguments {
    std::string path;
    bool check{};
};

Arguments arguments(int argc, char** argv) {
    Arguments result;
    for (int i{1}; i < argc; ++i) {
        const std::string_view option{argv[i]};
        if (option == "--check-config") result.check = true;
        else if (option == "--config" && i + 1 < argc) {
            if (!result.path.empty()) throw std::invalid_argument("--config was specified twice");
            result.path = argv[++i];
        } else throw std::invalid_argument("usage: mtdd --config CONFIG.json [--check-config]");
    }
    if (result.path.empty()) throw std::invalid_argument("--config CONFIG.json is required");
    return result;
}

std::string token_from_env(const std::string& name) {
    const auto* value = std::getenv(name.c_str());
    const std::string token = value ? value : "";
    if (token.size() < 32 || token.size() > 512 ||
        !std::all_of(token.begin(), token.end(), [](unsigned char c) { return c >= 33 && c <= 126; }))
        throw std::invalid_argument(name + " must contain 32..512 printable non-space characters");
    return token;
}

// The management API is optional: an unset (or empty) variable runs the proxy
// without it, serving the users from users_path (edits then need a restart). A
// value that is present but malformed is a typo, not a choice, and still fails.
std::optional<std::string> api_token(const std::string& name) {
    const auto* value = std::getenv(name.c_str());
    if (value == nullptr || *value == '\0') return std::nullopt;
    return token_from_env(name);
}

// Startup summary of the relay-buffer budget, plus a warning when the budget
// per allowed connection is too small to move media. Under that load the
// symptoms (stuck downloads, handshake timeouts, idle media DCs) look like a
// network problem, so say it once, at startup, in plain words.
void report_buffer_budget(const mtdd::Config& config) {
    constexpr std::uint64_t kMiB = 1024U * 1024U;
    // Below this a connection cannot hold one full TLS record each way plus
    // decoder state; downloads crawl long before the queue limit matters.
    constexpr std::uint64_t kMinimumPerConnection = 64U * 1024U;
    std::cerr << "mtdd: global_buffer_bytes=" << config.global_buffer_bytes / kMiB << " MiB ("
              << (config.global_buffer_auto ? "auto: a quarter of available memory" : "configured")
              << "), about " << config.global_buffer_bytes / kMinimumPerConnection
              << " busy connections at 64 KiB each\n";
    if (config.max_connections != 0 &&
        config.global_buffer_bytes / config.max_connections < kMinimumPerConnection) {
        std::cerr << "mtdd: warning: global_buffer_bytes gives "
                  << config.global_buffer_bytes / config.max_connections / 1024U
                  << " KiB per connection at max_connections=" << config.max_connections
                  << "; at least 64 KiB is recommended (raise global_buffer_bytes to "
                  << std::uint64_t{config.max_connections} * kMinimumPerConnection / kMiB
                  << " MiB or more)\n";
    }
}

// A configured-but-missing optional token is an error, not "disabled": silently
// dropping auth from the metrics listener would be worse than not starting.
std::string optional_token(const std::string& name) { return name.empty() ? std::string{} : token_from_env(name); }

void block_shutdown_signals() {
    if (::signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        throw std::runtime_error("cannot ignore SIGPIPE");
    sigset_t signals;
    ::sigemptyset(&signals);
    ::sigaddset(&signals, SIGINT);
    ::sigaddset(&signals, SIGTERM);
    // SIGHUP is consumed by the runtime's signalfd as "reload", never as the
    // default terminate action.
    ::sigaddset(&signals, SIGHUP);
    if (::pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0)
        throw std::runtime_error("cannot configure shutdown signals");
}

struct CurlGlobalGuard {
    CurlGlobalGuard() {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
            throw std::runtime_error("curl initialization failed");
    }
    ~CurlGlobalGuard() { curl_global_cleanup(); }
    CurlGlobalGuard(const CurlGlobalGuard&) = delete;
    CurlGlobalGuard& operator=(const CurlGlobalGuard&) = delete;
};

int serve(const mtdd::Config& config, const std::filesystem::path& config_path) {
    const auto token = api_token(config.api_token_env);
    const auto read_token = token ? optional_token(config.api_read_token_env) : std::string{};
    const auto metrics_token = optional_token(config.metrics_token_env);
    if ((!read_token.empty() && (read_token == token || read_token == metrics_token)) ||
        (!metrics_token.empty() && metrics_token == token))
        throw std::invalid_argument("API, read and metrics tokens must all differ");
    report_buffer_budget(config);
    block_shutdown_signals(); // All background threads inherit this mask.
    mtdd::RevisionBarrier applied;
    mtdd::control::StoreOptions store_options;
    store_options.revoked_retention =
        std::chrono::hours(24) * config.revoked_secrets_retention_days;
    store_options.ack_hook = [&](std::uint64_t revision, std::chrono::milliseconds timeout) {
        return applied.wait(revision, timeout);
    };
    auto opened = mtdd::control::UserStore::open(config.users_path.string(), std::move(store_options));
    if (!opened) throw std::runtime_error("cannot open users store: " + std::string(mtdd::control::to_string(opened.error().code)));
    auto users = std::move(opened).value();
    mtdd::control::Statistics stats;
    stats.set_build_info(MTDD_VERSION);
    stats.enable_ip_history(config.unique_ip_stats_path.string());
    // Pool profile (/v1/pool) and its history live next to the IP history.
    stats.pool().open(config.unique_ip_stats_path);
    mtdd::MetadataProvider metadata{config};
    mtdd::Runtime runtime{config, users, stats, metadata, applied};
    // Media shaping: the config file's rules, or a live API override
    // (PATCH/DELETE /v1/shaping) that a reload does not replace.
    mtdd::ShapingOverride shaping{config.shaping, [&runtime](const mtdd::ShapingConfig& rules) {
                                      runtime.set_shaping(rules);
                                  }};
    // Offload SIGHUP config reloads off reactor 0 so disk I/O never stalls
    // client traffic, and keep GET /v1/config reflecting the live reloadable
    // settings.
    struct ReloadWorker {
        ReloadWorker(mtdd::Runtime& rt, mtdd::ShapingOverride& sh, mtdd::Config initial,
                     std::filesystem::path path, mtdd::control::UserStore& users)
            : runtime_(rt),
              users_(users),
              shaping_(sh),
              config_path_(std::move(path)),
              live_config_(std::move(initial)),
              live_config_json_(live_config_.public_view().dump()) {
            thread_ = std::thread([this] { run(); });
        }
        ~ReloadWorker() { stop(); }
        ReloadWorker(const ReloadWorker&) = delete;
        ReloadWorker& operator=(const ReloadWorker&) = delete;

        void request() noexcept {
            {
                std::lock_guard lock{mutex_};
                requested_ = true;
            }
            cv_.notify_one();
        }

        void stop() noexcept {
            {
                std::lock_guard lock{mutex_};
                stop_ = true;
            }
            cv_.notify_one();
            if (thread_.joinable()) thread_.join();
        }

        std::string config_json() const {
            std::lock_guard lock{config_mutex_};
            return live_config_json_;
        }

    private:
        void run() {
            std::unique_lock lock{mutex_};
            while (true) {
                cv_.wait_for(lock, std::chrono::minutes(1), [this] { return stop_ || requested_; });
                if (stop_) break;
                const bool reload = requested_;
                requested_ = false;
                lock.unlock();
                if (reload) apply_reload();
                try {
                    users_.expire_revoked();
                } catch (const std::exception&) {
                    std::cerr << "mtdd: could not expire revoked secrets\n";
                }
                lock.lock();
            }
        }

        void apply_reload() {
            try {
                const auto fresh = mtdd::Config::load(config_path_);
                runtime_.set_tunables(fresh.me_clients_per_writer, fresh.me_connections_per_dc);
                runtime_.set_me_writer_cap(fresh.me_connections_per_dc_total);
                if (shaping_.reload(fresh.shaping))
                    std::cerr << "mtdd: shaping override from the API stays in effect; the reloaded "
                                 "rules apply after DELETE /v1/shaping\n";
                {
                    std::lock_guard lock{config_mutex_};
                    live_config_.me_clients_per_writer = fresh.me_clients_per_writer;
                    live_config_.me_connections_per_dc = fresh.me_connections_per_dc;
                    live_config_.me_connections_per_dc_total = fresh.me_connections_per_dc_total;
                    live_config_.shaping = fresh.shaping;
                    live_config_json_ = live_config_.public_view().dump();
                }
                const auto rule = [](const mtdd::MediaShapingRule& r) {
                    std::string out = "user_kbps=" + std::to_string(r.user_kbps) +
                                      " total_kbps=" + std::to_string(r.total_kbps) +
                                      " burst_kib=" + std::to_string(r.burst_kib) + " dcs=";
                    if (r.dcs.empty()) out += "all";
                    for (std::size_t i = 0; i < r.dcs.size(); ++i) {
                        out += (i == 0 ? "" : ",") + std::to_string(r.dcs[i]);
                    }
                    return out;
                };
                std::cerr << "mtdd: reloaded me_clients_per_writer=" << fresh.me_clients_per_writer
                          << " me_connections_per_dc=" << fresh.me_connections_per_dc
                          << " me_connections_per_dc_total=" << fresh.me_connections_per_dc_total
                          << " media_download{" << rule(fresh.shaping.media_download) << "}"
                          << " media_upload{" << rule(fresh.shaping.media_upload) << "}\n";
            } catch (const std::exception& error) {
                std::cerr << "mtdd: reload rejected, keeping current settings: " << error.what()
                          << '\n';
            }
        }

        mtdd::Runtime& runtime_;
        mtdd::control::UserStore& users_;
        mtdd::ShapingOverride& shaping_;
        std::filesystem::path config_path_;
        mutable std::mutex config_mutex_;
        mtdd::Config live_config_;
        std::string live_config_json_;
        std::mutex mutex_;
        std::condition_variable cv_;
        bool requested_{false};
        bool stop_{false};
        std::thread thread_;
    };
    ReloadWorker reload_worker{runtime, shaping, config, config_path, users};
    // systemctl reload mtdd (SIGHUP): re-read the file off reactor 0 and apply
    // the settings that can change without dropping clients.
    runtime.on_reload([&reload_worker] { reload_worker.request(); });
    mtdd::control::HttpOptions http;
    http.bind_address = config.control_host;
    http.port = config.control_port;
    http.bearer_token = token.value_or(std::string{});
    http.read_token = read_token;
    http.allow_networks = config.control_allow;
    http.public_host = config.public_host;
    http.public_port = config.public_port;
    http.tls_domain = config.tls_domain;
    if (config.web.enabled) {
        http.web_hosts = config.web.hosts;
        http.web_base_path = config.web.base_path;
        http.web_users = config.web.users;
        http.web_carrier = config.web.carrier;
    }
    http.modes = config.modes;
    http.config_json = config.public_view().dump();
    http.config_view_hook = [&reload_worker] { return reload_worker.config_json(); };
    http.system_info_json =
        nlohmann::json{{"workers_configured", config.workers},
                       {"security", config.security_posture()}}.dump();
    // Live ad-tag override (POST/DELETE /v1/ad-tag): reset returns to the
    // configured tag; nothing is written to the config file.
    http.ad_tag_hook = [&runtime, configured = config.ad_tag](
                           const std::optional<std::array<std::uint8_t, 16>>& tag) {
        try {
            runtime.set_ad_tag(tag ? *tag : configured);
            return true;
        } catch (const std::exception&) {
            return false;
        }
    };
    http.shaping_view_hook = [&runtime, &shaping] {
        const auto state = runtime.shaping_state();
        const auto counters = [](const mtdd::ShapingClassState& c) {
            return nlohmann::json{{"active_users", c.active_users},
                                  {"heavy_users", c.heavy_users},
                                  {"light_bytes_per_sec", c.light_bytes_per_sec}};
        };
        auto view = shaping.view();
        view["state"] = {{"media_download", counters(state.media_download)},
                         {"media_upload", counters(state.media_upload)}};
        return view.dump();
    };
    http.shaping_update_hook = [&shaping](const std::optional<std::string>& patch) -> std::string {
        try {
            if (!patch) {
                shaping.reset();
                return {};
            }
            shaping.patch(nlohmann::json::parse(*patch));
            return {};
        } catch (const std::exception& error) {
            const std::string message = error.what();
            return message.empty() ? std::string{"invalid shaping rules"} : message;
        }
    };
    std::optional<mtdd::control::ControlServer> management;
    std::string management_endpoint{"off"};
    if (token) {
        management.emplace(users, stats, std::move(http));
        const auto listening = management->start();
        if (!listening) throw std::runtime_error("cannot start management listener");
        management_endpoint = config.control_host + ':' + std::to_string(listening.value());
    } else {
        std::cerr << "mtdd: management API disabled: " << config.api_token_env
                  << " is not set; users are read from " << config.users_path.string()
                  << " at startup\n";
    }
    std::optional<mtdd::control::ControlServer> exporter;
    std::string metrics_endpoint{"off"};
    if (config.metrics_port != 0) {
        mtdd::control::HttpOptions scrape;
        scrape.role = mtdd::control::HttpRole::metrics;
        scrape.bind_address = config.metrics_host;
        scrape.port = config.metrics_port;
        scrape.metrics_token = metrics_token;
        scrape.allow_networks = config.metrics_allow;
        exporter.emplace(users, stats, std::move(scrape));
        const auto scraping = exporter->start();
        if (!scraping) {
            if (management) management->stop();
            throw std::runtime_error("cannot start metrics listener: " + scraping.error().message);
        }
        metrics_endpoint = config.metrics_host + ':' + std::to_string(scraping.value());
    }
    // WEB proxy gateway (docs/web-proxy.md): its event loops run on the
    // reactors, set up before run().
    std::unique_ptr<mtdd::web::Gateway> web_gateway;
    if (config.web.enabled) {
        mtdd::web::GatewayDeps deps;
        deps.open = [&runtime](std::size_t index, mtdd::WebStreamPort& port, mtdd::io::Endpoint peer,
                               std::string user, mtdd::WebSecretMode mode) {
            return runtime.open_web_stream(index, port, std::move(peer), std::move(user), mode);
        };
        deps.loops = runtime.worker_count();
        deps.budget_full = [&runtime](std::size_t index) { return runtime.web_budget_full(index); };
        deps.users = &users;
        web_gateway = std::make_unique<mtdd::web::Gateway>(config, std::move(deps));
        runtime.set_web_driver(web_gateway->driver());
        if (runtime.set_web_tls_sink([gateway = web_gateway.get()](mtdd::io::UniqueFd fd,
                                                                    mtdd::io::Endpoint peer, bool h2) {
                gateway->adopt(std::move(fd), std::move(peer), h2);
            })) {
            std::cerr << "mtdd: web: native TLS front active\n";
        }
        stats.set_web_lister([gateway = web_gateway.get()] {
            const auto c = gateway->counters();
            mtdd::control::Statistics::WebStats out;
            out.bridge_pages = c.bridge_pages;
            out.sessions_created = c.sessions_created;
            out.sessions_live = c.sessions_live;
            out.queue_bytes = c.queue_bytes;
            out.sessions_websocket = c.sessions_websocket;
            out.streams_live = c.streams_live;
            out.stream_refused = c.stream_refused;
            out.decoy_requests = c.decoy_requests;
            out.local_404 = c.local_404;
            out.ws_resumes = c.ws_resumes;
            out.ws_rotations = c.ws_rotations;
            out.https_resumes = c.https_resumes;
            out.https_returns = c.https_returns;
            out.native_tls = c.native_tls;
            out.h2_connections = c.h2_connections;
            out.h2_live = c.h2_live;
            out.websockets_h1 = c.websockets_h1;
            out.websockets_h2 = c.websockets_h2;
            out.websockets_h2_live = c.websockets_h2_live;
            out.sessions_webrtc = c.sessions_webrtc;
            out.rtc_offers = c.rtc_offers;
            out.rtc_established = c.rtc_established;
            out.rtc_fallbacks = c.rtc_fallbacks;
            out.rtc_returns = c.rtc_returns;
            out.rtc_path_moves = c.rtc_path_moves;
            for (std::size_t i = 0; i < c.rtc_bridges.size(); ++i) {
                out.rtc_bridges.emplace_back(mtdd::web::kRtcBridgeNames[i], c.rtc_bridges[i]);
                out.rtc_bridges_live.emplace_back(mtdd::web::kRtcBridgeNames[i], c.rtc_bridges_live[i]);
                out.rtc_channels_live.emplace_back(mtdd::web::kRtcBridgeNames[i], c.rtc_channels_live[i]);
            }
            for (std::size_t i = 0; i < c.rtc_ends.size(); ++i) {
                out.rtc_setup_failures.emplace_back(mtdd::web::kRtcEndNames[i], c.rtc_setup_failures[i]);
                out.rtc_ends.emplace_back(mtdd::web::kRtcEndNames[i], c.rtc_ends[i]);
            }
            for (std::size_t i = 0; i < c.rtc_ports.size(); ++i) {
                if (c.rtc_ports[i] != 0) out.rtc_paths.emplace_back(std::to_string(c.rtc_ports[i]), c.rtc_paths[i]);
            }
            for (std::size_t i = 0; c.rtc_ports[0] != 0 && i < c.rtc_bridge_ends.size(); ++i) {
                for (std::size_t j = 0; j < c.rtc_bridge_ends[i].size(); ++j) {
                    if (c.rtc_bridge_ends[i][j] == 0) continue;
                    out.rtc_bridge_ends.emplace_back(
                        std::string(mtdd::web::kRtcBridgeEndNames[i]) + "." +
                            (j < mtdd::web::kRtcEndNames.size() ? mtdd::web::kRtcEndNames[j] : "none"),
                        c.rtc_bridge_ends[i][j]);
                }
            }
            if (c.rtc_ports[0] != 0) {
                for (std::size_t i = 0; i < c.rtc_channel_ends.size(); ++i) {
                    const auto& h = c.rtc_channel_ends[i].lifetime_ms;
                    out.rtc_histograms.push_back({"mtdd_web_rtc_channel_seconds", mtdd::web::kRtcEndNames[i], 1000.0,
                                                  {mtdd::web::kRtcLifetimeMs.begin(), mtdd::web::kRtcLifetimeMs.end()},
                                                  {h.counts.begin(), h.counts.end()}, h.sum});
                }
                for (std::size_t i = 0; i < c.rtc_channel_ends.size(); ++i) {
                    const auto& h = c.rtc_channel_ends[i].down_bytes;
                    out.rtc_histograms.push_back({"mtdd_web_rtc_channel_down_bytes", mtdd::web::kRtcEndNames[i], 1.0,
                                                  {mtdd::web::kRtcDownBytes.begin(), mtdd::web::kRtcDownBytes.end()},
                                                  {h.counts.begin(), h.counts.end()}, h.sum});
                }
                for (std::size_t i = 0; i < c.rtc_channel_ends.size(); ++i) {
                    const auto& h = c.rtc_channel_ends[i].silence_ms;
                    out.rtc_histograms.push_back({"mtdd_web_rtc_channel_silence_seconds", mtdd::web::kRtcEndNames[i],
                                                  1000.0,
                                                  {mtdd::web::kRtcSilenceMs.begin(), mtdd::web::kRtcSilenceMs.end()},
                                                  {h.counts.begin(), h.counts.end()}, h.sum});
                }
            }
            for (std::size_t i = 0; c.rtc_ports[0] != 0 && i < c.rtc_bridge_silence_ms.size(); ++i) {
                const auto& h = c.rtc_bridge_silence_ms[i];
                out.rtc_histograms.push_back({"mtdd_web_rtc_bridge_silence_seconds", mtdd::web::kRtcBridgeEndNames[i],
                                              1000.0,
                                              {mtdd::web::kRtcSilenceMs.begin(), mtdd::web::kRtcSilenceMs.end()},
                                              {h.counts.begin(), h.counts.end()}, h.sum});
            }
            out.stalled = c.stalled;
            out.stripe_sockets = c.stripe_sockets;
            out.stripe_retired = c.stripe_retired;
            out.stripe_frozen = c.stripe_frozen;
            out.shells_live = c.shells_live;
            out.shells_entered = c.shells_entered;
            for (std::size_t i = 0; i < c.shell_returns.size(); ++i)
                out.shell_returns.emplace_back(mtdd::web::kResumeCarrierNames[i], c.shell_returns[i]);
            for (std::size_t i = 0; i < c.shell_ends.size(); ++i)
                out.shell_ends.emplace_back(mtdd::web::kShellEndNames[i], c.shell_ends[i]);
            for (std::size_t i = 0; i < c.session_ends.size(); ++i) {
                out.session_ends.emplace_back(mtdd::web::kSessionEndNames[i], c.session_ends[i]);
            }
            for (std::size_t i = 0; i < c.ws_errors.size(); ++i) {
                out.ws_errors.emplace_back(mtdd::web::kWsErrorNames[i], c.ws_errors[i]);
            }
            for (std::size_t i = 0; i < c.session_gone.size(); ++i) {
                out.session_gone.emplace_back(mtdd::web::kGoneRequestNames[i], c.session_gone[i]);
            }
            for (std::size_t i = 0; i < c.misses.size(); ++i) {
                out.local_404_reasons.emplace_back(mtdd::web::kMissNames[i], c.misses[i]);
            }
            for (std::size_t i = 0; i < c.session_gone_origin.size(); ++i) {
                for (std::size_t j = 0; j < c.session_gone_origin[i].size(); ++j) {
                    for (std::size_t k = 0; k < c.session_gone_origin[i][j].size(); ++k) {
                        if (j == 1 && k == 0) continue;  // another node's session leaves no tombstone here
                        out.session_gone_origin.push_back({mtdd::web::kGoneRequestNames[i], mtdd::web::kGoneOriginNames[j],
                                                           mtdd::web::kTombstoneNames[k], c.session_gone_origin[i][j][k]});
                    }
                }
            }
            for (std::size_t i = 0; i < c.resumes.size(); ++i) {
                for (std::size_t j = 0; j < c.resumes[i].size(); ++j) {
                    out.resumes.push_back({mtdd::web::kResumeCarrierNames[i], mtdd::web::kResumeWhyNames[j], c.resumes[i][j]});
                }
            }
            const auto web_histograms = [&out](const char* name, const char* label, const auto& names,
                                               const auto& bounds, const auto& shapes) {
                for (std::size_t i = 0; i < shapes.size(); ++i) {
                    out.histograms.push_back({name, names[i], 1000.0, {bounds.begin(), bounds.end()},
                                              {shapes[i].counts.begin(), shapes[i].counts.end()}, shapes[i].sum,
                                              label});
                }
            };
            web_histograms("mtdd_web_session_seconds", "reason", mtdd::web::kSessionEndNames,
                           mtdd::web::kWebSessionMs, c.session_ms);
            web_histograms("mtdd_web_ws_carrier_seconds", "reason", mtdd::web::kCarrierEndNames,
                           mtdd::web::kRtcLifetimeMs, c.ws_carrier_ms);
            web_histograms("mtdd_web_resume_gap_seconds", "carrier", mtdd::web::kResumeCarrierNames,
                           mtdd::web::kWebResumeGapMs, c.resume_gap_ms);
            web_histograms("mtdd_web_resume_silence_seconds", "why", mtdd::web::kResumeWhyNames,
                           mtdd::web::kRtcSilenceMs, c.resume_silence_ms);
            web_histograms("mtdd_web_session_gone_age_seconds", "reason", mtdd::web::kSessionEndNames,
                           mtdd::web::kRtcLifetimeMs, c.gone_age_ms);
            return out;
        });
    }
    std::cerr << "mtdd " << MTDD_VERSION << ": proxy=" << config.proxy_host << ':' << runtime.port()
              << " management=" << management_endpoint
              << " metrics=" << metrics_endpoint
              << (web_gateway ? " web=" + config.web.listen_host + ':' + std::to_string(web_gateway->port())
                              : std::string{})
              << '\n';
    const auto stop_listeners = [&] {
        reload_worker.stop();
        if (web_gateway) {
            stats.set_web_lister(nullptr);  // before the gateway it reads goes away
            web_gateway->stop();
        }
        if (exporter) exporter->stop();
        if (management) management->stop();
    };
    try {
        runtime.run();
    } catch (...) {
        stats.set_ready(false);
        applied.stop();
        stop_listeners();
        throw;
    }
    stats.set_ready(false);
    applied.stop();
    stop_listeners();
    return 0;
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--version") {
            std::cout << "mtdd " << MTDD_VERSION << '\n';
            return 0;
        }
        const auto args = arguments(argc, argv);
        const auto config = mtdd::Config::load(args.path);
        if (args.check) {
            std::cout << "configuration valid (syntax and static limits only)\n";
            // Nodes of a WEB cluster sharing a token key must differ here.
            if (config.web.enabled) std::cout << "web.node_id " << config.web.node_id << '\n';
            return 0;
        }
        CurlGlobalGuard curl_global;
        return serve(config, args.path);
    } catch (const std::exception& error) {
        std::cerr << "mtdd: " << error.what() << '\n';
        return 1;
    }
}
