// Authenticated libevent/evhttp control API and Prometheus exporter.
//
// One event-loop thread, no detached threads or dangling callbacks. The server
// never owns the token: it is copied from HttpOptions and never logged.
#include <mtdd/control.hpp>

#include "connection_gate.hpp"
#include "http_internal.hpp"
#include "me_labels.hpp"

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/http.h>
#include <event2/keyvalq_struct.h>
#include <event2/listener.h>
#include <event2/thread.h>
#include <event2/util.h>

#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <memory>
#include <mutex>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>

#include <nlohmann/json.hpp>

namespace mtdd::control {
namespace {

using json = nlohmann::json;
using Clock = std::chrono::steady_clock;

using namespace detail;

std::once_flag g_evthread_once;
bool enable_evthread_once() {
  std::call_once(g_evthread_once, [] {
    (void)::signal(SIGPIPE, SIG_IGN);
    evthread_use_pthreads();
  });
  return true;
}

std::string percent_encode(std::string_view value) {
  constexpr char hex[] = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : value) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~') {
      out += static_cast<char>(c);
    } else {
      out += '%'; out += hex[c >> 4]; out += hex[c & 15];
    }
  }
  return out;
}

// Unpadded base64url (WEB link secret under a base path).
std::string base64url_encode(const std::vector<unsigned char>& data) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  std::size_t i = 0;
  for (; i + 3 <= data.size(); i += 3) {
    const uint32_t v = (uint32_t{data[i]} << 16) | (uint32_t{data[i + 1]} << 8) | data[i + 2];
    out += kAlphabet[(v >> 18) & 63];
    out += kAlphabet[(v >> 12) & 63];
    out += kAlphabet[(v >> 6) & 63];
    out += kAlphabet[v & 63];
  }
  if (data.size() - i == 1) {
    const uint32_t v = uint32_t{data[i]} << 16;
    out += kAlphabet[(v >> 18) & 63];
    out += kAlphabet[(v >> 12) & 63];
  } else if (data.size() - i == 2) {
    const uint32_t v = (uint32_t{data[i]} << 16) | (uint32_t{data[i + 1]} << 8);
    out += kAlphabet[(v >> 18) & 63];
    out += kAlphabet[(v >> 12) & 63];
    out += kAlphabet[(v >> 6) & 63];
  }
  return out;
}

std::string hex_encode(std::string_view value) {
  constexpr char hex[] = "0123456789abcdef";
  std::string out;
  for (unsigned char c : value) { out += hex[c >> 4]; out += hex[c & 15]; }
  return out;
}

}  // namespace

struct ControlServer::Impl {
  Impl(UserStore& store_ref, Statistics& stats_ref, HttpOptions opts)
      : store(store_ref),
        stats(stats_ref),
        options(std::move(opts)),
        global_bucket(options.global_rate_limit_per_second,
                      options.global_rate_limit_burst),
        source_limits(options.rate_limit_sources,
                      options.rate_limit_per_second,
                      options.rate_limit_burst) {}

  UserStore& store;
  Statistics& stats;
  HttpOptions options;

  event_base* base{nullptr};
  evhttp* http{nullptr};
  evhttp_bound_socket* bound{nullptr};
  std::thread thread;
  std::atomic<bool> running{false};
  std::atomic<bool> loop_ready{false};
  uint16_t bound_port{0};
  evconnlistener* listener{nullptr};
  std::unique_ptr<detail::ConnectionGate> gate;
  detail::TokenBucket global_bucket;
  detail::SourceRateLimiter source_limits;
  std::vector<detail::IpNetwork> allow;
  json config_view = json::object();
  json system_view = json::object();

  // In-memory audit ring of successful mutations; only the event thread
  // touches it. Lost on restart by design: users.json is the durable record.
  static constexpr size_t kMaxEvents = 256;
  struct AuditEvent {
    uint64_t id{0};
    int64_t at{0};
    std::string action;
    std::string user;
    std::string source;
    uint64_t revision{0};
    uint64_t request_id{0};
    bool applied{true};
    std::vector<std::string> fields;
  };
  std::deque<AuditEvent> events;
  uint64_t next_event_id{1};

  struct ApiRecord {
    Impl* self;
    ApiRoute route;
    ApiMethod method;
    int* status;
    ~ApiRecord() { self->stats.api_request(route, method, *status); }
  };

  static void on_request_cb(evhttp_request* request, void* arg) {
    auto* self = static_cast<Impl*>(arg);
    try {
      self->handle_request(request);
    } catch (...) {
      if (evhttp_request_get_response_code(request) == 0) {
        detail::send_error(request, 500, "io_error", "internal error");
      }
    }
  }

  static bufferevent* on_bev_created(event_base* base_ref, void* arg) {
    auto* self = static_cast<Impl*>(arg);
    if (self->gate != nullptr) return self->gate->create();
    return bufferevent_socket_new(base_ref, -1, BEV_OPT_CLOSE_ON_FREE);
  }

  enum class Scope { none, admin, read, metrics };

  static bool bearer_matches(evhttp_request* request, std::string_view token) {
    if (token.empty()) return false;
    const char* header = evhttp_find_header(
        evhttp_request_get_input_headers(request), "Authorization");
    if (header == nullptr) return false;
    const std::string_view value(header);
    if (value.size() <= 7) return false;
    if (!ascii_iequals(value.substr(0, 6), "bearer")) return false;
    if (value[6] != ' ') return false;
    return constant_time_equal(value.substr(7), token);
  }

  Scope authorize(evhttp_request* request) const {
    if (options.role == HttpRole::metrics) {
      if (options.metrics_token.empty()) return Scope::metrics;
      return bearer_matches(request, options.metrics_token) ? Scope::metrics
                                                            : Scope::none;
    }
    const bool is_admin = bearer_matches(request, options.bearer_token);
    const bool is_read = bearer_matches(request, options.read_token);
    if (is_admin) return Scope::admin;
    if (is_read) return Scope::read;
    return Scope::none;
  }

  // Read tokens observe; anything that mutates or reveals a secret (links)
  // or the legacy exporter alias stays admin-only.
  static bool read_scope_allows(ApiRoute route, ApiMethod method) {
    return method == ApiMethod::get && route != ApiRoute::user_links &&
           route != ApiRoute::metrics;
  }

  void send_if_match_error(evhttp_request* request, const HttpError& error,
                           int& status) {
    status = error.status;
    std::optional<uint64_t> revision;
    if (status == 412) revision = store.snapshot()->revision;
    send_error(request, status, error.type, error.message, revision);
  }

  void send_store_result_error(evhttp_request* request, const Error& error,
                               int& status) {
    status = map_store_error(error).status;
    std::optional<uint64_t> revision;
    if (error.code == ErrorCode::revision_conflict) {
      revision = store.snapshot()->revision;
    }
    send_store_error(request, error, revision);
  }

  void send_mutation(evhttp_request* request, const MutationOutcome& outcome,
                     int success_status, bool include_secret) {
    json data;
    data["revision"] = outcome.revision;
    data["applied"] = outcome.applied;
    if (outcome.pending) data["pending"] = true;
    if (outcome.deleted) {
      data["deleted"] = true;
      data["name"] = outcome.user.name;
    } else {
      data["user"] =
          user_json(outcome.user, stats.user_snapshot(outcome.user.name));
    }
    if (include_secret && outcome.secret_once) {
      data["secret"] = *outcome.secret_once;
    }
    const int status = outcome.pending ? 202 : success_status;
    send_json(request, status, json{{"data", std::move(data)}},
              outcome.revision);
  }

  bool validate_name(evhttp_request* request, const std::string& name) {
    if (UserStore::is_valid_name(name)) return true;
    send_error(request, 400, "invalid_name",
               "name must match [A-Za-z0-9_.-]{1,64}");
    return false;
  }

  void handle_request(evhttp_request* request) {
    const RouteInfo route = classify_route(request);
    const ApiMethod method = parse_method(request);
    int status = 500;
    ApiRecord record{this, route.route, method, &status};
    struct RequestIdScope {
      RequestIdScope() { set_request_id(next_request_id()); }
      ~RequestIdScope() { set_request_id(0); }
    } request_id_scope;
    // Check admission status without disarming the deadline yet.
    const bool admitted = gate != nullptr && gate->is_admitted(request);

    if (!source_allowed(allow, request)) {
      status = 403;
      evhttp_add_header(evhttp_request_get_output_headers(request),
                        "Connection", "close");
      send_error(request, 403, "forbidden",
                 "source address is not in the allowlist");
      return;
    }

    const auto now = Clock::now();
    // Enforce per-source limits before drawing from the global bucket so one
    // noisy peer cannot exhaust the global budget for everyone else.
    const bool source_ok =
        source_limits.allow(detail::peer_key(request), now);
    const bool global_ok = source_ok && global_bucket.allow(now);
    if (!source_ok || !global_ok) {
      status = 429;
      evhttp_add_header(evhttp_request_get_output_headers(request),
                        "Connection", "close");
      evhttp_add_header(evhttp_request_get_output_headers(request),
                        "Retry-After", "1");
      send_error(request, 429, "rate_limited",
                 "request rate limit exceeded");
      return;
    }

    const Scope scope = authorize(request);
    if (scope == Scope::none) {
      status = 401;
      evhttp_add_header(evhttp_request_get_output_headers(request),
                        "Connection", "close");
      evhttp_add_header(evhttp_request_get_output_headers(request),
                        "WWW-Authenticate", "Bearer realm=\"mtdd\"");
      send_error(request, 401, "unauthorized",
                 "missing or invalid bearer token");
      return;
    }

    if (!admitted || !gate->note_request(request)) {
      status = 503;
      evhttp_add_header(evhttp_request_get_output_headers(request),
                        "Connection", "close");
      send_error(request, 503, "overloaded",
                 "connection is over the control-plane admission cap");
      return;
    }

    if (route.route == ApiRoute::unknown ||
        (scope == Scope::metrics && route.route != ApiRoute::metrics)) {
      status = 404;
      send_error(request, 404, "not_found", "route not found");
      return;
    }
    if (!method_allowed(route.route, method)) {
      status = 405;
      send_error(request, 405, "method_not_allowed",
                 "method not allowed for this route");
      return;
    }

    if (scope == Scope::read && !read_scope_allows(route.route, method)) {
      status = 403;
      evhttp_add_header(evhttp_request_get_output_headers(request),
                        "Connection", "close");
      send_error(request, 403, "forbidden_scope",
                 "read-only token cannot use this route or method");
      return;
    }
    if (route.route == ApiRoute::metrics && scope == Scope::admin) {
      // Served on the API port for one more release; scrape metrics_port.
      evhttp_add_header(evhttp_request_get_output_headers(request),
                        "Deprecation", "true");
    }

    switch (route.route) {
      case ApiRoute::health: handle_health(request, status); break;
      case ApiRoute::ready: handle_ready(request, status); break;
      case ApiRoute::dns_ready: handle_dns_ready(request, status); break;
      case ApiRoute::status: handle_status(request, status); break;
      case ApiRoute::users: handle_users(request, method, status); break;
      case ApiRoute::user: handle_user(request, method, route.name, status); break;
      case ApiRoute::user_links: handle_links(request, route.name, status); break;
      case ApiRoute::user_devices: handle_devices(request, route.name, status); break;
      case ApiRoute::suspects: handle_suspects(request, status); break;
      case ApiRoute::ja4: handle_ja4(request, status); break;
      case ApiRoute::ad_tag: handle_ad_tag(request, method, status); break;
      case ApiRoute::shaping: handle_shaping(request, method, status); break;
      case ApiRoute::pool: handle_pool(request, method, status); break;
      case ApiRoute::pool_hll: handle_pool_hll(request, status); break;
      case ApiRoute::web: handle_web(request, status); break;
      case ApiRoute::rotate_secret:
        handle_rotate(request, route.name, status);
        break;
      case ApiRoute::metrics: handle_metrics(request, status); break;
      case ApiRoute::system_info: handle_system_info(request, status); break;
      case ApiRoute::config: handle_config(request, status); break;
      case ApiRoute::stats_summary: handle_stats_summary(request, status); break;
      case ApiRoute::stats_me: handle_stats_me(request, status); break;
      case ApiRoute::stats_users: handle_stats_users(request, status); break;
      case ApiRoute::stats_revoked: handle_stats_revoked(request, status); break;
      case ApiRoute::events: handle_events(request, status); break;
      case ApiRoute::user_enable:
      case ApiRoute::user_disable:
        handle_toggle(request, route.name, route.route == ApiRoute::user_enable,
                      status);
        break;
      case ApiRoute::user_reset_quota:
        handle_reset_quota(request, route.name, status);
        break;
      case ApiRoute::unknown: break;
    }
  }

  static std::vector<std::string> body_fields(const json& body) {
    std::vector<std::string> out;
    for (auto it = body.begin(); it != body.end(); ++it) out.push_back(it.key());
    return out;
  }

  void audit(evhttp_request* request, std::string action,
             const MutationOutcome& outcome, std::string user,
             std::vector<std::string> fields) {
    AuditEvent event;
    event.id = next_event_id++;
    event.at = static_cast<int64_t>(std::time(nullptr));
    event.action = std::move(action);
    event.user = std::move(user);
    event.revision = outcome.revision;
    event.request_id = current_request_id();
    event.applied = outcome.applied;
    event.fields = std::move(fields);
    char* address = nullptr;
    uint16_t port = 0;
    if (evhttp_connection* connection = evhttp_request_get_connection(request)) {
      evhttp_connection_get_peer(connection, &address, &port);
    }
    if (address != nullptr) event.source = address;
    if (events.size() == kMaxEvents) events.pop_front();
    events.push_back(std::move(event));
  }

  bool reply_query_error(evhttp_request* request, const std::optional<HttpError>& error,
                         int& status) {
    if (!error) return false;
    status = error->status;
    send_error(request, status, error->type, error->message);
    return true;
  }

  void handle_system_info(evhttp_request* request, int& status) {
    const auto users = store.snapshot();
    const Statistics::BasicSnapshot snapshot = stats.basic_snapshot();
    json data = system_view;
    data["version"] = snapshot.build_version;
    data["ready"] = snapshot.ready;
    data["uptime_seconds"] = snapshot.uptime_seconds;
    data["started_at"] = format_rfc3339(static_cast<int64_t>(std::time(nullptr)) -
                                        static_cast<int64_t>(snapshot.uptime_seconds));
    data["pid"] = static_cast<int64_t>(::getpid());
    data["hardware_threads"] = std::thread::hardware_concurrency();
    data["users_total"] = users->users.size();
    data["revision"] = users->revision;
    status = 200;
    send_json(request, status, json{{"data", std::move(data)}}, users->revision);
  }

  // Live ad-tag override; only the event thread touches it. Not persisted:
  // the runtime returns to config.ad_tag on restart, and so does this view.
  std::optional<std::array<uint8_t, 16>> ad_tag_override;

  static std::string hex_tag(const std::array<uint8_t, 16>& tag) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    for (uint8_t byte : tag) {
      out.push_back(kHex[byte >> 4]);
      out.push_back(kHex[byte & 0x0f]);
    }
    return out;
  }

  static std::optional<std::array<uint8_t, 16>> parse_tag(const std::string& text) {
    if (text.size() != 32) return std::nullopt;
    std::array<uint8_t, 16> tag{};
    bool nonzero = false;
    for (size_t i = 0; i < tag.size(); ++i) {
      int value = 0;
      for (char c : {text[i * 2], text[i * 2 + 1]}) {
        int digit = -1;
        if (c >= '0' && c <= '9') digit = c - '0';
        if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        if (digit < 0) return std::nullopt;
        value = value * 16 + digit;
      }
      tag[i] = static_cast<uint8_t>(value);
      nonzero = nonzero || tag[i] != 0;
    }
    if (!nonzero) return std::nullopt;
    return tag;
  }

  json ad_tag_view() const {
    return json{{"override", ad_tag_override.has_value()},
                {"ad_tag", ad_tag_override ? json(hex_tag(*ad_tag_override)) : json(nullptr)}};
  }

  void handle_ad_tag(evhttp_request* request, ApiMethod method, int& status) {
    if (!options.ad_tag_hook) {
      status = 404;
      send_error(request, status, "not_found", "ad-tag override is not available");
      return;
    }
    if (method == ApiMethod::get) {
      status = 200;
      send_json(request, status, json{{"data", ad_tag_view()}});
      return;
    }
    std::optional<std::array<uint8_t, 16>> tag;
    if (method == ApiMethod::post) {
      BodyRead body = read_body(request, options.max_body_bytes, false);
      if (body.error) {
        status = body.error->status;
        send_error(request, status, body.error->type, body.error->message);
        return;
      }
      if (auto error = check_allowed_fields(body.value, {"ad_tag"})) {
        status = error->status;
        send_error(request, status, error->type, error->message);
        return;
      }
      const auto field = body.value.find("ad_tag");
      if (field != body.value.end() && field->is_string()) tag = parse_tag(field->get<std::string>());
      if (!tag) {
        status = 400;
        send_error(request, status, "invalid_field",
                   "ad_tag must be 32 hexadecimal characters and not all zero");
        return;
      }
    }
    if (!options.ad_tag_hook(tag)) {
      status = 500;
      send_error(request, status, "runtime_rejected", "the data plane rejected the ad tag");
      return;
    }
    ad_tag_override = tag;
    MutationOutcome outcome;
    outcome.applied = true;
    audit(request, tag ? "ad_tag.override" : "ad_tag.reset", outcome, "", {"ad_tag"});
    status = 200;
    send_json(request, status, json{{"data", ad_tag_view()}});
  }

  // Pool profiles (control::PoolProfiles): POST replaces the whole set,
  // DELETE drops it.
  // Saved next to the unique-IP history, not in users.json, so a user manager
  // that rewrites the users file (MTProxyL) does not undo it.
  void handle_pool(evhttp_request* request, ApiMethod method, int& status) {
    auto& pool = stats.pool();
    if (method == ApiMethod::post) {
      BodyRead body = read_body(request, options.max_body_bytes, false);
      if (body.error) {
        status = body.error->status;
        send_error(request, status, body.error->type, body.error->message);
        return;
      }
      std::string error;
      try {
        error = pool.apply(body.value);
      } catch (const std::exception& e) {
        status = 500;
        send_error(request, status, "io_error", e.what());
        return;
      }
      if (!error.empty()) {
        status = 400;
        send_error(request, status, "invalid_field", error);
        return;
      }
      MutationOutcome outcome;
      outcome.applied = true;
      audit(request, "pool.set", outcome, "", {"profiles"});
    } else if (method == ApiMethod::delete_) {
      pool.clear();
      MutationOutcome outcome;
      outcome.applied = true;
      audit(request, "pool.clear", outcome, "", {});
    }
    status = 200;
    send_json(request, status, json{{"data", pool.view()}});
  }

  void handle_web(evhttp_request* request, int& status) {
    const auto web = stats.web_stats();
    json data{{"enabled", web.has_value()},
              {"hosts", options.web_hosts},
              {"base_path", options.web_base_path},
              {"carrier", options.web_carrier}};
    if (web) {
      data["stats"] = {{"bridge_pages", web->bridge_pages},
                       {"sessions_created", web->sessions_created},
                       {"sessions_live", web->sessions_live},
                       {"queue_bytes", web->queue_bytes},
                       {"sessions_websocket", web->sessions_websocket},
                       {"streams_live", web->streams_live},
                       {"stream_refused", web->stream_refused},
                       {"decoy_requests", web->decoy_requests},
                       {"local_404", web->local_404},
                       {"ws_resumes", web->ws_resumes},
                       {"ws_rotations", web->ws_rotations},
                       {"https_resumes", web->https_resumes},
                       {"https_returns", web->https_returns},
                       {"native_tls", web->native_tls},
                       {"h2_connections", web->h2_connections},
                       {"h2_live", web->h2_live},
                       {"websockets_h1", web->websockets_h1},
                       {"websockets_h2", web->websockets_h2},
                       {"websockets_h2_live", web->websockets_h2_live},
                       {"sessions_webrtc", web->sessions_webrtc},
                       {"rtc_offers", web->rtc_offers},
                       {"rtc_established", web->rtc_established},
                       {"rtc_fallbacks", web->rtc_fallbacks},
                       {"rtc_returns", web->rtc_returns},
                       {"rtc_path_moves", web->rtc_path_moves},
                       {"stalled", web->stalled},
                       {"stripe_sockets", web->stripe_sockets},
                       {"stripe_retired", web->stripe_retired},
                       {"stripe_frozen", web->stripe_frozen},
                       {"shells_live", web->shells_live},
                       {"shells_entered", web->shells_entered}};
      for (const auto& [name, list] : {std::pair{"shell_returns", &web->shell_returns},
                                       std::pair{"shell_ends", &web->shell_ends}}) {
        json counts = json::object();
        for (const auto& [label, count] : *list) counts[label] = count;
        data["stats"][name] = std::move(counts);
      }
      json ends = json::object();
      for (const auto& [reason, count] : web->session_ends) ends[reason] = count;
      data["stats"]["session_ends"] = std::move(ends);
      for (const auto& [name, list] : {std::pair{"ws_errors", &web->ws_errors},
                                       std::pair{"session_gone", &web->session_gone},
                                       std::pair{"rtc_bridges", &web->rtc_bridges},
                                       std::pair{"rtc_bridges_live", &web->rtc_bridges_live},
                                       std::pair{"rtc_channels_live", &web->rtc_channels_live},
                                       std::pair{"rtc_bridge_ends", &web->rtc_bridge_ends},
                                       std::pair{"rtc_setup_failures", &web->rtc_setup_failures},
                                       std::pair{"rtc_ends", &web->rtc_ends},
                                       std::pair{"rtc_paths", &web->rtc_paths}}) {
        json counts = json::object();
        for (const auto& [label, count] : *list) counts[label] = count;
        data["stats"][name] = std::move(counts);
      }
      // {"mtdd_web_rtc_channel_seconds": {"stalled": {"le": [...], "counts": [...], "sum": s}}}
      json shapes = json::object();
      for (const auto& h : web->rtc_histograms) {
        json le = json::array();
        for (const auto limit : h.bounds) le.push_back(static_cast<double>(limit) / h.scale);
        shapes[h.name][h.reason] = {{"le", std::move(le)}, {"counts", h.counts},
                                    {"sum", static_cast<double>(h.sum) / h.scale}};
      }
      data["stats"]["rtc_channel_ends"] = std::move(shapes);
      json misses = json::object();
      for (const auto& [reason, count] : web->local_404_reasons) misses[reason] = count;
      data["stats"]["local_404_reasons"] = std::move(misses);
      // {"ws_4404": {"local": {"found": n, "unknown": n}, "foreign": {"unknown": n}}}
      json origins = json::object();
      for (const auto& gone : web->session_gone_origin) origins[gone.request][gone.origin][gone.tombstone] = gone.count;
      data["stats"]["session_gone_origin"] = std::move(origins);
      // {"websocket": {"stall": n, ..., "none": n}, "https": {...}}
      json resumes = json::object();
      for (const auto& resume : web->resumes) resumes[resume.carrier][resume.why] = resume.count;
      data["stats"]["resumes"] = std::move(resumes);
      // {"mtdd_web_session_seconds": {"ws_error": {"le": [...], "counts": [...], "sum": s}}}
      json histograms = json::object();
      for (const auto& h : web->histograms) {
        json le = json::array();
        for (const auto limit : h.bounds) le.push_back(static_cast<double>(limit) / h.scale);
        histograms[h.name][h.reason] = {{"le", std::move(le)}, {"counts", h.counts},
                                        {"sum", static_cast<double>(h.sum) / h.scale}};
      }
      data["stats"]["histograms"] = std::move(histograms);
    }
    status = 200;
    send_json(request, status, json{{"data", std::move(data)}});
  }

  // WEB links of one user: dd secret, one per host. Under a base path the
  // server carries "host/path" and the secret is base64url(0x70 || 0xdd || s).
  json web_links(const UserRecord& user) const {
    json out = json::array();
    if (options.web_hosts.empty() || !user.enabled) return out;
    if ((user_modes(options.modes, user.policy.modes) & kModeWeb) == 0) return out;
    if (!options.web_users.empty() &&
        std::find(options.web_users.begin(), options.web_users.end(), user.name) ==
            options.web_users.end()) {
      return out;
    }
    std::string secret;
    if (options.web_base_path.empty()) {
      secret = "dd" + user.secret_hex;
    } else {
      std::vector<unsigned char> marked{0x70, 0xdd};
      for (std::size_t i = 0; i + 1 < user.secret_hex.size(); i += 2) {
        marked.push_back(static_cast<unsigned char>(std::stoul(user.secret_hex.substr(i, 2), nullptr, 16)));
      }
      secret = base64url_encode(marked);
    }
    for (const auto& host : options.web_hosts) {
      const std::string server =
          options.web_base_path.empty() ? host : host + "/" + options.web_base_path;
      const std::string query = "server=" + percent_encode(server) + "&secret=" + secret;
      out.push_back({{"host", host},
                     {"telegram", "https://t.me/webproxy?" + query},
                     {"native", "tg://webproxy?" + query}});
    }
    return out;
  }

  void handle_pool_hll(evhttp_request* request, int& status) {
    json registers = stats.pool().registers();
    if (registers["profiles"].empty()) {
      status = 404;
      send_error(request, status, "not_found", "no pool profile with an hll_key");
      return;
    }
    status = 200;
    send_json(request, status, json{{"data", std::move(registers)}});
  }

  // Live media shaping. The rules, their validation and the override state
  // live behind the hooks (the leader owns the config types); this handler
  // only checks the request shape, audits and serves the hook's view.
  void send_shaping_view(evhttp_request* request, int& status) {
    json view = json::parse(options.shaping_view_hook(), nullptr, false);
    if (view.is_discarded() || !view.is_object()) {
      status = 500;
      send_error(request, status, "io_error", "shaping view is unavailable");
      return;
    }
    status = 200;
    send_json(request, status, json{{"data", std::move(view)}});
  }

  void handle_shaping(evhttp_request* request, ApiMethod method, int& status) {
    if (!options.shaping_view_hook || !options.shaping_update_hook) {
      status = 404;
      send_error(request, status, "not_found", "live shaping is not available");
      return;
    }
    if (method == ApiMethod::get) {
      send_shaping_view(request, status);
      return;
    }
    std::optional<std::string> patch;
    std::vector<std::string> fields;
    if (method == ApiMethod::patch) {
      BodyRead body = read_body(request, options.max_body_bytes, false);
      if (body.error) {
        status = body.error->status;
        send_error(request, status, body.error->type, body.error->message);
        return;
      }
      if (body.value.empty()) {
        status = 400;
        send_error(request, status, "invalid_field",
                   "shaping patch must name media_download and/or media_upload");
        return;
      }
      for (auto rule = body.value.begin(); rule != body.value.end(); ++rule) {
        if (!rule->is_object()) {
          fields.push_back(rule.key());
          continue;
        }
        for (auto field = rule->begin(); field != rule->end(); ++field) {
          fields.push_back(rule.key() + "." + field.key());
        }
      }
      patch = body.value.dump();
    }
    const std::string error = options.shaping_update_hook(patch);
    if (!error.empty()) {
      status = 400;
      send_error(request, status, "invalid_field", error);
      return;
    }
    MutationOutcome outcome;
    outcome.applied = true;
    audit(request, patch ? "shaping.override" : "shaping.reset", outcome, "",
          patch ? std::move(fields) : std::vector<std::string>{"shaping"});
    send_shaping_view(request, status);
  }

  void handle_config(evhttp_request* request, int& status) {
    if (options.config_view_hook) {
      json live = json::parse(options.config_view_hook(), nullptr, false);
      if (!live.is_discarded() && live.is_object()) {
        status = 200;
        send_json(request, status, json{{"data", {{"config", std::move(live)}}}});
        return;
      }
    }
    status = 200;
    send_json(request, status, json{{"data", {{"config", config_view}}}});
  }

  // Relay-buffer budget at a glance: the summed gauge plus the fullest reactor,
  // because one worker at its local partition limit stalls its own clients
  // even while the total looks healthy.
  static json budget_json(const StatisticsSnapshot& snapshot) {
    uint64_t limit = 0;
    uint64_t fullest = 0;
    for (const auto& worker : snapshot.workers) {
      limit += worker.budget_limit_bytes;
      if (worker.budget_limit_bytes != 0) {
        fullest = std::max<uint64_t>(
            fullest, worker.budget_used_bytes * 100 / worker.budget_limit_bytes);
      }
    }
    return json{{"used_bytes", snapshot.buffer_budget_used},
                {"limit_bytes", limit},
                {"fullest_worker_percent", fullest},
                {"refusals_total", snapshot.budget_refusals}};
  }

  template <size_t N>
  static json me_counts(const std::array<uint64_t, N>& counts,
                        const std::array<const char*, N>& labels) {
    json values = json::object();
    for (size_t i = 0; i < N; ++i) values[labels[i]] = counts[i];
    return values;
  }

  static json me_json(uint64_t me_pending_buffer_bytes,
                      const std::map<std::string, MeDcSnapshot>& me_dcs_map) {
    uint64_t me_requests = 0;
    uint64_t me_reconnects = 0;
    size_t me_connected = 0;
    json me_dcs = json::array();
    for (const auto& [label, dc] : me_dcs_map) {
      if (dc.connected) ++me_connected;
      me_requests += dc.requests_success + dc.requests_failure +
                     dc.requests_timeout;
      me_reconnects += dc.reconnects_total;
      me_dcs.push_back(
          {{"dc", label},
           {"connected", dc.connected},
           {"reactors_connected", dc.reactors_connected},
           {"ready_reactors", dc.reactors_connected},
           {"reconnects_total", dc.reconnects_total},
           {"connections", dc.connections},
           {"ready_connections", dc.ready_connections},
           {"pool_target", dc.pool_target},
           {"bound_clients", dc.bound_clients},
           {"waiting_clients", dc.waiting_clients},
           {"writer_slots", dc.writer_slots},
           {"writer_cap_refusals_total", dc.writer_cap_refusals_total},
           {"family_fallbacks_total", dc.family_fallbacks_total},
           {"requests_by_result", {{"success", dc.requests_success},
                                   {"failure", dc.requests_failure},
                                   {"timeout", dc.requests_timeout}}},
           {"events", me_counts(dc.events, kMeEventLabels)},
           {"relay_closes_by_cause", me_counts(dc.relay_closes_by_cause, kMeLostLabels)},
           {"scale_up_total", dc.scale_up_total},
           {"scale_down_total", dc.scale_down_total},
           {"creation_failures_total", dc.creation_failures_total},
           {"ping_rtt_us", dc.ping_rtt_us},
           {"ping_rtt_valid", dc.ping_rtt_valid},
           {"pings_sent_total", dc.pings_sent_total},
           {"pongs_received_total", dc.pongs_received_total},
           {"ping_timeouts_total", dc.ping_timeouts_total},
           {"ping_stalls_total", dc.ping_stalls_total},
           {"control_close_conn_total", dc.control_close_conn},
           {"control_close_ext_total", dc.control_close_ext},
           {"control_unknown_total", dc.control_unknown},
           {"control_malformed_total", dc.control_malformed},
           {"ready_queue_depth", dc.ready_queue_depth},
           {"ready_queue_clients", dc.ready_queue_clients},
           {"frames_queued_bytes", dc.frames_queued_bytes},
           {"out_queued_bytes", dc.out_queued_bytes},
           {"proxy_ans_received_total", dc.proxy_ans_received_total},
           {"proxy_ans_delivered_total", dc.proxy_ans_delivered_total},
           {"proxy_ans_dropped_unknown_total",
            dc.proxy_ans_dropped_unknown_total},
           {"proxy_ans_dropped_other_total",
            dc.proxy_ans_dropped_other_total},
           {"proxy_ans_dropped_unknown_bytes", dc.proxy_ans_dropped_unknown_bytes},
           {"proxy_ans_dropped_other_bytes", dc.proxy_ans_dropped_other_bytes},
           {"output_events", me_counts(dc.output_events, kMeOutputLabels)},
           {"output_limit_reasons", me_counts(dc.output_limit_reasons, kMeOutputLimitLabels)},
           {"output_extension_events", me_counts(dc.output_extension_events, kMeOutputExtensionLabels)},
           {"first_reply_events", me_counts(dc.first_reply_events, kMeFirstReplyLabels)},
           {"proxy_ans_seen", dc.proxy_ans_seen},
           {"last_proxy_ans_age_seconds", dc.last_proxy_ans_age_seconds},
           {"direct_active", dc.direct_active},
           {"direct_accepted_total", dc.direct_accepted_total},
           {"direct_connect_fail_total", dc.direct_connect_fail_total},
           {"direct_rx_bytes_total", dc.direct_rx_bytes_total},
           {"direct_tx_bytes_total", dc.direct_tx_bytes_total},
           {"direct_budget_pauses_total", dc.direct_budget_pauses_total},
           {"rx_bytes_total", dc.rx_bytes_total},
           {"tx_bytes_total", dc.tx_bytes_total}});
    }
    return {{"connected_dcs", me_connected},
            {"pending_buffer_bytes", me_pending_buffer_bytes},
            {"requests_total", me_requests},
            {"reconnects_total", me_reconnects},
            {"dcs", std::move(me_dcs)}};
  }

  static json me_json(const StatisticsSnapshot& snapshot) {
    return me_json(snapshot.me_pending_buffer_bytes, snapshot.me_dcs);
  }

  void handle_stats_me(evhttp_request* request, int& status) {
    const Statistics::MeSnapshot snapshot = stats.me_snapshot();
    status = 200;
    send_json(request, status,
              json{{"data", me_json(snapshot.me_pending_buffer_bytes, snapshot.me_dcs)}});
  }

  void handle_stats_summary(evhttp_request* request, int& status) {
    const auto users = store.snapshot();
    const StatisticsSnapshot snapshot = stats.snapshot();
    size_t enabled = 0;
    for (const auto& user : users->users) {
      if (user.enabled) ++enabled;
    }
    uint64_t handshakes_total = 0;
    for (const auto& [result, value] : snapshot.handshakes_by_result) {
      handshakes_total += value;
    }
    uint64_t c2s = 0;
    uint64_t s2c = 0;
    for (const auto& [name, metrics] : snapshot.users) {
      c2s += metrics.payload_c2s_bytes;
      s2c += metrics.payload_s2c_bytes;
    }
    size_t me_connected = 0;
    for (const auto& [label, dc] : snapshot.me_dcs) {
      if (dc.connected) ++me_connected;
    }
    const auto& history = snapshot.unique_ip_history;
    json data;
    data["ready"] = snapshot.ready;
    data["uptime_seconds"] = snapshot.uptime_seconds;
    data["users"] = {{"total", users->users.size()}, {"enabled", enabled}};
    data["connections"] = {
        {"active", snapshot.connections_active},
        {"accepted_total", snapshot.connections_accepted_total},
        {"rejected_total", snapshot.connections_rejected_total},
        {"rejected_by_reason", snapshot.rejected_by_reason},
        {"handshakes_pending", snapshot.handshakes_pending}};
    data["handshakes"] = {{"total", handshakes_total},
                          {"by_result", snapshot.handshakes_by_result}};
    data["traffic"] = {{"payload_bytes_c2s", c2s},
                       {"payload_bytes_s2c", s2c},
                       {"payload_bytes_total", c2s + s2c}};
    // Exact online counts plus calendar HyperLogLog estimates (±3.25%).
    data["unique_ips"] = {
        {"min_bytes", snapshot.unique_ip_min_bytes},
        {"online", {{"seen", snapshot.active_unique_ips},
                    {"active", snapshot.qualified_unique_ips}}},
        {"hour", {{"seen", history.hour}, {"active", history.hour_active}}},
        {"day", {{"seen", history.day}, {"active", history.day_active}}},
        {"week", {{"seen", history.week}, {"active", history.week_active}}},
        {"relative_standard_error", 0.0325}};
    data["me"] = {{"connected_dcs", me_connected},
                  {"dcs_total", snapshot.me_dcs.size()}};
    data["buffer_budget"] = budget_json(snapshot);
    status = 200;
    send_json(request, status, json{{"data", std::move(data)}}, users->revision);
  }

  // Revoked secrets that devices still use, the latest attempt first: who
  // keeps connecting after a deletion, a rotation or a disable. Never the
  // secrets themselves.
  void handle_stats_revoked(evhttp_request* request, int& status) {
    Query query;
    if (reply_query_error(request, parse_query(request, {"limit", "offset"}, query), status)) {
      return;
    }
    uint64_t limit = 100;
    uint64_t offset = 0;
    if (reply_query_error(request, query_uint(query, "limit", 1, 10000, limit), status) ||
        reply_query_error(request, query_uint(query, "offset", 0, UINT32_MAX, offset),
                          status)) {
      return;
    }
    const auto users = store.snapshot();
    const auto attempts = stats.revoked_attempts();
    const StatisticsSnapshot snapshot = stats.snapshot();
    std::map<std::pair<std::string_view, uint64_t>, int64_t> revoked_at;
    for (const auto& entry : users->revoked) {
      revoked_at.emplace(std::pair<std::string_view, uint64_t>(entry.name, entry.revision),
                         entry.revoked_at);
    }
    json totals = json::object();
    for (size_t i = 0; i < kRevokedReasons; ++i) {
      totals[to_string(static_cast<RevokedReason>(i))] = snapshot.hello_revoked_total[i];
    }
    json rows = json::array();
    for (size_t i = static_cast<size_t>(std::min<uint64_t>(offset, attempts.size()));
         i < attempts.size() && rows.size() < limit; ++i) {
      const auto& row = attempts[i];
      json item{{"name", row.name},
                {"reason", to_string(row.reason)},
                {"revision", row.revision},
                {"attempts", row.attempts},
                {"last_attempt_at", format_rfc3339(row.last_at)}};
      // Disabled users are not in the revoked list: their secret is still
      // the user's, so there is no time it was taken away.
      const auto known = revoked_at.find(
          std::pair<std::string_view, uint64_t>(row.name, row.revision));
      item["revoked_at"] =
          known != revoked_at.end() ? json(format_rfc3339(known->second)) : json(nullptr);
      rows.push_back(std::move(item));
    }
    status = 200;
    send_json(request, status,
              json{{"data",
                    {{"attempts_total", std::move(totals)},
                     {"total", attempts.size()},
                     {"secrets", std::move(rows)}}}},
              users->revision);
  }

  void handle_stats_users(evhttp_request* request, int& status) {
    Query query;
    if (reply_query_error(request,
                          parse_query(request, {"sort", "limit", "offset"}, query),
                          status)) {
      return;
    }
    uint64_t limit = 50;
    uint64_t offset = 0;
    if (reply_query_error(request, query_uint(query, "limit", 1, 1000, limit), status) ||
        reply_query_error(request, query_uint(query, "offset", 0, UINT32_MAX, offset),
                          status)) {
      return;
    }
    const std::string* sort_value = query_value(query, "sort");
    const std::string sort = sort_value != nullptr ? *sort_value : "traffic";
    if (sort != "traffic" && sort != "connections" && sort != "unique_ips" &&
        sort != "name") {
      status = 400;
      send_error(request, status, "invalid_query",
                 "sort must be traffic, connections, unique_ips or name");
      return;
    }
    const auto users = store.snapshot();
    const StatisticsSnapshot snapshot = stats.snapshot();
    struct Row {
      const UserRecord* user;
      UserMetricsSnapshot metrics;
      uint64_t key;
    };
    std::vector<Row> rows;
    rows.reserve(users->users.size());
    for (const auto& user : users->users) {
      Row row{&user, {}, 0};
      if (const auto found = snapshot.users.find(user.name);
          found != snapshot.users.end()) {
        row.metrics = found->second;
      }
      row.key = sort == "connections" ? row.metrics.active_connections
                : sort == "unique_ips"
                    ? row.metrics.unique_ips_qualified
                    : row.metrics.payload_c2s_bytes + row.metrics.payload_s2c_bytes;
      rows.push_back(row);
    }
    // Store order is by name, so a stable sort keeps name as the tie-break.
    if (sort != "name") {
      std::stable_sort(rows.begin(), rows.end(),
                       [](const Row& a, const Row& b) { return a.key > b.key; });
    }
    json array = json::array();
    for (size_t i = static_cast<size_t>(offset);
         i < rows.size() && array.size() < limit; ++i) {
      const Row& row = rows[i];
      array.push_back(
          {{"name", row.user->name},
           {"enabled", row.user->enabled},
           {"active_connections", row.metrics.active_connections},
           {"max_connections", row.user->max_connections
                                   ? json(*row.user->max_connections)
                                   : json(nullptr)},
           {"unique_ips_seen", row.metrics.unique_ips_active},
           {"unique_ips_active", row.metrics.unique_ips_qualified},
           {"devices", row.metrics.devices},
           {"devices_connected", row.metrics.devices_connected},
           {"payload_bytes_c2s", row.metrics.payload_c2s_bytes},
           {"payload_bytes_s2c", row.metrics.payload_s2c_bytes},
           {"payload_bytes_total",
            row.metrics.payload_c2s_bytes + row.metrics.payload_s2c_bytes},
           {"quota_used_bytes", row.metrics.quota_used_bytes},
           {"data_quota_bytes", row.user->policy.data_quota_bytes
                                    ? json(*row.user->policy.data_quota_bytes)
                                    : json(nullptr)}});
    }
    status = 200;
    send_json(request, status,
              json{{"data", {{"sort", sort},
                             {"total", rows.size()},
                             {"offset", offset},
                             {"limit", limit},
                             {"users", std::move(array)}}}},
              users->revision);
  }

  // GET /v1/suspects: the runtime suspect table, most suspicious first.
  // sort=matches (distinct signals, then score; default) | score | hits |
  // last_seen; min_matches, min_score filter; format=ips returns plain text,
  // one address per line, for firewall sets.
  void handle_suspects(evhttp_request* request, int& status) {
    Query query;
    if (reply_query_error(request,
                          parse_query(request,
                                      {"sort", "limit", "offset", "min_matches", "min_score",
                                       "format"},
                                      query),
                          status)) {
      return;
    }
    uint64_t limit = 100;
    uint64_t offset = 0;
    uint64_t min_matches = 0;
    uint64_t min_score = 0;
    if (reply_query_error(request, query_uint(query, "limit", 1, 100000, limit), status) ||
        reply_query_error(request, query_uint(query, "offset", 0, UINT32_MAX, offset), status) ||
        reply_query_error(request,
                          query_uint(query, "min_matches", 0, kSuspectSignals, min_matches),
                          status) ||
        reply_query_error(request, query_uint(query, "min_score", 0, 100, min_score), status)) {
      return;
    }
    const std::string* sort_value = query_value(query, "sort");
    const std::string sort = sort_value != nullptr ? *sort_value : "matches";
    if (sort != "matches" && sort != "score" && sort != "hits" && sort != "last_seen") {
      status = 400;
      send_error(request, status, "invalid_query",
                 "sort must be matches, score, hits or last_seen");
      return;
    }
    const std::string* format_value = query_value(query, "format");
    const std::string format = format_value != nullptr ? *format_value : "json";
    if (format != "json" && format != "ips") {
      status = 400;
      send_error(request, status, "invalid_query", "format must be json or ips");
      return;
    }
    auto all = stats.suspects();
    std::array<uint64_t, kSuspectSignals + 1> by_matches{};
    uint64_t watched = 0;
    uint64_t banned = 0;
    for (const auto& entry : all) {
      by_matches[std::min<size_t>(entry.matches, kSuspectSignals)] += 1;
      watched += entry.watched ? 1U : 0U;
      banned += entry.shadow_banned ? 1U : 0U;
    }
    std::vector<Statistics::SuspectInfo> rows;
    for (auto& entry : all) {
      if (entry.matches < min_matches || entry.score < static_cast<double>(min_score)) continue;
      rows.push_back(std::move(entry));
    }
    const auto total_hits = [](const Statistics::SuspectInfo& entry) {
      uint64_t sum = 0;
      for (const auto value : entry.hits) sum += value;
      return sum;
    };
    std::sort(rows.begin(), rows.end(), [&](const auto& a, const auto& b) {
      if (sort == "score") {
        if (a.score != b.score) return a.score > b.score;
        if (a.matches != b.matches) return a.matches > b.matches;
      } else if (sort == "hits") {
        const uint64_t ha = total_hits(a);
        const uint64_t hb = total_hits(b);
        if (ha != hb) return ha > hb;
      } else if (sort == "last_seen") {
        if (a.last_seen != b.last_seen) return a.last_seen > b.last_seen;
      } else {
        if (a.matches != b.matches) return a.matches > b.matches;
        if (a.score != b.score) return a.score > b.score;
      }
      if (a.last_seen != b.last_seen) return a.last_seen > b.last_seen;
      return a.ip < b.ip;
    });
    if (format == "ips") {
      std::string text;
      for (size_t i = static_cast<size_t>(offset); i < rows.size() && i - offset < limit; ++i) {
        text += rows[i].ip;
        text.push_back('\n');
      }
      status = 200;
      send_text(request, status, text, "text/plain; charset=utf-8");
      return;
    }
    json array = json::array();
    for (size_t i = static_cast<size_t>(offset); i < rows.size() && array.size() < limit; ++i) {
      const auto& row = rows[i];
      json signals = json::object();
      for (size_t s = 0; s < kSuspectSignals; ++s) {
        if (row.hits[s] != 0) signals[to_string(static_cast<SuspectSignal>(s))] = row.hits[s];
      }
      array.push_back(
          {{"ip", row.ip},
           {"matches", row.matches},
           {"score", std::round(row.score * 10.0) / 10.0},
           {"signals", std::move(signals)},
           {"hits", total_hits(row)},
           {"first_seen", format_rfc3339(row.first_seen)},
           {"last_seen", format_rfc3339(row.last_seen)},
           {"visits", row.visits},
           {"user", row.user.empty() ? json(nullptr) : json(row.user)},
           {"sni", row.sni.empty() ? json(nullptr) : json(row.sni)},
           {"ja4", row.ja4.empty() ? json(nullptr) : json(row.ja4)},
           {"platform", row.platform},
           {"tls", row.tls},
           {"syn", {{"ttl", row.ttl}, {"window", row.window}, {"mss", row.mss},
                    {"wscale", row.wscale}, {"layout", row.layout}}},
           {"watched", row.watched},
           {"shadow_banned", row.shadow_banned},
           {"real_client", row.real_client}});
    }
    json summary = json::object();
    for (size_t m = 1; m <= kSuspectSignals; ++m) {
      if (by_matches[m] != 0) summary[std::to_string(m)] = by_matches[m];
    }
    status = 200;
    send_json(request, status,
              json{{"data", {{"sort", sort},
                             {"total", all.size()},
                             {"filtered", rows.size()},
                             {"offset", offset},
                             {"limit", limit},
                             {"by_matches", std::move(summary)},
                             {"watched", watched},
                             {"shadow_banned", banned},
                             {"suspects", std::move(array)}}}});
  }

  // GET /v1/ja4: the bounded JA4 fingerprint table, most frequent first.
  void handle_ja4(evhttp_request* request, int& status) {
    Query query;
    if (reply_query_error(request, parse_query(request, {"limit"}, query), status)) return;
    uint64_t limit = Ja4Table::kDefaultCapacity;
    if (reply_query_error(request, query_uint(query, "limit", 1, 100000, limit), status)) {
      return;
    }
    const auto table = stats.ja4().snapshot();
    json array = json::array();
    for (const auto& entry : table.entries) {
      if (array.size() >= limit) break;
      json row{{"ja4", entry.ja4},
               {"total", entry.total},
               {"first_seen", format_rfc3339(entry.first_seen)},
               {"last_seen", format_rfc3339(entry.last_seen)}};
      for (size_t i = 0; i < kJa4Outcomes; ++i) {
        row[to_string(static_cast<Ja4Outcome>(i))] = entry.counts[i];
      }
      array.push_back(std::move(row));
    }
    status = 200;
    send_json(request, status,
              json{{"data", {{"capacity", table.capacity},
                             {"total", table.entries.size()},
                             {"evictions", table.evictions},
                             {"unsampled", table.unsampled},
                             {"sample_failed_per_second", Ja4Table::kFailedPerSecond},
                             {"fingerprints", std::move(array)}}}});
  }

  void handle_events(evhttp_request* request, int& status) {
    Query query;
    if (reply_query_error(request, parse_query(request, {"limit", "after"}, query),
                          status)) {
      return;
    }
    uint64_t limit = 50;
    uint64_t after = 0;
    if (reply_query_error(request, query_uint(query, "limit", 1, kMaxEvents, limit),
                          status) ||
        reply_query_error(request, query_uint(query, "after", 0, UINT64_MAX / 2, after),
                          status)) {
      return;
    }
    // Oldest-first page of events with id > after: poll with after=next_after.
    json array = json::array();
    for (const auto& event : events) {
      if (event.id <= after) continue;
      if (array.size() == limit) break;
      array.push_back({{"id", event.id},
                       {"at", format_rfc3339(event.at)},
                       {"action", event.action},
                       {"user", event.user},
                       {"fields", event.fields},
                       {"revision", event.revision},
                       {"applied", event.applied},
                       {"request_id", event.request_id},
                       {"source", event.source}});
    }
    const uint64_t next_after =
        array.empty() ? after : array.back()["id"].get<uint64_t>();
    status = 200;
    send_json(request, status,
              json{{"data", {{"events", std::move(array)},
                             {"next_after", next_after},
                             {"oldest_id", events.empty() ? 0 : events.front().id},
                             {"capacity", kMaxEvents}}}});
  }

  void handle_toggle(evhttp_request* request, const std::string& name, bool enable,
                     int& status) {
    if (!validate_name(request, name)) {
      status = 400;
      return;
    }
    BodyRead body = read_body(request, options.max_body_bytes, true);
    if (body.error) {
      status = body.error->status;
      send_error(request, status, body.error->type, body.error->message);
      return;
    }
    if (auto error = check_allowed_fields(body.value, {})) {
      status = error->status;
      send_error(request, status, error->type, error->message);
      return;
    }
    UpdateUserRequest update;
    update.name = name;
    update.enabled = enable;
    if (auto error = parse_if_match(request, update.if_match)) {
      send_if_match_error(request, *error, status);
      return;
    }
    auto outcome = store.update_user(update);
    if (!outcome.ok()) {
      send_store_result_error(request, outcome.error(), status);
      return;
    }
    audit(request, enable ? "user.enable" : "user.disable", outcome.value(), name,
          {"enabled"});
    send_mutation(request, outcome.value(), 200, false);
    status = outcome.value().pending ? 202 : 200;
  }

  // Usage lives in Statistics (persisted by UsageStateKeeper), not in the
  // store, so a reset does not advance the revision; If-Match still guards it.
  void handle_reset_quota(evhttp_request* request, const std::string& name,
                          int& status) {
    if (!validate_name(request, name)) {
      status = 400;
      return;
    }
    BodyRead body = read_body(request, options.max_body_bytes, true);
    if (body.error) {
      status = body.error->status;
      send_error(request, status, body.error->type, body.error->message);
      return;
    }
    if (auto error = check_allowed_fields(body.value, {})) {
      status = error->status;
      send_error(request, status, error->type, error->message);
      return;
    }
    std::optional<uint64_t> if_match;
    if (auto error = parse_if_match(request, if_match)) {
      send_if_match_error(request, *error, status);
      return;
    }
    const auto snapshot = store.snapshot();
    const UserRecord* user = snapshot->find(name);
    if (user == nullptr) {
      status = 404;
      send_error(request, status, "not_found", "user not found");
      return;
    }
    if (if_match && *if_match != snapshot->revision) {
      status = 412;
      send_error(request, status, "revision_conflict",
                 "revision does not match If-Match", snapshot->revision);
      return;
    }
    // No entry means no traffic was ever counted for this name (the stats map
    // may also be full); there is nothing to reset either way.
    if (const auto metrics = stats.find_user(name)) metrics->reset_quota();
    MutationOutcome outcome;
    outcome.revision = snapshot->revision;
    outcome.user = *user;
    audit(request, "user.reset_quota", outcome, name, {"quota_used_bytes"});
    send_mutation(request, outcome, 200, false);
    status = 200;
  }

  void sync_user_metrics() {
    const auto users = store.snapshot();
    for (const auto& user : users->users) {
      stats.user(user.name);
    }
  }

  void handle_health(evhttp_request* request, int& status) {
    const auto snapshot = store.snapshot();
    status = 200;
    send_json(request, status,
              json{{"data", {{"status", "ok"},
                             {"revision", snapshot->revision}}}},
              snapshot->revision);
  }

  void handle_ready(evhttp_request* request, int& status) {
    const auto snapshot = store.snapshot();
    const bool ready = stats.ready();
    status = ready ? 200 : 503;
    send_json(request, status,
              json{{"data", {{"ready", ready},
                             {"revision", snapshot->revision}}}},
              snapshot->revision);
  }

  void handle_dns_ready(evhttp_request* request, int& status) {
    Query query;
    if (reply_query_error(request, parse_query(request, {"dc"}, query), status)) return;
    const auto* dc = query_value(query, "dc");
    const auto snapshot = stats.dns_readiness(dc ? std::optional<std::string_view>(*dc) : std::nullopt);
    if (!snapshot) {
      status = 400;
      send_error(request, status, "invalid_query", "dc must be a tracked signed ME DC");
      return;
    }
    const bool ready = snapshot->runtime_ready && snapshot->stale_workers == 0 &&
                       snapshot->workers_without_dc == 0;
    json data{{"ready", ready}, {"runtime_ready", snapshot->runtime_ready},
              {"workers", snapshot->workers}, {"stale_workers", snapshot->stale_workers},
              {"max_heartbeat_age_ms", DnsReadiness::max_heartbeat_age_ms}};
    if (dc) {
      data["dc"] = *dc;
      data["workers_without_dc"] = snapshot->workers_without_dc;
    }
    const auto revision = store.snapshot()->revision;
    data["revision"] = revision;
    status = ready ? 200 : 503;
    send_json(request, status, json{{"data", data}}, revision);
  }

  void handle_status(evhttp_request* request, int& status) {
    const auto users = store.snapshot();
    const StatisticsSnapshot snapshot = stats.status_snapshot();
    size_t enabled = 0;
    for (const auto& user : users->users) {
      if (user.enabled) ++enabled;
    }
    uint64_t handshakes_total = 0;
    for (const auto& [result, value] : snapshot.handshakes_by_result) {
      (void)result;
      handshakes_total += value;
    }
    json data;
    data["revision"] = users->revision;
    data["ready"] = snapshot.ready;
    data["uptime_seconds"] = snapshot.uptime_seconds;
    data["users_total"] = users->users.size();
    data["users_enabled"] = enabled;
    data["quota_checkpoint_failures"] = snapshot.quota_checkpoint_failures;
    data["metadata_refresh_failures"] = snapshot.metadata_refresh_failures;
    data["metadata_ipv6_failures"] = snapshot.metadata_ipv6_failures;
    data["connections_active"] = snapshot.connections_active;
    // "active" = past unique_ip_min_bytes; "seen" = counted at handshake.
    data["unique_ips_active"] = snapshot.qualified_unique_ips;
    data["unique_ips_seen"] = snapshot.active_unique_ips;
    const auto& history = snapshot.unique_ip_history;
    data["unique_ip_history"] = {
        {"hour", {{"estimate", history.hour},
                  {"started_at", history.hour_started_at}}},
        {"hour_active", {{"estimate", history.hour_active}}},
        {"day_active", {{"estimate", history.day_active}}},
        {"week_active", {{"estimate", history.week_active}}},
        {"min_bytes", snapshot.unique_ip_min_bytes},
        {"day", {{"estimate", history.day},
                 {"started_at", history.day_started_at}}},
        {"week", {{"estimate", history.week},
                  {"started_at", history.week_started_at}}},
        {"collection_started_at", history.collection_started_at},
        {"approximate", true},
        {"relative_standard_error", 0.0325},
        {"timezone", "UTC"},
        {"week_starts", "Monday"},
        {"persistence_enabled", history.persistence_enabled},
        {"persistence_failures", history.persistence_failures},
        {"observation_failures", snapshot.ip_history_observation_failures}};
    data["connections_accepted_total"] = snapshot.connections_accepted_total;
    data["connections_rejected_total"] = snapshot.connections_rejected_total;
    data["connections_rejected_by_reason"] = snapshot.rejected_by_reason;
    data["hello_paced_total"] = snapshot.hello_paced_total;
    data["hello_paced_dropped_total"] = snapshot.hello_paced_dropped_total;
    data["handshakes_total"] = handshakes_total;
    data["handshakes_by_result"] = snapshot.handshakes_by_result;
    data["handshake_clock_skew_total"] = snapshot.hello_clock_skew_total;
    data["api_requests_total"] = snapshot.api_requests_total;
    data["buffer_bytes"] = {{"queued", snapshot.buffer_bytes[0]},
                            {"pending_write", snapshot.buffer_bytes[1]},
                            {"relay", snapshot.buffer_bytes[2]}};
    data["backpressure_events_total"] = {
        {"c2s", snapshot.backpressure_c2s_total},
        {"s2c", snapshot.backpressure_s2c_total}};
    data["buffer_budget"] = budget_json(snapshot);
    data["replay_cache_entries"] = snapshot.replay_cache_entries;
    data["replay_cache_evicted_total"] = snapshot.replay_cache_evicted_total;
    data["handshake_throttled_total"] = snapshot.hello_throttled_total;
    data["handshake_hmac_attempts_total"] = snapshot.hello_hmac_attempts_total;
    data["build"] = {{"version", snapshot.build_version}};
    data["me"] = me_json(snapshot);
    status = 200;
    send_json(request, status, json{{"data", std::move(data)}},
              users->revision);
  }

  void handle_metrics(evhttp_request* request, int& status) {
    status = 200;
    send_text(request, status, stats.prometheus_text(),
              "text/plain; version=0.0.4; charset=utf-8",
              store.snapshot()->revision);
  }

  void handle_users(evhttp_request* request, ApiMethod method, int& status) {
    if (method == ApiMethod::get) {
      Query query;
      if (reply_query_error(request,
                            parse_query(request, {"limit", "offset", "enabled"}, query),
                            status)) {
        return;
      }
      // Without limit the whole list is returned, as before pagination.
      uint64_t limit = UINT32_MAX;
      uint64_t offset = 0;
      if (reply_query_error(request, query_uint(query, "limit", 1, 10000, limit),
                            status) ||
          reply_query_error(request,
                            query_uint(query, "offset", 0, UINT32_MAX, offset),
                            status)) {
        return;
      }
      std::optional<bool> enabled_filter;
      if (const std::string* value = query_value(query, "enabled")) {
        if (*value != "true" && *value != "false") {
          status = 400;
          send_error(request, status, "invalid_query",
                     "enabled must be true or false");
          return;
        }
        enabled_filter = *value == "true";
      }
      const auto users = store.snapshot();
      const Statistics::BasicSnapshot snapshot = stats.basic_snapshot();
      json array = json::array();
      size_t matched = 0;
      for (const auto& user : users->users) {
        if (enabled_filter && user.enabled != *enabled_filter) continue;
        if (matched++ < offset || array.size() >= limit) continue;
        array.push_back(user_json(user, stats.user_snapshot(user.name)));
      }
      json data = {{"revision", users->revision},
                   {"ready", snapshot.ready},
                   {"uptime_seconds", snapshot.uptime_seconds},
                   {"total", matched},
                   {"offset", offset},
                   {"users", std::move(array)}};
      data["limit"] = query_value(query, "limit") ? json(limit) : json(nullptr);
      status = 200;
      send_json(request, status, json{{"data", std::move(data)}}, users->revision);
      return;
    }

    // POST /v1/users
    BodyRead body = read_body(request, options.max_body_bytes, false);
    if (body.error) {
      status = body.error->status;
      send_error(request, status, body.error->type, body.error->message);
      return;
    }
    if (auto error =
            check_allowed_fields(body.value,
                                 {"name", "secret", "enabled", "max_connections",
                                  "expires_at", "data_quota_bytes",
                                  "max_unique_ips", "max_devices", "rate_limit_up_bytes_per_sec",
                                  "rate_limit_down_bytes_per_sec",
                                  "media_rate_limit_up_bytes_per_sec",
                                  "media_rate_limit_down_bytes_per_sec", "note", "canary",
                                  "tls_domain", "ad_tag", "modes"})) {
      status = error->status;
      send_error(request, status, error->type, error->message);
      return;
    }
    CreateUserRequest create;
    if (!body.value.contains("name")) {
      status = 400;
      send_error(request, status, "invalid_name", "name is required");
      return;
    }
    if (!body.value["name"].is_string()) {
      status = 400;
      send_error(request, status, "invalid_field", "name must be a string");
      return;
    }
    create.name = body.value["name"].get<std::string>();
    if (body.value.contains("secret")) {
      if (!body.value["secret"].is_string()) {
        status = 400;
        send_error(request, status, "invalid_field", "secret must be a string");
        return;
      }
      create.secret = body.value["secret"].get<std::string>();
    }
    if (body.value.contains("enabled")) {
      if (!body.value["enabled"].is_boolean()) {
        status = 400;
        send_error(request, status, "invalid_field",
                   "enabled must be a boolean");
        return;
      }
      create.enabled = body.value["enabled"].get<bool>();
    }
    if (body.value.contains("max_connections")) {
      if (auto error =
              parse_max_connections(body.value["max_connections"],
                                    create.max_connections)) {
        status = error->status;
        send_error(request, status, error->type, error->message);
        return;
      }
    }
    {
      UserPolicyPatch patch;
      if (auto error = parse_policy_patch(body.value, patch)) {
        status = error->status;
        send_error(request, status, error->type, error->message);
        return;
      }
      create.policy = apply_policy_patch(patch);
    }
    if (auto error = parse_if_match(request, create.if_match)) {
      send_if_match_error(request, *error, status);
      return;
    }

    auto outcome = store.create_user(create);
    if (!outcome.ok()) {
      send_store_result_error(request, outcome.error(), status);
      return;
    }
    stats.user(outcome.value().user.name);
    audit(request, "user.create", outcome.value(), outcome.value().user.name,
          body_fields(body.value));
    send_mutation(request, outcome.value(), 201, true);
    status = outcome.value().pending ? 202 : 201;
  }

  void handle_user(evhttp_request* request, ApiMethod method,
                   const std::string& name, int& status) {
    if (!validate_name(request, name)) {
      status = 400;
      return;
    }
    if (method == ApiMethod::get) {
      const auto users = store.snapshot();
      const UserRecord* user = users->find(name);
      if (user == nullptr) {
        status = 404;
        send_error(request, status, "not_found", "user '" + name + "' not found",
                   users->revision);
        return;
      }
      const Statistics::BasicSnapshot snapshot = stats.basic_snapshot();
      status = 200;
      send_json(request, status,
                json{{"data", {{"revision", users->revision},
                               {"ready", snapshot.ready},
                               {"uptime_seconds", snapshot.uptime_seconds},
                               {"user", user_json(*user, stats.user_snapshot(user->name))}}}},
                users->revision);
      return;
    }
    if (method == ApiMethod::patch) {
      BodyRead body = read_body(request, options.max_body_bytes, false);
      if (body.error) {
        status = body.error->status;
        send_error(request, status, body.error->type, body.error->message);
        return;
      }
      if (auto error = check_allowed_fields(body.value,
                                            {"enabled", "max_connections",
                                             "expires_at", "data_quota_bytes",
                                             "max_unique_ips", "max_devices", "rate_limit_up_bytes_per_sec",
                                             "rate_limit_down_bytes_per_sec",
                                             "media_rate_limit_up_bytes_per_sec",
                                             "media_rate_limit_down_bytes_per_sec", "note",
                                             "canary", "tls_domain", "ad_tag", "modes"})) {
        status = error->status;
        send_error(request, status, error->type, error->message);
        return;
      }
      UpdateUserRequest update;
      update.name = name;
      bool any = false;
      if (body.value.contains("enabled")) {
        if (!body.value["enabled"].is_boolean()) {
          status = 400;
          send_error(request, status, "invalid_field",
                     "enabled must be a boolean");
          return;
        }
        update.enabled = body.value["enabled"].get<bool>();
        any = true;
      }
      if (body.value.contains("max_connections")) {
        if (auto error =
                parse_max_connections(body.value["max_connections"],
                                      update.max_connections)) {
          status = error->status;
          send_error(request, status, error->type, error->message);
          return;
        }
        update.set_max_connections = true;
        any = true;
      }
      if (auto error = parse_policy_patch(body.value, update.policy)) {
        status = error->status;
        send_error(request, status, error->type, error->message);
        return;
      }
      any = any || !update.policy.empty();
      if (!any) {
        status = 400;
        send_error(request, status, "invalid_request",
                   "patch requires at least one field");
        return;
      }
      if (auto error = parse_if_match(request, update.if_match)) {
        send_if_match_error(request, *error, status);
        return;
      }
      auto outcome = store.update_user(update);
      if (!outcome.ok()) {
        send_store_result_error(request, outcome.error(), status);
        return;
      }
      stats.user(outcome.value().user.name);
      audit(request, "user.update", outcome.value(), name, body_fields(body.value));
      send_mutation(request, outcome.value(), 200, false);
      status = outcome.value().pending ? 202 : 200;
      return;
    }

    // DELETE
    DeleteUserRequest remove;
    remove.name = name;
    if (auto error = parse_if_match(request, remove.if_match)) {
      send_if_match_error(request, *error, status);
      return;
    }
    auto outcome = store.delete_user(remove);
    if (!outcome.ok()) {
      send_store_result_error(request, outcome.error(), status);
      return;
    }
    stats.forget_user(outcome.value().user.name);
    audit(request, "user.delete", outcome.value(), name, {});
    send_mutation(request, outcome.value(), 200, false);
    status = outcome.value().pending ? 202 : 200;
  }

  void handle_links(evhttp_request* request, const std::string& name, int& status) {
    if (!validate_name(request, name)) { status = 400; return; }
    const auto users = store.snapshot();
    const auto* user = users->find(name);
    if (!user) {
      status = 404;
      send_error(request, status, "not_found", "user not found", users->revision);
      return;
    }
    // One group per mode the server offers and the user may use: ee
    // (FakeTLS), dd (plain obfuscated2) and web. The top-level "telegram" and
    // "native" repeat the ee link for older clients of this API.
    const std::uint8_t modes = user_modes(options.modes, user->policy.modes);
    const std::string& link_domain =
        user->policy.tls_domain.empty() ? options.tls_domain : user->policy.tls_domain;
    const bool addressed = !options.public_host.empty() && options.public_port != 0;
    json links = json::object();
    const auto proxy_link = [&](const std::string& secret) {
      const std::string query = "server=" + percent_encode(options.public_host) +
                                "&port=" + std::to_string(options.public_port) + "&secret=" + secret;
      return json{{"telegram", "https://t.me/proxy?" + query}, {"native", "tg://proxy?" + query}};
    };
    if ((modes & kModeEe) != 0 && addressed && !link_domain.empty()) {
      links["ee"] = proxy_link("ee" + user->secret_hex + hex_encode(link_domain));
      links["telegram"] = links["ee"]["telegram"];
      links["native"] = links["ee"]["native"];
    }
    if ((modes & kModeDd) != 0 && addressed) links["dd"] = proxy_link("dd" + user->secret_hex);
    if (auto web = web_links(*user); !web.empty()) links["web"] = std::move(web);
    if (links.empty() && (modes & (kModeEe | kModeDd)) != 0 && !addressed) {
      status = 503;
      send_error(request, status, "public_address_unconfigured", "configure public_host to generate links");
      return;
    }
    status = 200;
    send_json(request, status, json{{"data", {{"name", user->name}, {"enabled", user->enabled},
        {"links", std::move(links)}}}}, users->revision);
  }

  void handle_devices(evhttp_request* request, const std::string& name, int& status) {
    if (!validate_name(request, name)) { status = 400; return; }
    const auto users = store.snapshot();
    if (!users->find(name)) {
      status = 404;
      send_error(request, status, "not_found", "user not found", users->revision);
      return;
    }
    auto devices = stats.devices(name);
    // Connected first, then the most recently seen.
    std::sort(devices.begin(), devices.end(), [](const auto& a, const auto& b) {
      if ((a.connections != 0) != (b.connections != 0)) return a.connections != 0;
      if (a.idle_seconds != b.idle_seconds) return a.idle_seconds < b.idle_seconds;
      return a.dc < b.dc;
    });
    json list = json::array();
    for (const auto& device : devices) {
      char id[9];
      std::snprintf(id, sizeof(id), "%08x", device.id);
      list.push_back({{"id", id}, {"dc", device.dc}, {"connections", device.connections},
                      {"connected", device.connections != 0},
                      {"idle_seconds", device.idle_seconds}, {"ip", device.ip},
                      {"platform", device.platform}});
    }
    const auto metrics = stats.find_user(name);
    status = 200;
    send_json(request, status,
              json{{"data", {{"name", name},
                             {"devices_connected", metrics ? metrics->devices_connected() : 0},
                             {"devices", metrics ? metrics->devices() : 0},
                             {"keys", std::move(list)}}}},
              users->revision);
  }

  void handle_rotate(evhttp_request* request, const std::string& name,
                     int& status) {
    if (!validate_name(request, name)) {
      status = 400;
      return;
    }
    BodyRead body = read_body(request, options.max_body_bytes, true);
    if (body.error) {
      status = body.error->status;
      send_error(request, status, body.error->type, body.error->message);
      return;
    }
    if (auto error = check_allowed_fields(body.value, {"secret"})) {
      status = error->status;
      send_error(request, status, error->type, error->message);
      return;
    }
    RotateSecretRequest rotate;
    rotate.name = name;
    if (body.value.contains("secret")) {
      if (!body.value["secret"].is_string()) {
        status = 400;
        send_error(request, status, "invalid_field", "secret must be a string");
        return;
      }
      rotate.secret = body.value["secret"].get<std::string>();
    }
    if (auto error = parse_if_match(request, rotate.if_match)) {
      send_if_match_error(request, *error, status);
      return;
    }
    auto outcome = store.rotate_secret(rotate);
    if (!outcome.ok()) {
      send_store_result_error(request, outcome.error(), status);
      return;
    }
    stats.user(outcome.value().user.name);
    audit(request, "user.rotate_secret", outcome.value(), name, {"secret"});
    send_mutation(request, outcome.value(), 200, true);
    status = outcome.value().pending ? 202 : 200;
  }

  static std::optional<Error> validate_token(std::string_view name,
                                            std::string_view token) {
    if (token.size() > 512) {
      return Error{ErrorCode::invalid_config, std::string(name) + " is too long"};
    }
    for (char c : token) {
      if (std::isspace(static_cast<unsigned char>(c)) || c == '\0') {
        return Error{ErrorCode::invalid_config,
                     std::string(name) + " must not contain whitespace or NUL"};
      }
    }
    return std::nullopt;
  }

  std::optional<Error> validate_tokens() const {
    if (options.role == HttpRole::metrics) {
      return validate_token("metrics_token", options.metrics_token);
    }
    if (options.bearer_token.empty()) {
      return Error{ErrorCode::invalid_config,
                   "bearer_token is required; never run unauthenticated"};
    }
    if (auto invalid = validate_token("bearer_token", options.bearer_token)) {
      return invalid;
    }
    if (auto invalid = validate_token("read_token", options.read_token)) {
      return invalid;
    }
    if (!options.read_token.empty() &&
        constant_time_equal(options.read_token, options.bearer_token)) {
      return Error{ErrorCode::invalid_config,
                   "read_token must differ from bearer_token"};
    }
    return std::nullopt;
  }

  Result<uint16_t> start() {
    if (running.load(std::memory_order_acquire)) {
      return Error{ErrorCode::invalid_config, "server is already running"};
    }
    if (auto invalid = validate_tokens()) return *invalid;
    allow.clear();
    for (const auto& entry : options.allow_networks) {
      auto network = parse_ip_network(entry);
      if (!network) {
        return Error{ErrorCode::invalid_config,
                     "invalid allow_networks entry: " + entry};
      }
      allow.push_back(*network);
    }
    for (auto [text, target] : {std::pair{&options.config_json, &config_view},
                                std::pair{&options.system_info_json, &system_view}}) {
      *target = text->empty() ? json::object() : json::parse(*text, nullptr, false);
      if (!target->is_object()) {
        return Error{ErrorCode::invalid_config,
                     "config_json and system_info_json must be JSON objects"};
      }
    }
    if (options.role == HttpRole::metrics && options.metrics_token.empty() &&
        allow.empty()) {
      return Error{ErrorCode::invalid_config,
                   "metrics listener needs metrics_token or allow_networks"};
    }
    if (options.bind_address.empty() || options.bind_address.size() > 128) {
      return Error{ErrorCode::invalid_config, "invalid bind_address"};
    }
    if (options.max_connections == 0 || options.max_connections > 4096) {
      return Error{ErrorCode::invalid_config,
                   "max_connections must be within 1..4096"};
    }
    if (options.max_body_bytes == 0 || options.max_body_bytes > 4 * 1024 * 1024) {
      return Error{ErrorCode::invalid_config,
                   "max_body_bytes must be within 1..4194304"};
    }
    if (options.max_header_bytes == 0 ||
        options.max_header_bytes > 256 * 1024) {
      return Error{ErrorCode::invalid_config,
                   "max_header_bytes must be within 1..262144"};
    }
    if (options.request_deadline.count() <= 0 ||
        options.request_deadline.count() > 3600000) {
      return Error{ErrorCode::invalid_config,
                   "request_deadline must be within 1ms..1h"};
    }
    if (!(options.rate_limit_per_second > 0.0) ||
        !std::isfinite(options.rate_limit_per_second) ||
        !(options.rate_limit_burst >= 1.0) ||
        !std::isfinite(options.rate_limit_burst) ||
        !(options.global_rate_limit_per_second > 0.0) ||
        !std::isfinite(options.global_rate_limit_per_second) ||
        !(options.global_rate_limit_burst >= 1.0) ||
        !std::isfinite(options.global_rate_limit_burst) ||
        options.rate_limit_sources == 0 || options.rate_limit_sources > 4096) {
      return Error{ErrorCode::invalid_config, "invalid rate limit options"};
    }

    enable_evthread_once();
    base = event_base_new();
    if (base == nullptr) {
      return Error{ErrorCode::io_error, "event_base_new failed"};
    }
    http = evhttp_new(base);
    if (http == nullptr) {
      event_base_free(base);
      base = nullptr;
      return Error{ErrorCode::io_error, "evhttp_new failed"};
    }
    evhttp_set_allowed_methods(
        http, EVHTTP_REQ_GET | EVHTTP_REQ_POST | EVHTTP_REQ_PATCH |
                  EVHTTP_REQ_DELETE | EVHTTP_REQ_PUT);
    evhttp_set_gencb(http, &Impl::on_request_cb, this);
    evhttp_set_bevcb(http, &Impl::on_bev_created, this);
    evhttp_set_max_headers_size(http,
                                static_cast<ev_ssize_t>(options.max_header_bytes));
    // Keep a small slack above the logical JSON limit so read_body() can return
    // a structured 413 for ordinary oversized requests; libevent still enforces
    // a hard bound (and may answer grossly oversized bodies itself with HTML).
    const size_t libevent_body_cap =
        std::min<size_t>(options.max_body_bytes + 4096, 4u * 1024 * 1024);
    evhttp_set_max_body_size(http,
                             static_cast<ev_ssize_t>(libevent_body_cap));
    const timeval timeout {
        static_cast<time_t>(options.request_deadline.count() / 1000),
        static_cast<suseconds_t>((options.request_deadline.count() % 1000) * 1000)};
    evhttp_set_timeout_tv(http, &timeout);

    bound = evhttp_bind_socket_with_handle(
        http, options.bind_address.c_str(), options.port);
    if (bound == nullptr) {
      evhttp_free(http);
      http = nullptr;
      event_base_free(base);
      base = nullptr;
      return Error{ErrorCode::bind_failed,
                   "could not bind " + options.bind_address + ":" +
                       std::to_string(options.port)};
    }
    bound_port = options.port;
    listener = evhttp_bound_socket_get_listener(bound);
    gate = std::make_unique<detail::ConnectionGate>(
        base, options.max_connections, options.request_deadline);
    gate->set_listener(listener, true);
    gate->set_running(true);
    const evutil_socket_t fd = evhttp_bound_socket_get_fd(bound);
    if (fd >= 0) {
      // Limit the kernel accept queue to the connection cap so a burst cannot
      // queue far more completed handshakes than we admit.
      (void)::listen(fd, static_cast<int>(options.max_connections));
      sockaddr_storage storage {};
      socklen_t length = sizeof(storage);
      if (getsockname(fd, reinterpret_cast<sockaddr*>(&storage), &length) == 0) {
        if (storage.ss_family == AF_INET) {
          bound_port = ntohs(reinterpret_cast<sockaddr_in*>(&storage)->sin_port);
        } else if (storage.ss_family == AF_INET6) {
          bound_port =
              ntohs(reinterpret_cast<sockaddr_in6*>(&storage)->sin6_port);
        }
      }
    }

    loop_ready.store(false, std::memory_order_release);
    const timeval immediate {0, 0};
    event_base_once(
        base, -1, EV_TIMEOUT,
        [](evutil_socket_t, short, void* arg) {
          auto* self = static_cast<Impl*>(arg);
          self->loop_ready.store(true, std::memory_order_release);
          if (!self->running.load(std::memory_order_acquire)) {
            event_base_loopbreak(self->base);
          }
        },
        this, &immediate);
    running.store(true, std::memory_order_release);
    try {
      thread = std::thread([this] {
        event_base_dispatch(base);
        running.store(false, std::memory_order_release);
      });
    } catch (...) {
      stop();
      return Error{ErrorCode::io_error, "could not start control event thread"};
    }
    // Ensure loopbreak() from another thread is never lost before dispatch.
    for (int attempt = 0; attempt < 2000; ++attempt) {
      if (loop_ready.load(std::memory_order_acquire)) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    if (!loop_ready.load(std::memory_order_acquire)) {
      stop();
      return Error{ErrorCode::io_error, "event loop failed to start"};
    }
    sync_user_metrics();
    return bound_port;
  }

  void stop() noexcept {
    const bool was_running = running.exchange(false, std::memory_order_acq_rel);
    if (gate != nullptr) gate->set_running(false);
    if (base != nullptr) {
      event_base_loopbreak(base);
    }
    if (thread.joinable()) thread.join();
    if (gate != nullptr) gate->set_listener(nullptr, false);
    listener = nullptr;
    if (http != nullptr) {
      evhttp_free(http);
      http = nullptr;
    }
    // Destructor releases residual admissions (and their fd refs) before the
    // event base is freed. evhttp-free close callbacks may already have done so.
    gate.reset();
    if (base != nullptr) {
      event_base_free(base);
      base = nullptr;
    }
    bound = nullptr;
    (void)was_running;
  }

  ~Impl() { stop(); }
};

ControlServer::ControlServer(UserStore& store, Statistics& stats,
                             HttpOptions options)
    : impl_(std::make_unique<Impl>(store, stats, std::move(options))) {}

ControlServer::~ControlServer() = default;

Result<uint16_t> ControlServer::start() { return impl_->start(); }
void ControlServer::stop() noexcept { impl_->stop(); }
bool ControlServer::running() const noexcept {
  return impl_->running.load(std::memory_order_acquire);
}
uint16_t ControlServer::port() const noexcept { return impl_->bound_port; }

}  // namespace mtdd::control
