// mtdd management/control plane: durable user store, runtime statistics, and
// an authenticated loopback HTTP API / Prometheus exporter.
//
// This header is self-contained (no libevent, OpenSSL, or nlohmann/json types
// leak into the public API) so the runtime can depend on it without pulling in
// libevent. Implementation lives in src/control/.
#pragma once

#include <mtdd/pool_profile.hpp>

#include "mtdd/ip_history.hpp"
#include "mtdd/modes.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace mtdd::control {

// ---------------------------------------------------------------------------
// Shared constants and errors
// ---------------------------------------------------------------------------

inline constexpr size_t kSecretBytes = 16;
inline constexpr size_t kSecretHexChars = 32;
inline constexpr size_t kMaxNameLength = 64;
inline constexpr uint32_t kMaxConnectionsLimit = 1'000'000;
inline constexpr size_t kMaxUsersLimit = 100'000;
inline constexpr uint64_t kMaxUsersFileBytesLimit = 64ull * 1024 * 1024;

enum class ErrorCode {
  invalid_name,
  invalid_secret,
  invalid_field,
  unknown_field,
  invalid_json,
  invalid_request,
  duplicate_name,
  duplicate_secret,
  not_found,
  revision_conflict,
  limit_exceeded,
  invalid_file,
  unsupported_version,
  file_too_large,
  permission_denied,
  symlink_rejected,
  io_error,
  bind_failed,
  invalid_config,
};

const char* to_string(ErrorCode code) noexcept;

struct Error {
  ErrorCode code{ErrorCode::invalid_config};
  std::string message;
  // True only when a post-rename failure made the durable outcome unknown:
  // the new file may be visible even though in-memory state was not published.
  bool uncertain{false};
};

// Minimal result type (C++20 has no std::expected). Value or Error.
template <typename T>
class Result {
 public:
  Result(T value) : state_(std::in_place_index<0>, std::move(value)) {}  // NOLINT
  Result(Error error) : state_(std::in_place_index<1>, std::move(error)) {}  // NOLINT

  bool ok() const noexcept { return state_.index() == 0; }
  explicit operator bool() const noexcept { return ok(); }

  T& value() & {
    require_value();
    return std::get<0>(state_);
  }
  const T& value() const& {
    require_value();
    return std::get<0>(state_);
  }
  T&& value() && {
    require_value();
    return std::get<0>(std::move(state_));
  }

  const Error& error() const& {
    require_error();
    return std::get<1>(state_);
  }
  Error& error() & {
    require_error();
    return std::get<1>(state_);
  }

 private:
  void require_value() const {
    if (!ok()) throw std::logic_error("mtdd::control::Result: not a value");
  }
  void require_error() const {
    if (ok()) throw std::logic_error("mtdd::control::Result: not an error");
  }

  std::variant<T, Error> state_;
};

// ---------------------------------------------------------------------------
// Users and immutable snapshots
// ---------------------------------------------------------------------------

// max_connections == nullopt means "unlimited"; 0 is rejected so null is the
// only unlimited spelling.
inline constexpr size_t kMaxNoteBytes = 256;
inline constexpr size_t kMaxTlsDomainBytes = 253;
inline constexpr uint64_t kMaxQuotaBytes = 1ull << 60;
inline constexpr uint32_t kMaxUniqueIpsLimit = 1'000'000;
inline constexpr uint32_t kMaxDevicesLimit = 1'000'000;
inline constexpr uint64_t kMinRateLimitBytesPerSecond = 1024;
inline constexpr uint64_t kMaxRateLimitBytesPerSecond = 100'000'000'000ull;
inline constexpr int64_t kMaxExpiresAt = 253402300799;  // 9999-12-31T23:59:59Z

// Optional per-user limits. nullopt / empty note means "not set". Any set
// field makes the users file version 2; without them it stays version 1 so a
// previous binary can still read it.
struct UserPolicy {
  std::optional<int64_t> expires_at;  // Unix seconds, UTC
  std::optional<uint64_t> data_quota_bytes;  // c2s + s2c payload
  std::optional<uint32_t> max_unique_ips;    // concurrent distinct client IPs
  // Distinct devices (MTProto auth keys per DC, see the runtime device table).
  std::optional<uint32_t> max_devices;
  // Shaping in payload bytes per second, shared by all of the user's
  // connections: up = client to Telegram, down = Telegram to client.
  std::optional<uint64_t> rate_limit_up_bytes_per_sec;
  std::optional<uint64_t> rate_limit_down_bytes_per_sec;
  // Personal media shaping (signed DC < 0 selected by the config's
  // shaping.media_upload / media_download), bytes per second, in place of
  // the rule's user_kbps. 0 exempts the user from the per-user media limit
  // (the process-wide total_kbps still applies); nullopt = the rule's value.
  std::optional<uint64_t> media_rate_limit_up_bytes_per_sec;
  std::optional<uint64_t> media_rate_limit_down_bytes_per_sec;
  std::string note;  // admin free text, <= kMaxNoteBytes of printable UTF-8
  // Bait user: its link is published on purpose, so every connection that
  // authenticates with it is reported as a suspect (signal "canary").
  bool canary{false};
  // Personal FakeTLS domain (lowercase DNS name; empty = the global
  // tls_domain). The user's link carries it, and only a ClientHello whose SNI
  // equals it authenticates this user. Masking relays probes for any
  // configured domain (global or personal) to that domain's real site.
  std::string tls_domain;
  // Personal ad tag (32 lowercase hex characters, not all zero; empty = the
  // global ad_tag). Sent to Telegram in place of the global tag for this
  // user's ME requests, so the sponsored channel shown to the user is the
  // one registered for this tag. The Direct DC route carries no ad tag.
  std::string ad_tag;
  // Modes this user may use (kModeEe | kModeDd | kModeWeb), within the ones
  // the server offers; 0 = all of the server's. The user's links follow it.
  uint8_t modes{0};

  bool empty() const noexcept {
    return !expires_at && !data_quota_bytes && !max_unique_ips && !max_devices &&
           !rate_limit_up_bytes_per_sec && !rate_limit_down_bytes_per_sec &&
           !media_rate_limit_up_bytes_per_sec && !media_rate_limit_down_bytes_per_sec &&
           note.empty() && !canary && tls_domain.empty() && ad_tag.empty() && modes == 0;
  }
  bool operator==(const UserPolicy&) const = default;
};

// Explicit-null-aware patch: outer nullopt = unchanged, inner nullopt = clear.
template <typename T>
using Patch = std::optional<std::optional<T>>;

struct UserPolicyPatch {
  Patch<int64_t> expires_at;
  Patch<uint64_t> data_quota_bytes;
  Patch<uint32_t> max_unique_ips;
  Patch<uint32_t> max_devices;
  Patch<uint64_t> rate_limit_up_bytes_per_sec;
  Patch<uint64_t> rate_limit_down_bytes_per_sec;
  Patch<uint64_t> media_rate_limit_up_bytes_per_sec;
  Patch<uint64_t> media_rate_limit_down_bytes_per_sec;
  std::optional<std::string> note;  // "" clears
  std::optional<bool> canary;
  std::optional<std::string> tls_domain;  // "" clears (back to the global domain)
  std::optional<std::string> ad_tag;      // "" clears (back to the global ad tag)
  std::optional<uint8_t> modes;           // 0 clears (back to every server mode)

  bool empty() const noexcept {
    return !expires_at && !data_quota_bytes && !max_unique_ips && !max_devices &&
           !rate_limit_up_bytes_per_sec && !rate_limit_down_bytes_per_sec &&
           !media_rate_limit_up_bytes_per_sec && !media_rate_limit_down_bytes_per_sec &&
           !note && !canary && !tls_domain && !ad_tag && !modes;
  }
};

struct UserRecord {
  std::string name;
  // 32 lowercase hexadecimal characters. Sensitive: never serialize through
  // the management API; only workers and the store may see it.
  std::string secret_hex;
  bool enabled{true};
  std::optional<uint32_t> max_connections;
  // Auth generation, allocated from the globally monotonic persisted revision
  // for create/disable/rotate. It therefore never repeats, even after a user is
  // deleted and a new user with the same name is created. Deletion invalidates
  // sessions by absence from the snapshot. Runtime authorizes a session only if
  // both name and generation match the current immutable snapshot.
  uint64_t generation{1};
  UserPolicy policy;
};

// Why a secret stopped authenticating. A device that keeps using it is told
// apart from a guess: its hellos are masked like any failed one, but they do
// not count toward the failed-probe throttle of its address, and the operator
// can see who still knocks (/v1/stats/revoked).
enum class RevokedReason : uint8_t { deleted, rotated, disabled };
inline constexpr size_t kRevokedReasons = 3;
const char* to_string(RevokedReason reason) noexcept;

// The secret of a deleted user, or a user's secret before a rotation. Kept in
// "<users file>.revoked" (see StoreOptions::revoked_retention). A disabled
// user keeps its record in the users file and needs no entry here.
struct RevokedSecret {
  std::string name;
  std::string secret_hex;  // sensitive, like UserRecord::secret_hex
  std::string tls_domain;  // the user's own SNI then ("" = the global one)
  uint8_t modes{0};        // the user's modes then (0 = every server mode)
  RevokedReason reason{RevokedReason::deleted};
  uint64_t revision{0};    // store revision of the deletion or rotation
  int64_t revoked_at{0};   // unix seconds

  bool operator==(const RevokedSecret&) const = default;
};

// Hellos signed with one revoked secret (Statistics::revoked_attempts).
struct RevokedAttempts {
  std::string name;
  RevokedReason reason{RevokedReason::deleted};
  uint64_t revision{0};  // RevokedSecret::revision; a disabled user's generation
  uint64_t attempts{0};
  int64_t last_at{0};    // unix seconds of the latest one
};

struct UserSnapshot {
  uint64_t revision{0};
  std::vector<UserRecord> users;  // sorted by name
  // Deleted users' and rotated secrets, newest revision first.
  std::vector<RevokedSecret> revoked;

  const UserRecord* find(std::string_view name) const noexcept {
    const auto found = std::lower_bound(
        users.begin(), users.end(), name,
        [](const UserRecord& user, std::string_view key) { return user.name < key; });
    return found != users.end() && found->name == name ? &*found : nullptr;
  }
};

using AckHook = std::function<bool(uint64_t revision, std::chrono::milliseconds timeout)>;

struct StoreOptions {
  size_t max_users{10'000};
  uint64_t max_file_bytes{4ull * 1024 * 1024};
  // Modes are intentionally owner-only; group/other bits are rejected.
  // An existing users file must be owned by geteuid() and have no group/other
  // permission bits; otherwise open() fails closed with permission_denied.
  uint32_t file_mode{0600};
  uint32_t dir_mode{0700};
  bool create_directories{true};
  // Called after the new revision is durably written and published in memory,
  // before the mutation returns. Must not access reactor state directly; the
  // runtime typically waits on a condition variable for its worker loop.
  AckHook ack_hook;
  std::chrono::milliseconds ack_timeout{1000};
  // Deleted and rotated secrets stay known for this long, newest first and
  // at most max_revoked of them, in "<users file>.revoked" (owner-only, like
  // the users file; a missing or unreadable one starts empty). 0 keeps none.
  std::chrono::seconds revoked_retention{std::chrono::hours(24 * 30)};
  size_t max_revoked{1024};
  // Unix seconds for revoked_at and the retention; tests inject a clock.
  std::function<int64_t()> clock;
};

struct CreateUserRequest {
  std::string name;
  std::optional<std::string> secret;  // omitted => generate via RAND_bytes
  bool enabled{true};
  std::optional<uint32_t> max_connections;  // nullopt => unlimited
  UserPolicy policy;
  std::optional<uint64_t> if_match;         // optional optimistic concurrency
};

struct UpdateUserRequest {
  std::string name;
  std::optional<bool> enabled;       // nullopt => unchanged
  bool set_max_connections{false};   // distinguishes absent from explicit null
  std::optional<uint32_t> max_connections;  // nullopt + set_* => unlimited
  UserPolicyPatch policy;
  std::optional<uint64_t> if_match;
};

struct DeleteUserRequest {
  std::string name;
  std::optional<uint64_t> if_match;
};

struct RotateSecretRequest {
  std::string name;
  std::optional<std::string> secret;  // omitted => generated
  std::optional<uint64_t> if_match;
};

struct MutationOutcome {
  uint64_t revision{0};
  // applied == false && pending == true: durable+published, but the runtime has
  // not acknowledged observing this revision within the bounded timeout.
  bool applied{true};
  bool pending{false};
  UserRecord user;  // empty name for delete
  bool deleted{false};
  std::optional<std::string> secret_once;
};

// Durable, atomic, single-file user store. All mutations are serialized.
// I/O failures never publish partial state. A failure after rename reports
// Error::uncertain == true and leaves the in-memory snapshot unchanged.
class UserStore {
 public:
  static Result<UserStore> open(std::string path, StoreOptions options = {});

  UserStore(UserStore&&) noexcept;
  UserStore& operator=(UserStore&&) noexcept;
  ~UserStore();
  UserStore(const UserStore&) = delete;
  UserStore& operator=(const UserStore&) = delete;

  std::shared_ptr<const UserSnapshot> snapshot() const noexcept;
  // Background maintenance only: may write the sidecar, never changes user revision.
  void expire_revoked();
  const std::string& path() const noexcept;

  Result<MutationOutcome> create_user(const CreateUserRequest& request);
  Result<MutationOutcome> update_user(const UpdateUserRequest& request);
  Result<MutationOutcome> delete_user(const DeleteUserRequest& request);
  Result<MutationOutcome> rotate_secret(const RotateSecretRequest& request);

  static Result<std::string> generate_secret();
  static bool is_valid_name(std::string_view name) noexcept;
  static bool is_valid_secret_hex(std::string_view secret) noexcept;
  // Range and content checks shared by the API and the users file parser;
  // returns a human-readable reason on failure.
  static std::optional<std::string> validate_policy(const UserPolicy& policy);

 private:
  struct Impl;
  explicit UserStore(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// Runtime statistics
// ---------------------------------------------------------------------------

enum class RejectReason {
  overload,
  rate_limited,
  auth_failed,
  handshake_timeout,
  invalid_request,
  other,
  // Per-user policy rejections (UserPolicy / UserRecord::max_connections).
  user_connection_limit,
  user_expired,
  user_quota_exceeded,
  user_ip_limit,
  // The reactor's relay-buffer budget could not admit a new client.
  buffer_budget,
  // Handshake deadline expired while the client's reads were paused by the
  // buffer budget: the proxy, not the client, stalled the handshake.
  handshake_budget_stall,
  // Authenticated, but no ready ME connection to the target DC in time.
  me_unavailable,
};

// Points where the relay-buffer budget (`global_buffer_bytes`) refused work.
// Each counts one refusal event, not one byte; the kinds tell which path stalled.
enum class BudgetRefusal : uint8_t {
  client_read,  // a client read was paused (also counted as c2s backpressure)
  accept,       // the listener stopped accepting new connections
  me_dial,      // a new ME connection to Telegram was not opened
  web_session,  // a new WEB proxy session (or WebRTC channel) was refused
};
inline constexpr std::size_t kBudgetRefusalKinds = 4;

enum class HandshakeResult { success, failure, timeout, replay };

// How a TLS handshake of the native WEB front ended (not FakeTLS, so never
// in mtdd_handshakes_total): `done` handed to the gateway under kernel TLS,
// `tls_failed` the TLS handshake (or writing its flight) failed,
// `ktls_failed` the kernel did not take the keys.
enum class WebTlsResult { done, tls_failed, ktls_failed };
inline constexpr std::size_t kWebTlsResults = 3;

// ClientHellos whose HMAC matched a user's secret but whose timestamp was
// outside the accepted window. Fixed labels: the client clock relative to the
// server ("behind", "ahead") x |skew| ("le_300s", "le_600s", "le_1200s",
// "gt_1200s"). Such a hello is still rejected and also counted as a handshake
// failure; this only shows how far off the clocks were.
inline constexpr std::size_t kClockSkewBuckets = 4;
// ServerHellos held for the processing time measured on the real server
// (server_hello_delay_auto), by the delay applied. Fixed labels: "le_1ms",
// "le_5ms", "le_10ms", "le_25ms", "le_50ms", "le_100ms" (the auto cap).
inline constexpr std::size_t kAutoDelayBuckets = 6;
// Why an authenticated relay session ended. First recorded reason wins.
enum class RelayCloseReason : uint8_t {
  other,
  client_eof,      // peer half-closed and the session drained
  client_error,    // recv/send error (reset, broken pipe)
  client_timeout,  // ETIMEDOUT: TCP keepalive / TCP_USER_TIMEOUT found a dead peer
  idle_timeout,
  me_lost,         // the bound ME writer failed or was retired
  backpressure,    // buffer budget or queue limit
  remote_close,    // ME sent RPC_CLOSE_CONN
  revoked,         // user disabled, deleted or rotated
  shutdown,
  device_limit,    // a new device (auth key) beyond the user's max_devices
  max_age,         // relay_max_age_*: an idle session past its drawn lifetime
};
inline constexpr std::size_t kRelayCloseReasons = 12;
enum class MeLostCause : uint8_t {
  endpoint_idle,
  endpoint_deadline,
  connection_failure,
  other_retirement,
  count,
};
inline constexpr std::size_t kMeLostCauses = static_cast<std::size_t>(MeLostCause::count);
enum class Direction { client_to_server, server_to_client };
enum class BufferState { queued, pending_write, relay };
enum class MeResult { success, failure, timeout };
enum class MeEvent : std::size_t {
  connect_error, connect_timeout, handshake_error, handshake_timeout,
  peer_eof, socket_error, protocol_error, ping_timeout, deferred_failure,
  internal_error, wait_full, wait_timeout, clients_lost, count
};
inline constexpr std::size_t kMeEventCount = static_cast<std::size_t>(MeEvent::count);
// Outcome of one RPC_PROXY_ANS received from the signed-DC peer. "received" is
// counted at the callback, so it stays distinct from delivery to a client.
enum class MeAnswerResult { received, delivered, dropped_unknown, dropped_other };
// Only ME answers. A drained relay queue means the socket accepted the bytes.
enum class MeOutputEvent : uint8_t {
  burst_entered, burst_drained, budget_rejected, limit_rejected, allocation_rejected, count
};
inline constexpr std::size_t kMeOutputEvents = static_cast<std::size_t>(MeOutputEvent::count);
enum class MeOutputLimitReason : uint8_t {
  admission_ineligible, rate_paused, answer_too_large, no_progress, staging_headroom,
  staging_limit, shaping_busy, progress_ineligible, progress_expired, shaping_revision,
  users_revision, compaction, unspecified, count
};
inline constexpr std::size_t kMeOutputLimitReasons =
    static_cast<std::size_t>(MeOutputLimitReason::count);
enum class MeOutputExtensionEvent : uint8_t { entered, drained, count };
inline constexpr std::size_t kMeOutputExtensionEvents =
    static_cast<std::size_t>(MeOutputExtensionEvent::count);
enum class UserMeOutputEvent : uint8_t { limit_rejected, rate_paused_rejected, large_write, count };
inline constexpr std::size_t kUserMeOutputEvents = static_cast<std::size_t>(UserMeOutputEvent::count);
enum class MeFirstReplyEvent : uint8_t {
  sampled, skipped, sent, reply_lt_1s, reply_1_to_3s, reply_3_to_7s, reply_ge_7s,
  censored, preferred_sibling, count
};
inline constexpr std::size_t kMeFirstReplyEvents = static_cast<std::size_t>(MeFirstReplyEvent::count);
// Suspicious-behaviour signals (runtime suspect table, GET /v1/suspects).
// Order is the wire/metric order; names are stable API strings.
// Real iOS clients open a burst of connections, send req_pq on each, get
// resPQ and drop them without reaching req_DH, which looks exactly like a
// checker's probe. The one thing that separates them: the auth DC. For an RF
// audience the authorization DC is always DC2 (media DC -2); a key exchange to
// DC1 is never a real user here. probe_session is therefore recorded only when
// the abandoned req_pq went to DC1.
enum class SuspectSignal : uint8_t {
  probe_session,    // A: req_pq to DC1 (never the RF auth DC), then abandoned
  secret_text,      // B: proxy secret sent as plain text ("ee"/"dd" + hex)
  raw_obfuscated2,  // C: raw obfuscated2 (no FakeTLS) to a FakeTLS-only proxy
  multi_mode,       // D: FakeTLS and raw obfuscated2 from one IP within seconds
  wrong_secret,     // E: ClientHello for our domain with a wrong secret
  port_check,       // F: connected and closed without sending anything
  repeat_visits,    // G: repeated short visits, never a long session
  junk,             // H: other non-TLS bytes, foreign-SNI probe, replayed hello
  canary,           // K: authenticated with a bait (canary) user
};
// Signals a real client also produces now and then (a key creation on DC1 by a
// non-RF user, proxy ping, a stale link, retries). They score nothing for an
// address that recently brought a real MTProto key; B, C, D and K always count.
constexpr bool suspect_signal_ambiguous(SuspectSignal signal) noexcept {
  return signal == SuspectSignal::probe_session || signal == SuspectSignal::wrong_secret ||
         signal == SuspectSignal::port_check || signal == SuspectSignal::repeat_visits ||
         signal == SuspectSignal::junk;
}
inline constexpr std::size_t kSuspectSignals = 9;
const char* to_string(SuspectSignal signal) noexcept;
// Fraud-score weight of the first hit; repeats add up to the same again.
unsigned suspect_signal_weight(SuspectSignal signal) noexcept;

enum class ApiRoute {
  health,
  ready,
  dns_ready,
  status,
  users,
  user,
  user_links,
  rotate_secret,
  metrics,
  unknown,
  system_info,
  config,
  stats_summary,
  stats_me,
  stats_users,
  events,
  user_enable,
  user_disable,
  user_reset_quota,
  user_devices,
  suspects,
  ad_tag,
  ja4,
  shaping,
  pool,
  pool_hll,
  web,
  stats_revoked,
};
enum class ApiMethod { get, post, patch, delete_, other };

const char* to_string(RejectReason reason) noexcept;
const char* to_string(HandshakeResult result) noexcept;
const char* to_string(BudgetRefusal kind) noexcept;
const char* to_string(Direction direction) noexcept;
const char* to_string(BufferState state) noexcept;
const char* to_string(MeResult result) noexcept;
const char* to_string(ApiRoute route) noexcept;
const char* to_string(ApiMethod method) noexcept;

struct UserMetricsSnapshot {
  uint64_t active_connections{0};
  // Online IPs counted at authenticated handshake ("seen").
  uint64_t unique_ips_active{0};
  // Online IPs whose connections moved >= unique_ip_min_bytes ("active").
  uint64_t unique_ips_qualified{0};
  // Distinct devices (MTProto auth keys, max over DCs) seen within the device
  // window, and those of them with an open connection right now.
  uint64_t devices{0};
  uint64_t devices_connected{0};
  uint64_t payload_c2s_bytes{0};
  uint64_t payload_s2c_bytes{0};
  // c2s + s2c payload bytes counted against UserPolicy::data_quota_bytes.
  uint64_t quota_used_bytes{0};
  // Unix seconds of the last reset_quota(); 0 = never reset.
  int64_t quota_reset_at{0};
  // Rate shaping: active limited connections, heavy ones per direction
  // ([0] = up, [1] = down; media classes included in these), and what one
  // heavy connection may move now (bytes/s, 0 = unlimited).
  int64_t rate_active_connections{0};
  std::array<int64_t, 2> rate_heavy_connections{};
  std::array<uint64_t, 2> rate_share_bytes_per_sec{};
  std::array<uint64_t, kUserMeOutputEvents> me_output_events{};
};

// One media shaping class as published by the runtime (index 0 =
// media_upload, 1 = media_download): its rule and live split counters.
struct ShapingClassSnapshot {
  uint64_t user_rate_bytes_per_sec{0};
  uint64_t total_rate_bytes_per_sec{0};
  uint64_t burst_bytes{0};
  int64_t active_users{0};
  int64_t heavy_users{0};
  uint64_t light_bytes_per_sec{0};
};

struct MeDcSnapshot {
  std::array<uint64_t, kMeLostCauses> relay_closes_by_cause{};  // me_lost only
  bool connected{false};
  // How many reactors currently hold a ready ME connection for this DC. With
  // `workers` > 1 each reactor opens its own pooled ME connection, so this is
  // the honest topology gauge (`mtdd_me_ready_reactors`); `connected` stays a
  // boolean convenience and `connections` is the socket count.
  uint64_t reactors_connected{0};
  uint64_t reconnects_total{0};
  uint64_t waiting_clients{0};
  std::array<uint64_t, kMeEventCount> events{};
  uint64_t requests_success{0};
  uint64_t requests_failure{0};
  uint64_t requests_timeout{0};
  // Ready-queue and staging truth (enqueued work, never a delivery claim).
  uint64_t ready_queue_depth{0};
  uint64_t ready_queue_clients{0};
  uint64_t frames_queued_bytes{0};
  uint64_t out_queued_bytes{0};
  // Actual RPC_PROXY_ANS observations, from the ME callback.
  uint64_t proxy_ans_received_total{0};
  uint64_t proxy_ans_delivered_total{0};
  uint64_t proxy_ans_dropped_unknown_total{0};
  uint64_t proxy_ans_dropped_other_total{0};
  // Payload received from Telegram that no client got, by the same reasons.
  uint64_t proxy_ans_dropped_unknown_bytes{0};
  uint64_t proxy_ans_dropped_other_bytes{0};
  std::array<uint64_t, kMeOutputEvents> output_events{};
  std::array<uint64_t, kMeOutputLimitReasons> output_limit_reasons{};
  std::array<uint64_t, kMeOutputExtensionEvents> output_extension_events{};
  std::array<uint64_t, kMeFirstReplyEvents> first_reply_events{};
  bool proxy_ans_seen{false};
  uint64_t last_proxy_ans_age_seconds{0};
  // Inbound RPC control constructors observed per DC. Cumulative gauges: a
  // replaced connection folds its counters into the DC base, so the series
  // never moves backwards (see publish_me_control).
  uint64_t control_close_conn{0};
  uint64_t control_close_ext{0};
  uint64_t control_unknown{0};
  uint64_t control_malformed{0};
  // Socket bytes since process start, accumulated per batch.
  uint64_t rx_bytes_total{0};
  uint64_t tx_bytes_total{0};
  // Per-DC ME pool size and health (task: multi-connection ME pool).
  uint64_t connections{0};
  uint64_t ready_connections{0};
  uint64_t pool_target{0};
  uint64_t bound_clients{0};
  uint64_t scale_up_total{0};
  uint64_t scale_down_total{0};
  uint64_t creation_failures_total{0};
  // Process-wide writer slots held for this DC (the count the
  // me_connections_per_dc_total cap applies to; equals `connections` once
  // every reactor has published), and dials that cap refused.
  uint64_t writer_slots{0};
  uint64_t writer_cap_refusals_total{0};
  // Times a reactor moved new dials of this DC to the other address family
  // (me_ipv6 failover).
  uint64_t family_fallbacks_total{0};
  // Keepalive: mean EMA RTT of the ready pool members and lifetime counters.
  uint64_t ping_rtt_us{0};
  bool ping_rtt_valid{false};
  uint64_t pings_sent_total{0};
  uint64_t pongs_received_total{0};
  uint64_t ping_timeouts_total{0};
  // Liveness windows that expired without PONG but with inbound progress.
  uint64_t ping_stalls_total{0};
  // Direct Telegram DC fallback (opt-in). Direct cannot carry the ME ad-tag.
  uint64_t direct_active{0};
  // Established upstream connections (SO_ERROR==0), not connect attempts.
  uint64_t direct_accepted_total{0};
  uint64_t direct_connect_fail_total{0};
  uint64_t direct_rx_bytes_total{0};
  uint64_t direct_tx_bytes_total{0};
  // Cumulative transitions into the Direct DC->client budget pause. One per
  // pause, never one per reactor iteration.
  uint64_t direct_budget_pauses_total{0};
};

// Per-reactor ME budget/read diagnostics. Unlike MeDcSnapshot these values are
// NOT summed across reactors: one locally exhausted worker must stay visible
// even when another worker has budget slack. Labels stay bounded (13 DC slots).
struct MeWorkerSnapshot {
  uint64_t connections{0};
  uint64_t ready_connections{0};
  // Established ME sockets whose current epoll interest mask contains EPOLLIN.
  uint64_t read_armed_connections{0};
  // ME reads refused by this reactor's budget (EPOLLIN removed while paused).
  uint64_t budget_paused_connections{0};
  // Clients multiplexed on those paused ME sockets: the user-visible blast
  // radius of a worker-local pause.
  uint64_t bound_clients_on_paused{0};
  uint64_t budget_pauses_total{0};
  uint64_t budget_resumes_total{0};
  // Oldest currently paused read, and the largest pause observed (including a
  // still-running one). Milliseconds because housekeeping retries every 150 ms.
  uint64_t current_pause_age_ms{0};
  uint64_t max_pause_age_ms{0};
  // Worst-writer view. The DC RTT gauge is a mean, so one head-of-line blocked
  // writer disappears into it; these expose it directly.
  // Largest of: newest PONG sample, age of the oldest unanswered ping.
  uint64_t worst_writer_rtt_us{0};
  // Ready writers currently flagged slow, and writers retired for it.
  uint64_t slow_writers{0};
  uint64_t slow_evictions_total{0};
};

struct DnsReadiness {
  static constexpr uint64_t max_heartbeat_age_ms = 5000;
  bool runtime_ready{false};
  std::size_t workers{0};
  std::size_t stale_workers{0};
  std::size_t workers_without_dc{0};
};

struct ReactorCounters {
  uint64_t epoll_wait{0};
  uint64_t epoll_zero_timeout{0};
  uint64_t epoll_no_progress{0};
  uint64_t epoll_ctl_errors{0};
  uint64_t rate_resume_scanned{0};
  uint64_t rate_paused_clients{0};
};

// Fixed per-worker diagnostics. `heartbeat_age_ms` is computed by snapshot()
// from a monotonic timestamp the reactor publishes, so a stalled worker cannot
// appear current just because the control thread read an old value.
struct WorkerSnapshot {
  ReactorCounters loop;
  uint64_t budget_used_bytes{0};
  uint64_t budget_limit_bytes{0};
  uint64_t active_clients{0};
  uint64_t handshakes_pending{0};
  bool heartbeat_seen{false};
  uint64_t heartbeat_age_ms{0};
  // Lateness of the reactor's 150 ms housekeeping tick vs. its scheduled
  // deadline: last observed and maximum since startup.
  uint64_t housekeeping_lateness_ms{0};
  uint64_t housekeeping_lateness_max_ms{0};
  std::map<std::string, MeWorkerSnapshot> me_dcs;  // bounded signed DC labels
};

struct StatisticsSnapshot {
  std::string build_version;
  uint64_t uptime_seconds{0};
  bool ready{false};
  uint64_t connections_accepted_total{0};
  uint64_t connections_active{0};
  uint64_t active_unique_ips{0};     // online, counted at handshake ("seen")
  uint64_t qualified_unique_ips{0};  // online, past the byte threshold ("active")
  uint64_t unique_ip_min_bytes{0};
  uint64_t connections_rejected_total{0};
  std::map<std::string, uint64_t> rejected_by_reason;
  std::map<std::string, uint64_t> handshakes_by_result;
  std::map<std::string, uint64_t> web_tls_by_result;  // native WEB TLS front
  std::map<std::string, uint64_t> own_tls_by_result;  // own TLS for tls_domain (own_tls)
  std::map<std::string, UserMetricsSnapshot> users;
  std::array<uint64_t, 3> buffer_bytes{};  // indexed by BufferState
  uint64_t buffer_budget_used{0};          // global relay-buffer budget in use
  uint64_t handshakes_pending{0};          // clients holding a handshake slot
  uint64_t client_pool_objects{0};         // recycled Client objects held
  uint64_t client_allocations_total{0};    // fresh Client object allocations
  uint64_t client_reuses_total{0};         // Client objects taken from freelist
  uint64_t backpressure_c2s_total{0};
  uint64_t backpressure_s2c_total{0};
  std::map<std::string, uint64_t> budget_refusals;  // by BudgetRefusal label
  // [client_clock][skew bucket], every label present (see kClockSkewBuckets).
  std::map<std::string, std::map<std::string, uint64_t>> hello_clock_skew_total;
  // [delay bucket], every label present (see kAutoDelayBuckets), and the sum
  // of the applied automatic delays in microseconds.
  std::map<std::string, uint64_t> server_hello_auto_delay_total;
  uint64_t server_hello_auto_delay_us_total{0};
  uint64_t hello_paced_total{0};
  uint64_t hello_paced_dropped_total{0};
  std::array<uint64_t, kRelayCloseReasons> relay_closes_total{};
  std::array<uint64_t, kSuspectSignals> suspect_events_total{};
  uint64_t suspect_shadow_bans_total{0};
  uint64_t media_throttled_total{0};
  uint64_t media_upload_throttled_total{0};
  std::array<ShapingClassSnapshot, 2> shaping{};  // [0] media_upload, [1] media_download
  uint64_t replay_cache_entries{0};
  // Live replay entries dropped to make room (fixed-size cache).
  uint64_t replay_cache_evicted_total{0};
  // ClientHellos from a throttled address (many failed authentications)
  // that were tried against hinted keys only.
  uint64_t hello_throttled_total{0};
  // ... and those that got every key tried (hello_throttle_scan_interval).
  uint64_t hello_throttled_scans_total{0};
  // ClientHellos and dd headers signed with a revoked secret, by reason.
  std::array<uint64_t, kRevokedReasons> hello_revoked_total{};
  // ClientHello HMAC computations (one per candidate key tried).
  uint64_t hello_hmac_attempts_total{0};
  uint64_t api_requests_total{0};
  uint64_t me_pending_buffer_bytes{0};
  std::map<std::string, MeDcSnapshot> me_dcs;  // bounded signed DC labels
  // Indexed by worker. The aggregate fields above keep their historical summed
  // meaning; this vector exposes the local values an aggregate hides.
  std::vector<WorkerSnapshot> workers;
  IpHistorySnapshot unique_ip_history;
  uint64_t ip_history_observation_failures{0};
  uint64_t quota_checkpoint_failures{0};
  uint64_t metadata_refresh_failures{0};
  uint64_t metadata_ipv6_failures{0};
};

// Connection-lifetime handle. All operations are lock-free atomics; workers may
// hold one for the lifetime of a connection and update it without a mutex. The
// runtime batches payload per connection (64 KiB, the 1 Hz client pass, and
// close), so payload totals read here trail live traffic by at most that much.
// A rate budget shared by every connection it covers, on every reactor: a
// GCRA "theoretical arrival time" in steady-clock nanoseconds behind one
// atomic, so a new connection draws from the same budget instead of bringing
// its own. The rate is passed per call (0 = unlimited), so a changed limit
// needs no state migration.
class SharedRateBucket {
 public:
  // Charges `bytes` (0 only checks) and returns the steady-clock time in ns
  // at which the budget is back within `tolerance_bytes`, or 0 if it already
  // is. Always succeeds (debt model).
  int64_t charge(uint64_t bytes, uint64_t rate, uint64_t tolerance_bytes,
                 int64_t now_ns) noexcept;
  // Same resume time without charging anything.
  int64_t resume_at(uint64_t rate, uint64_t tolerance_bytes, int64_t now_ns) const noexcept;
  // Gives back `bytes` charged earlier (an unused advance charge).
  void refund(uint64_t bytes, uint64_t rate) noexcept;
  void refund(uint64_t bytes, uint64_t rate, int64_t now_ns) noexcept;

 private:
  std::atomic<int64_t> tat_{0};
  std::atomic<int64_t> last_now_ns_{0};
};

class UserMetrics {
 public:
  void connection_opened() noexcept;
  // Atomically reserves one connection slot if the current count is below
  // `limit`. Replaces the check-then-open sequence, which could exceed a global
  // per-user limit when two reactors admitted the same user concurrently.
  bool try_connection_open(uint64_t limit) noexcept;
  void connection_closed() noexcept;
  // Also adds `bytes` to the quota counter, so every payload call site is
  // quota-accounted without a second call.
  void add_payload(Direction direction, uint64_t bytes) noexcept;
  // Record each queue rejection once, choosing the paused outcome when
  // applicable. Snapshots include paused rejections in the limit total.
  void add_me_output(UserMeOutputEvent event) noexcept;
  std::array<uint64_t, kUserMeOutputEvents> me_output_events() const noexcept;

  // Quota counter (c2s + s2c payload). Not reset by connection churn.
  uint64_t quota_used_bytes() const noexcept;
  void set_quota_used_bytes(uint64_t value) noexcept;
  // Startup restore of a persisted counter: both fields at once.
  void restore_quota(uint64_t used_bytes, int64_t reset_at) noexcept;
  // Zeroes the counter and records the wall-clock reset time (unix seconds).
  void reset_quota() noexcept;
  int64_t quota_reset_at() const noexcept;
  // Atomic (quota_used_bytes, quota_reset_at) pair without torn reads across reset_quota().
  std::pair<uint64_t, int64_t> quota_state() const noexcept;

  // Connections of this user that moved payload in the last second, summed
  // over reactors: all of them (for the user's own rate limits) and those in
  // each media shaping class (signed DC < 0 selected by shaping.media_*).
  // Rate limits are split by these counts.
  void add_active_connections(int64_t delta) noexcept;
  int64_t active_rate_connections() const noexcept;
  // Adds `delta` to the media class of `direction` (server_to_client =
  // media_download, client_to_server = media_upload). Returns +1 when the
  // user's count went from 0 to non-zero, -1 when it went back to 0, else 0,
  // so the caller can keep a process-wide count of active users per class.
  int add_active_media(Direction direction, int64_t delta) noexcept;
  int64_t active_media_connections(Direction direction) const noexcept;
  // Work-conserving split (runtime policy.cpp). Per rate class, the user's
  // active limited connections that are held at their share ("heavy": paused,
  // or used >= 90% of it in the last second) and the last-second payload of
  // the others ("light"). Heavy connections share what light ones leave.
  enum class RateClass : uint8_t { up, down, media_up, media_down };
  static constexpr size_t kRateClasses = 4;
  // Returns +1 when the user's heavy count went from 0 to non-zero, -1 when
  // it went back to 0, else 0 (for process-wide heavy-user counts).
  int add_heavy_connections(RateClass rate_class, int64_t delta) noexcept;
  void add_light_bytes(RateClass rate_class, int64_t delta) noexcept;
  int64_t heavy_connections(RateClass rate_class) const noexcept;
  int64_t light_bytes(RateClass rate_class) const noexcept;
  // What one heavy connection of this user may move now, bytes/s per
  // direction (0 = unlimited); published by the runtime for /metrics.
  void set_rate_share(Direction direction, uint64_t bytes_per_sec) noexcept;
  uint64_t rate_share(Direction direction) const noexcept;
  // The user's shared budget per rate class: what all of the user's
  // connections in the class may move together.
  SharedRateBucket& rate_bucket(RateClass rate_class) noexcept;
  // Bumped on every active-count change, so connections can refresh their
  // share as soon as the split changes instead of on the next 1 Hz pass.
  uint64_t active_generation() const noexcept;

  uint64_t active_connections() const noexcept;
  void set_active_unique_ips(uint64_t value) noexcept;
  void add_active_unique_ips(int64_t delta) noexcept;
  bool try_reserve_unique_ip(uint32_t limit) noexcept;
  uint64_t active_unique_ips() const noexcept;
  void set_qualified_unique_ips(uint64_t value) noexcept;
  void add_qualified_unique_ips(int64_t delta) noexcept;
  uint64_t qualified_unique_ips() const noexcept;
  void set_devices(uint64_t recent, uint64_t connected) noexcept;
  uint64_t devices() const noexcept;
  uint64_t devices_connected() const noexcept;
  uint64_t payload_c2s_bytes() const noexcept;
  uint64_t payload_s2c_bytes() const noexcept;

 private:
  std::atomic<uint64_t> active_{0};
  std::atomic<uint64_t> unique_ips_{0};
  std::atomic<uint64_t> qualified_ips_{0};
  std::atomic<uint64_t> devices_{0};
  std::atomic<uint64_t> devices_connected_{0};
  std::array<std::atomic<uint64_t>, kUserMeOutputEvents> me_output_events_{};
  // Own cache line: payload flushes from every reactor serving the user write
  // here, and must not invalidate the connection/IP gauges above (nor the
  // rate buckets below).
  alignas(64) std::atomic<uint64_t> payload_c2s_{0};
  std::atomic<uint64_t> payload_s2c_{0};
  // Quota usage is (c2s + s2c) - quota_sub_ + quota_add_ (unsigned, saturating).
  // The hot path only increments payload_c2s_/payload_s2c_; reset/restore move
  // the base under quota_seq_ (seqlock) so (used, reset_at) never tear.
  std::atomic<uint64_t> quota_seq_{0};
  std::atomic<uint64_t> quota_sub_{0};
  std::atomic<uint64_t> quota_add_{0};
  std::atomic<int64_t> quota_reset_at_{0};
  // Own cache line: active counts are written by every reactor serving the
  // user whenever a limited connection becomes active or idle.
  alignas(64) std::atomic<int64_t> active_rate_conns_{0};
  // [0] = media_upload (client_to_server), [1] = media_download.
  std::atomic<int64_t> active_media_conns_[2]{};
  std::atomic<uint64_t> active_generation_{0};
  std::atomic<int64_t> heavy_conns_[kRateClasses]{};
  std::atomic<int64_t> light_bytes_[kRateClasses]{};
  // [0] = up (client_to_server), [1] = down.
  std::atomic<uint64_t> rate_share_[2]{};
  // Own cache line: charged by every reactor serving a limited user.
  alignas(64) SharedRateBucket rate_buckets_[kRateClasses];
};

// What became of a ClientHello whose JA4 fingerprint was recorded.
enum class Ja4Outcome : uint8_t {
  authenticated,    // valid secret, not a replay: handshake proceeds
  unauthenticated,  // no key matched / foreign SNI / shadow ban: masking or close
  throttled,        // unauthenticated from an address over the failed-probe threshold
  replay,           // valid secret, already seen (in-window or stale)
  clock_skew,       // valid secret, timestamp outside the skew window
};
inline constexpr std::size_t kJa4Outcomes = 5;
const char* to_string(Ja4Outcome outcome) noexcept;

// Process-wide bounded JA4 -> outcome counters (GET /v1/ja4). At most
// `capacity` fingerprints are kept: a new one on a full table evicts the entry
// with the lowest total, the least recently seen among ties, so a scanner's
// stream of one-off values churns among themselves while the fingerprints of
// real clients (high totals) stay. One mutex; touched once per recorded
// handshake, never per packet.
//
// Failed hellos can be produced at any rate by a scanner, at no HMAC cost to
// the proxy, so their fingerprinting is sampled: at most kFailedPerSecond
// failed outcomes (unauthenticated/throttled) per wall-clock second are
// fingerprinted process-wide; the rest are only counted (unsampled).
// Authenticated, replay and clock_skew hellos already paid an HMAC and are
// always recorded.
class Ja4Table {
 public:
  static constexpr std::size_t kDefaultCapacity = 256;
  static constexpr uint32_t kFailedPerSecond = 200;

  struct Entry {
    std::string ja4;
    std::array<uint64_t, kJa4Outcomes> counts{};
    uint64_t total{0};
    int64_t first_seen{0};  // Unix seconds
    int64_t last_seen{0};
  };
  struct Snapshot {
    std::size_t capacity{0};
    uint64_t evictions{0};
    uint64_t unsampled{0};
    std::vector<Entry> entries;  // total descending, then last_seen descending
  };

  explicit Ja4Table(std::size_t capacity = kDefaultCapacity);
  ~Ja4Table();
  Ja4Table(const Ja4Table&) = delete;
  Ja4Table& operator=(const Ja4Table&) = delete;

  // Sampling gate for failed outcomes: true while this second's budget lasts.
  // A false return is counted as unsampled; the caller then skips the JA4.
  bool sample_failed(int64_t unix_now) noexcept;
  void record(std::string_view ja4, Ja4Outcome outcome, int64_t unix_now);
  Snapshot snapshot() const;
  std::size_t size() const;
  uint64_t evictions() const noexcept;
  uint64_t unsampled() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Thread-safe. Label sets are bounded by construction (enums and fixed label
// normalization); there is no unbounded "reason"/path/IP map.
class Statistics {
 public:
  explicit Statistics(size_t max_tracked_users = 10'000);
  ~Statistics();
  Statistics(const Statistics&) = delete;
  Statistics& operator=(const Statistics&) = delete;
  Statistics(Statistics&&) noexcept;
  Statistics& operator=(Statistics&&) noexcept;

  // Startup-only, before worker threads or the control server run. Worker
  // gauges are summed (or OR-ed/min-ed where a sum is meaningless) in snapshot;
  // the non-worker gauge setters below target worker 0 for compatibility.
  // Also monotonically raises the cumulative-slot high-water bound; shrinking
  // the count never lowers it.
  void configure_workers(std::size_t workers) noexcept;

  void set_ready(bool ready) noexcept;
  void set_ready(std::size_t worker, bool ready) noexcept;
  bool ready() const noexcept;
  std::optional<DnsReadiness> dns_readiness(std::optional<std::string_view> dc) const noexcept;
  void quota_checkpoint_failed() noexcept;
  void set_metadata_failures(uint64_t refresh, uint64_t ipv6) noexcept;
  void set_build_info(std::string version);

  // Per-user device list (max_devices accounting), provided by the runtime.
  // An empty lister (no runtime) yields no devices.
  struct DeviceInfo {
    uint32_t id{0};           // short tag derived from the auth_key_id
    int16_t dc{0};            // signed DC
    uint32_t connections{0};  // open connections presenting this key
    int64_t idle_seconds{0};  // since the last connection closed; 0 while connected
    std::string ip;           // address of the most recent connection
    std::string platform{"Undefined"};  // Apple, Android, Linux, Windows, Undefined
  };
  using DeviceLister = std::function<std::vector<DeviceInfo>(const std::string& user)>;
  void set_device_lister(DeviceLister lister);
  std::vector<DeviceInfo> devices(const std::string& user) const;

  // WEB proxy gateway counters (GET /v1/web, mtdd_web_*), provided by the
  // gateway when it runs.
  struct WebStats {
    uint64_t bridge_pages{0};       // bridge pages served (authentic capability)
    uint64_t sessions_created{0};
    uint64_t sessions_live{0};
    uint64_t queue_bytes{0};
    uint64_t sessions_websocket{0}; // live sessions carried by a WebSocket
    uint64_t streams_live{0};
    uint64_t stream_refused{0};     // OPENs the core or a limit refused
    uint64_t decoy_requests{0};     // requests passed to the site
    uint64_t local_404{0};          // authentic credentials used the wrong way
    uint64_t ws_resumes{0};         // sessions continued on a new WebSocket
    uint64_t ws_rotations{0};       // WebSockets replaced as planned
    uint64_t https_resumes{0};      // sessions continued over HTTPS after their WebSockets
    uint64_t https_returns{0};      // sessions back on a WebSocket from HTTPS
    uint64_t native_tls{0};         // connections of the native TLS front
    uint64_t h2_connections{0};     // of them, HTTP/2 (ALPN)
    uint64_t h2_live{0};            // HTTP/2 connections open now
    uint64_t websockets_h1{0};      // WebSocket carriers over HTTP/1.1
    uint64_t websockets_h2{0};      // over h2 (RFC 8441)
    uint64_t websockets_h2_live{0}; // over h2, open now
    uint64_t sessions_webrtc{0};    // live sessions carried by a WebRTC DataChannel
    uint64_t rtc_offers{0};         // SDP offers accepted
    uint64_t rtc_established{0};    // channels that became a session's carrier
    uint64_t rtc_returns{0};        // ...in a session that had one before
    uint64_t rtc_fallbacks{0};      // channels lost while the session went on over a WebSocket
    uint64_t rtc_path_moves{0};     // channels whose UDP path moved
    // (label, count): bridges by API ("available"/"absent"), why channels
    // failed to start or ended, first selected path by UDP port.
    std::vector<std::pair<std::string, uint64_t>> rtc_bridges, rtc_setup_failures, rtc_ends, rtc_paths;
    // Bridge kind "api.embed" (as rtc_bridges): live sessions, and those on a channel now.
    std::vector<std::pair<std::string, uint64_t>> rtc_bridges_live, rtc_channels_live;
    // Channels the bridge left, "bridge.server" reasons (non-zero only).
    std::vector<std::pair<std::string, uint64_t>> rtc_bridge_ends;
    // Active channels by their own end reason: lifetime, downlink and the
    // browser's silence at the end (mtdd_web_rtc_channel_*).
    struct Histogram {
        std::string name;    // metric name
        std::string reason;  // label
        double scale{1};     // divides bounds and sum (ms -> s)
        std::vector<uint64_t> bounds;
        std::vector<uint64_t> counts;  // bounds.size() + 1, not cumulative
        uint64_t sum{0};
        std::string label{"reason"};  // the label's name; `reason` holds its value
    };
    std::vector<Histogram> rtc_histograms;
    uint64_t stalled{0};            // carrier sockets dropped as frozen
    uint64_t stripe_sockets{0};     // WebSockets that joined a striped session
    uint64_t stripe_retired{0};     // striped sockets closed at their volume limit
    uint64_t stripe_frozen{0};      // striped sockets left with an unacked batch
    // Idle phase (web.idle_grace_seconds): shells held now, sessions that
    // became one, returns by carrier and shell ends by reason.
    uint64_t shells_live{0};
    uint64_t shells_entered{0};
    std::vector<std::pair<std::string, uint64_t>> shell_returns, shell_ends;
    // (reason, count): why sessions ended and why a 404 was local.
    std::vector<std::pair<std::string, uint64_t>> session_ends;
    std::vector<std::pair<std::string, uint64_t>> ws_errors;
    std::vector<std::pair<std::string, uint64_t>> session_gone;
    std::vector<std::pair<std::string, uint64_t>> local_404_reasons;
    // The same gone requests by origin ("local"/"foreign") and tombstone
    // ("found"/"unknown"); resumes by carrier and the bridge's reason.
    struct GoneCount {
        std::string request, origin, tombstone;
        uint64_t count{0};
    };
    std::vector<GoneCount> session_gone_origin;
    struct ResumeCount {
        std::string carrier, why;
        uint64_t count{0};
    };
    std::vector<ResumeCount> resumes;
    // Session, WebSocket and resume histograms (mtdd_web_session_seconds,
    // ..._ws_carrier_seconds, ..._resume_gap_seconds, ..._resume_silence_seconds,
    // ..._session_gone_age_seconds), shaped as rtc_histograms.
    std::vector<Histogram> histograms;
  };
  using WebLister = std::function<WebStats()>;
  void set_web_lister(WebLister lister);
  std::optional<WebStats> web_stats() const;

  // Runtime suspect table (GET /v1/suspects), provided by the runtime.
  struct SuspectInfo {
    std::string ip;
    std::array<uint32_t, kSuspectSignals> hits{};
    uint32_t matches{0};      // distinct signals seen
    double score{0};          // fraud score 0..100, decayed
    int64_t first_seen{0};    // Unix seconds
    int64_t last_seen{0};
    uint32_t visits{0};
    std::string user;         // last authenticated user, if any
    std::string sni;          // last ClientHello SNI, if any
    std::string ja4;          // last recorded ClientHello JA4, if any
    std::string platform{"Undefined"};
    std::string tls{"other"};
    uint8_t ttl{0};
    uint16_t window{0};
    uint16_t mss{0};
    int8_t wscale{-1};
    std::string layout{"other"};
    bool watched{false};      // above suspect_watch_score: per-stage log
    bool shadow_banned{false};  // above suspect_ban_score: sent to masking
    bool real_client{false};    // also had real sessions (a non-zero auth key)
  };
  using SuspectLister = std::function<std::vector<SuspectInfo>()>;
  // Processing time measured on the real server of each masked tls_domain
  // (the masking probe), provided by the runtime; metrics only.
  struct ServerTimingInfo {
    std::string domain;
    uint64_t low_us{0};     // p25
    uint64_t median_us{0};  // p50
    uint64_t high_us{0};    // p75
    uint64_t samples{0};    // 0: no processing time measured yet
    // ApplicationData records of the real server's flight (FakeTLS sends 1).
    uint64_t flight_records{0};
  };
  using ServerTimingLister = std::function<std::vector<ServerTimingInfo>()>;
  void set_server_timing_lister(ServerTimingLister lister);
  std::vector<ServerTimingInfo> server_timings() const;
  void set_suspect_lister(SuspectLister lister);
  std::vector<SuspectInfo> suspects() const;
  void suspect_event(SuspectSignal signal) noexcept;
  void suspect_shadow_banned() noexcept;

  // Process-wide JA4 fingerprint table (GET /v1/ja4, mtdd_ja4_* metrics).
  Ja4Table& ja4() noexcept;
  const Ja4Table& ja4() const noexcept;

  // Reactor-owned descriptor count, read only by the Prometheus exporter.
  void set_client_extra_fd_counter(std::function<uint64_t()> counter);

  // Global connection counters.
  void connection_accepted() noexcept;
  void connection_accepted(std::size_t worker) noexcept;
  void connection_closed() noexcept;
  void connection_closed(std::size_t worker) noexcept;
  void connection_rejected(RejectReason reason) noexcept;
  void handshake(HandshakeResult result) noexcept;
  void handshake(std::size_t worker, HandshakeResult result) noexcept;
  void web_tls(WebTlsResult result) noexcept;
  void own_tls(WebTlsResult result) noexcept;
  // A valid-secret ClientHello outside the timestamp window. `skew_seconds` is
  // server clock - client timestamp: positive when the client clock is behind.
  void hello_clock_skew(int64_t skew_seconds) noexcept;
  // A ServerHello held for an automatic (measured) delay; 0 included.
  void server_hello_auto_delay(std::chrono::microseconds delay) noexcept;
  // hello_pace_*: a ServerHello held for its turn, or (dropped) never sent.
  void hello_paced(bool dropped) noexcept;
  // A ClientHello from a throttled address (see hello_throttled_total).
  void hello_throttled() noexcept;
  // A throttled address got every key tried once more.
  void hello_throttled_scan() noexcept;
  // A ClientHello or dd header signed with a revoked secret of `name`.
  void hello_revoked(RevokedReason reason, std::string_view name, uint64_t revision,
                     int64_t now_unix) noexcept;
  // Per revoked secret that was used, the latest attempt first. At most
  // kMaxRevokedAttempts secrets are tracked; the least recent goes first.
  static constexpr size_t kMaxRevokedAttempts = 4096;
  std::vector<RevokedAttempts> revoked_attempts() const;
  // `count` HMACs were computed to authenticate one ClientHello.
  void hello_hmac_attempts(uint64_t count) noexcept;
  void hello_hmac_attempts(std::size_t worker, uint64_t count) noexcept;
  // A live replay-cache entry was evicted to admit a new handshake.
  void replay_cache_evicted() noexcept;

  // Returns nullptr for names outside the store's [A-Za-z0-9_.-]{1,64}
  // contract or once max_tracked_users is reached. Callers keep the shared
  // handle for the connection lifetime.
  std::shared_ptr<UserMetrics> user(std::string_view name);
  // Read-only lookup: never creates an entry in the tracked-users map.
  std::shared_ptr<UserMetrics> find_user(std::string_view name) const noexcept;
  void forget_user(std::string_view name) noexcept;

  void set_active_unique_ips(uint64_t value) noexcept;
  void add_active_unique_ips(int64_t delta) noexcept;
  // Online IPs past the byte threshold; see Config::unique_ip_min_bytes.
  void set_qualified_unique_ips(uint64_t value) noexcept;
  void add_qualified_unique_ips(int64_t delta) noexcept;
  void set_unique_ip_min_bytes(uint64_t value) noexcept;

  // Startup-only, once, before the reactor/control threads run. An empty path
  // is memory-only. Construction may throw a generic startup/read error.
  // Pool profile (GET/PUT/DELETE /v1/pool): weighted ad tags and the pool's
  // mergeable unique-IP history. Shared by the runtime and the control API.
  PoolProfiles& pool() noexcept;
  void enable_ip_history(std::string path = {});
  // False when history is disabled. Exceptions are contained and counted.
  bool rotate_ip_history(int64_t unix_seconds) noexcept;
  // Canonical 16-byte IP without port. False when disabled or the keyed HLL
  // update failed. Never affects proxy clients.
  bool observe_ip_history(const std::array<std::uint8_t, 16>& ip) noexcept;
  // Same, for the "active" sketches (IP passed the byte threshold).
  bool observe_ip_history_active(const std::array<std::uint8_t, 16>& ip) noexcept;

  void set_buffer_bytes(BufferState state, uint64_t bytes) noexcept;
  void set_buffer_bytes(std::size_t worker, BufferState state, uint64_t bytes) noexcept;
  void set_buffer_budget_used(uint64_t bytes) noexcept;
  void set_buffer_budget_used(std::size_t worker, uint64_t bytes) noexcept;
  void set_handshakes_pending(uint64_t value) noexcept;
  void set_handshakes_pending(std::size_t worker, uint64_t value) noexcept;
  void set_client_pool(uint64_t pooled, uint64_t allocations, uint64_t reuses) noexcept;
  void set_client_pool(std::size_t worker, uint64_t pooled, uint64_t allocations,
                       uint64_t reuses) noexcept;
  void add_backpressure(Direction direction) noexcept;
  void budget_refusal(BudgetRefusal kind) noexcept;
  void relay_closed(RelayCloseReason reason) noexcept;
  void relay_closed(std::size_t worker, RelayCloseReason reason) noexcept;
  void relay_closed_me_lost(int dc, MeLostCause cause) noexcept;
  // Media shaping held a client (one count per throttle episode).
  // A media connection paused by its rate share: download (s2c) or upload.
  void media_throttled() noexcept;
  void media_upload_throttled() noexcept;
  // Published by the runtime once a second: index 0 = media_upload,
  // 1 = media_download.
  void set_shaping_class(size_t index, const ShapingClassSnapshot& value) noexcept;
  void set_replay_cache_entries(uint64_t entries) noexcept;
  void set_replay_cache_entries(std::size_t worker, uint64_t entries) noexcept;

  // Per-reactor diagnostics. These are deliberately separate from the summed
  // buffer_budget_used/handshake gauges above: an aggregate can look healthy
  // while one reactor is at its local budget limit. `budget_limit_bytes` is
  // that reactor's partition, not the process-wide setting.
  void set_worker_diagnostics(std::size_t worker, uint64_t budget_used_bytes,
                              uint64_t budget_limit_bytes,
                              uint64_t active_clients,
                              uint64_t handshakes_pending) noexcept;
  // Stamps the reactor's liveness with the current monotonic clock. snapshot()
  // derives the age, so the value cannot go stale simply by being re-read.
  void set_worker_heartbeat(std::size_t worker) noexcept;
  void set_reactor_counters(std::size_t worker, const ReactorCounters& loop) noexcept;
  // Test seam / explicit timestamp form of the same monotonic nanosecond value.
  void set_worker_heartbeat_at(std::size_t worker, uint64_t monotonic_ns) noexcept;
  // Housekeeping lateness vs. the scheduled 150 ms deadline (milliseconds).
  void set_worker_housekeeping_lateness(std::size_t worker, uint64_t last_ms,
                                        uint64_t max_ms) noexcept;

  void api_request(ApiRoute route, ApiMethod method, int status) noexcept;

  // ME connectivity is reported per bounded signed DC label:
  // -203, -5..-1, 1..5, 203. Any other DC id is aggregated under "other".
  void me_connected(int dc, bool connected) noexcept;
  void me_connected(std::size_t worker, int dc, bool connected) noexcept;
  void me_reconnect(int dc) noexcept;
  void me_event(int dc, MeEvent event, uint64_t amount = 1) noexcept;
  void me_request(int dc, MeResult result) noexcept;
  // Per-reactor variants: the cumulative request counter is accumulated in the
  // reactor's fixed statistics slot (worker % 256) so independent reactors do
  // not contend for one cache line. The legacy two-argument forms above keep
  // writing slot 0 for compatibility. snapshot() sums every slot up to a
  // monotonic high-water bound of ever-touched/addressable slots (never shrunk
  // by configure_workers), so the totals are exact regardless of how many
  // workers are currently active and untouched capacity is not scanned.
  void me_request(std::size_t worker, int dc, MeResult result) noexcept;
  // Cumulative answer outcome for one signed DC. Called once per received
  // RPC_PROXY_ANS, never per payload byte.
  void me_answer(int dc, MeAnswerResult result) noexcept;
  void me_answer(std::size_t worker, int dc, MeAnswerResult result) noexcept;
  // A dropped answer of `bytes` payload: counts the answer and its bytes.
  void me_answer_dropped(std::size_t worker, int dc, MeAnswerResult result, uint64_t bytes) noexcept;
  void me_output(std::size_t worker, int dc, MeOutputEvent event) noexcept;
  // Records one reason for a limit rejection. The legacy event uses unspecified.
  void me_output_limit_rejected(std::size_t worker, int dc, MeOutputLimitReason reason) noexcept;
  void me_output_extension(std::size_t worker, int dc, MeOutputExtensionEvent event) noexcept;
  void me_first_reply(std::size_t worker, int dc, MeFirstReplyEvent event,
                      uint64_t count = 1) noexcept;
  // Inbound control-constructor counts for one signed DC. Absolute values
  // (gauges) accumulated by the reactor across replacements: a replaced
  // connection folds its counters into the DC base, so the series never moves
  // backwards and me_connected(false) never clears it.
  void me_control(int dc, uint64_t close_conn, uint64_t close_ext,
                  uint64_t unknown, uint64_t malformed) noexcept;
  void me_control(std::size_t worker, int dc, uint64_t close_conn,
                  uint64_t close_ext, uint64_t unknown,
                  uint64_t malformed) noexcept;
  // Current queue/staging gauges for one signed DC. Called per pump turn.
  void me_queue(int dc, uint64_t depth, uint64_t clients,
                uint64_t frames_bytes, uint64_t out_bytes) noexcept;
  void me_queue(std::size_t worker, int dc, uint64_t depth, uint64_t clients,
                uint64_t frames_bytes, uint64_t out_bytes) noexcept;
  // Direct Telegram DC fallback gauges/counters, same bounded DC labels.
  void me_direct(int dc, uint64_t active, uint64_t accepted, uint64_t connect_fail,
                 uint64_t rx_bytes, uint64_t tx_bytes) noexcept;
  void me_direct(std::size_t worker, int dc, uint64_t active, uint64_t accepted,
                 uint64_t connect_fail, uint64_t rx_bytes,
                 uint64_t tx_bytes) noexcept;
  void direct_budget_pause(int dc) noexcept;
  // Cumulative ME socket bytes. Called per read/write batch.
  void me_io(int dc, uint64_t rx_bytes_total, uint64_t tx_bytes_total) noexcept;
  void me_io(std::size_t worker, int dc, uint64_t rx_bytes_total,
             uint64_t tx_bytes_total) noexcept;
  // Seconds since the last received answer; only rendered when one was seen.
  void me_last_answer_age(int dc, uint64_t age_seconds) noexcept;
  void me_last_answer_age(std::size_t worker, int dc,
                          uint64_t age_seconds) noexcept;
  // Publishes "no live ME connection has answered for this DC": snapshot()
  // then reports proxy_ans_seen=false and Prometheus omits the age gauge,
  // matching every other gauge that has no data yet.
  void me_last_answer_clear(int dc) noexcept;
  void me_last_answer_clear(std::size_t worker, int dc) noexcept;
  // Per-DC pool gauges: total connections and currently ready connections.
  // They are reactor-owned gauges: with N reactors snapshot() sums the pools,
  // so `connections` is the process-wide ME socket count for the DC.
  void me_pool(int dc, uint64_t connections, uint64_t ready) noexcept;
  void me_pool(std::size_t worker, int dc, uint64_t connections,
               uint64_t ready, uint64_t waiting = 0) noexcept;
  // One reactor's ME budget/read diagnostics for one signed DC. Same fixed
  // label set and `values` shape as MeWorkerSnapshot; never summed with peers.
  void me_worker(std::size_t worker, int dc,
                 const MeWorkerSnapshot& values) noexcept;
  // Process-wide ME writer slot taken (true) or returned (false). Called by
  // the slot owner exactly once each way, so the sum is exact.
  void me_writer_slot(int dc, bool acquired) noexcept;
  // A dial refused by the process-wide writer cap (rate-limited per pool).
  void me_writer_cap_refused(int dc) noexcept;
  // New dials of the DC moved to the other address family.
  void me_family_fallback(int dc) noexcept;
  void me_pool_scaling(std::size_t worker, int dc, uint64_t target,
                       uint64_t clients, uint64_t up, uint64_t down,
                       uint64_t failures) noexcept;
  // Keepalive counters/gauges. me_ping_pong records one answered ping; the RTT
  // gauge is published separately by me_ping_rtt as the mean EMA of the DC's
  // ready pool members, so a single member cannot drive the DC value. Counters
  // are process-lifetime and accumulate in slot 0; the RTT gauge is
  // per-reactor and averaged across reactors in snapshot().
  void me_ping_sent(int dc) noexcept;
  void me_ping_pong(int dc, uint64_t rtt_us) noexcept;
  void me_ping_rtt(int dc, uint64_t rtt_us) noexcept;
  void me_ping_rtt(std::size_t worker, int dc, uint64_t rtt_us) noexcept;
  void clear_me_ping_rtt(std::size_t worker, int dc) noexcept;
  // Liveness windows that expired without PONG but were rescued by inbound
  // traffic, i.e. the peer is alive but ignores/delays RPC_PING.
  void me_ping_stall(int dc) noexcept;
  // Liveness windows that expired with neither PONG nor a single inbound byte:
  // the connection was declared dead and replaced.
  void me_ping_timeout(int dc) noexcept;
  void me_pending_buffer_bytes(uint64_t bytes) noexcept;
  void me_pending_buffer_bytes(std::size_t worker, uint64_t bytes) noexcept;

  struct BasicSnapshot {
    std::string build_version;
    uint64_t uptime_seconds{0};
    bool ready{false};
  };
  struct MeSnapshot {
    uint64_t me_pending_buffer_bytes{0};
    std::map<std::string, MeDcSnapshot> me_dcs;
  };

  BasicSnapshot basic_snapshot() const;
  MeSnapshot me_snapshot() const;
  UserMetricsSnapshot user_snapshot(std::string_view name) const noexcept;
  std::map<std::string, std::pair<uint64_t, int64_t>> quota_snapshot() const;
  // Same as snapshot() without copying per-user entries (for /v1/status).
  StatisticsSnapshot status_snapshot() const;

  StatisticsSnapshot snapshot() const;
  std::string prometheus_text() const;

  static std::string escape_label(std::string_view value);

 private:
  bool observe_history(const std::array<std::uint8_t, 16>& ip, bool active) noexcept;

  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// HTTP control server
// ---------------------------------------------------------------------------

// A listener either serves the management API (/v1/*, plus the deprecated
// /metrics alias for the admin token) or only the Prometheus exporter.
enum class HttpRole { api, metrics };

struct HttpOptions {
  HttpRole role{HttpRole::api};
  std::string public_host;
  uint16_t public_port{0};
  std::string tls_domain;
  // WEB proxy: links (tg://webproxy) for users allowed on it; empty hosts =
  // WEB is off.
  std::vector<std::string> web_hosts;
  std::string web_base_path;
  std::vector<std::string> web_users;  // empty = every user
  std::string web_carrier;
  // Modes the server offers (config "modes"): links are issued for these
  // only, narrowed by each user's own modes.
  uint8_t modes{kModeEe};
  std::string bind_address{"127.0.0.1"};
  uint16_t port{0};  // 0 => ephemeral, actual port from start()
  // Required; never persisted or logged by this module. Supplied by the leader
  // from the environment.
  // api role: admin token, required. Ignored by the metrics role.
  std::string bearer_token;
  // api role, optional: GET-only token; never sees /links or /metrics.
  std::string read_token;
  // metrics role, optional: when empty the listener relies on allow_networks
  // alone, which then must not be empty.
  std::string metrics_token;
  // CIDR allowlist of peer addresses ("127.0.0.0/8", "::1"). Empty => any
  // peer that holds a valid token. Refused peers get 403 before auth.
  std::vector<std::string> allow_networks;
  size_t max_body_bytes{64 * 1024};
  size_t max_header_bytes{16 * 1024};
  // Max retained HTTP connections (1..4096). Each accepted connection gets an
  // identity and an absolute pre-request deadline; over-cap accept-batch
  // survivors are shut down and answer 503. The listener is paused at the cap
  // and the kernel backlog is limited to it.
  size_t max_connections{64};
  // Absolute deadline for a connection to deliver its first complete request;
  // afterwards libevent's read/write inactivity timeout applies.
  std::chrono::milliseconds request_deadline{5000};
  double rate_limit_per_second{100.0};
  double rate_limit_burst{200.0};
  double global_rate_limit_per_second{1000.0};
  double global_rate_limit_burst{2000.0};
  size_t rate_limit_sources{256};
  // api role: pre-rendered JSON objects served by GET /v1/config and merged
  // into GET /v1/system/info. Built by the leader from Config with every token
  // and the ad_tag left out; empty means "{}".
  std::string config_json;
  std::string system_info_json;
  // api role, optional: live ad-tag override (GET/POST/DELETE /v1/ad-tag).
  // Applies a tag to the running data plane (nullopt = back to the configured
  // one) and returns false when the runtime rejected it. Nothing is persisted:
  // a restart returns to config.ad_tag. Without a hook the route answers 404.
  std::function<bool(const std::optional<std::array<uint8_t, 16>>&)> ad_tag_hook;
  // api role, optional: live media shaping (GET/PATCH/DELETE /v1/shaping).
  // Both hooks are JSON text so this library stays free of the config types.
  // shaping_view_hook returns the object served as "data" ({source,
  // effective, configured, state}). shaping_update_hook receives a PATCH body
  // object (merged onto the effective rules) or nullopt (drop the override,
  // back to the configured rules) and returns an empty string on success or
  // the validation message, answered as 400 invalid_field. Nothing is
  // persisted. Without both hooks the route answers 404.
  std::function<std::string()> shaping_view_hook;
  std::function<std::string(const std::optional<std::string>&)> shaping_update_hook;
  // api role, optional: dynamic config JSON provider for GET /v1/config (e.g.
  // updated after SIGHUP reload). When unset, static config_json is served.
  std::function<std::string()> config_view_hook;
};

class ControlServer {
 public:
  ControlServer(UserStore& store, Statistics& stats, HttpOptions options);
  ~ControlServer();
  ControlServer(const ControlServer&) = delete;
  ControlServer& operator=(const ControlServer&) = delete;

  // Binds and starts the event loop thread. Returns the bound port.
  Result<uint16_t> start();
  // Stops the loop and joins the thread. Idempotent.
  void stop() noexcept;

  bool running() const noexcept;
  uint16_t port() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace mtdd::control
