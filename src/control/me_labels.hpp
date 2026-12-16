#pragma once

#include <array>

namespace mtdd::control {
// Indexed by the ME event enums. JSON and Prometheus share these wire names.
inline constexpr std::array kMeEventLabels{
    "connect_error", "connect_timeout", "handshake_error", "handshake_timeout",
    "peer_eof", "socket_error", "protocol_error", "ping_timeout", "deferred_failure",
    "internal_error", "wait_full", "wait_timeout", "clients_lost"};
inline constexpr std::array kMeLostLabels{
    "endpoint_idle", "endpoint_deadline", "connection_failure", "other_retirement"};
inline constexpr std::array kMeOutputLabels{
    "burst_entered", "burst_drained", "budget_rejected", "limit_rejected", "allocation_rejected"};
inline constexpr std::array kMeOutputLimitLabels{
    "admission_ineligible", "rate_paused", "answer_too_large", "no_progress", "staging_headroom",
    "staging_limit", "shaping_busy", "progress_ineligible", "progress_expired", "shaping_revision",
    "users_revision", "compaction", "unspecified"};
inline constexpr std::array kMeOutputExtensionLabels{"entered", "drained"};
inline constexpr std::array kMeFirstReplyLabels{
    "sampled", "skipped", "sent", "reply_lt_1s", "reply_1_to_3s",
    "reply_3_to_7s", "reply_ge_7s", "censored", "preferred_sibling"};
}  // namespace mtdd::control
