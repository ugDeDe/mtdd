#include "http_internal.hpp"

#include <arpa/inet.h>
#include <event2/http.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <string_view>

namespace mtdd::control::detail {
namespace {

uint64_t mix64(uint64_t value) {
  value ^= value >> 30;
  value *= 0xbf58476d1ce4e5b9ull;
  value ^= value >> 27;
  value *= 0x94d049bb133111ebull;
  value ^= value >> 31;
  return value;
}

}  // namespace

void TokenBucket::configure(double rate, double burst) {
  rate_ = rate > 0.0 ? rate : 0.0;
  burst_ = burst > 0.0 ? burst : 0.0;
  tokens_ = burst_;
  last_ = SteadyClock::time_point{};
  initialized_ = false;
}

void TokenBucket::refill(SteadyClock::time_point now) {
  if (!initialized_) {
    initialized_ = true;
    last_ = now;
    return;
  }
  const double elapsed =
      std::chrono::duration<double>(now - last_).count();
  if (elapsed > 0.0) {
    tokens_ = std::min(burst_, tokens_ + elapsed * rate_);
    last_ = now;
  }
}

bool TokenBucket::allow(SteadyClock::time_point now) {
  refill(now);
  if (tokens_ < 1.0) return false;
  tokens_ -= 1.0;
  return true;
}

SourceRateLimiter::SourceRateLimiter(size_t capacity, double rate, double burst)
    : entries_(std::max<size_t>(capacity, 1)),
      capacity_(std::max<size_t>(capacity, 1)),
      rate_(rate > 0.0 ? rate : 0.0),
      burst_(burst > 0.0 ? burst : 0.0) {
  index_.reserve(capacity_);
}

void SourceRateLimiter::move_to_front(size_t idx) noexcept {
  if (idx == head_) return;
  Entry& node = entries_[idx];
  if (node.prev != kNone) entries_[node.prev].next = node.next;
  if (node.next != kNone) entries_[node.next].prev = node.prev;
  if (idx == tail_) tail_ = node.prev;
  node.prev = kNone;
  node.next = head_;
  if (head_ != kNone) entries_[head_].prev = idx;
  head_ = idx;
  if (tail_ == kNone) tail_ = idx;
}

bool SourceRateLimiter::allow(uint64_t key, SteadyClock::time_point now) {
  if (const auto it = index_.find(key); it != index_.end()) {
    const size_t idx = it->second;
    Entry& entry = entries_[idx];
    const double elapsed =
        std::chrono::duration<double>(now - entry.last).count();
    if (elapsed > 0.0) {
      entry.tokens = std::min(burst_, entry.tokens + elapsed * rate_);
      entry.last = now;
    }
    move_to_front(idx);
    if (entry.tokens < 1.0) return false;
    entry.tokens -= 1.0;
    return true;
  }

  size_t slot = 0;
  if (used_ < capacity_) {
    slot = used_++;
    Entry& entry = entries_[slot];
    entry.prev = kNone;
    entry.next = head_;
    if (head_ != kNone) entries_[head_].prev = slot;
    head_ = slot;
    if (tail_ == kNone) tail_ = slot;
  } else {
    // Bounded O(1) eviction: replace the least recently used entry at tail_.
    slot = tail_;
    index_.erase(entries_[slot].key);
    move_to_front(slot);
  }
  Entry& target = entries_[slot];
  target.key = key;
  target.tokens = burst_ - 1.0;  // first request consumes one token
  target.last = now;
  index_.emplace(key, slot);
  return burst_ >= 1.0;
}

uint64_t hash_ipv4(uint32_t host_order_addr) noexcept {
  return mix64(static_cast<uint64_t>(host_order_addr) | 0x100000000ull);
}

uint64_t hash_ipv6(const uint8_t bytes[16]) noexcept {
  // Collapse IPv4-mapped IPv6 (::ffff:a.b.c.d) onto its IPv4 bucket.
  bool mapped = true;
  for (size_t i = 0; i < 10; ++i) {
    if (bytes[i] != 0) {
      mapped = false;
      break;
    }
  }
  if (mapped && bytes[10] == 0xff && bytes[11] == 0xff) {
    uint32_t addr = 0;
    std::memcpy(&addr, bytes + 12, 4);
    return hash_ipv4(ntohl(addr));
  }
  // Bucket native IPv6 peers by /64 prefix so a single /64 cannot evade limits.
  uint64_t prefix = 0;
  std::memcpy(&prefix, bytes, 8);
  return mix64(prefix) ^ mix64(0x200000000ull);
}

uint64_t peer_key(evhttp_request* request) {
  if (request != nullptr) {
    evhttp_connection* connection = evhttp_request_get_connection(request);
    if (connection != nullptr) {
      const struct sockaddr* address = evhttp_connection_get_addr(connection);
      if (address != nullptr) {
        if (address->sa_family == AF_INET) {
          const auto* v4 = reinterpret_cast<const sockaddr_in*>(address);
          return hash_ipv4(ntohl(v4->sin_addr.s_addr));
        }
        if (address->sa_family == AF_INET6) {
          const auto* v6 = reinterpret_cast<const sockaddr_in6*>(address);
          return hash_ipv6(v6->sin6_addr.s6_addr);
        }
      }
      char* host = nullptr;
      ev_uint16_t port = 0;
      evhttp_connection_get_peer(connection, &host, &port);
      if (host != nullptr) {
        in_addr v4{};
        if (::inet_pton(AF_INET, host, &v4) == 1) {
          return hash_ipv4(ntohl(v4.s_addr));
        }
        in6_addr v6{};
        if (::inet_pton(AF_INET6, host, &v6) == 1) {
          return hash_ipv6(v6.s6_addr);
        }
        // The peer string is bounded by libevent's address formatting.
        std::string_view value(host);
        uint64_t hash = 1469598103934665603ull;
        for (char c : value) {
          hash ^= static_cast<unsigned char>(c);
          hash *= 1099511628211ull;
        }
        return mix64(hash | 0x300000000ull);
      }
    }
  }
  return mix64(0x400000000ull);
}

}  // namespace mtdd::control::detail
