#include "mtdd/protocol.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace mtdd::protocol {
namespace {

// KDF uses the IPv4 address in reversed (little-endian) octet order.
std::array<std::uint8_t, 4> kdf_ipv4(const Endpoint& e) {
  return {e.address[3], e.address[2], e.address[1], e.address[0]};
}

}  // namespace

std::optional<ProtoTag> proto_tag_from_u32(std::uint32_t value) {
  switch (value) {
    case static_cast<std::uint32_t>(ProtoTag::Abridged):
      return ProtoTag::Abridged;
    case static_cast<std::uint32_t>(ProtoTag::Intermediate):
      return ProtoTag::Intermediate;
    case static_cast<std::uint32_t>(ProtoTag::Secure):
      return ProtoTag::Secure;
    default:
      return std::nullopt;
  }
}

std::string_view to_string(ProtoTag tag) {
  switch (tag) {
    case ProtoTag::Abridged:
      return "abridged";
    case ProtoTag::Intermediate:
      return "intermediate";
    case ProtoTag::Secure:
      return "secure";
  }
  return "unknown";
}

Endpoint Endpoint::v4(std::array<std::uint8_t, 4> address, std::uint16_t port) {
  Endpoint e;
  std::copy(address.begin(), address.end(), e.address.begin());
  e.port = port;
  e.ipv6 = false;
  return e;
}

Endpoint Endpoint::v6(std::array<std::uint8_t, 16> address, std::uint16_t port) {
  Endpoint e;
  e.address = address;
  e.port = port;
  e.ipv6 = true;
  return e;
}

std::array<std::uint8_t, 20> Endpoint::wire20() const {
  std::array<std::uint8_t, 20> out{};
  if (!ipv6) {
    out[10] = 0xff;
    out[11] = 0xff;
    std::copy_n(address.begin(), 4, out.begin() + 12);
  } else {
    std::copy(address.begin(), address.end(), out.begin());
  }
  out[16] = static_cast<std::uint8_t>(port);
  out[17] = static_cast<std::uint8_t>(port >> 8);
  out[18] = 0;
  out[19] = 0;
  return out;
}

void MiddleProxyKeys::wipe() {
  crypto::secure_zero(write_key);
  crypto::secure_zero(write_iv);
  crypto::secure_zero(read_key);
  crypto::secure_zero(read_iv);
}

MiddleProxyKeys derive_middle_proxy_keys(const MiddleProxyKdfInput& input) {
  if (input.secret.empty() || input.secret.size() > 392) {
    throw std::invalid_argument("middle-proxy secret must be 1..392 bytes");
  }
  if (input.server.port == 0 || input.local.port == 0) {
    throw std::invalid_argument("middle-proxy endpoints require non-zero ports");
  }
  if (input.server.ipv6 != input.local.ipv6) {
    throw std::invalid_argument("middle-proxy endpoints must use the same address family");
  }

  // str := nonce_server.nonce_client.client_timestamp.server_ip.client_port.
  //        ("SERVER"/"CLIENT").client_ip.server_port.secret.nonce_server.
  //        [client_ipv6.server_ipv6].nonce_client
  // Max length: 16+16+4+4+2+6+4+2+392+16+32+16 = 510 <= 512 bytes.
  // key := MD5(str+1)[0..12] || SHA1(str)
  // iv  := MD5(str+2)
  std::array<std::uint8_t, 512> buf{};
  std::array<std::uint8_t, 16> md5_tmp{};
  std::array<std::uint8_t, 20> sha1_tmp{};
  struct Wipe {
    std::array<std::uint8_t, 512>& buf;
    std::array<std::uint8_t, 16>& md5_tmp;
    std::array<std::uint8_t, 20>& sha1_tmp;
    ~Wipe() {
      crypto::secure_zero(buf);
      crypto::secure_zero(md5_tmp);
      crypto::secure_zero(sha1_tmp);
    }
  } wipe{buf, md5_tmp, sha1_tmp};

  std::size_t pos = 0;
  const auto write_bytes = [&](std::span<const std::uint8_t> data) {
    std::memcpy(buf.data() + pos, data.data(), data.size());
    pos += data.size();
  };
  const auto write16 = [&](std::uint16_t v) {
    buf[pos++] = static_cast<std::uint8_t>(v);
    buf[pos++] = static_cast<std::uint8_t>(v >> 8);
  };
  const auto write32 = [&](std::uint32_t v) {
    buf[pos++] = static_cast<std::uint8_t>(v);
    buf[pos++] = static_cast<std::uint8_t>(v >> 8);
    buf[pos++] = static_cast<std::uint8_t>(v >> 16);
    buf[pos++] = static_cast<std::uint8_t>(v >> 24);
  };

  constexpr std::array<std::uint8_t, 4> kZero4{};
  constexpr std::array<std::uint8_t, 6> kClientPurpose{'C', 'L', 'I', 'E', 'N', 'T'};
  constexpr std::array<std::uint8_t, 6> kServerPurpose{'S', 'E', 'R', 'V', 'E', 'R'};

  write_bytes(input.nonce_server);
  write_bytes(input.nonce_client);
  write32(input.client_timestamp);
  if (input.server.ipv6) {
    write_bytes(kZero4);
  } else {
    const auto ip = kdf_ipv4(input.server);
    write_bytes(ip);
  }
  write16(input.local.port);
  const std::size_t purpose_offset = pos;
  write_bytes(kClientPurpose);
  if (input.local.ipv6) {
    write_bytes(kZero4);
  } else {
    const auto ip = kdf_ipv4(input.local);
    write_bytes(ip);
  }
  write16(input.server.port);
  write_bytes(input.secret);
  write_bytes(input.nonce_server);
  if (input.server.ipv6) {
    write_bytes(input.local.address);
    write_bytes(input.server.address);
  }
  write_bytes(input.nonce_client);

  const auto kdf_span = std::span<const std::uint8_t>(buf).first(pos);
  MiddleProxyKeys keys;

  md5_tmp = crypto::md5(kdf_span.subspan(1));
  sha1_tmp = crypto::sha1(kdf_span);
  std::copy_n(md5_tmp.begin(), 12, keys.write_key.begin());
  std::copy(sha1_tmp.begin(), sha1_tmp.end(), keys.write_key.begin() + 12);
  keys.write_iv = crypto::md5(kdf_span.subspan(2));

  // Flip the six purpose bytes in place from CLIENT to SERVER and re-hash.
  std::copy(kServerPurpose.begin(), kServerPurpose.end(),
            buf.begin() + static_cast<std::ptrdiff_t>(purpose_offset));
  md5_tmp = crypto::md5(kdf_span.subspan(1));
  sha1_tmp = crypto::sha1(kdf_span);
  std::copy_n(md5_tmp.begin(), 12, keys.read_key.begin());
  std::copy(sha1_tmp.begin(), sha1_tmp.end(), keys.read_key.begin() + 12);
  keys.read_iv = crypto::md5(kdf_span.subspan(2));

  return keys;
}

}  // namespace mtdd::protocol
