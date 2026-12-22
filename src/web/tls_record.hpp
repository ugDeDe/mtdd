#pragma once

#include <linux/tls.h>
#include <sys/socket.h>

#include <cstdint>
#include <span>

#ifndef SOL_TLS
#define SOL_TLS 282
#endif

namespace mtdd::web::detail {

enum class TlsRead { data, close_notify, other };

// What one recvmsg() on a kernel TLS socket returned (`bytes`: the part it
// filled). A read never mixes record types, so the first type message speaks
// for all of it. MSG_CTRUNC alone is no error: kernels before 5.19 (5.4 and
// 5.10 still, 5.15 until its 2024 updates) send the type twice when a read
// takes the rest of one record and then further records, and the second copy
// finds no room.
inline TlsRead tls_read_kind(const msghdr& message, std::span<const std::uint8_t> bytes) {
    constexpr unsigned char application_data = 23, alert = 21, close_notify = 0;
    const cmsghdr* type = CMSG_FIRSTHDR(&message);
    if (type == nullptr || type->cmsg_level != SOL_TLS || type->cmsg_type != TLS_GET_RECORD_TYPE ||
        type->cmsg_len != CMSG_LEN(1))
        return TlsRead::other;
    if (*CMSG_DATA(type) == application_data) return TlsRead::data;
    if (*CMSG_DATA(type) == alert && bytes.size() == 2 && bytes[1] == close_notify) return TlsRead::close_notify;
    return TlsRead::other;
}

} // namespace mtdd::web::detail
