// TCP_INFO segment counter for runtime_cases_server_hello_chop.cpp, kept in
// its own file: tcpi_segs_in is only in the kernel UAPI <linux/tcp.h>; glibc's
// <netinet/tcp.h> (2.39, Ubuntu 24.04 / CI) lacks it, and the two headers
// cannot share a translation unit with the runtime fixture.
#include <dirent.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>
#include <cstdlib>

namespace mtdd_test {

std::uint32_t tcp_segments_in(int fd) {
    tcp_info info{};
    socklen_t length = sizeof(info);
    if (::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length) != 0) return 0;
    return info.tcpi_segs_in;
}

std::uint32_t tcp_data_segments_out(int fd) {
    tcp_info info{};
    socklen_t length = sizeof(info);
    if (::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length) != 0) return 0;
    return info.tcpi_data_segs_out;
}

namespace {

std::uint16_t port_of(const sockaddr_storage& address) {
    return address.ss_family == AF_INET ? ntohs(reinterpret_cast<const sockaddr_in&>(address).sin_port)
         : address.ss_family == AF_INET6 ? ntohs(reinterpret_cast<const sockaddr_in6&>(address).sin6_port)
                                         : 0;
}

}  // namespace

// The daemon (in this process) holds the other end of `client_fd`: its fd, or -1.
int accepted_fd(int client_fd, std::uint16_t daemon_port) {
    sockaddr_storage local{};
    socklen_t length = sizeof(local);
    if (::getsockname(client_fd, reinterpret_cast<sockaddr*>(&local), &length) != 0) return -1;
    const auto client_port = port_of(local);
    DIR* dir = ::opendir("/proc/self/fd");
    if (dir == nullptr) return -1;
    int found = -1;
    while (const dirent* entry = ::readdir(dir)) {
        char* end = nullptr;
        const long fd = std::strtol(entry->d_name, &end, 10);
        if (end == entry->d_name || *end != '\0' || fd == client_fd) continue;
        sockaddr_storage mine{}, peer{};
        socklen_t mine_length = sizeof(mine), peer_length = sizeof(peer);
        if (::getsockname(static_cast<int>(fd), reinterpret_cast<sockaddr*>(&mine), &mine_length) != 0 ||
            ::getpeername(static_cast<int>(fd), reinterpret_cast<sockaddr*>(&peer), &peer_length) != 0) {
            continue;
        }
        if (port_of(mine) == daemon_port && port_of(peer) == client_port) {
            found = static_cast<int>(fd);
            break;
        }
    }
    ::closedir(dir);
    return found;
}

}  // namespace mtdd_test
