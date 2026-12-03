// TCP_INFO segment counter for runtime_cases_server_hello_chop.cpp, kept in
// its own file: tcpi_segs_in is only in the kernel UAPI <linux/tcp.h>; glibc's
// <netinet/tcp.h> (2.39, Ubuntu 24.04 / CI) lacks it, and the two headers
// cannot share a translation unit with the runtime fixture.
#include <linux/tcp.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>

namespace mtdd_test {

std::uint32_t tcp_segments_in(int fd) {
    tcp_info info{};
    socklen_t length = sizeof(info);
    if (::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length) != 0) return 0;
    return info.tcpi_segs_in;
}

}  // namespace mtdd_test
