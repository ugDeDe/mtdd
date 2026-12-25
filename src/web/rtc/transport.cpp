#include "transport.hpp"

#include "mtdd/io.hpp"

#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <usrsctp.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <deque>
#include <mutex>
#include <stdexcept>
#include <system_error>

namespace mtdd::web::rtc {
namespace {

constexpr std::uint16_t kSctpPort = 5000;
constexpr int kDatagram = 1200;
constexpr int kMaxDtlsWrite = 2048;
constexpr std::size_t kDtlsReadBuffer = 16384;
constexpr int kSctpMtu = 1100;
constexpr std::uint32_t kSctpInitialWindow = 10;  // packets
// Kernel buffers of each shared UDP socket: every association on the port
// shares them, so the 208 KiB default drops bursts. Capped by
// net.core.rmem_max/wmem_max unless the process has CAP_NET_ADMIN.
constexpr int kUdpBuffer = 4 << 20;
constexpr std::size_t kPacketQueue = 512;
constexpr std::uint32_t kBinaryPpid = 53;
constexpr auto kConnectTimeout = std::chrono::seconds(15);
constexpr auto kConsentTimeout = std::chrono::seconds(35);
constexpr auto kCertRotateInterval = std::chrono::hours(24 * 15);

template <typename T, auto Free>
using Handle = std::unique_ptr<T, decltype(Free)>;

sockaddr_in sockaddr_for(Address address) {
    sockaddr_in out{};
    out.sin_family = AF_INET;
    out.sin_port = htons(address.port);
    out.sin_addr.s_addr = htonl(address.ip);
    return out;
}

std::string random_ice(std::size_t size) {
    std::string result(size, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(result.data()), static_cast<int>(size)) != 1)
        throw std::runtime_error("WebRTC ICE randomness failed");
    for (char& byte : result) byte = kOwnerCharacters[static_cast<unsigned char>(byte) & 63U];
    return result;
}

struct DatagramBio {
    std::vector<Udp*> sockets;
    std::optional<Path> path;  // where DTLS goes: the selected path
    std::span<const std::uint8_t> incoming;
    std::array<unsigned char, 24> cookie{};
    bool peek{false};
};

int bio_read(BIO* bio, char* output, int size) {
    auto& io = *static_cast<DatagramBio*>(BIO_get_data(bio));
    BIO_clear_retry_flags(bio);
    if (io.incoming.empty()) {
        BIO_set_retry_read(bio);
        return -1;
    }
    if (size <= 0 || !output) return -1;
    const auto count = std::min(io.incoming.size(), static_cast<std::size_t>(size));
    std::memcpy(output, io.incoming.data(), count);
    if (!io.peek) io.incoming = {};
    return static_cast<int>(count);
}

int bio_write(BIO* bio, const char* input, int size) {
    auto& io = *static_cast<DatagramBio*>(BIO_get_data(bio));
    BIO_clear_retry_flags(bio);
    if (!io.path || io.path->socket >= io.sockets.size() || size <= 0 || size > kMaxDtlsWrite) return -1;
    // UDP loss (including a full kernel send buffer) is recovered by DTLS/SCTP.
    io.sockets[io.path->socket]->send({reinterpret_cast<const std::uint8_t*>(input), static_cast<std::size_t>(size)},
                                      io.path->address);
    return size;
}

long bio_ctrl(BIO* bio, int command, long number, void*) {
    auto& io = *static_cast<DatagramBio*>(BIO_get_data(bio));
    switch (command) {
        case BIO_CTRL_FLUSH:
        case BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT:
        case BIO_CTRL_DGRAM_SET_MTU:
            return 1;
        case BIO_CTRL_DGRAM_QUERY_MTU:
        case BIO_CTRL_DGRAM_GET_MTU:
        case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
            return kDatagram;
        case BIO_CTRL_DGRAM_GET_MTU_OVERHEAD:
            return 28;
        case BIO_CTRL_DGRAM_SET_PEEK_MODE:
            io.peek = number != 0;
            return 1;
        case BIO_CTRL_PENDING:
            return static_cast<long>(io.incoming.size());
        default:
            return 0;
    }
}

int make_cookie(SSL* ssl, unsigned char* output, unsigned int* size) {
    const auto& cookie = static_cast<DatagramBio*>(BIO_get_data(SSL_get_rbio(ssl)))->cookie;
    std::copy(cookie.begin(), cookie.end(), output);
    *size = static_cast<unsigned int>(cookie.size());
    return 1;
}

int verify_cookie(SSL* ssl, const unsigned char* bytes, unsigned int size) {
    const auto& cookie = static_cast<DatagramBio*>(BIO_get_data(SSL_get_rbio(ssl)))->cookie;
    return size == cookie.size() && CRYPTO_memcmp(bytes, cookie.data(), size) == 0;
}

bool digest(X509* cert, Fingerprint& fingerprint) {
    unsigned size = 0;
    return cert && X509_digest(cert, EVP_sha256(), fingerprint.data(), &size) == 1 && size == fingerprint.size();
}

Handle<X509, X509_free> certificate(EVP_PKEY* key) {
    Handle<X509, X509_free> cert(X509_new(), X509_free);
    if (!cert || X509_set_version(cert.get(), 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) != 1 ||
        !X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) ||
        !X509_gmtime_adj(X509_getm_notAfter(cert.get()), 30L * 24 * 3600) ||
        X509_set_pubkey(cert.get(), key) != 1) return {nullptr, X509_free};
    X509_NAME* name = X509_get_subject_name(cert.get());
    constexpr unsigned char common_name[] = "mtdd";
    if (!name || X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, common_name, -1, -1, 0) != 1 ||
        X509_set_issuer_name(cert.get(), name) != 1 || !X509_sign(cert.get(), key, EVP_sha256()))
        return {nullptr, X509_free};
    return cert;
}

// usrsctp's global callbacks may run during another reactor's timer call.
// The lock covers its entry points; the callback only queues plaintext.
std::mutex sctp_mutex;
Clock::time_point last_sctp_tick;
std::atomic<std::int64_t> last_sctp_tick_ns{0};
std::once_flag sctp_init;
using Packets = std::deque<Bytes>;

struct CertBundle {
    Handle<SSL_CTX, SSL_CTX_free> ctx{SSL_CTX_new(DTLS_server_method()), SSL_CTX_free};
    Fingerprint fingerprint{};
    Clock::time_point created{};
};

std::shared_ptr<CertBundle> make_cert_bundle(Clock::time_point now) {
    auto bundle = std::make_shared<CertBundle>();
    bundle->created = now;
    Handle<EVP_PKEY, EVP_PKEY_free> key(EVP_EC_gen("P-256"), EVP_PKEY_free);
    const auto cert = key ? certificate(key.get()) : Handle<X509, X509_free>{nullptr, X509_free};
    auto* ctx = bundle->ctx.get();
    if (!ctx || !cert || !digest(cert.get(), bundle->fingerprint) ||
        SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION) != 1 ||
        SSL_CTX_use_certificate(ctx, cert.get()) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key.get()) != 1 ||
        // Some WebRTC stacks require the DTLS extension even for data-only SDP.
        SSL_CTX_set_tlsext_use_srtp(ctx, "SRTP_AES128_CM_SHA1_80") != 0)
        throw std::runtime_error("WebRTC DTLS setup failed");
    SSL_CTX_set_options(ctx, SSL_OP_NO_QUERY_MTU | SSL_OP_COOKIE_EXCHANGE | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       [](int, X509_STORE_CTX*) { return 1; });  // verify against the offer after handshake
    SSL_CTX_set_cookie_generate_cb(ctx, make_cookie);
    SSL_CTX_set_cookie_verify_cb(ctx, verify_cookie);
    return bundle;
}

// Peers with packets queued since their reactor last looked, per owner
// (kOwnerCharacters indexes owners). Guarded by sctp_mutex.
using ReadyList = std::vector<Peer*>;

struct Sctp {
    struct socket* listener{nullptr};
    struct socket* conn{nullptr};
    Packets outgoing;
    Bytes partial;
    bool registered{false};
    bool peer_closed{false};  // the last failed send met a closed association
    // The owner's ready list and this peer's entry in it (sctp_mutex).
    ReadyList* ready{nullptr};
    Peer* peer{nullptr};
    bool listed{false};

    ~Sctp() {
        const std::lock_guard lock{sctp_mutex};
        if (conn) usrsctp_close(conn);
        if (listener) usrsctp_close(listener);
        if (registered) usrsctp_deregister_address(this);
        // Last: closing may still have queued an ABORT (and listed us).
        if (listed && ready) std::erase(*ready, peer);
    }

    // buffer: SO_SNDBUF and SO_RCVBUF of the listener; the association it
    // accepts inherits them, and the receive one sets the window it offers.
    bool listen(int buffer) {
        const std::lock_guard lock{sctp_mutex};
        usrsctp_register_address(this);
        registered = true;
        listener = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, nullptr, nullptr, 0, nullptr);
        if (!listener || usrsctp_set_non_blocking(listener, 1) != 0) return false;
        sctp_paddrparams path{};
        path.spp_address.ss_family = AF_CONN;
        path.spp_flags = SPP_PMTUD_DISABLE;
        path.spp_pathmtu = kSctpMtu;
        if (usrsctp_setsockopt(listener, IPPROTO_SCTP, SCTP_PEER_ADDR_PARAMS, &path, sizeof(path)) < 0)
            return false;
        const int yes = 1;
        if (usrsctp_setsockopt(listener, IPPROTO_SCTP, SCTP_RECVRCVINFO, &yes, sizeof(yes)) < 0)
            return false;
        if (usrsctp_setsockopt(listener, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)) < 0 ||
            usrsctp_setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer)) < 0)
            return false;
        const linger abortive{1, 0};
        if (usrsctp_setsockopt(listener, SOL_SOCKET, SO_LINGER, &abortive, sizeof(abortive)) < 0)
            return false;
        sockaddr_conn address{};
        address.sconn_family = AF_CONN;
        address.sconn_port = htons(kSctpPort);
        address.sconn_addr = this;
        return usrsctp_bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0 &&
               usrsctp_listen(listener, 1) == 0;
    }

    bool input(std::span<const std::uint8_t> packet, std::uint16_t remote_port) {
        if (packet.size() < 12 ||
            (packet[0] << 8 | packet[1]) != remote_port ||
            (packet[2] << 8 | packet[3]) != kSctpPort) return false;
        const std::lock_guard lock{sctp_mutex};
        usrsctp_conninput(this, packet.data(), packet.size(), 0);
        if (conn) return true;
        conn = usrsctp_accept(listener, nullptr, nullptr);
        if (!conn) return errno == EAGAIN || errno == EWOULDBLOCK;
        return usrsctp_set_non_blocking(conn, 1) == 0;
    }

    Peer::Send send(std::span<const std::uint8_t> data) {
        const std::lock_guard lock{sctp_mutex};
        if (!conn) return Peer::Send::blocked;
        sctp_sndinfo info{};
        info.snd_ppid = htonl(kBinaryPpid);
        const auto sent = usrsctp_sendv(conn, data.data(), data.size(), nullptr, 0, &info, sizeof(info),
                                        SCTP_SENDV_SNDINFO, 0);
        if (sent == static_cast<ssize_t>(data.size())) return Peer::Send::sent;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return Peer::Send::blocked;
        peer_closed = sent < 0 && (errno == ECONNRESET || errno == EPIPE);
        return Peer::Send::failed;
    }

    // 1: a message; 0: nothing yet; -1: error; -2: the browser closed the
    // association (shutdown or abort).
    int receive(Bytes& message) {
        const std::lock_guard lock{sctp_mutex};
        if (!conn) return 0;
        // Only the prefix written by recvv is consumed, including on partial reads.
        std::array<std::uint8_t, 4096> bytes;
        for (;;) {
            sctp_rcvinfo info{};
            socklen_t length = sizeof(info);
            unsigned type = 0;
            int flags = 0;
            const auto count = usrsctp_recvv(conn, bytes.data(), bytes.size(), nullptr, nullptr,
                                            &info, &length, &type, &flags);
            if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
            if (count == 0 || (count < 0 && errno == ECONNRESET)) return -2;
            if (count < 0 || type != SCTP_RECVV_RCVINFO || info.rcv_sid != 0 ||
                ntohl(info.rcv_ppid) != kBinaryPpid || (info.rcv_flags & SCTP_UNORDERED) != 0)
                return -1;
            if (static_cast<std::size_t>(count) > kMaxMessage - partial.size()) return -1;
            partial.insert(partial.end(), bytes.begin(), bytes.begin() + count);
            if ((flags & MSG_EOR) == 0) continue;
            message.swap(partial);
            partial.clear();
            return 1;
        }
    }
};

// usrsctp's output callback; `address` is the association's Sctp. Runs under
// sctp_mutex, also from another reactor's Context::tick().
int sctp_output(void* address, void* buffer, std::size_t size, std::uint8_t, std::uint8_t) {
    auto& sctp = *static_cast<Sctp*>(address);
    auto& queue = sctp.outgoing;
    if (size > static_cast<std::size_t>(kMaxDtlsWrite) || queue.size() >= kPacketQueue) return ENOBUFS;
    try {
        const auto* first = static_cast<const std::uint8_t*>(buffer);
        queue.emplace_back(first, first + size);
    } catch (const std::bad_alloc&) {
        return ENOMEM;
    }
    if (!sctp.listed && sctp.ready) {
        // Without the entry the packet still leaves at the owner's next
        // visit of this peer; only the prompt flush is lost.
        try {
            sctp.ready->push_back(sctp.peer);
            sctp.listed = true;
        } catch (const std::bad_alloc&) {
        }
    }
    return 0;
}

}  // namespace

struct Udp::Impl {
    io::UniqueFd fd;
    std::uint16_t port{0};
};

Udp::Udp(std::string_view ip, std::uint16_t port) : impl_(std::make_unique<Impl>()) {
    impl_->fd.reset(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!impl_->fd) throw std::system_error(errno, std::generic_category(), "create WebRTC UDP socket");
    auto address = sockaddr_for({0, port});
    if (::inet_pton(AF_INET, std::string(ip).c_str(), &address.sin_addr) != 1)
        throw std::invalid_argument("web.rtc_listen requires an IPv4 address");
    auto size = static_cast<socklen_t>(sizeof(address));
    if (::bind(fd(), reinterpret_cast<const sockaddr*>(&address), size) != 0 ||
        ::getsockname(fd(), reinterpret_cast<sockaddr*>(&address), &size) != 0)
        throw std::system_error(errno, std::generic_category(), "bind WebRTC UDP socket");
    impl_->port = ntohs(address.sin_port);
    for (const auto [force, plain] : {std::pair{SO_RCVBUFFORCE, SO_RCVBUF}, std::pair{SO_SNDBUFFORCE, SO_SNDBUF}}) {
        if (::setsockopt(fd(), SOL_SOCKET, force, &kUdpBuffer, sizeof(kUdpBuffer)) != 0)
            (void)::setsockopt(fd(), SOL_SOCKET, plain, &kUdpBuffer, sizeof(kUdpBuffer));
    }
}

Udp::~Udp() = default;
int Udp::fd() const { return impl_->fd.get(); }
std::uint16_t Udp::port() const { return impl_->port; }

std::size_t Udp::receive(std::span<std::uint8_t> buffer, Address& from) {
    sockaddr_in address{};
    auto size = static_cast<socklen_t>(sizeof(address));
    const auto count = ::recvfrom(fd(), buffer.data(), buffer.size(), MSG_TRUNC,
                                  reinterpret_cast<sockaddr*>(&address), &size);
    if (count < 0) return 0;
    from = {ntohl(address.sin_addr.s_addr), ntohs(address.sin_port)};
    return static_cast<std::size_t>(count);
}

std::size_t Udp::receive_batch(std::span<ReceivedPacket> batch) {
    const std::size_t count = std::min<std::size_t>(batch.size(), 64);
    if (count == 0) return 0;
    std::array<mmsghdr, 64> msgs{};
    std::array<iovec, 64> iovs{};
    std::array<sockaddr_in, 64> addrs{};
    for (std::size_t i = 0; i < count; ++i) {
        iovs[i].iov_base = batch[i].data.data();
        iovs[i].iov_len = batch[i].data.size();
        msgs[i].msg_hdr.msg_name = &addrs[i];
        msgs[i].msg_hdr.msg_namelen = sizeof(addrs[i]);
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
    const int got = ::recvmmsg(fd(), msgs.data(), static_cast<unsigned int>(count), MSG_DONTWAIT | MSG_TRUNC, nullptr);
    if (got <= 0) return 0;
    const auto received = static_cast<std::size_t>(got);
    for (std::size_t i = 0; i < received; ++i) {
        batch[i].from = {ntohl(addrs[i].sin_addr.s_addr), ntohs(addrs[i].sin_port)};
        batch[i].size = (msgs[i].msg_hdr.msg_flags & MSG_TRUNC) != 0
                            ? batch[i].data.size() + 1
                            : static_cast<std::size_t>(msgs[i].msg_len);
    }
    return received;
}

void Udp::send(std::span<const std::uint8_t> packet, Address to) {
    const auto address = sockaddr_for(to);
    (void)::sendto(fd(), packet.data(), packet.size(), 0, reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address));
}

struct Context::Impl {
    Handle<BIO_METHOD, BIO_meth_free> bio{BIO_meth_new(BIO_TYPE_DGRAM, "mtdd datagram"), BIO_meth_free};
    mutable std::mutex cert_mutex;
    std::shared_ptr<const CertBundle> bundle;
    int sctp_buffer{1 << 20};
    std::array<ReadyList, kOwnerCharacters.size()> ready;  // sctp_mutex

    std::shared_ptr<const CertBundle> current_bundle(Clock::time_point now) {
        std::unique_lock lock{cert_mutex};
        if (bundle && now - bundle->created < kCertRotateInterval) return bundle;
        lock.unlock();
        auto fresh = make_cert_bundle(now);
        lock.lock();
        if (!bundle || now - bundle->created >= kCertRotateInterval) bundle = std::move(fresh);
        return bundle;
    }
};

Context::Context(std::size_t sctp_buffer) : impl_(std::make_unique<Impl>()) {
    impl_->sctp_buffer = static_cast<int>(std::clamp<std::size_t>(sctp_buffer, 64 << 10, 64 << 20));
    auto& bio = impl_->bio;
    if (!bio || BIO_meth_set_read(bio.get(), bio_read) != 1 || BIO_meth_set_write(bio.get(), bio_write) != 1 ||
        BIO_meth_set_ctrl(bio.get(), bio_ctrl) != 1)
        throw std::runtime_error("WebRTC DTLS setup failed");
    impl_->bundle = make_cert_bundle(Clock::now());
    std::call_once(sctp_init, [] {
        usrsctp_init_nothreads(0, sctp_output, nullptr);
        // The default RFC 2581 control halves the window on a loss and then
        // grows it by one 1100-byte packet per RTT: on lossy mobile paths
        // around 100 ms a channel saws between ~1 and ~2.4 MB/s. H-TCP
        // regrows the window much faster after a loss; a 10-packet initial
        // window (RFC 6928) shortens the start.
        usrsctp_sysctl_set_sctp_default_cc_module(SCTP_CC_HTCP);
        usrsctp_sysctl_set_sctp_initial_cwnd(kSctpInitialWindow);
    });
}

Context::~Context() = default;
Fingerprint Context::fingerprint() const {
    const std::lock_guard lock{impl_->cert_mutex};
    return impl_->bundle->fingerprint;
}

void Context::tick(Clock::time_point now) {
    const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    const auto prev_ns = last_sctp_tick_ns.load(std::memory_order_relaxed);
    if (prev_ns != 0 && now_ns - prev_ns < 15'000'000) return;
    const std::lock_guard lock{sctp_mutex};
    if (last_sctp_tick == Clock::time_point{}) {
        last_sctp_tick = now;
        last_sctp_tick_ns.store(now_ns, std::memory_order_relaxed);
        return;
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_sctp_tick);
    if (elapsed.count() < 15) return;
    last_sctp_tick = now;
    last_sctp_tick_ns.store(now_ns, std::memory_order_relaxed);
    usrsctp_handle_timers(static_cast<std::uint32_t>(std::min<std::int64_t>(elapsed.count(), 60000)));
}

Paths::Change Paths::checked(Path from, bool nominated, bool may_add, Clock::time_point now) {
    Change change;
    auto found = std::ranges::find(entries_, from, &Entry::path);
    if (found == entries_.end()) {
        if (!may_add) return change;
        if (entries_.size() >= kMax) {
            // The least recently checked path that is not the selected one.
            auto victim = entries_.end();
            for (auto it = entries_.begin(); it != entries_.end(); ++it) {
                if (selected_ && it->path == *selected_) continue;
                if (victim == entries_.end() || it->seen < victim->seen) victim = it;
            }
            change.evicted = victim->path;
            entries_.erase(victim);
        }
        entries_.push_back({from, now});
        change.added = true;
    } else {
        found->seen = now;
    }
    if (nominated) select(from, now, now, change);
    if (selected_ && *selected_ == from) consent_ = now;
    return change;
}

std::optional<Paths::Change> Paths::received(Path from, Clock::time_point now) {
    const auto found = std::ranges::find(entries_, from, &Entry::path);
    if (found == entries_.end()) return std::nullopt;
    Change change;
    // RFC 7675: DTLS never refreshes consent; moving to another checked path
    // carries over that path's last authenticated STUN check time.
    select(from, now, found->seen, change);
    return change;
}

void Paths::select(Path path, Clock::time_point now, Clock::time_point checked_at, Change& change) {
    if (selected_ && *selected_ == path) return;
    if (selected_) {
        change.moved = true;
    } else {
        change.selected = true;
        selected_at_ = now;
    }
    selected_ = path;
    consent_ = checked_at;
}

bool Paths::known(Path path) const { return std::ranges::find(entries_, path, &Entry::path) != entries_.end(); }

std::vector<Path> Paths::all() const {
    std::vector<Path> result;
    result.reserve(entries_.size());
    for (const auto& entry : entries_) result.push_back(entry.path);
    return result;
}

struct Peer::Impl {
    Impl(std::vector<Udp*> sockets, std::shared_ptr<const CertBundle> cert_bundle, const Offer& offer,
         std::size_t owner, Clock::time_point now)
        : bio{std::move(sockets), {}, {}, {}, false}, bundle(std::move(cert_bundle)),
          ssl(SSL_new(bundle->ctx.get()), SSL_free),
          local_ufrag(random_ice(16)), local_password(random_ice(24)),
          remote_fingerprint(offer.fingerprint), remote_port(offer.port), created(now) {
        local_ufrag.front() = kOwnerCharacters.at(owner);
        username = local_ufrag + ":" + offer.ufrag;
    }

    DatagramBio bio;
    std::shared_ptr<const CertBundle> bundle;
    Handle<SSL, SSL_free> ssl;
    int sctp_buffer{1 << 20};
    std::string local_ufrag;
    std::string local_password;
    std::string username;
    Fingerprint remote_fingerprint;
    std::uint16_t remote_port;
    Clock::time_point created;
    Paths paths;
    bool ready{false};
    Failure failure{Failure::none};
    Sctp sctp;

    ~Impl() {
        if (ready && failure == Failure::none) {
            ERR_clear_error();
            (void)SSL_shutdown(ssl.get());
        }
    }

    bool failed() const { return failure != Failure::none; }
    void fail(Failure why) {
        if (failure == Failure::none) failure = why;
    }

    // Returns true only when DTLS actually progressed (handshake state advanced
    // or SSL_read yielded authenticated plaintext).
    bool drive(bool flush_after = true) {
        if (failed() || !bio.path) return false;
        bool progressed = false;
        if (!ready) {
            const auto before_state = SSL_get_state(ssl.get());
            ERR_clear_error();
            const int result = SSL_accept(ssl.get());
            if (result != 1) {
                const auto after_state = SSL_get_state(ssl.get());
                read_error(result);
                if (!failed() && after_state != before_state && after_state != TLS_ST_SR_CLNT_HELLO) {
                    progressed = true;
                }
                return progressed;
            }
            Fingerprint actual{};
            if (!digest(SSL_get0_peer_certificate(ssl.get()), actual) ||
                CRYPTO_memcmp(actual.data(), remote_fingerprint.data(), actual.size()) != 0) {
                fail(Failure::dtls);
                return false;
            }
            if (!sctp.listen(sctp_buffer)) {
                fail(Failure::sctp);
                return false;
            }
            ready = true;
            progressed = true;
        }
        std::array<std::uint8_t, kDtlsReadBuffer> packet{};
        for (;;) {
            ERR_clear_error();
            const int result = SSL_read(ssl.get(), packet.data(), static_cast<int>(packet.size()));
            if (result <= 0) {
                read_error(result);
                break;
            }
            progressed = true;
            if (!sctp.input(std::span{packet}.first(static_cast<std::size_t>(result)), remote_port)) {
                fail(Failure::sctp);
                break;
            }
        }
        if (flush_after) flush();
        return progressed;
    }

    void read_error(int result) {
        const int error = SSL_get_error(ssl.get(), result);
        if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return;
        fail(error == SSL_ERROR_ZERO_RETURN ? Failure::closed : Failure::dtls);
    }

    void flush() {
        if (!ready || failed()) return;
        // Timer callbacks can enqueue from another reactor. Check under the
        // lock before allocating a temporary deque on every idle tick/poll.
        std::unique_lock lock{sctp_mutex};
        if (sctp.outgoing.empty()) return;
        Packets packets;
        packets.swap(sctp.outgoing);
        lock.unlock();
        for (const auto& packet : packets) {
            const auto count = static_cast<int>(packet.size());
            if (SSL_write(ssl.get(), packet.data(), count) != count) {
                fail(Failure::dtls);
                break;
            }
        }
    }
};

Peer::Peer(Context& context, std::vector<Udp*> sockets, const Offer& offer, std::size_t owner,
           Clock::time_point now)
    : impl_(std::make_unique<Impl>(std::move(sockets), context.impl_->current_bundle(now), offer, owner, now)) {
    impl_->sctp_buffer = context.impl_->sctp_buffer;
    impl_->sctp.peer = this;
    impl_->sctp.ready = &context.impl_->ready.at(owner);
    auto& peer = *impl_;
    if (!peer.ssl || RAND_bytes(peer.bio.cookie.data(), static_cast<int>(peer.bio.cookie.size())) != 1)
        throw std::runtime_error("create WebRTC DTLS peer failed");
    BIO* bio = BIO_new(context.impl_->bio.get());
    if (!bio) throw std::runtime_error("create WebRTC datagram BIO failed");
    BIO_set_data(bio, &peer.bio);
    BIO_set_init(bio, 1);
    SSL_set_bio(peer.ssl.get(), bio, bio);
    SSL_set_mtu(peer.ssl.get(), kDatagram);
    SSL_set_accept_state(peer.ssl.get());
}

Peer::~Peer() = default;

void Context::take_ready(std::size_t owner, std::vector<Peer*>& out) {
    out.clear();
    if (owner >= impl_->ready.size()) return;
    const std::lock_guard lock{sctp_mutex};
    out.swap(impl_->ready[owner]);
    for (Peer* peer : out) peer->impl_->sctp.listed = false;
}
const std::string& Peer::ufrag() const { return impl_->local_ufrag; }
const std::string& Peer::password() const { return impl_->local_password; }
const Fingerprint& Peer::fingerprint() const { return impl_->bundle->fingerprint; }
const Paths& Peer::paths() const { return impl_->paths; }
bool Peer::failed() const { return impl_->failed(); }
Peer::Failure Peer::failure() const { return impl_->failure; }

Peer::Checked Peer::binding(std::span<const std::uint8_t> packet, const Binding& request, Path from,
                            bool may_add, Clock::time_point now) {
    auto& peer = *impl_;
    if (peer.failed() || from.socket >= peer.bio.sockets.size() || request.username != peer.username ||
        !authenticate(packet, request, peer.local_password))
        return {};
    const auto response = binding_response(packet, from.address.ip, from.address.port, peer.local_password);
    if (response.empty() || response.size() > packet.size()) return {};
    peer.bio.sockets[from.socket]->send(response, from.address);
    Checked result{true, peer.paths.checked(from, request.nominated, may_add, now)};
    peer.bio.path = peer.paths.selected();
    return result;
}

std::optional<Paths::Change> Peer::datagram(std::span<const std::uint8_t> packet, Path from,
                                            Clock::time_point now) {
    auto& peer = *impl_;
    if (peer.failed() || !peer.paths.known(from)) return std::nullopt;
    const auto saved_path = peer.bio.path;
    if (!peer.ready) {
        // Handshake replies (including stateless HelloVerifyRequest) go back to `from`.
        peer.bio.path = from;
    } else {
        // Keep established replies on the currently selected path until DTLS authenticates `packet`.
        peer.bio.path = peer.paths.selected();
    }
    peer.bio.incoming = packet;
    const bool progressed = peer.drive(false);
    peer.bio.incoming = {};
    if (!progressed) {
        peer.bio.path = saved_path;
        peer.flush();
        return std::nullopt;
    }
    const auto change = peer.paths.received(from, now);
    peer.bio.path = peer.paths.selected();
    peer.flush();
    return change;
}

void Peer::tick(Clock::time_point now) {
    auto& peer = *impl_;
    if (peer.failed()) return;
    if (!peer.paths.selected()) {
        if (now - peer.created > kConnectTimeout)
            peer.fail(peer.paths.empty() ? Failure::no_udp : Failure::ice);
        return;
    }
    if (!peer.ready && now - peer.paths.selected_at() > kConnectTimeout) {
        peer.fail(Failure::dtls);
        return;
    }
    if (now - peer.paths.consent() > kConsentTimeout) {
        peer.fail(Failure::consent);
        return;
    }
    if (!peer.ready && DTLSv1_handle_timeout(peer.ssl.get()) < 0) peer.fail(Failure::dtls);
    peer.flush();
}

Peer::Send Peer::send(std::span<const std::uint8_t> data) {
    if (failed() || data.size() > kMaxMessage || data.empty()) return Send::failed;
    const auto result = impl_->sctp.send(data);
    if (result == Send::failed) impl_->fail(impl_->sctp.peer_closed ? Failure::closed : Failure::sctp);
    impl_->flush();
    return failed() ? Send::failed : result;
}

bool Peer::receive(Bytes& message) {
    if (failed()) return false;
    const int result = impl_->sctp.receive(message);
    if (result == -1) impl_->fail(Failure::sctp);
    if (result == -2) impl_->fail(Failure::closed);
    impl_->flush();
    return result > 0;
}

}  // namespace mtdd::web::rtc
