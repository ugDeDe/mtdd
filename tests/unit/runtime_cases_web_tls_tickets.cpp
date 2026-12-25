#include "../support/runtime_fixture.hpp"

#include "../../src/runtime/tls_front.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <mutex>

// ---------------------------------------------------------------------------
// TLS 1.3 session tickets at the native TLS front (web.tls_session_tickets):
// the tickets leave under the server application key before the kernel takes
// it, so the kernel's TX sequence must continue after them; a resumed
// handshake (PSK, no Certificate) goes the same way into kernel TLS.
// ---------------------------------------------------------------------------

namespace {

constexpr const char* kTicketHost = "proxy.example.com";
constexpr const char* kSuites[] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
                                   "TLS_CHACHA20_POLY1305_SHA256"};

void write_ticket_certificate(const std::filesystem::path& cert, const std::filesystem::path& key) {
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    X509* x509 = X509_new();
    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), 86400);
    X509_set_pubkey(x509, pkey);
    X509_NAME* name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(kTicketHost), -1,
                               -1, 0);
    X509_set_issuer_name(x509, name);
    X509_sign(x509, pkey, EVP_sha256());
    FILE* out = std::fopen(cert.c_str(), "w");
    PEM_write_X509(out, x509);
    std::fclose(out);
    out = std::fopen(key.c_str(), "w");
    PEM_write_PrivateKey(out, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    std::fclose(out);
    X509_free(x509);
    EVP_PKEY_free(pkey);
}

// A connected loopback TCP pair (kernel TLS needs TCP).
bool tcp_pair(mtdd::io::UniqueFd& client, mtdd::io::UniqueFd& server) {
    mtdd::io::UniqueFd listener(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!listener) return false;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    if (::bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
        ::listen(listener.get(), 1) != 0 ||
        ::getsockname(listener.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0) {
        return false;
    }
    client = mtdd::io::UniqueFd(connect_loopback(ntohs(address.sin_port)));
    if (!client) return false;
    server = mtdd::io::UniqueFd(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
    if (!server) return false;
    timeval timeout{3, 0};
    ::setsockopt(server.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    return true;
}

bool recv_exact(int fd, std::span<std::uint8_t> bytes) {
    while (!bytes.empty()) {
        const auto got = ::recv(fd, bytes.data(), bytes.size(), 0);
        if (got <= 0) return false;
        bytes = bytes.subspan(static_cast<std::size_t>(got));
    }
    return true;
}

// What the client saw of the server's handshake messages.
struct Seen {
    bool certificate{false};
    std::size_t tickets{0};
};

void on_message(int write_p, int, int content_type, const void* buf, std::size_t len, SSL*, void* arg) {
    if (write_p != 0 || content_type != SSL3_RT_HANDSHAKE || len == 0) return;
    auto* seen = static_cast<Seen*>(arg);
    const auto type = static_cast<const std::uint8_t*>(buf)[0];
    if (type == SSL3_MT_CERTIFICATE) seen->certificate = true;
    if (type == SSL3_MT_NEWSESSION_TICKET) ++seen->tickets;
}

using SessionPtr = std::unique_ptr<SSL_SESSION, decltype(&SSL_SESSION_free)>;

struct Connection {
    mtdd::detail::TlsFront::Status status{mtdd::detail::TlsFront::Status::more};
    bool client_done{false};
    bool reused{false};
    bool exchanged{false};  // both directions through kernel TLS (or OpenSSL)
    Seen seen;
    std::uint64_t tx_sequence{0};
    std::size_t ticket_records{0};  // application records in the front's last answer
    SessionPtr session{nullptr, SSL_SESSION_free};
};

std::size_t count_application_records(const Bytes& records) {
    std::size_t count = 0;
    for (std::size_t pos = 0; pos + 5 <= records.size();) {
        if (records[pos] == 0x17) ++count;
        pos += 5 + ((static_cast<std::size_t>(records[pos + 3]) << 8) | records[pos + 4]);
    }
    return count;
}

// One client connection to the front: handshake on memory BIOs (the
// reactor's record-by-record feeding), then the front's last answer (the
// session tickets) and everything after it over a TCP pair, the server side
// in kernel TLS when `ktls`. `resume` is offered when set.
Connection connect_front(const std::shared_ptr<mtdd::detail::TlsServerContext>& server, const char* suite,
                         SSL_SESSION* resume, bool ktls) {
    Connection run;
    mtdd::io::UniqueFd client_fd;
    mtdd::io::UniqueFd server_fd;
    if (!tcp_pair(client_fd, server_fd)) return run;
    mtdd::detail::TlsFront front(server);
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION);
    SSL_CTX_set_ciphersuites(context.get(), suite);
    const std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(context.get()), SSL_free);
    SSL_set_msg_callback(client.get(), on_message);
    SSL_set_msg_callback_arg(client.get(), &run.seen);
    BIO* incoming = BIO_new(BIO_s_mem());
    BIO* outgoing = BIO_new(BIO_s_mem());
    SSL_set_bio(client.get(), incoming, outgoing);
    SSL_set_connect_state(client.get());
    SSL_set_tlsext_host_name(client.get(), kTicketHost);
    if (resume != nullptr) SSL_set_session(client.get(), resume);
    std::array<std::uint8_t, 65536> wire{};
    Bytes last;
    for (int step = 0; step < 6 && run.status == mtdd::detail::TlsFront::Status::more; ++step) {
        const auto result = SSL_do_handshake(client.get());
        if (result != 1 && SSL_get_error(client.get(), result) != SSL_ERROR_WANT_READ) break;
        const auto bytes = BIO_read(outgoing, wire.data(), static_cast<int>(wire.size()));
        if (bytes <= 0) break;
        // Record by record, as the reactor feeds the front.
        const auto input = std::span(wire).first(static_cast<std::size_t>(bytes));
        for (std::size_t pos = 0; pos + 5 <= input.size() && run.status == mtdd::detail::TlsFront::Status::more;) {
            const std::size_t length = 5 + ((static_cast<std::size_t>(input[pos + 3]) << 8) | input[pos + 4]);
            Bytes answer;
            run.status = front.feed(input.subspan(pos, length), answer);
            pos += length;
            if (run.status == mtdd::detail::TlsFront::Status::done) {
                last = std::move(answer);
            } else if (!answer.empty()) {
                BIO_write(incoming, answer.data(), static_cast<int>(answer.size()));
            }
        }
    }
    run.client_done = SSL_is_init_finished(client.get()) == 1;
    if (run.status != mtdd::detail::TlsFront::Status::done || !run.client_done) return run;
    run.reused = SSL_session_reused(client.get()) == 1;
    run.tx_sequence = front.tx_sequence();
    run.ticket_records = count_application_records(last);
    // The client goes on over TCP; the front's last answer leaves before the
    // keys move into the kernel, as finish_tls_front drains client.out.
    if (!send_all(server_fd.get(), last)) return run;
    SSL_set_fd(client.get(), client_fd.get());
    const Bytes down{'d', 'o', 'w', 'n', 's', 't', 'r', 'e', 'a', 'm'};
    const Bytes up{'u', 'p', 's', 't', 'r', 'e', 'a', 'm'};
    if (ktls) {
        std::string error;
        if (!front.enable_ktls(server_fd.get(), error)) {
            ADD_FAILURE() << error;
            return run;
        }
        // The kernel seals the first record at tx_sequence(): the client
        // opens it only if the sequence continues after the tickets.
        if (!send_all(server_fd.get(), down)) return run;
    }
    Bytes got(down.size());
    std::size_t count = 0;
    bool ok = !ktls || (SSL_read_ex(client.get(), got.data(), got.size(), &count) == 1 && count == got.size() &&
                        got == down);
    // Reading also took the tickets in: the client's session is resumable now.
    ok = ok && SSL_write(client.get(), up.data(), static_cast<int>(up.size())) == static_cast<int>(up.size());
    if (ktls) {
        Bytes received(up.size());
        ok = ok && recv_exact(server_fd.get(), received) && received == up;
    } else if (ok) {
        // Without kernel TLS, a zero-byte read only takes the tickets in.
        timeval brief{0, 200000};
        ::setsockopt(client_fd.get(), SOL_SOCKET, SO_RCVTIMEO, &brief, sizeof(brief));
        char byte = 0;
        (void)SSL_read(client.get(), &byte, 1);
    }
    run.exchanged = ok;
    run.session.reset(SSL_get1_session(client.get()));
    // A client that closed cleanly: freeing it otherwise drops the session
    // from the cache, which marks it not resumable.
    SSL_set_shutdown(client.get(), SSL_SENT_SHUTDOWN);
    return run;
}

std::shared_ptr<mtdd::detail::TlsServerContext> load_context(const TempDir& files,
                                                              std::shared_ptr<mtdd::detail::TicketKeys> keys) {
    const auto cert = files.path() / "cert.pem";
    const auto key = files.path() / "key.pem";
    if (!std::filesystem::exists(cert)) write_ticket_certificate(cert, key);
    std::string error;
    auto context = mtdd::detail::TlsServerContext::load(cert, key, error, false, std::move(keys));
    EXPECT_TRUE(context) << error;
    return context;
}

}  // namespace

TEST(WebTlsTickets, FullAndResumedHandshakesReachKernelTlsForEverySuite) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TempDir files;
    const auto server = load_context(files, std::make_shared<mtdd::detail::TicketKeys>());
    ASSERT_TRUE(server);
    for (const char* suite : kSuites) {
        SCOPED_TRACE(suite);
        const auto full = connect_front(server, suite, nullptr, true);
        ASSERT_EQ(full.status, mtdd::detail::TlsFront::Status::done);
        EXPECT_FALSE(full.reused);
        EXPECT_TRUE(full.seen.certificate);
        EXPECT_EQ(full.seen.tickets, mtdd::detail::kTicketsPerHandshake);
        EXPECT_EQ(full.ticket_records, mtdd::detail::kTicketsPerHandshake);
        EXPECT_EQ(full.tx_sequence, mtdd::detail::kTicketsPerHandshake);
        EXPECT_TRUE(full.exchanged);
        ASSERT_TRUE(full.session);
        ASSERT_EQ(SSL_SESSION_is_resumable(full.session.get()), 1);
        EXPECT_EQ(SSL_SESSION_get_ticket_lifetime_hint(full.session.get()), 12UL * 3600UL);

        const auto resumed = connect_front(server, suite, full.session.get(), true);
        ASSERT_EQ(resumed.status, mtdd::detail::TlsFront::Status::done);
        EXPECT_TRUE(resumed.reused);
        EXPECT_FALSE(resumed.seen.certificate);  // no chain on a resumption
        EXPECT_EQ(resumed.seen.tickets, 1U);  // one fresh ticket per resumption
        EXPECT_EQ(resumed.tx_sequence, 1U);
        EXPECT_TRUE(resumed.exchanged);
    }
}

TEST(WebTlsTickets, WithoutTicketsNoNewSessionTicketIsSent) {
    TempDir files;
    const auto server = load_context(files, nullptr);
    ASSERT_TRUE(server);
    const bool ktls = mtdd::detail::ktls_supported();
    const auto run = connect_front(server, kSuites[0], nullptr, ktls);
    ASSERT_EQ(run.status, mtdd::detail::TlsFront::Status::done);
    EXPECT_EQ(run.seen.tickets, 0U);
    EXPECT_EQ(run.ticket_records, 0U);
    EXPECT_EQ(run.tx_sequence, 0U);
    EXPECT_TRUE(run.exchanged);
    ASSERT_TRUE(run.session);
    EXPECT_EQ(SSL_SESSION_is_resumable(run.session.get()), 0);

    mtdd::detail::TlsContextHolder holder(files.path() / "cert.pem", files.path() / "key.pem", false, false);
    EXPECT_TRUE(holder.loaded());
    EXPECT_EQ(holder.ticket_keys(), nullptr);
}

TEST(WebTlsTickets, OldTicketOpensUntilItsKeyLeavesTheRing) {
    using namespace std::chrono;
    TempDir files;
    auto now = steady_clock::now();
    const auto start = now;
    auto keys = std::make_shared<mtdd::detail::TicketKeys>(hours(6), [&now] { return now; });
    EXPECT_EQ(keys->lifetime(), hours(12));
    const auto server = load_context(files, keys);
    ASSERT_TRUE(server);
    const auto first = connect_front(server, kSuites[0], nullptr, false);
    ASSERT_TRUE(first.exchanged);
    ASSERT_TRUE(first.session);

    // A rotation later the old key still opens; OpenSSL renews the ticket.
    now = start + hours(6);
    const auto after_one = connect_front(server, kSuites[0], first.session.get(), false);
    EXPECT_TRUE(after_one.reused);
    EXPECT_FALSE(after_one.seen.certificate);
    EXPECT_GE(after_one.seen.tickets, 1U);
    // Just before the third rotation the key is the oldest of the ring.
    now = start + hours(18) - seconds(1);
    EXPECT_TRUE(connect_front(server, kSuites[0], first.session.get(), false).reused);
    // The renewed ticket (sealed at 6 h) outlives the first one.
    now = start + hours(18);
    const auto gone = connect_front(server, kSuites[0], first.session.get(), false);
    ASSERT_EQ(gone.status, mtdd::detail::TlsFront::Status::done);
    EXPECT_FALSE(gone.reused);  // a full handshake instead
    EXPECT_TRUE(gone.seen.certificate);
    EXPECT_TRUE(connect_front(server, kSuites[0], after_one.session.get(), false).reused);
    // A long idle stretch ages the whole ring at once.
    now = start + hours(100);
    EXPECT_FALSE(connect_front(server, kSuites[0], after_one.session.get(), false).reused);
}

TEST(WebTlsTickets, CertificateReloadKeepsTicketsValid) {
    TempDir files;
    const auto cert = files.path() / "cert.pem";
    const auto key = files.path() / "key.pem";
    write_ticket_certificate(cert, key);
    mtdd::detail::TlsContextHolder holder(cert, key, false, true, std::chrono::seconds(0));
    ASSERT_TRUE(holder.loaded()) << holder.last_error();
    ASSERT_NE(holder.ticket_keys(), nullptr);
    const auto before = holder.current();
    const bool ktls = mtdd::detail::ktls_supported();
    const auto first = connect_front(before, kSuites[1], nullptr, ktls);
    ASSERT_TRUE(first.exchanged);
    ASSERT_TRUE(first.session);

    // Renewal: a new key pair, files newer than before.
    write_ticket_certificate(cert, key);
    const auto later = std::filesystem::file_time_type::clock::now() + std::chrono::seconds(5);
    std::filesystem::last_write_time(cert, later);
    std::filesystem::last_write_time(key, later);
    const auto after = holder.current();
    ASSERT_NE(after.get(), before.get());
    const auto resumed = connect_front(after, kSuites[1], first.session.get(), ktls);
    EXPECT_TRUE(resumed.reused);
    EXPECT_FALSE(resumed.seen.certificate);
    EXPECT_TRUE(resumed.exchanged);
}

namespace {

// The whole reactor path: a FakeTLS-enabled listener (ee + WEB on one name)
// classifies the ClientHello, the native front answers, kTLS takes over and
// the socket reaches the sink.
struct TicketDaemon {
    TempDir certs;
    std::filesystem::path cert{certs.path() / "cert.pem"};
    std::filesystem::path key{certs.path() / "key.pem"};
    bool written = (write_ticket_certificate(cert, key), true);
    EchoBackend site;  // masking target: the native front sits behind masking
    Daemon daemon{1, true, [this](mtdd::Config& config) {
                      config.modes = mtdd::kModeEe | mtdd::kModeWeb;
                      config.tls_domain = kTicketHost;
                      config.masking = true;
                      config.fallback_host = "127.0.0.1";
                      config.fallback_port = site.port();
                      config.web.enabled = true;
                      config.web.hosts = {kTicketHost};
                      config.web.listen_port = 0;
                      config.web.tls_cert_path = cert;
                      config.web.tls_key_path = key;
                  }};
    std::mutex mutex;
    std::vector<mtdd::io::UniqueFd> adopted;
    bool active{false};

    TicketDaemon() {
        (void)&secret_bytes;  // a fixture helper this file has no use for
        EXPECT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        active = daemon.set_web_tls_sink([this](mtdd::io::UniqueFd fd, mtdd::io::Endpoint, bool) {
            const std::lock_guard lock{mutex};
            adopted.push_back(std::move(fd));
        });
    }
    ~TicketDaemon() { daemon.stop(); }

    int take(std::size_t index) {
        if (!wait_for([&] {
                const std::lock_guard lock{mutex};
                return adopted.size() > index;
            }, std::chrono::seconds(3))) {
            return -1;
        }
        const std::lock_guard lock{mutex};
        return adopted[index].get();
    }
};

struct DaemonClient {
    Seen seen;
    bool connected{false};
    bool reused{false};
    mtdd::io::UniqueFd fd;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context{SSL_CTX_new(TLS_client_method()), SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl{nullptr, SSL_free};

    DaemonClient(std::uint16_t port, SSL_SESSION* resume) {
        SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION);
        fd = mtdd::io::UniqueFd(connect_loopback(port));
        ssl.reset(SSL_new(context.get()));
        SSL_set_msg_callback(ssl.get(), on_message);
        SSL_set_msg_callback_arg(ssl.get(), &seen);
        SSL_set_fd(ssl.get(), fd.get());
        SSL_set_tlsext_host_name(ssl.get(), kTicketHost);
        if (resume != nullptr) SSL_set_session(ssl.get(), resume);
        connected = SSL_connect(ssl.get()) == 1;
        reused = connected && SSL_session_reused(ssl.get()) == 1;
    }
    ~DaemonClient() {
        if (ssl) SSL_set_shutdown(ssl.get(), SSL_SENT_SHUTDOWN);  // keep the session resumable
    }
    DaemonClient(const DaemonClient&) = delete;
    DaemonClient& operator=(const DaemonClient&) = delete;

    // Both directions through the adopted kernel-TLS socket.
    bool exchange(int server) {
        const Bytes down{'p', 'i', 'n', 'g'};
        const Bytes up{'p', 'o', 'n', 'g', '!'};
        if (server < 0 || !send_all(server, down)) return false;
        Bytes got(down.size());
        std::size_t count = 0;
        if (SSL_read_ex(ssl.get(), got.data(), got.size(), &count) != 1 || got != down) return false;
        if (SSL_write(ssl.get(), up.data(), static_cast<int>(up.size())) != static_cast<int>(up.size())) return false;
        Bytes received(up.size());
        return recv_exact(server, received) && received == up;
    }
};

}  // namespace

TEST(WebTlsTickets, ResumedClientHelloTakesTheNativeFrontThroughTheReactor) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TicketDaemon h;
    ASSERT_TRUE(h.active);
    DaemonClient first(h.daemon.port(), nullptr);
    ASSERT_TRUE(first.connected);
    EXPECT_FALSE(first.reused);
    EXPECT_TRUE(first.exchange(h.take(0)));
    EXPECT_EQ(first.seen.tickets, mtdd::detail::kTicketsPerHandshake);
    const SessionPtr session(SSL_get1_session(first.ssl.get()), SSL_SESSION_free);
    ASSERT_TRUE(session);
    ASSERT_EQ(SSL_SESSION_is_resumable(session.get()), 1);

    // The ClientHello now carries pre_shared_key: still the WEB front.
    DaemonClient second(h.daemon.port(), session.get());
    ASSERT_TRUE(second.connected);
    EXPECT_TRUE(second.reused);
    EXPECT_FALSE(second.seen.certificate);
    EXPECT_TRUE(second.exchange(h.take(1)));
    EXPECT_EQ(second.seen.tickets, 1U);
    const auto stats = h.daemon.services.stats.snapshot();
    EXPECT_EQ(stats.web_tls_by_result.at("done"), 2U);
    EXPECT_EQ(stats.handshakes_by_result.count("failure"), 0U);
}
