#include "../support/runtime_fixture.hpp"

#include <poll.h>
#include <sys/socket.h>

// ---------------------------------------------------------------------------
// WEB proxy logical streams (Runtime::inject_web_stream): raw obfuscated2 over
// a socketpair, user fixed by the WEB session, peer from the trusted front.
// ---------------------------------------------------------------------------

namespace {

struct DirectScope {
    explicit DirectScope(std::uint16_t port) {
        mtdd::detail::set_direct_endpoint_override(
            mtdd::detail::DirectEndpointOverride{"127.0.0.1", port});
    }
    ~DirectScope() { mtdd::detail::set_direct_endpoint_override(std::nullopt); }
    DirectScope(const DirectScope&) = delete;
    DirectScope& operator=(const DirectScope&) = delete;
};

void direct_dc2(mtdd::Config& config) {
    config.direct_fallback_enabled = true;
    config.direct_fallback_dcs = {2};
}

constexpr std::uint32_t kSecureTag = 0xddddddddU;
constexpr std::uint32_t kIntermediateTag = 0xeeeeeeeeU;

// The client half of one logical stream. `salt` makes every init distinct
// (an identical init is a replay).
class WebStream {
public:
    WebStream(Daemon& daemon, std::string user, mtdd::WebSecretMode mode, std::uint32_t tag,
              std::string ip, std::uint16_t port, std::uint8_t salt,
              const A16& secret = secret_bytes()) {
        int pair[2] = {-1, -1};
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) return;
        fd_ = pair[0];
        injected_ = daemon.inject_web_stream(mtdd::io::UniqueFd{pair[1]},
                                             mtdd::io::Endpoint{std::move(ip), port},
                                             std::move(user), mode);
        Bytes raw(64);
        for (std::size_t i = 0; i < raw.size(); ++i) {
            raw[i] = static_cast<std::uint8_t>(i + salt);
        }
        for (int i = 0; i < 4; ++i) {
            raw[56 + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(tag >> (8 * i));
        }
        raw[60] = 2;
        raw[61] = 0;
        Bytes key_input(raw.begin() + 8, raw.begin() + 40);
        append(key_input, secret);
        const A32 c2s_key = mtdd::protocol::crypto::sha256(key_input);
        A16 c2s_iv{};
        std::copy_n(raw.begin() + 40, 16, c2s_iv.begin());
        Bytes reversed;
        for (int i = 55; i >= 8; --i) reversed.push_back(raw[static_cast<std::size_t>(i)]);
        Bytes enc_input(reversed.begin(), reversed.begin() + 32);
        append(enc_input, secret);
        const A32 s2c_key = mtdd::protocol::crypto::sha256(enc_input);
        A16 s2c_iv{};
        std::copy_n(reversed.begin() + 32, 16, s2c_iv.begin());
        c2s_.emplace(c2s_key, c2s_iv);
        s2c_.emplace(s2c_key, s2c_iv);
        Bytes encrypted = raw;
        c2s_->apply(encrypted);
        init_.assign(raw.begin(), raw.begin() + 56);
        init_.insert(init_.end(), encrypted.begin() + 56, encrypted.end());
    }
    ~WebStream() { close(); }
    WebStream(const WebStream&) = delete;
    WebStream& operator=(const WebStream&) = delete;

    bool injected() const { return injected_; }
    bool send_init() { return send_all(fd_, init_); }
    bool send_message(std::span<const std::uint8_t> payload) {
        Bytes frame;
        put32(frame, static_cast<std::uint32_t>(payload.size()));
        append(frame, payload);
        c2s_->apply(frame);
        return send_all(fd_, frame);
    }
    bool read_message(Bytes& payload, int timeout_ms = 5000) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        while (true) {
            if (plain_.size() >= 4) {
                const std::uint32_t length = rd32(plain_, 0);
                if (length == 0 || length > (4U << 20)) return false;
                if (plain_.size() >= 4 + length) {
                    const std::size_t keep = length - (length % 4);
                    payload.assign(plain_.begin() + 4,
                                   plain_.begin() + 4 + static_cast<std::ptrdiff_t>(keep));
                    plain_.erase(plain_.begin(),
                                 plain_.begin() + static_cast<std::ptrdiff_t>(4 + length));
                    return true;
                }
            }
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  deadline - std::chrono::steady_clock::now())
                                  .count();
            if (left <= 0) return false;
            pollfd pfd{fd_, POLLIN, 0};
            if (::poll(&pfd, 1, static_cast<int>(left)) <= 0) return false;
            std::array<std::uint8_t, 16384> chunk{};
            const ssize_t got = ::recv(fd_, chunk.data(), chunk.size(), 0);
            if (got <= 0) return false;
            Bytes bytes(chunk.begin(), chunk.begin() + got);
            s2c_->apply(bytes);
            append(plain_, bytes);
        }
    }
    bool closed_within(int timeout_ms) { return wait_closed(fd_, timeout_ms); }
    void close() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_{-1};
    bool injected_{false};
    Bytes init_;
    Bytes plain_;
    std::optional<mtdd::protocol::crypto::AesCtr> c2s_;
    std::optional<mtdd::protocol::crypto::AesCtr> s2c_;
};

mtdd::control::UserMetricsSnapshot user_stats(Daemon& daemon, const std::string& name) {
    const auto snapshot = daemon.services.stats.snapshot();
    const auto found = snapshot.users.find(name);
    return found == snapshot.users.end() ? mtdd::control::UserMetricsSnapshot{} : found->second;
}

} // namespace

TEST(WebStream, DdStreamsRelayThroughDirectWithTheFrontAddress) {
    mtdd::test::FakeDirectDc dc(2);
    DirectScope endpoint(dc.port());
    Daemon daemon(1, true, direct_dc2);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));

    WebStream first(daemon, "alice", mtdd::WebSecretMode::dd, kSecureTag, "203.0.113.7", 40001, 1);
    WebStream second(daemon, "alice", mtdd::WebSecretMode::dd, kSecureTag, "198.51.100.9", 40002,
                     2);
    ASSERT_TRUE(first.injected());
    ASSERT_TRUE(second.injected());
    ASSERT_TRUE(first.send_init());
    ASSERT_TRUE(second.send_init());
    const std::vector<Bytes> payloads{Bytes(16, 0x11), Bytes(64 * 1024, 0x22), Bytes(8, 0x33)};
    for (const auto& payload : payloads) ASSERT_TRUE(first.send_message(payload));
    ASSERT_TRUE(second.send_message(Bytes(32, 0x44)));
    for (const auto& expected : payloads) {
        Bytes received;
        ASSERT_TRUE(first.read_message(received));
        EXPECT_EQ(received, expected);
    }
    EXPECT_TRUE(dc.header_ok()) << "tag=0x" << std::hex << dc.header_tag();

    // Each stream counts as a connection of its user, from the address the
    // front reported (two distinct IPs, though both came over socketpairs).
    const auto alice = user_stats(daemon, "alice");
    EXPECT_EQ(alice.active_connections, 2U);
    EXPECT_EQ(alice.unique_ips_active, 2U);
    EXPECT_GT(alice.payload_c2s_bytes, 64U * 1024U);

    // The fake DC serves one connection at a time: the second stream's DC
    // connection is served once the first one is gone.
    first.close();
    ASSERT_TRUE(wait_for([&] { return user_stats(daemon, "alice").active_connections == 1; },
                         2000ms));
    Bytes received;
    ASSERT_TRUE(second.read_message(received));
    EXPECT_EQ(received, Bytes(32, 0x44));
}

TEST(WebStream, PlainStreamMayUseIntermediate) {
    mtdd::test::FakeDirectDc dc(2);
    dc.set_expected_tag(kIntermediateTag);
    DirectScope endpoint(dc.port());
    Daemon daemon(1, true, direct_dc2);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));

    WebStream stream(daemon, "alice", mtdd::WebSecretMode::plain, kIntermediateTag, "203.0.113.7",
                     40001, 3);
    ASSERT_TRUE(stream.injected());
    ASSERT_TRUE(stream.send_init());
    ASSERT_TRUE(stream.send_message(Bytes(20, 0x55)));
    Bytes received;
    ASSERT_TRUE(stream.read_message(received));
    EXPECT_EQ(received, Bytes(20, 0x55));
    EXPECT_EQ(dc.header_tag(), kIntermediateTag) << "the DC must get the client's own tag";
    EXPECT_TRUE(dc.header_ok());
}

TEST(WebStream, RefusedStreamsCloseWithoutMasking) {
    mtdd::test::FakeDirectDc dc(2);
    DirectScope endpoint(dc.port());
    EchoBackend site;  // would receive the bytes if a stream were ever masked
    Daemon daemon(1, true, [&](mtdd::Config& config) {
        direct_dc2(config);
        config.masking = true;
        config.fallback_host = "127.0.0.1";
        config.fallback_port = site.port();
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(daemon.services.add_user("off", "101112131415161718191a1b1c1d1e1f", std::nullopt,
                                         false));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    const auto failures_before = stat_counter(daemon.services.stats, "handshakes", "failure");

    // `dd` forbids the intermediate tag.
    WebStream intermediate(daemon, "alice", mtdd::WebSecretMode::dd, kIntermediateTag,
                           "203.0.113.7", 40001, 4);
    ASSERT_TRUE(intermediate.send_init());
    EXPECT_TRUE(intermediate.closed_within(2000));
    // A user the WEB session named but the store no longer has (or disabled).
    WebStream unknown(daemon, "nobody", mtdd::WebSecretMode::dd, kSecureTag, "203.0.113.7",
                      40002, 5);
    EXPECT_TRUE(unknown.closed_within(2000));
    WebStream disabled(daemon, "off", mtdd::WebSecretMode::dd, kSecureTag, "203.0.113.7", 40003,
                       6, bob_secret_bytes());
    EXPECT_TRUE(disabled.closed_within(2000));
    // An init made with another secret.
    WebStream wrong(daemon, "alice", mtdd::WebSecretMode::dd, kSecureTag, "203.0.113.7", 40004,
                    7, bob_secret_bytes());
    ASSERT_TRUE(wrong.send_init());
    EXPECT_TRUE(wrong.closed_within(2000));

    EXPECT_TRUE(wait_for(
        [&] {
            return stat_counter(daemon.services.stats, "handshakes", "failure") >=
                   failures_before + 4;
        },
        2000ms));
    EXPECT_EQ(site.accepted(), 0U) << "a WEB stream reached the masking target";
    EXPECT_EQ(dc.connections(), 0U);
}

TEST(WebStream, ReplayedInitIsRefused) {
    mtdd::test::FakeDirectDc dc(2);
    DirectScope endpoint(dc.port());
    Daemon daemon(1, true, direct_dc2);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));

    WebStream original(daemon, "alice", mtdd::WebSecretMode::dd, kSecureTag, "203.0.113.7", 40001,
                       8);
    ASSERT_TRUE(original.send_init());
    ASSERT_TRUE(original.send_message(Bytes(8, 0x66)));
    Bytes received;
    ASSERT_TRUE(original.read_message(received));
    const auto replays_before = stat_counter(daemon.services.stats, "handshakes", "replay");
    WebStream replay(daemon, "alice", mtdd::WebSecretMode::dd, kSecureTag, "198.51.100.9", 40002,
                     8);
    ASSERT_TRUE(replay.send_init());
    EXPECT_TRUE(replay.closed_within(2000));
    EXPECT_TRUE(wait_for(
        [&] {
            return stat_counter(daemon.services.stats, "handshakes", "replay") ==
                   replays_before + 1;
        },
        2000ms));
}

TEST(WebStream, MeRouteCarriesFrontAddressAndAnswers) {
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    WebStream stream(daemon, "alice", mtdd::WebSecretMode::dd, kSecureTag, "203.0.113.7", 40001,
                     9);
    ASSERT_TRUE(stream.send_init());
    ASSERT_TRUE(stream.send_message(burst_payload(0)));
    ASSERT_EQ(me.future().wait_for(5s), std::future_status::ready);
    const auto observation = me.future().get();
    EXPECT_TRUE(observation.ok);
    const auto front = mtdd::protocol::Endpoint::v4({203, 0, 113, 7}, 40001).wire20();
    EXPECT_TRUE(std::equal(front.begin(), front.end(), observation.client_addr.begin()))
        << "ME must see the client address the front reported";
    Bytes answer;
    ASSERT_TRUE(stream.read_message(answer));
    EXPECT_EQ(answer, (Bytes{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}));
}

TEST(WebStream, SilentStreamClosesAtHandshakeTimeout) {
    Daemon daemon(1, false, [](mtdd::Config& config) { config.handshake_timeout = 1s; });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    WebStream stream(daemon, "alice", mtdd::WebSecretMode::dd, kSecureTag, "203.0.113.7", 40001,
                     10);
    ASSERT_TRUE(stream.injected());
    EXPECT_TRUE(stream.closed_within(3000));
    EXPECT_TRUE(wait_for([&] { return user_stats(daemon, "alice").active_connections == 0; },
                         2000ms));
}

TEST(WebStream, StoppedRuntimeRefusesHandOff) {
    Daemon daemon(1, false);
    daemon.stop();
    int pair[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair), 0);
    mtdd::io::UniqueFd ours{pair[0]};
    EXPECT_FALSE(daemon.inject_web_stream(mtdd::io::UniqueFd{pair[1]},
                                          mtdd::io::Endpoint{"203.0.113.7", 40001}, "alice",
                                          mtdd::WebSecretMode::dd));
    EXPECT_TRUE(wait_closed(ours.get(), 1000)) << "a refused hand-off must close its descriptor";
}
