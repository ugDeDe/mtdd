#include "../support/runtime_fixture.hpp"

// ---------------------------------------------------------------------------
// ClientHello admission cost: only keys whose user may authenticate on the
// hello's SNI are tried (a foreign SNI costs no HMAC), the user that last
// authenticated from an address or prefix is tried first, and an address
// with many failed authentications is limited to its hinted keys. Every miss
// takes the unchanged unauthenticated path. Counted by
// mtdd_handshake_hmac_attempts_total / mtdd_handshake_throttled_total.
// ---------------------------------------------------------------------------

namespace {

constexpr std::string_view kFrontDomain = "front.example";

struct AdmissionMaskingScope {
    explicit AdmissionMaskingScope(std::uint16_t port) {
        mtdd::detail::set_masking_endpoint_override(
            mtdd::detail::DirectEndpointOverride{"127.0.0.1", port});
    }
    ~AdmissionMaskingScope() { mtdd::detail::set_masking_endpoint_override(std::nullopt); }
    AdmissionMaskingScope(const AdmissionMaskingScope&) = delete;
    AdmissionMaskingScope& operator=(const AdmissionMaskingScope&) = delete;
};

A16 user_secret(std::uint8_t user) {
    A16 out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(0xa0 + user * 3 + i);
    }
    return out;
}

std::string user_secret_hex(std::uint8_t user) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    for (const auto byte : user_secret(user)) {
        out.push_back(kHex[byte >> 4]);
        out.push_back(kHex[byte & 15]);
    }
    return out;
}

std::uint64_t hmac_attempts(Daemon& daemon) {
    return daemon.services.stats.snapshot().hello_hmac_attempts_total;
}

std::uint64_t throttled(Daemon& daemon) {
    return daemon.services.stats.snapshot().hello_throttled_total;
}

// Each hello is unique (variant), so the replay cache never interferes.
std::uint8_t next_variant() {
    static std::uint8_t variant = 0;
    return ++variant;
}

enum class Answer { server_hello, echoed, closed, other };

// One hello from `source`; classifies the first answer. The counters are
// updated on the reactor before it answers or closes.
Answer hello_from(Daemon& daemon, const char* source, const A16& secret,
                  std::string_view sni = kDomain) {
    const int fd = connect_loopback_from(daemon.port(), source);
    if (fd < 0) return Answer::other;
    const Bytes hello = make_client_hello(secret, current_timestamp(), sni, next_variant());
    Answer answer = Answer::other;
    if (send_all(fd, hello)) {
        std::uint8_t head[6]{};
        if (!recv_exact(fd, head, sizeof(head), 3000)) {
            answer = wait_closed(fd, 3000) ? Answer::closed : Answer::other;
        } else if (head[0] == 0x16 && head[5] == 0x02) {
            answer = Answer::server_hello;
        } else if (std::equal(std::begin(head), std::end(head), hello.begin())) {
            // The masking echo returns the hello verbatim; read it all.
            Bytes rest(hello.size() - sizeof(head));
            answer = recv_exact(fd, rest.data(), rest.size(), 3000) &&
                             std::equal(rest.begin(), rest.end(), hello.begin() + 6)
                         ? Answer::echoed
                         : Answer::other;
        }
    }
    ::close(fd);
    return answer;
}

// A plain dd (obfuscated2) header signed with `secret`; `variant` makes it
// unique, so the replay cache never interferes.
Bytes dd_header(const A16& secret, std::uint8_t variant) {
    Bytes raw(64);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<std::uint8_t>(0x41 + i * 3 + variant * 5);
    }
    raw[0] = 0x42;  // none of the first bytes a client redraws
    for (std::size_t i = 56; i < 60; ++i) raw[i] = 0xdd;
    raw[60] = 2;
    raw[61] = 0;
    Bytes material(raw.begin() + 8, raw.begin() + 40);
    material.insert(material.end(), secret.begin(), secret.end());
    const auto key = mtdd::protocol::crypto::sha256(material);
    Bytes encrypted = raw;
    std::array<std::uint8_t, 16> iv{};
    std::copy_n(raw.begin() + 40, iv.size(), iv.begin());
    mtdd::protocol::crypto::AesCtr(key, iv).apply(encrypted);
    Bytes wire(raw.begin(), raw.begin() + 56);
    wire.insert(wire.end(), encrypted.begin() + 56, encrypted.end());
    return wire;
}

// One dd header from `source`: echoed (masked) or anything else.
Answer dd_from(Daemon& daemon, const char* source, const A16& secret) {
    const int fd = connect_loopback_from(daemon.port(), source);
    if (fd < 0) return Answer::other;
    const Bytes header = dd_header(secret, next_variant());
    Answer answer = Answer::other;
    if (send_all(fd, header)) {
        Bytes echoed(header.size());
        if (recv_exact(fd, echoed.data(), echoed.size(), 3000)) {
            answer = echoed == header ? Answer::echoed : Answer::other;
        } else {
            answer = wait_closed(fd, 1000) ? Answer::closed : Answer::other;
        }
    }
    ::close(fd);
    return answer;
}

std::uint64_t revoked(Daemon& daemon, mtdd::control::RevokedReason reason) {
    return daemon.services.stats.snapshot().hello_revoked_total[static_cast<std::size_t>(reason)];
}

void set_personal_domain(Daemon& daemon, const std::string& name, std::string_view domain) {
    mtdd::control::UpdateUserRequest update;
    update.name = name;
    update.policy.tls_domain = std::string(domain);
    ASSERT_TRUE(daemon.services.store->update_user(update).ok());
}

} // namespace

TEST(HelloAdmission, ForeignOrMissingSniCostsNoHmac) {
    Daemon daemon(1, false);
    ASSERT_TRUE(daemon.services.add_user("alice", user_secret_hex(0)));
    ASSERT_TRUE(daemon.services.add_user("bob", user_secret_hex(1)));
    set_personal_domain(daemon, "bob", kFrontDomain);
    // Let the reactor see the snapshot with bob's domain.
    ASSERT_EQ(hello_from(daemon, "127.0.0.1", user_secret(0)), Answer::server_hello);
    ASSERT_TRUE(wait_for([&] {
        return hello_from(daemon, "127.0.0.1", user_secret(1), kFrontDomain) ==
               Answer::server_hello;
    }, 3000ms));

    const auto before = hmac_attempts(daemon);
    EXPECT_EQ(hello_from(daemon, "127.0.0.1", user_secret(0), "other.org"), Answer::closed);
    EXPECT_EQ(hello_from(daemon, "127.0.0.1", user_secret(0), ""), Answer::closed);
    EXPECT_EQ(hmac_attempts(daemon), before);

    // Our domain: only the keys allowed on it.
    A16 wrong{};
    wrong.fill(0x5a);
    EXPECT_EQ(hello_from(daemon, "127.0.0.1", wrong, kDomain), Answer::closed);
    EXPECT_EQ(hmac_attempts(daemon), before + 1);  // alice only
    EXPECT_EQ(hello_from(daemon, "127.0.0.1", wrong, kFrontDomain), Answer::closed);
    EXPECT_EQ(hmac_attempts(daemon), before + 2);  // bob only
    // A user's secret on another user's domain is not tried against itself.
    EXPECT_EQ(hello_from(daemon, "127.0.0.1", user_secret(0), kFrontDomain), Answer::closed);
    EXPECT_EQ(hmac_attempts(daemon), before + 3);
    // The prefilter is case-insensitive like the SNI check after it.
    EXPECT_EQ(hello_from(daemon, "127.0.0.1", user_secret(1), "FRONT.Example"),
              Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon), before + 4);
}

TEST(HelloAdmission, WithoutAConfiguredDomainAnySniIsTried) {
    Daemon daemon(1, false, [](mtdd::Config& config) { config.tls_domain.clear(); });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    const auto before = hmac_attempts(daemon);
    EXPECT_EQ(hello_from(daemon, "127.0.0.1", secret_bytes(), "anything.org"),
              Answer::server_hello);
    EXPECT_EQ(hello_from(daemon, "127.0.0.1", secret_bytes(), ""), Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon), before + 2);
}

TEST(HelloAdmission, UserLastSeenFromAnAddressOrPrefixIsTriedFirst) {
    Daemon daemon(1, false);
    constexpr std::uint8_t kUsers = 10;
    for (std::uint8_t i = 0; i < kUsers; ++i) {
        ASSERT_TRUE(daemon.services.add_user("u" + std::to_string(i), user_secret_hex(i)));
    }
    const A16 last = user_secret(kUsers - 1);  // last in snapshot order
    auto before = hmac_attempts(daemon);
    ASSERT_EQ(hello_from(daemon, "127.0.0.5", last), Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon) - before, kUsers);

    before = hmac_attempts(daemon);
    ASSERT_EQ(hello_from(daemon, "127.0.0.5", last), Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon) - before, 1U) << "address hint";

    before = hmac_attempts(daemon);
    ASSERT_EQ(hello_from(daemon, "127.0.0.6", last), Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon) - before, 1U) << "/24 prefix hint";

    before = hmac_attempts(daemon);
    ASSERT_EQ(hello_from(daemon, "127.0.1.6", last), Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon) - before, kUsers) << "another /24: no hint";

    // A hint that misses costs one HMAC, and the hinted key is not repeated
    // in the full scan; the new user then becomes the hint.
    before = hmac_attempts(daemon);
    ASSERT_EQ(hello_from(daemon, "127.0.0.5", user_secret(0)), Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon) - before, 2U);
    before = hmac_attempts(daemon);
    A16 wrong{};
    wrong.fill(0x5a);
    EXPECT_EQ(hello_from(daemon, "127.0.0.5", wrong), Answer::closed);
    EXPECT_EQ(hmac_attempts(daemon) - before, kUsers) << "each key once";
    before = hmac_attempts(daemon);
    ASSERT_EQ(hello_from(daemon, "127.0.0.5", user_secret(0)), Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon) - before, 1U);
    EXPECT_EQ(throttled(daemon), 0U);
}

TEST(HelloAdmission, ThrottledAddressGetsOnlyHintedKeysAndStaysIndistinguishable) {
    EchoBackend echo;
    AdmissionMaskingScope scope(echo.port());
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.masking = true;
        config.suspects = false;
        // No full scan while throttled here (see ...ScanAgainNowAndThen).
        config.hello_throttle_scan_interval = std::chrono::hours(1);
    });
    constexpr std::uint8_t kUsers = 6;
    for (std::uint8_t i = 0; i < kUsers; ++i) {
        ASSERT_TRUE(daemon.services.add_user("u" + std::to_string(i), user_secret_hex(i)));
    }
    constexpr const char* kShared = "127.0.0.7";  // a CGNAT address: user + scanner
    ASSERT_EQ(hello_from(daemon, kShared, user_secret(2)), Answer::server_hello);

    A16 wrong{};
    wrong.fill(0x5a);
    // Comfortably over the threshold even if the window rolls mid-test.
    const std::uint32_t probes = mtdd::detail::kHelloThrottleFailures + 4;
    auto before = hmac_attempts(daemon);
    for (std::uint32_t i = 0; i < probes; ++i) {
        ASSERT_EQ(hello_from(daemon, kShared, wrong), Answer::echoed) << i;
    }
    // Throttling starts somewhere after kHelloThrottleFailures full scans.
    EXPECT_GE(hmac_attempts(daemon) - before,
              std::uint64_t{mtdd::detail::kHelloThrottleFailures} * kUsers);
    ASSERT_GE(throttled(daemon), 1U);

    // Throttled: one HMAC (the hinted user), and the same masked answer.
    const auto throttled_before = throttled(daemon);
    before = hmac_attempts(daemon);
    EXPECT_EQ(hello_from(daemon, kShared, wrong), Answer::echoed);
    EXPECT_EQ(hmac_attempts(daemon) - before, 1U);
    EXPECT_EQ(throttled(daemon), throttled_before + 1);
    // Foreign SNI from the throttled address: still nothing to try.
    before = hmac_attempts(daemon);
    EXPECT_EQ(hello_from(daemon, kShared, wrong, "other.org"), Answer::echoed);
    EXPECT_EQ(hmac_attempts(daemon) - before, 0U);

    // The real user behind the address still gets in.
    before = hmac_attempts(daemon);
    EXPECT_EQ(hello_from(daemon, kShared, user_secret(2)), Answer::server_hello);
    EXPECT_EQ(hmac_attempts(daemon) - before, 1U);
    // Another valid user from the throttled address is not tried (masked like
    // any failure); from a neighbour address it is.
    EXPECT_EQ(hello_from(daemon, kShared, user_secret(4)), Answer::echoed);
    EXPECT_EQ(hello_from(daemon, "127.0.0.8", user_secret(4)), Answer::server_hello);
    EXPECT_EQ(stat_counter(daemon.services.stats, "handshakes", "replay"), 0U);
    const auto metrics = daemon.services.stats.prometheus_text();
    EXPECT_NE(metrics.find("mtdd_handshake_throttled_total " + std::to_string(throttled(daemon)) +
                           "\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_handshake_hmac_attempts_total "), std::string::npos);
}

TEST(HelloAdmission, ThrottledAddressKeepsTheLastFewUsers) {
    EchoBackend echo;
    AdmissionMaskingScope scope(echo.port());
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.masking = true;
        config.suspects = false;
        config.hello_throttle_scan_interval = std::chrono::hours(1);
    });
    constexpr std::uint8_t kUsers = 8;
    for (std::uint8_t i = 0; i < kUsers; ++i) {
        ASSERT_TRUE(daemon.services.add_user("u" + std::to_string(i), user_secret_hex(i)));
    }
    // Four users behind one address (a CGNAT, a family router), then a scanner.
    constexpr const char* kShared = "127.0.0.9";
    constexpr std::array<std::uint8_t, mtdd::detail::kHelloHintUsers> kFamily{1, 2, 3, 4};
    for (const auto user : kFamily) {
        ASSERT_EQ(hello_from(daemon, kShared, user_secret(user)), Answer::server_hello);
    }
    A16 wrong{};
    wrong.fill(0x5a);
    for (std::uint32_t i = 0; i < mtdd::detail::kHelloThrottleFailures + 4; ++i) {
        ASSERT_EQ(hello_from(daemon, kShared, wrong), Answer::echoed) << i;
    }
    ASSERT_GE(throttled(daemon), 1U);
    // Each of them still gets in, on a hint: at most one HMAC per hinted user.
    for (const auto user : kFamily) {
        const auto before = hmac_attempts(daemon);
        EXPECT_EQ(hello_from(daemon, kShared, user_secret(user)), Answer::server_hello) << +user;
        EXPECT_LE(hmac_attempts(daemon) - before, kFamily.size()) << +user;
    }
    // A fifth user never seen there is not tried while the address is throttled.
    EXPECT_EQ(hello_from(daemon, kShared, user_secret(6)), Answer::echoed);
    EXPECT_EQ(daemon.services.stats.snapshot().hello_throttled_scans_total, 0U);
}

TEST(HelloAdmission, ThrottledAddressGetsEveryKeyTriedAgainNowAndThen) {
    EchoBackend echo;
    AdmissionMaskingScope scope(echo.port());
    constexpr auto kInterval = 300ms;
    Daemon daemon(1, false, [&](mtdd::Config& config) {
        config.masking = true;
        config.suspects = false;
        config.hello_throttle_scan_interval = kInterval;
    });
    constexpr std::uint8_t kUsers = 6;
    for (std::uint8_t i = 0; i < kUsers; ++i) {
        ASSERT_TRUE(daemon.services.add_user("u" + std::to_string(i), user_secret_hex(i)));
    }
    constexpr const char* kShared = "127.0.0.10";
    A16 wrong{};
    wrong.fill(0x5a);
    for (std::uint32_t i = 0; i < mtdd::detail::kHelloThrottleFailures + 4; ++i) {
        ASSERT_EQ(hello_from(daemon, kShared, wrong), Answer::echoed) << i;
    }
    ASSERT_GE(throttled(daemon), 1U);
    // A user new to the address is let in on a retry once the interval since
    // the last full scan has passed, with every key tried.
    std::this_thread::sleep_for(kInterval + 100ms);
    const auto scans = daemon.services.stats.snapshot().hello_throttled_scans_total;
    EXPECT_EQ(hello_from(daemon, kShared, user_secret(5)), Answer::server_hello);
    EXPECT_EQ(daemon.services.stats.snapshot().hello_throttled_scans_total, scans + 1);
    // The scan was spent: a guess right after it gets the hints only again.
    const auto before = hmac_attempts(daemon);
    EXPECT_EQ(hello_from(daemon, kShared, wrong), Answer::echoed);
    EXPECT_EQ(hmac_attempts(daemon) - before, 1U) << "u5, now hinted";
    EXPECT_NE(daemon.services.stats.prometheus_text().find(
                  "mtdd_handshake_throttled_scans_total " + std::to_string(scans + 1) + "\n"),
              std::string::npos);
}

TEST(HelloAdmission, RevokedSecretsAreMaskedAndDoNotThrottleTheAddress) {
    using mtdd::control::RevokedReason;
    EchoBackend echo;
    AdmissionMaskingScope scope(echo.port());
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.masking = true;
        config.suspects = false;
        config.hello_throttle_scan_interval = std::chrono::hours(1);
    });
    for (std::uint8_t i = 0; i < 4; ++i) {
        ASSERT_TRUE(daemon.services.add_user("u" + std::to_string(i), user_secret_hex(i)));
    }
    auto& store = *daemon.services.store;
    // u1 deleted, u2's secret rotated, u3 disabled.
    mtdd::control::DeleteUserRequest remove;
    remove.name = "u1";
    ASSERT_TRUE(store.delete_user(remove).ok());
    mtdd::control::RotateSecretRequest rotate;
    rotate.name = "u2";
    rotate.secret = user_secret_hex(9);
    ASSERT_TRUE(store.rotate_secret(rotate).ok());
    mtdd::control::UpdateUserRequest disable;
    disable.name = "u3";
    disable.enabled = false;
    ASSERT_TRUE(store.update_user(disable).ok());
    ASSERT_EQ(store.snapshot()->revoked.size(), 2U);

    // Their devices keep retrying from one address, well past the threshold.
    constexpr const char* kPhone = "127.0.0.11";
    const std::uint32_t retries = mtdd::detail::kHelloThrottleFailures + 4;
    for (std::uint32_t i = 0; i < retries; ++i) {
        ASSERT_EQ(hello_from(daemon, kPhone, user_secret(1)), Answer::echoed) << i;
        ASSERT_EQ(hello_from(daemon, kPhone, user_secret(2)), Answer::echoed) << i;
        ASSERT_EQ(hello_from(daemon, kPhone, user_secret(3)), Answer::echoed) << i;
    }
    EXPECT_EQ(throttled(daemon), 0U) << "former users are not guesses";
    EXPECT_EQ(revoked(daemon, RevokedReason::deleted), retries);
    EXPECT_EQ(revoked(daemon, RevokedReason::rotated), retries);
    EXPECT_EQ(revoked(daemon, RevokedReason::disabled), retries);
    // So any other user of that address still gets every key tried.
    EXPECT_EQ(hello_from(daemon, kPhone, user_secret(0)), Answer::server_hello);
    EXPECT_EQ(hello_from(daemon, kPhone, user_secret(9)), Answer::server_hello);

    // Who keeps knocking, per secret.
    const auto attempts = daemon.services.stats.revoked_attempts();
    ASSERT_EQ(attempts.size(), 3U);
    std::map<std::string, RevokedReason> seen;
    for (const auto& row : attempts) {
        EXPECT_EQ(row.attempts, retries) << row.name;
        EXPECT_GT(row.last_at, 0) << row.name;
        seen.emplace(row.name, row.reason);
    }
    EXPECT_EQ(seen, (std::map<std::string, RevokedReason>{{"u1", RevokedReason::deleted},
                                                          {"u2", RevokedReason::rotated},
                                                          {"u3", RevokedReason::disabled}}));
    const auto metrics = daemon.services.stats.prometheus_text();
    EXPECT_NE(metrics.find("mtdd_handshake_revoked_total{reason=\"deleted\"} " +
                           std::to_string(retries) + "\n"),
              std::string::npos);

    // A wrong secret is still a guess.
    A16 wrong{};
    wrong.fill(0x5a);
    for (std::uint32_t i = 0; i < mtdd::detail::kHelloThrottleFailures + 4; ++i) {
        ASSERT_EQ(hello_from(daemon, kPhone, wrong), Answer::echoed) << i;
    }
    EXPECT_GE(throttled(daemon), 1U);
}

TEST(HelloAdmission, RevokedDdSecretIsMaskedAndDoesNotThrottleTheAddress) {
    using mtdd::control::RevokedReason;
    EchoBackend echo;
    AdmissionMaskingScope scope(echo.port());
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.masking = true;
        config.suspects = false;
        config.modes = mtdd::kModeEe | mtdd::kModeDd;
        config.hello_throttle_scan_interval = std::chrono::hours(1);
    });
    // The last active dd key can also be revoked.
    ASSERT_TRUE(daemon.services.add_user("u1", user_secret_hex(1)));
    mtdd::control::DeleteUserRequest remove;
    remove.name = "u1";
    ASSERT_TRUE(daemon.services.store->delete_user(remove).ok());

    constexpr const char* kPhone = "127.0.0.12";
    const std::uint32_t retries = mtdd::detail::kHelloThrottleFailures + 4;
    for (std::uint32_t i = 0; i < retries; ++i) {
        ASSERT_EQ(dd_from(daemon, kPhone, user_secret(1)), Answer::echoed) << i;
    }
    EXPECT_EQ(throttled(daemon), 0U);
    EXPECT_EQ(revoked(daemon, RevokedReason::deleted), retries);
    // Headers no key opens are guesses, as before.
    A16 wrong{};
    wrong.fill(0x5a);
    for (std::uint32_t i = 0; i < mtdd::detail::kHelloThrottleFailures + 4; ++i) {
        ASSERT_EQ(dd_from(daemon, kPhone, wrong), Answer::echoed) << i;
    }
    EXPECT_GE(throttled(daemon), 1U);
}

TEST(HelloAdmission, ClientClockSkewWindowFollowsTheConfig) {
    for (const std::uint32_t window : {120U, 600U, 0U}) {
        SCOPED_TRACE(window);
        Daemon daemon(1, false, [&](mtdd::Config& config) {
            config.client_clock_skew_seconds = window;
        });
        ASSERT_TRUE(daemon.services.add_user("alice", user_secret_hex(0)));
        const auto at = [&](std::int64_t skew) {
            const int fd = connect_loopback(daemon.port());
            EXPECT_GE(fd, 0);
            const Bytes hello = make_client_hello(
                user_secret(0), static_cast<std::uint32_t>(current_timestamp() - skew), kDomain,
                next_variant());
            std::uint8_t head[6]{};
            const bool ok = send_all(fd, hello) && recv_exact(fd, head, sizeof(head), 3000) &&
                            head[5] == 0x02;
            ::close(fd);
            return ok;
        };
        const auto skewed = [&] {
            std::uint64_t total = 0;
            for (const auto& [side, buckets] :
                 daemon.services.stats.snapshot().hello_clock_skew_total) {
                for (const auto& [bucket, value] : buckets) total += value;
            }
            return total;
        };
        EXPECT_TRUE(at(0));
        // Two seconds inside the edge (the test and the reactor read the clock
        // at slightly different times).
        if (window != 0) {
            // Inside the window but signed before this daemon started: the
            // fresh replay cache cannot vouch for it, so it is masked like a
            // replay (HelloSignedBeforeStartIsMaskedLikeAReplay).
            EXPECT_FALSE(at(static_cast<std::int64_t>(window) - 2));
            EXPECT_TRUE(at(-static_cast<std::int64_t>(window) + 2));
            EXPECT_FALSE(at(static_cast<std::int64_t>(window) + 3));
            EXPECT_FALSE(at(-static_cast<std::int64_t>(window) - 3));
            EXPECT_EQ(skewed(), 2U);
        } else {
            EXPECT_TRUE(at(86400 * 30));
            EXPECT_TRUE(at(-86400 * 30));
            EXPECT_EQ(skewed(), 0U);
        }
    }
}

TEST(HelloAdmissionMaps, StayBoundedAndKeepTheNewestEntry) {
    mtdd::detail::BoundedIpMap<mtdd::detail::HelloHint> map(4096, 0x1234);
    EXPECT_EQ(map.capacity(), 4096U);
    EXPECT_EQ(map.find(mtdd::detail::IpKey{}), nullptr);
    for (std::uint32_t i = 0; i < 100000; ++i) {
        mtdd::detail::IpKey key{};
        std::memcpy(key.data() + 12, &i, sizeof(i));
        map.upsert(key).note(i + 1);
        ASSERT_NE(map.find(key), nullptr);
        EXPECT_EQ(map.find(key)->users[0], i + 1);
        ASSERT_LE(map.size(), map.capacity());
    }
    EXPECT_EQ(map.size(), map.capacity());
    // Rewriting an entry does not grow the map.
    mtdd::detail::IpKey last{};
    const std::uint32_t last_index = 99999;
    std::memcpy(last.data() + 12, &last_index, sizeof(last_index));
    map.upsert(last).note(7);
    EXPECT_EQ(map.size(), map.capacity());
    EXPECT_EQ(map.find(last)->users[0], 7U);
}

TEST(HelloAdmissionMaps, HintKeepsTheLastUsersMostRecentFirst) {
    using Users = std::array<std::uint64_t, mtdd::detail::kHelloHintUsers>;
    static_assert(mtdd::detail::kHelloHintUsers == 4);
    mtdd::detail::HelloHint hint;
    for (const std::uint64_t user : {1U, 2U, 3U}) hint.note(user);
    EXPECT_EQ(hint.users, (Users{3, 2, 1, 0}));
    hint.note(1);  // seen again: to the front, not twice
    EXPECT_EQ(hint.users, (Users{1, 3, 2, 0}));
    hint.note(4);
    hint.note(5);  // full: the least recent goes
    EXPECT_EQ(hint.users, (Users{5, 4, 1, 3}));
    hint.note(3);
    EXPECT_EQ(hint.users, (Users{3, 5, 4, 1}));
}

TEST(HelloAdmissionMaps, PrefixKeysAreSlash24AndSlash56) {
    const auto v4 = mtdd::detail::hello_ip_key(
        mtdd::protocol::Endpoint::v4({192, 0, 2, 77}, 443));
    const auto v4_prefix = mtdd::detail::hello_prefix_key(v4);
    EXPECT_EQ(v4_prefix, mtdd::detail::hello_prefix_key(mtdd::detail::hello_ip_key(
                             mtdd::protocol::Endpoint::v4({192, 0, 2, 1}, 1))));
    EXPECT_NE(v4_prefix, mtdd::detail::hello_prefix_key(mtdd::detail::hello_ip_key(
                             mtdd::protocol::Endpoint::v4({192, 0, 3, 77}, 443))));
    EXPECT_EQ(v4_prefix[14], 2U);
    EXPECT_EQ(v4_prefix[15], 0U);

    std::array<std::uint8_t, 16> address{0x20, 0x01, 0x0d, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    const auto v6 = mtdd::detail::hello_ip_key(mtdd::protocol::Endpoint::v6(address, 443));
    auto same_56 = address;
    same_56[7] = 0xff;
    same_56[15] = 0xee;
    auto other_56 = address;
    other_56[6] ^= 1;
    EXPECT_EQ(mtdd::detail::hello_prefix_key(v6),
              mtdd::detail::hello_prefix_key(
                  mtdd::detail::hello_ip_key(mtdd::protocol::Endpoint::v6(same_56, 1))));
    EXPECT_NE(mtdd::detail::hello_prefix_key(v6),
              mtdd::detail::hello_prefix_key(
                  mtdd::detail::hello_ip_key(mtdd::protocol::Endpoint::v6(other_56, 1))));
}
