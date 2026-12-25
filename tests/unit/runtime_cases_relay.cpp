#include "../support/runtime_fixture.hpp"

#include <charconv>
#include <cstdlib>
#include <ctime>
#include <iostream>

namespace {

TEST(Runtime, UniqueIpsSameIpMultiplePortsAndGenerationClose) {
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.handshake_timeout = std::chrono::seconds{10};
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    TestClient first(daemon.port(), secret_bytes());
    TestClient second(daemon.port(), secret_bytes());
    ASSERT_TRUE(first.valid());
    ASSERT_TRUE(second.valid());
    ASSERT_TRUE(first.send_hello(0, 11));
    ASSERT_TRUE(second.send_hello(0, 12));
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().active_unique_ips == 1; }, 2000ms));
    {
        const auto snapshot = daemon.services.stats.snapshot();
        ASSERT_NE(snapshot.users.find("alice"), snapshot.users.end());
        EXPECT_EQ(snapshot.users.at("alice").active_connections, 2U);
        EXPECT_EQ(snapshot.users.at("alice").unique_ips_active, 1U);
    }
    first.close();
    ASSERT_TRUE(wait_for(
        [&] {
            const auto snapshot = daemon.services.stats.snapshot();
            const auto user = snapshot.users.find("alice");
            return snapshot.active_unique_ips == 1 && user != snapshot.users.end() &&
                   user->second.active_connections == 1;
        },
        2000ms));
    second.close();
    ASSERT_TRUE(wait_for(
        [&] {
            const auto snapshot = daemon.services.stats.snapshot();
            const auto user = snapshot.users.find("alice");
            return snapshot.active_unique_ips == 0 && user != snapshot.users.end() &&
                   user->second.unique_ips_active == 0 &&
                   user->second.active_connections == 0;
        },
        2000ms));
}

TEST(Runtime, UniqueIpsDifferentSourceIpsShareAcrossUsers) {
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.handshake_timeout = std::chrono::seconds{10};
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(daemon.services.add_user("bob", std::string("101112131415161718191a1b1c1d1e1f")));

    TestClient local(daemon.port(), secret_bytes());
    ASSERT_TRUE(local.valid());
    const int foreign_fd = connect_loopback_from(daemon.port(), "127.0.0.2");
    ASSERT_GE(foreign_fd, 0);
    TestClient foreign(TestClient::Adopt{}, foreign_fd, bob_secret_bytes());
    ASSERT_TRUE(foreign.valid());
    ASSERT_TRUE(local.send_hello(0, 21));
    ASSERT_TRUE(foreign.send_hello(0, 22));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.snapshot().active_unique_ips == 2; },
                         2000ms));
    {
        const auto snapshot = daemon.services.stats.snapshot();
        ASSERT_NE(snapshot.users.find("alice"), snapshot.users.end());
        ASSERT_NE(snapshot.users.find("bob"), snapshot.users.end());
        EXPECT_EQ(snapshot.users.at("alice").unique_ips_active, 1U);
        EXPECT_EQ(snapshot.users.at("bob").unique_ips_active, 1U);
    }
    local.close();
    foreign.close();
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.snapshot().active_unique_ips == 0; },
                         2000ms));
}

TEST(Runtime, UniqueIpsSharedIpAcrossUsersIsGlobalOncePerUserOnce) {
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.handshake_timeout = std::chrono::seconds{10};
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(daemon.services.add_user("bob", std::string("101112131415161718191a1b1c1d1e1f")));
    TestClient alice(daemon.port(), secret_bytes());
    TestClient bob(daemon.port(), bob_secret_bytes());
    ASSERT_TRUE(alice.valid());
    ASSERT_TRUE(bob.valid());
    ASSERT_TRUE(alice.send_hello(0, 31));
    ASSERT_TRUE(bob.send_hello(0, 32));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.snapshot().active_unique_ips == 1; },
                         2000ms));
    const auto snapshot = daemon.services.stats.snapshot();
    ASSERT_NE(snapshot.users.find("alice"), snapshot.users.end());
    ASSERT_NE(snapshot.users.find("bob"), snapshot.users.end());
    EXPECT_EQ(snapshot.users.at("alice").unique_ips_active, 1U);
    EXPECT_EQ(snapshot.users.at("bob").unique_ips_active, 1U);
    alice.close();
    bob.close();
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.snapshot().active_unique_ips == 0; },
                         2000ms));
}

TEST(Runtime, UniqueIpKeyNormalizesIpv4MappedAndKeepsNativeV6Distinct) {
    const auto v4 = mtdd::protocol::Endpoint::v4({127, 0, 0, 1}, 1234).wire20();
    const auto mapped = mtdd::protocol::Endpoint::v6(
                            {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}, 4321)
                            .wire20();
    const auto v4_other_port =
        mtdd::protocol::Endpoint::v4({127, 0, 0, 1}, 9999).wire20();
    const auto native =
        mtdd::protocol::Endpoint::v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 1)
            .wire20();
    EXPECT_TRUE(std::equal(v4.begin(), v4.begin() + 16, mapped.begin()));
    EXPECT_TRUE(std::equal(v4.begin(), v4.begin() + 16, v4_other_port.begin()));
    EXPECT_FALSE(std::equal(v4.begin(), v4.begin() + 16, native.begin()));
}

TEST(Runtime, UniqueIpCollapseKeepsIpv4AndMappedAndTruncatesIpv6ToSlash64) {
    using mtdd::detail::collapse_ip_key;
    using mtdd::detail::IpKey;
    const auto key_of = [](const std::array<std::uint8_t, 16>& address) {
        const auto wire = mtdd::protocol::Endpoint::v6(address, 1).wire20();
        IpKey key{};
        std::copy_n(wire.begin(), key.size(), key.begin());
        return collapse_ip_key(key);
    };
    // Same /64, different interface identifiers (privacy-address rotation).
    const std::array<std::uint8_t, 16> a{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8};
    auto b = a;
    b[8] = 0xfe;
    b[15] = 0x99;
    auto other_prefix = a;
    other_prefix[7] = 3;
    EXPECT_EQ(key_of(a), key_of(b));
    EXPECT_NE(key_of(a), key_of(other_prefix));
    // The collapsed key keeps the /64 and zeroes the host half.
    const IpKey collapsed = key_of(a);
    EXPECT_TRUE(std::equal(a.begin(), a.begin() + 8, collapsed.begin()));
    EXPECT_TRUE(std::all_of(collapsed.begin() + 8, collapsed.end(),
                            [](std::uint8_t byte) { return byte == 0; }));
    // IPv4 and IPv4-mapped addresses are untouched, so /32 hosts stay distinct.
    const auto v4a = mtdd::protocol::Endpoint::v4({192, 0, 2, 1}, 1).wire20();
    const auto v4b = mtdd::protocol::Endpoint::v4({192, 0, 2, 2}, 1).wire20();
    IpKey ka{};
    IpKey kb{};
    std::copy_n(v4a.begin(), ka.size(), ka.begin());
    std::copy_n(v4b.begin(), kb.size(), kb.begin());
    EXPECT_EQ(collapse_ip_key(ka), ka);
    EXPECT_NE(collapse_ip_key(ka), collapse_ip_key(kb));
}

// A handshake alone counts as "seen" but not "active" (default 1 MiB).
TEST(Runtime, UniqueIpHandshakeOnlyIsSeenButNotActive) {
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.handshake_timeout = std::chrono::seconds{10};
    }, true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().unique_ip_history.hour == 1; }, 2000ms));
    const auto snapshot = daemon.services.stats.snapshot();
    EXPECT_EQ(snapshot.unique_ip_min_bytes, 1048576U);
    EXPECT_EQ(snapshot.active_unique_ips, 1U);
    EXPECT_EQ(snapshot.qualified_unique_ips, 0U);
    EXPECT_EQ(snapshot.users.at("alice").unique_ips_active, 1U);
    EXPECT_EQ(snapshot.users.at("alice").unique_ips_qualified, 0U);
    EXPECT_EQ(snapshot.unique_ip_history.day, 1U);
    EXPECT_EQ(snapshot.unique_ip_history.week, 1U);
    EXPECT_EQ(snapshot.unique_ip_history.hour_active, 0U);
    EXPECT_EQ(snapshot.unique_ip_history.day_active, 0U);
    EXPECT_EQ(snapshot.unique_ip_history.week_active, 0U);
}

// unique_ip_min_bytes == 0 means active == seen: qualified at handshake.
TEST(Runtime, UniqueIpMinBytesZeroMakesActiveEqualSeen) {
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.handshake_timeout = std::chrono::seconds{10};
        config.unique_ip_min_bytes = 0;
    }, true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().unique_ip_history.hour_active == 1; },
        2000ms));
    auto snapshot = daemon.services.stats.snapshot();
    EXPECT_EQ(snapshot.active_unique_ips, 1U);
    EXPECT_EQ(snapshot.qualified_unique_ips, 1U);
    EXPECT_EQ(snapshot.users.at("alice").unique_ips_qualified, 1U);
    EXPECT_EQ(snapshot.unique_ip_history.hour, 1U);
    EXPECT_EQ(snapshot.unique_ip_history.day_active, 1U);
    EXPECT_EQ(snapshot.unique_ip_history.week_active, 1U);
    client.close();
    ASSERT_TRUE(wait_for(
        [&] {
            const auto current = daemon.services.stats.snapshot();
            return current.active_unique_ips == 0 && current.qualified_unique_ips == 0;
        },
        2000ms));
    snapshot = daemon.services.stats.snapshot();
    EXPECT_EQ(snapshot.users.at("alice").unique_ips_qualified, 0U);
    EXPECT_EQ(snapshot.unique_ip_history.hour_active, 1U);  // history outlives the session
}

// The IP becomes active once, on the first connection that crosses the byte
// threshold; more qualified connections from the same IP do not add to it, and
// it stays active until the last qualified connection closes.
TEST(Runtime, UniqueIpBecomesActiveAfterByteThresholdExactlyOnce) {
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true, [](mtdd::Config& config) {
        config.unique_ip_min_bytes = 1;
    }, true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient first(daemon.port(), secret_bytes());
    TestClient second(daemon.port(), secret_bytes());
    TestClient idle(daemon.port(), secret_bytes());
    ASSERT_TRUE(first.valid());
    ASSERT_TRUE(second.valid());
    ASSERT_TRUE(idle.valid());
    ASSERT_TRUE(first.send_hello(0, 21));
    ASSERT_TRUE(second.send_hello(0, 22));
    ASSERT_TRUE(idle.send_hello(0, 23));
    ASSERT_TRUE(first.start_obfuscation(2));
    ASSERT_TRUE(second.start_obfuscation(2));
    ASSERT_TRUE(idle.start_obfuscation(2));
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().unique_ip_history.hour == 1; }, 2000ms));
    {
        const auto snapshot = daemon.services.stats.snapshot();
        EXPECT_EQ(snapshot.active_unique_ips, 1U);
        EXPECT_EQ(snapshot.qualified_unique_ips, 0U);
        EXPECT_EQ(snapshot.unique_ip_history.hour_active, 0U);
    }

    ASSERT_TRUE(first.send_message(burst_payload(0)));
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().qualified_unique_ips == 1; }, 3000ms));
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().unique_ip_history.hour_active == 1; },
        2000ms));
    ASSERT_TRUE(second.send_message(burst_payload(1)));
    ASSERT_TRUE(first.send_message(burst_payload(2)));
    const std::uint64_t floor = burst_payload(0).size() * 3;
    ASSERT_TRUE(wait_for(
        [&] {
            const auto snapshot = daemon.services.stats.snapshot();
            return snapshot.users.at("alice").payload_c2s_bytes >= floor;
        },
        3000ms));
    {
        const auto snapshot = daemon.services.stats.snapshot();
        EXPECT_EQ(snapshot.active_unique_ips, 1U);
        EXPECT_EQ(snapshot.qualified_unique_ips, 1U);
        EXPECT_EQ(snapshot.users.at("alice").unique_ips_qualified, 1U);
        EXPECT_EQ(snapshot.unique_ip_history.hour_active, 1U);
        EXPECT_EQ(snapshot.unique_ip_history.day_active, 1U);
        EXPECT_EQ(snapshot.unique_ip_history.week_active, 1U);
        EXPECT_EQ(snapshot.unique_ip_history.hour, 1U);
    }

    // Closing a connection that never qualified, then one of two qualified
    // ones, must keep the IP active.
    idle.close();
    first.close();
    ASSERT_TRUE(wait_for(
        [&] {
            const auto snapshot = daemon.services.stats.snapshot();
            return snapshot.users.at("alice").active_connections == 1;
        },
        2000ms));
    {
        const auto snapshot = daemon.services.stats.snapshot();
        EXPECT_EQ(snapshot.qualified_unique_ips, 1U);
        EXPECT_EQ(snapshot.users.at("alice").unique_ips_qualified, 1U);
    }
    // A half-closed client with an unanswered ME request is held until
    // shutdown_timeout (2 s in the fixture), so wait past it.
    second.close();
    ASSERT_TRUE(wait_for(
        [&] {
            const auto snapshot = daemon.services.stats.snapshot();
            return snapshot.active_unique_ips == 0 && snapshot.qualified_unique_ips == 0;
        },
        5000ms))
        << "active=" << daemon.services.stats.snapshot().active_unique_ips
        << " qualified=" << daemon.services.stats.snapshot().qualified_unique_ips
        << " conns=" << daemon.services.stats.snapshot().users.at("alice").active_connections;
    const auto after = daemon.services.stats.snapshot();
    EXPECT_EQ(after.users.at("alice").unique_ips_qualified, 0U);
    EXPECT_EQ(after.unique_ip_history.hour_active, 1U);
    EXPECT_EQ(after.ip_history_observation_failures, 0U);
}

TEST(Runtime, UniqueIpsShutdownClearsActiveCounts) {
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.handshake_timeout = std::chrono::seconds{10};
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().active_unique_ips == 1; }, 2000ms));
    daemon.stop();
    const auto snapshot = daemon.services.stats.snapshot();
    EXPECT_EQ(snapshot.active_unique_ips, 0U);
    const auto user = snapshot.users.find("alice");
    if (user != snapshot.users.end()) {
        EXPECT_EQ(user->second.unique_ips_active, 0U);
    }
}


TEST(Runtime, UniqueIpsHistoryObservesAuthAdmissionsAndKeepsAfterClose) {
    Daemon daemon(1, false,
                  [](mtdd::Config& config) {
                      config.handshake_timeout = std::chrono::seconds{10};
                  },
                  true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));

    TestClient first(daemon.port(), secret_bytes());
    TestClient duplicate(daemon.port(), secret_bytes());
    const int foreign_fd = connect_loopback_from(daemon.port(), "127.0.0.2");
    ASSERT_GE(foreign_fd, 0);
    TestClient foreign(TestClient::Adopt{}, foreign_fd, secret_bytes());
    ASSERT_TRUE(first.valid());
    ASSERT_TRUE(duplicate.valid());
    ASSERT_TRUE(foreign.valid());
    ASSERT_TRUE(first.send_hello(0, 41));
    ASSERT_TRUE(duplicate.send_hello(0, 42));
    ASSERT_TRUE(foreign.send_hello(0, 43));

    ASSERT_TRUE(wait_for(
        [&] {
            const auto snapshot = daemon.services.stats.snapshot();
            return snapshot.active_unique_ips == 2 &&
                   snapshot.unique_ip_history.hour == 2 &&
                   snapshot.unique_ip_history.day == 2 &&
                   snapshot.unique_ip_history.week == 2;
        },
        3000ms));
    EXPECT_EQ(daemon.services.stats.snapshot().ip_history_observation_failures, 0U);

    first.close();
    duplicate.close();
    foreign.close();
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().active_unique_ips == 0; }, 2000ms));
    const auto after = daemon.services.stats.snapshot();
    EXPECT_EQ(after.unique_ip_history.hour, 2U);
    EXPECT_EQ(after.unique_ip_history.day, 2U);
    EXPECT_EQ(after.unique_ip_history.week, 2U);
}

TEST(Runtime, FullRelayThroughFakeMiddleEnd) {
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));

    const Bytes request = burst_payload(0);
    ASSERT_TRUE(client.send_message(request));
    ASSERT_EQ(me.future().wait_for(5s), std::future_status::ready);
    const auto observation = me.future().get();
    ASSERT_TRUE(observation.ok);
    EXPECT_EQ(observation.inner, request);
    EXPECT_EQ(observation.frames, 1U);
    EXPECT_EQ(observation.ad_tag, daemon.services.config.ad_tag);
    // RPC_PROXY_REQ advertises the proxy listener endpoint; the ME socket's
    // ephemeral source port is KDF-only and must never appear here.
    const auto expected_our =
        mtdd::protocol::Endpoint::v4({127, 0, 0, 1}, daemon.port()).wire20();
    EXPECT_EQ(observation.our_addr, expected_our);
    // The handshake identifies the process, not a placeholder constant.
    ASSERT_TRUE(observation.saw_sender_pid);
    const Bytes sender(observation.sender_pid.begin(), observation.sender_pid.end());
    // Reference layout: reversed IPv4 octets, outbound KDF socket port.
    EXPECT_EQ(sender[0], 1);
    EXPECT_EQ(sender[1], 0);
    EXPECT_EQ(sender[2], 0);
    EXPECT_EQ(sender[3], 127);
    EXPECT_NE(observation.peer_port, 0);
    EXPECT_EQ(rd32(sender, 4) & 0xffffu, observation.peer_port);
    EXPECT_NE(rd32(sender, 4) & 0xffffu, daemon.port());
    EXPECT_EQ(rd32(sender, 4) >> 16, static_cast<std::uint16_t>(::getpid() & 0xffff));
    EXPECT_NE(rd32(sender, 8), 0u);
    const Bytes placeholder{'I', 'P', 'I', 'P', 'P', 'R', 'P', 'D', 'T', 'I', 'M', 'E'};
    EXPECT_NE(sender, placeholder);

    Bytes response;
    ASSERT_TRUE(client.read_message(response));
    const Bytes expected{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44};
    EXPECT_EQ(response, expected);

    // Per-user payload is batched per connection and published by the 1 Hz
    // pass, so the totals may trail the reply briefly.
    EXPECT_TRUE(wait_for(
        [&] {
            const auto current = daemon.services.stats.snapshot();
            const auto found = current.users.find("alice");
            return found != current.users.end() &&
                   found->second.payload_c2s_bytes >= request.size() &&
                   found->second.payload_s2c_bytes >= expected.size();
        },
        3000ms));
    const auto snapshot = daemon.services.stats.snapshot();
    ASSERT_NE(snapshot.users.find("alice"), snapshot.users.end());
    ASSERT_NE(snapshot.me_dcs.find("2"), snapshot.me_dcs.end());
    EXPECT_TRUE(snapshot.me_dcs.at("2").connected);
    EXPECT_GE(snapshot.me_dcs.at("2").requests_success, 1U);
}

// A DC listed only in the IPv6 list (me_ipv6 "auto") is reached over IPv6: the
// runtime derives the ME keys from the IPv6 socket ends, advertises the IPv6
// listener address and sends a zero IPv4 field in the handshake process id.
TEST(Runtime, FullRelayThroughIpv6MiddleEnd) {
    std::unique_ptr<FakeMe> me;
    try {
        me = std::make_unique<FakeMe>(me_secret(), 1, 0ms, 1, 0ms, 0ms, false, 0, 1500,
                                      kBurstSize, true, 0, false, "::1");
    } catch (const std::exception&) {
        GTEST_SKIP() << "no IPv6 loopback on this host";
    }
    const std::uint16_t me_port = me->port();
    Daemon daemon(me_port, true, [me_port](mtdd::Config& config) {
        // DC 2 only in the IPv6 list; the IPv4 list names another DC.
        std::ofstream v4{config.me_config_path, std::ios::binary | std::ios::trunc};
        v4 << "proxy_for 4 127.0.0.1:1;\n";
        config.me_config_v6_path = config.me_config_path.parent_path() / "me6.txt";
        std::ofstream v6{config.me_config_v6_path, std::ios::binary};
        v6 << "proxy_for 2 [::1]:" << me_port << ";\n";
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 5s));

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    const Bytes request = burst_payload(0);
    ASSERT_TRUE(client.send_message(request));
    ASSERT_EQ(me->future().wait_for(5s), std::future_status::ready);
    const auto observation = me->future().get();
    ASSERT_TRUE(observation.ok) << "the IPv6 ME handshake or relay failed";
    EXPECT_EQ(observation.inner, request);
    std::array<std::uint8_t, 16> loopback{};
    loopback[15] = 1;
    EXPECT_EQ(observation.our_addr,
              mtdd::protocol::Endpoint::v6(loopback, daemon.port()).wire20());
    ASSERT_TRUE(observation.saw_sender_pid);
    const Bytes sender(observation.sender_pid.begin(), observation.sender_pid.end());
    EXPECT_EQ(rd32(sender, 0), 0U) << "IPv6 process ids carry no IPv4 address";
    EXPECT_EQ(rd32(sender, 4) & 0xffffu, observation.peer_port);

    Bytes response;
    ASSERT_TRUE(client.read_message(response));
    const Bytes expected{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44};
    EXPECT_EQ(response, expected);
}

// Live ad-tag override: an ME session already open when the override arrives
// carries the new tag in its next RPC_PROXY_REQ, without a reconnect.
TEST(Runtime, LiveAdTagOverrideReachesOpenMiddleEndSession) {
    // Idle timeout well above the housekeeping wait below.
    FakeMe me{me_secret(), 1, 0ms, 1, 0ms, 0ms, false, 0, 10000};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    std::array<std::uint8_t, 16> pool_tag{};
    for (std::size_t i = 0; i < pool_tag.size(); ++i) pool_tag[i] = static_cast<std::uint8_t>(0xc0 + i);
    ASSERT_NE(pool_tag, daemon.services.config.ad_tag);
    daemon.set_ad_tag(pool_tag);
    // The reactor picks the override up on its housekeeping tick.
    std::this_thread::sleep_for(1500ms);

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    ASSERT_TRUE(client.send_message(burst_payload(0)));
    ASSERT_EQ(me.future().wait_for(5s), std::future_status::ready);
    const auto observation = me.future().get();
    ASSERT_TRUE(observation.ok);
    EXPECT_EQ(observation.ad_tag, pool_tag);
}

// Late answers for conn ids no client owns must release the remote mapping with
// RPC_CLOSE_CONN, without touching the shared transport or live sessions.
TEST(Runtime, OrphanMiddleEndAnswersSendRemoteClose) {
    // 3 orphan answers; short idle timeout so the fake's observation finishes.
    FakeMe me{me_secret(), 1, std::chrono::milliseconds{0}, 1, std::chrono::milliseconds{0},
              std::chrono::milliseconds{0}, false, 0, 400, kBurstSize, true, 3};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    const Bytes request = burst_payload(0);
    ASSERT_TRUE(client.send_message(request));

    ASSERT_EQ(me.future().wait_for(6s), std::future_status::ready);
    const auto observation = me.future().get();
    ASSERT_TRUE(observation.ok);
    ASSERT_EQ(observation.remote_closes.size(), 3u);
    for (std::size_t i = 0; i < observation.remote_closes.size(); ++i) {
        EXPECT_EQ(observation.remote_closes[i], orphan_conn_id(i)) << "i=" << i;
    }

    // The shared transport and the live client are unaffected.
    Bytes response;
    ASSERT_TRUE(client.read_message(response));
    EXPECT_EQ(response, (Bytes{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}));

    const auto snapshot = daemon.services.stats.snapshot();
    ASSERT_NE(snapshot.me_dcs.find("2"), snapshot.me_dcs.end());
    const auto& dc = snapshot.me_dcs.at("2");
    EXPECT_TRUE(dc.connected);
    EXPECT_EQ(dc.proxy_ans_received_total, 4U);
    EXPECT_EQ(dc.proxy_ans_delivered_total, 1U);
    EXPECT_EQ(dc.proxy_ans_dropped_unknown_total, 3U);
}

// A flood of orphan answers must not become unbounded/full-rate ME control
// traffic: the per-window budget and the pending bound cap the feedback.
TEST(Runtime, OrphanMiddleEndAnswerFloodIsBounded) {
    constexpr std::size_t kOrphans = 40;
    FakeMe me{me_secret(), 1, std::chrono::milliseconds{0}, 1, std::chrono::milliseconds{0},
              std::chrono::milliseconds{0}, false, 0, 400, kBurstSize, true, kOrphans};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    ASSERT_TRUE(client.send_message(burst_payload(0)));

    ASSERT_EQ(me.future().wait_for(6s), std::future_status::ready);
    const auto observation = me.future().get();
    ASSERT_TRUE(observation.ok);
    // 32 = the default per-second budget / pending bound.
    EXPECT_EQ(observation.remote_closes.size(), 32u);
    EXPECT_LE(observation.remote_closes.size(), kOrphans);

    const auto snapshot = daemon.services.stats.snapshot();
    ASSERT_NE(snapshot.me_dcs.find("2"), snapshot.me_dcs.end());
    const auto& dc = snapshot.me_dcs.at("2");
    EXPECT_EQ(dc.proxy_ans_received_total, kOrphans + 1);
    EXPECT_EQ(dc.proxy_ans_dropped_unknown_total, kOrphans);
}

// Inbound control constructors must be visible to operators: the protocol
// counters are published into the ME statistics and Prometheus text so a live
// node can be classified (which close Telegram actually sends) without guessing.
TEST(Runtime, InboundMeControlCountersReachStatistics) {
    // 0 orphan answers, but the fake sends CLOSE_CONN + unknown + malformed.
    FakeMe me{me_secret(), 1, std::chrono::milliseconds{0}, 1, std::chrono::milliseconds{0},
              std::chrono::milliseconds{0}, false, 0, 300, kBurstSize, true, 0, true};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    ASSERT_TRUE(client.send_message(burst_payload(0)));

    ASSERT_EQ(me.future().wait_for(6s), std::future_status::ready);
    const auto observation = me.future().get();
    ASSERT_TRUE(observation.ok);
    Bytes response;
    ASSERT_TRUE(client.read_message(response));

    const auto snapshot = daemon.services.stats.snapshot();
    ASSERT_NE(snapshot.me_dcs.find("2"), snapshot.me_dcs.end());
    const auto& dc = snapshot.me_dcs.at("2");
    EXPECT_EQ(dc.control_close_conn, 1U);
    EXPECT_EQ(dc.control_close_ext, 0U);
    EXPECT_EQ(dc.control_unknown, 1U);
    EXPECT_EQ(dc.control_malformed, 1U);

    const std::string text = daemon.services.stats.prometheus_text();
    EXPECT_NE(text.find("mtdd_me_control_frames{dc=\"2\",type=\"close_conn\"} 1\n"),
              std::string::npos);
    EXPECT_NE(text.find("mtdd_me_control_frames{dc=\"2\",type=\"unknown\"} 1\n"),
              std::string::npos);
    EXPECT_NE(text.find("mtdd_me_control_frames{dc=\"2\",type=\"malformed\"} 1\n"),
              std::string::npos);
    EXPECT_EQ(text.find("mtdd_me_control_frames{dc=\"2\",type=\"close_ext\"}"),
              std::string::npos);  // zero-valued gauges are omitted
}

// ---------------------------------------------------------------------------
// Relay-buffer accounting and idle retention
// ---------------------------------------------------------------------------

// End-to-end regression for the live overload signature. With a bounded global
// buffer budget, a burst of authenticated sessions fills the budget; once they
// are idle, their retained capacity must be returned, otherwise the listener
// stays paused and every later client is refused admission even though no
// payload is pending. The burst length is discovered by the test itself, so the
// assertion does not depend on machine speed.
TEST(Runtime, IdleConnectionBuffersAreTrimmedSoAdmissionStaysOpen) {
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true, [](mtdd::Config& c) {
        c.max_frame_bytes = 4096;
        c.connection_queue_bytes = 4096;
        c.global_buffer_bytes = 256U * 1024U;
        c.max_handshakes = 64;
        c.max_connections = 64;
        c.handshake_timeout = 30s;
        c.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    using ClientPtr = std::unique_ptr<TestClient>;
    auto handshake = [&](int variant) -> ClientPtr {
        auto client = std::make_unique<TestClient>(daemon.port(), secret_bytes());
        if (!client->valid()) return nullptr;
        if (!client->send_hello(0, static_cast<std::uint8_t>(variant))) return nullptr;
        return client;
    };
    auto active = [&] { return daemon.services.stats.snapshot().connections_active; };

    // Open a burst of authenticated sessions. Their retained capacity must be
    // returned once they go idle; otherwise the bounded budget never returns to
    // a level that lets the listener admit new clients.
    std::vector<ClientPtr> sessions;
    for (int i = 0; i < 24; ++i) {
        auto client = handshake(i);
        if (!client) break;
        sessions.push_back(std::move(client));
    }
    // The buffered gauge is published at 1 Hz. Sample across the handshake
    // window so the peak retained capacity is observed before the idle trim.
    std::uint64_t used_peak = 0;
    for (int i = 0; i < 40; ++i) {
        used_peak = std::max(used_peak, daemon.services.stats.snapshot().buffer_budget_used);
        std::this_thread::sleep_for(50ms);
    }
    const int accepted = static_cast<int>(active());
    EXPECT_GE(accepted, 3) << "the bounded budget admitted too few sessions";
    EXPECT_GT(used_peak, 0U) << "the buffered gauge never observed retained capacity";
    // If the burst overran the budget the listener paused and the surplus
    // sockets are still queued in the backlog. Drop them so a listener that
    // resumes after the idle trim cannot turn them into sessions.
    sessions.resize(static_cast<std::size_t>(std::max(accepted, 0)));
    std::this_thread::sleep_for(100ms);
    const std::uint64_t active_before_idle = active();

    // Idle window: the release runs on the 1 Hz gauge tick, so wait for the
    // 1 s idle threshold plus one full tick period.
    std::this_thread::sleep_for(2500ms);
    const std::uint64_t used_after = daemon.services.stats.snapshot().buffer_budget_used;
    EXPECT_LT(used_after, used_peak) << "idle sessions kept their retained capacity";
    EXPECT_EQ(active(), active_before_idle) << "idle trim closed an idle session";

    // Admission still works after the trim without any traffic from the idle
    // sessions.
    int admitted_after = 0;
    for (int i = 0; i < 3; ++i) {
        auto client = handshake(40 + i);
        if (!client) break;
        sessions.push_back(std::move(client));
        ++admitted_after;
    }
    EXPECT_EQ(admitted_after, 3);
    EXPECT_TRUE(wait_for(
        [&] { return active() == active_before_idle + static_cast<std::uint64_t>(admitted_after); },
        2s)) << "new sessions were still refused after idle capacity was released";
}

// Deterministic accounting regression: every close path must release exactly
// the capacity it charged. This covers an authenticated hello, an abruptly
// closed partial hello, and a rejected non-TLS request, plus the handshake
// counter. If any path forgot accounting (or leaked a handshake slot), the
// charged total or the pending count would grow with churn instead of
// returning to baseline.
TEST(Runtime, BufferBudgetReturnsToBaselineAfterClientChurn) {
    Daemon daemon(1, false, [](mtdd::Config& c) {
        c.global_buffer_bytes = 8U * 1024U * 1024U;
        c.max_handshakes = 512;
        c.max_connections = 512;
        c.handshake_timeout = 1s;
        c.idle_timeout = 5s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.worker_tid() != 0; }, 2s));
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().buffer_budget_used != 0; }, 2s));
    const std::uint64_t baseline =
        daemon.services.stats.snapshot().buffer_budget_used;

    const std::string junk = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    for (int cycle = 0; cycle < 60; ++cycle) {
        {
            TestClient client(daemon.port(), secret_bytes());
            ASSERT_TRUE(client.valid());
            ASSERT_TRUE(client.send_hello(0, static_cast<std::uint8_t>(cycle)));
        }
        {
            const int fd = connect_loopback(daemon.port());
            if (fd >= 0) {
                const std::uint8_t partial[3] = {0x16, 0x03, 0x03};
                (void)send_all(fd, std::span<const std::uint8_t>(partial, 3));
                ::close(fd);
            }
        }
        {
            const int fd = connect_loopback(daemon.port());
            if (fd >= 0) {
                (void)send_all(fd, std::span<const std::uint8_t>(
                                       reinterpret_cast<const std::uint8_t*>(junk.data()),
                                       junk.size()));
                ::close(fd);
            }
        }
    }
    EXPECT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().connections_active == 0; }, 10000ms));
    ASSERT_TRUE(wait_for(
        [&] {
            return daemon.services.stats.snapshot().buffer_budget_used <=
                   baseline + 128U * 1024U;
        },
        5000ms))
        << "budget accounting did not return to baseline: " << baseline << " -> "
        << daemon.services.stats.snapshot().buffer_budget_used;
    EXPECT_EQ(daemon.services.stats.snapshot().handshakes_pending, 0U);
}

// ---------------------------------------------------------------------------
// Replay cache admission
// ---------------------------------------------------------------------------

// The replay cache is a fixed-size sharded table: a full bucket evicts the
// entry that expires soonest (and counts it) instead of refusing handshakes,
// and every key still held is detected exactly.
std::array<std::uint8_t, 32> replay_key(std::uint32_t seed) {
    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>((seed >> ((i % 4) * 8)) ^ (i * 37U));
    }
    return out;
}

TEST(ReplayCache, FullBucketEvictsTheSoonestExpiringEntryAndCountsIt) {
    using Outcome = mtdd::detail::ReplayCache::Outcome;
    mtdd::detail::ReplayCache cache{mtdd::detail::kReplayBucketSlots};  // one bucket
    ASSERT_EQ(cache.capacity(), mtdd::detail::kReplayBucketSlots);
    const auto now = std::chrono::steady_clock::now();
    const auto slots = static_cast<std::uint32_t>(mtdd::detail::kReplayBucketSlots);
    for (std::uint32_t i = 0; i < slots; ++i) {
        EXPECT_EQ(cache.insert(replay_key(i), now + std::chrono::seconds{i}), Outcome::accepted);
    }
    EXPECT_EQ(cache.size(), mtdd::detail::kReplayBucketSlots);
    EXPECT_EQ(cache.evicted(), 0U);
    // Full of live entries: key 0 (inserted first, expires soonest) makes room.
    const auto later = now + std::chrono::seconds{slots};
    EXPECT_EQ(cache.insert(replay_key(100), later), Outcome::evicted);
    EXPECT_EQ(cache.evicted(), 1U);
    EXPECT_EQ(cache.size(), mtdd::detail::kReplayBucketSlots);
    for (std::uint32_t i = 1; i < slots; ++i) {
        EXPECT_EQ(cache.insert(replay_key(i), later), Outcome::duplicate) << i;
    }
    EXPECT_EQ(cache.insert(replay_key(100), later), Outcome::duplicate);
    // The evicted key is no longer known; re-adding it evicts key 1.
    EXPECT_EQ(cache.insert(replay_key(0), later), Outcome::evicted);
    EXPECT_EQ(cache.evicted(), 2U);
    EXPECT_EQ(cache.insert(replay_key(0), later), Outcome::duplicate);
}

TEST(ReplayCache, EntriesLiveForTheFullRetentionThenFreeTheirSlot) {
    using Outcome = mtdd::detail::ReplayCache::Outcome;
    mtdd::detail::ReplayCache cache{mtdd::detail::kReplayBucketSlots};
    EXPECT_EQ(cache.retention(), mtdd::detail::kReplayRetention);
    cache.set_retention(std::chrono::seconds{10});
    EXPECT_EQ(cache.retention(), std::chrono::seconds{10});
    const auto now = std::chrono::steady_clock::now();
    EXPECT_EQ(cache.insert(replay_key(1), now), Outcome::accepted);
    EXPECT_EQ(cache.insert(replay_key(2), now), Outcome::accepted);
    EXPECT_EQ(cache.insert(replay_key(1), now + std::chrono::seconds{9}), Outcome::duplicate);
    EXPECT_EQ(cache.insert(replay_key(1), now + std::chrono::seconds{10}), Outcome::duplicate);
    // Expired: accepted again into its own (free) slot, never counted as eviction.
    EXPECT_EQ(cache.insert(replay_key(1), now + std::chrono::seconds{12}), Outcome::accepted);
    EXPECT_EQ(cache.evicted(), 0U);
    EXPECT_EQ(cache.size(), 2U);
    cache.evict(now + std::chrono::seconds{12});  // key 2 expired, key 1 renewed
    EXPECT_EQ(cache.size(), 1U);
    cache.evict(now + std::chrono::seconds{30});
    EXPECT_EQ(cache.size(), 0U);
    EXPECT_TRUE(cache.empty());
    // Expired slots are free: a full bucket of expired entries evicts nothing.
    const auto much_later = now + std::chrono::seconds{40};
    for (std::uint32_t i = 0; i < 2 * mtdd::detail::kReplayBucketSlots; ++i) {
        const auto at = much_later + std::chrono::seconds{12 * i};
        EXPECT_EQ(cache.insert(replay_key(10 + i), at), Outcome::accepted) << i;
    }
    EXPECT_EQ(cache.evicted(), 0U);
}

TEST(ReplayCache, RetentionCoversTwiceTheClockSkewWindow) {
    using mtdd::detail::replay_retention_for_skew;
    EXPECT_EQ(replay_retention_for_skew(120), std::chrono::seconds{270});
    EXPECT_EQ(replay_retention_for_skew(120), mtdd::detail::kReplayRetention);
    EXPECT_EQ(replay_retention_for_skew(1), std::chrono::seconds{32});
    EXPECT_EQ(replay_retention_for_skew(86400), std::chrono::seconds{172830});
    // 0 ignores client timestamps: a fixed hour, capacity bounds the memory.
    EXPECT_EQ(replay_retention_for_skew(0), std::chrono::seconds{3600});
}

TEST(ReplayCache, DefaultCapacityIsFixedMemoryAndCoversTheDesignHelloRate) {
    // Documented live peak is ~890 authenticated hellos/s; size for 2180/s so
    // eviction (not refusal) starts only well above that rate.
    constexpr std::size_t kDesignHellosPerSecond = 2180;
    mtdd::detail::ReplayCache cache;
    EXPECT_EQ(cache.capacity(), mtdd::detail::kReplayCapacity);
    EXPECT_GE(cache.capacity(),
              static_cast<std::size_t>(mtdd::detail::kReplayRetention.count()) *
                  kDesignHellosPerSecond);
    // 16-byte key + 4-byte expiry per slot: 15 MiB at the default capacity.
    EXPECT_LE(mtdd::detail::kReplayCapacity * 20U, 16U * 1024U * 1024U);
    EXPECT_EQ(cache.size(), 0U);
}

TEST(ReplayCache, ConcurrentInsertsStayExactAndBounded) {
    using Outcome = mtdd::detail::ReplayCache::Outcome;
    mtdd::detail::ReplayCache cache{1U << 18};  // load ~6%: no eviction expected
    constexpr std::uint32_t kThreads = 4;
    constexpr std::uint32_t kPerThread = 4000;
    std::atomic<std::uint32_t> wrong{0};
    const auto now = std::chrono::steady_clock::now();
    std::vector<std::thread> threads;
    for (std::uint32_t t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            for (std::uint32_t i = 0; i < kPerThread; ++i) {
                const auto key = replay_key(t * kPerThread + i + 1);
                if (cache.insert(key, now) == Outcome::duplicate) wrong.fetch_add(1);
                if (cache.insert(key, now) != Outcome::duplicate) wrong.fetch_add(1);
            }
        });
    }
    for (auto& thread : threads) thread.join();
    EXPECT_EQ(wrong.load(), 0U);
    EXPECT_LE(cache.size(), cache.capacity());
    EXPECT_EQ(cache.size() + cache.evicted(), std::size_t{kThreads} * kPerThread);
}

// ---------------------------------------------------------------------------
// Client object pool and post-auth retention
// ---------------------------------------------------------------------------

// The reactor recycles Client objects instead of allocating one per accepted
// socket. Recycling must be indistinguishable from a fresh Client: this test
// runs a full session with TLS/decoder/metrics/user_name/ip_counted/relay state
// set, closes it, and then runs a *different user's* session on the same object.
// Pointer identity proves the freelist was used; per-user counters prove no
// field (optionals, flags, metrics, user name, IP bookkeeping) bled across.
TEST(Runtime, ClientObjectsAreReusedWithoutStateBleed) {
    FakeMe me{me_secret(), 100000, 0ms, 1, 0ms, 0ms, true, 0, 30000};
    Daemon daemon(me.port(), true, [](mtdd::Config& c) {
        c.max_connections = 32;
        c.max_handshakes = 32;
        c.handshake_timeout = 10s;
        c.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    // bob_secret_bytes() = 0x10..0x1f
    ASSERT_TRUE(daemon.services.add_user("bob", "101112131415161718191a1b1c1d1e1f"));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    reset_client_lifecycle_telemetry();
    auto& telemetry = mtdd::detail::client_lifecycle_telemetry();

    const auto run_session = [&](const A16& secret, std::size_t payload_seed) {
        TestClient client(daemon.port(), secret);
        EXPECT_TRUE(client.valid());
        EXPECT_TRUE(client.send_hello());
        EXPECT_TRUE(client.start_obfuscation(2));
        EXPECT_TRUE(client.send_message(burst_payload(payload_seed)));
        Bytes response;
        EXPECT_TRUE(client.read_message(response, 5000));
        return response.size();
    };

    ASSERT_GT(run_session(secret_bytes(), 0), 0U);
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().connections_active == 0; }, 5000ms));
    const auto alice_after_close = daemon.services.stats.snapshot().users.at("alice");
    const std::uintptr_t recycled = telemetry.last_recycled.load(std::memory_order_relaxed);
    ASSERT_NE(recycled, 0U) << "closed client was not returned to the freelist";
    EXPECT_GE(telemetry.releases.load(std::memory_order_relaxed), 1U);

    ASSERT_GT(run_session(bob_secret_bytes(), 1), 0U);
    const auto snapshot = daemon.services.stats.snapshot();
    EXPECT_GE(telemetry.reuses.load(std::memory_order_relaxed), 1U);
    EXPECT_EQ(telemetry.last_reused.load(std::memory_order_relaxed), recycled)
        << "new session did not reuse the recycled Client object";
    // The same counters are published for operations, so the live node can
    // prove reuse without a debug build.
    EXPECT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().client_reuses_total >= 1U; }, 2s));

    // If any state had bled, the second session would either fail above or be
    // accounted to the first user / the wrong IP bookkeeping.
    ASSERT_NE(snapshot.users.find("alice"), snapshot.users.end());
    ASSERT_NE(snapshot.users.find("bob"), snapshot.users.end());
    EXPECT_EQ(snapshot.users.at("alice").active_connections, 0U);
    EXPECT_EQ(snapshot.users.at("bob").active_connections, 1U);
    EXPECT_EQ(snapshot.users.at("alice").payload_c2s_bytes,
              alice_after_close.payload_c2s_bytes);
    EXPECT_EQ(snapshot.users.at("alice").payload_s2c_bytes,
              alice_after_close.payload_s2c_bytes);
    // bob is still connected: his batched payload shows after the 1 Hz pass.
    EXPECT_TRUE(wait_for(
        [&] {
            return daemon.services.stats.snapshot().users.at("bob").payload_c2s_bytes >=
                   16U * 1024U;
        },
        3000ms));
    EXPECT_EQ(snapshot.users.at("bob").unique_ips_active, 1U);
    EXPECT_EQ(snapshot.active_unique_ips, 1U);
    EXPECT_EQ(stat_counter(daemon.services.stats, "handshakes", "success"), 2U);
    EXPECT_EQ(snapshot.connections_active, 1U);
}

// The freelist is bounded by config.max_connections and is released with the
// runtime: no unbounded growth and no retained objects after shutdown.
TEST(Runtime, ClientPoolIsBoundedAndReleasedAtShutdown) {
    reset_client_lifecycle_telemetry();
    auto& telemetry = mtdd::detail::client_lifecycle_telemetry();
    {
        Daemon daemon(1, false, [](mtdd::Config& c) {
            c.max_connections = 4;
            c.max_handshakes = 4;
            c.handshake_timeout = 1s;
        });
        ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        ASSERT_TRUE(wait_for([&] { return daemon.worker_tid() != 0; }, 2s));
        const std::string junk = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        std::vector<int> fds;
        for (int i = 0; i < 4; ++i) {
            const int fd = connect_loopback(daemon.port());
            ASSERT_GE(fd, 0);
            (void)send_all(fd, std::span<const std::uint8_t>(
                                   reinterpret_cast<const std::uint8_t*>(junk.data()),
                                   junk.size()));
            fds.push_back(fd);
        }
        // Rejected/closed sockets return their objects; four concurrent closes
        // can fill at most max_connections entries. `connection_closed()` is
        // published before the object is recycled, so wait for both facts
        // instead of racing the recycle step (this test was ~25% flaky under
        // ASan before).
        for (const int fd : fds) ::close(fd);
        ASSERT_TRUE(wait_for([&] {
            return daemon.services.stats.snapshot().connections_active == 0 &&
                   telemetry.releases.load(std::memory_order_relaxed) >= 1U;
        }, 5000ms));
        EXPECT_GE(telemetry.releases.load(std::memory_order_relaxed), 1U)
            << "no client object reached the freelist";
        EXPECT_LE(telemetry.pooled.load(std::memory_order_relaxed), 4U);
    }
    EXPECT_EQ(telemetry.pooled.load(std::memory_order_relaxed), 0U)
        << "client pool was not released with the runtime";
}

// A relay session must not retain the ClientHello buffer. `hello` is consumed
// only in Phase::tls_hello / process_client_hello() (verified by grep: no relay
// path reads it); capacity is released on the relay transition and asserted via
// the lifecycle seam. The session still relays afterwards.
TEST(Runtime, AuthenticatedSessionRetainsNoClientHelloCapacity) {
    FakeMe me{me_secret(), 100000, 0ms, 1, 0ms, 0ms, true, 0, 30000};
    Daemon daemon(me.port(), true, [](mtdd::Config& c) {
        c.handshake_timeout = 10s;
        c.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    reset_client_lifecycle_telemetry();
    auto& telemetry = mtdd::detail::client_lifecycle_telemetry();

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    ASSERT_TRUE(wait_for(
        [&] { return telemetry.relay_transitions.load(std::memory_order_relaxed) >= 1U; },
        3000ms));
    EXPECT_EQ(telemetry.relay_with_hello_capacity.load(std::memory_order_relaxed), 0U)
        << "relay transition still carried ClientHello capacity";

    // The connection is fully usable after the release.
    ASSERT_TRUE(client.send_message(burst_payload(0)));
    Bytes response;
    ASSERT_TRUE(client.read_message(response, 5000));
    ASSERT_EQ(response.size(), 8U);
    EXPECT_EQ(daemon.services.stats.snapshot().users.at("alice").active_connections, 1U);
}

// ---------------------------------------------------------------------------
// ME ready-queue invariant and per-DC answer observability
// ---------------------------------------------------------------------------


// RED (base): one logical client whose first message is larger than the shared
// ME output queue leaves staged frames; every pump re-enqueues the same token
// twice. The live invariant is depth <= unique queued clients.
TEST(Runtime, MeReadyQueueNeverDuplicatesBlockedClient) {
    FakeMe me{me_secret(), 2, 700ms, 1, 0ms, 0ms, true, 0, 15000, 0};
    Daemon daemon(me.port(), true, [](mtdd::Config& c) {
        c.connection_queue_bytes = 4096;
        c.max_frame_bytes = 8U * 1024U * 1024U;
        c.global_buffer_bytes = 256U * 1024U * 1024U;
        c.handshake_timeout = 10s;
        c.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    // One 4 MiB transport message (several TLS records) cannot be buffered by
    // the socket while the fake ME is not reading, so the ME frame stays
    // staged; the second message keeps this client's C2S queue non-empty.
    Bytes large(4U * 1024U * 1024U, 0x7e);
    large[0] = 0x01;
    ASSERT_TRUE(client.send_message_chunked(large));
    Bytes tail(32, 0x02);
    ASSERT_TRUE(client.send_message(tail));

    std::uint64_t max_depth = 0;
    std::uint64_t max_clients = 0;
    for (int sample = 0; sample < 120; ++sample) {
        const auto dc = me_dc(daemon.services.stats, "2");
        max_depth = std::max(max_depth, dc.ready_queue_depth);
        max_clients = std::max(max_clients, dc.ready_queue_clients);
        if (dc.ready_queue_depth == 0 && sample > 20) break;
        std::this_thread::sleep_for(5ms);
    }
    EXPECT_LE(max_depth, std::max<std::uint64_t>(1, max_clients))
        << "ready queue contained duplicate/stale entries: depth=" << max_depth
        << " unique_clients=" << max_clients;
    EXPECT_LE(me_dc(daemon.services.stats, "2").ready_queue_depth,
              std::max<std::uint64_t>(
                  1, me_dc(daemon.services.stats, "2").ready_queue_clients));

    ASSERT_EQ(me.future().wait_for(5s), std::future_status::ready);
    const auto observation = me.future().get();
    EXPECT_TRUE(observation.ok);
    EXPECT_EQ(observation.frames, 2U);

    // Both requests must round-trip through the fake ME.
    Bytes response;
    EXPECT_TRUE(client.read_message(response, 3000));
    EXPECT_TRUE(client.read_message(response, 3000));

    // Once the transport drains, the queue must not retain duplicates.
    EXPECT_TRUE(wait_for(
        [&] {
            const auto dc = me_dc(daemon.services.stats, "2");
            return dc.ready_queue_depth == 0 && dc.ready_queue_clients == 0;
        },
        3000ms))
        << "ready queue did not drain after the ME writer caught up";
}

// RED (base): >2 per-turn batches are queued while the ME handshake is delayed.
// After the last readiness event there is no ME event left, so the remainder
// must be resumed by an explicit wake, not by unrelated traffic.
TEST(Runtime, MeReadyQueueSelfWakesBeyondBatch) {
#if defined(__SANITIZE_ADDRESS__)
    // Creating 150 real loopback clients is slower than the fake handshake delay
    // under ASan, so the test no longer creates the >2-batch backlog it needs.
    // The wake behaviour is proven in the normal build and in RED-B; the ASan
    // suite still exercises the same queue code via the duplicate/blocked tests.
    GTEST_SKIP() << "timing-sensitive under ASan; covered by normal build and RED-B";
#endif
    constexpr std::size_t kClients = 150;
    FakeMe me{me_secret(), kClients, 0ms, 1, 8000ms, 0ms, false, 0, 12000, 0,
              false};
    Daemon daemon(me.port(), true, [](mtdd::Config& c) {
        c.max_connections = 256;
        c.max_handshakes = 256;
        c.connection_queue_bytes = 256U * 1024U;
        c.global_buffer_bytes = 64U * 1024U * 1024U;
        c.handshake_timeout = 30s;
        c.idle_timeout = 60s;
        // Every client waits on the one unready writer; keep them all admitted.
        c.me_wait_limit = 256;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));

    std::vector<std::unique_ptr<TestClient>> clients;
    clients.reserve(kClients);
    for (std::size_t index = 0; index < kClients; ++index) {
        auto client = std::make_unique<TestClient>(daemon.port(), secret_bytes());
        ASSERT_TRUE(client->valid()) << "client " << index;
        ASSERT_TRUE(client->send_hello(0, static_cast<std::uint8_t>(index)))
            << "hello " << index;
        ASSERT_TRUE(client->start_obfuscation(2)) << "obfuscation " << index;
        Bytes request(32, 0x5a);
        request[0] = static_cast<std::uint8_t>(index);
        ASSERT_TRUE(client->send_message(request)) << "message " << index;
        clients.push_back(std::move(client));
    }

    ASSERT_EQ(me.future().wait_for(15s), std::future_status::ready)
        << "ME never received every queued request (lost wakeup)";
    const auto observation = me.future().get();
    EXPECT_TRUE(observation.ok);
    EXPECT_EQ(observation.frames, kClients);
    EXPECT_TRUE(wait_for(
        [&] {
            const auto dc = me_dc(daemon.services.stats, "2");
            return dc.proxy_ans_delivered_total >= 1;
        },
        5000ms));
    const auto dc = me_dc(daemon.services.stats, "2");
    EXPECT_LE(dc.ready_queue_depth, dc.ready_queue_clients);
}

// The explicit wake must not become a spin while the ME socket cannot make
// progress (frames staged / out full). No wake is armed in that state.
TEST(Runtime, BlockedMeReadyQueueDoesNotSpinReactor) {
    FakeMe me{me_secret(), 2, 900ms, 1, 0ms, 0ms, true, 0, 4000, 0};
    Daemon daemon(me.port(), true, [](mtdd::Config& c) {
        c.connection_queue_bytes = 4096;
        c.max_frame_bytes = 8U * 1024U * 1024U;
        c.global_buffer_bytes = 256U * 1024U * 1024U;
        c.handshake_timeout = 10s;
        c.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    Bytes large(4U * 1024U * 1024U, 0x6d);
    ASSERT_TRUE(client.send_message_chunked(large));
    ASSERT_TRUE(client.send_message(Bytes(32, 0x03)));
    ASSERT_TRUE(wait_for(
        [&] { return me_dc(daemon.services.stats, "2").ready_queue_depth != 0; }, 3000ms));

    const double before = thread_cpu_seconds(daemon.worker_tid());
    std::this_thread::sleep_for(600ms);
    const double after = thread_cpu_seconds(daemon.worker_tid());
    ASSERT_GE(before, 0.0);
    ASSERT_GE(after, 0.0);
    EXPECT_LT(after - before, 0.30)
        << "reactor burned CPU while the ME writer was blocked";
    const auto dc = me_dc(daemon.services.stats, "2");
    EXPECT_LE(dc.ready_queue_depth, std::max<std::uint64_t>(1, dc.ready_queue_clients));
}

// A queued client that closes must not leave a membership flag on the recycled
// Client object. The new connection reuses the address and must work normally;
// the late answer for the closed conn id is counted as unknown, not delivered.
TEST(Runtime, QueuedClientCloseDoesNotCorruptRecycledClient) {
#if defined(__SANITIZE_ADDRESS__)
    // The test needs the fake ME to stay in handshake while the first client is
    // verifiably queued. Under ASan the test-side handshake and the 1 s gauge
    // cadence race; the same invariant is covered by the normal build and by
    // MeReadyQueueNeverDuplicatesBlockedClient under ASan.
    GTEST_SKIP() << "timing-sensitive under ASan; covered by normal build";
#endif
    // The ME handshake is delayed, so both clients' requests are queued before
    // readiness. Client one closes while its token is still in the queue; the
    // successor reuses the Client object and must relay normally.
    FakeMe me{me_secret(), 1, 0ms, 1, 8000ms, 0ms, true, 0, 15000, 0};
    Daemon daemon(me.port(), true, [](mtdd::Config& c) {
        c.connection_queue_bytes = 256U * 1024U;
        c.max_frame_bytes = 2U * 1024U * 1024U;
        c.global_buffer_bytes = 64U * 1024U * 1024U;
        c.handshake_timeout = 30s;
        c.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    reset_client_lifecycle_telemetry();
    auto& telemetry = mtdd::detail::client_lifecycle_telemetry();

    {
        TestClient first(daemon.port(), secret_bytes());
        ASSERT_TRUE(first.valid());
        ASSERT_TRUE(first.send_hello());
        ASSERT_TRUE(first.start_obfuscation(2));
        ASSERT_TRUE(first.send_message(Bytes(32, 0x41)));
        ASSERT_TRUE(wait_for([&] {
            const auto snapshot = daemon.services.stats.snapshot();
            return snapshot.me_dcs.at("2").ready_queue_depth != 0 &&
                   !snapshot.me_dcs.at("2").connected;
        }, 30000ms)) << "client was not queued before ME readiness";
        first.close();
    }
    ASSERT_TRUE(wait_for(
        [&] { return daemon.services.stats.snapshot().connections_active == 0; }, 3000ms));
    EXPECT_GE(telemetry.releases.load(std::memory_order_relaxed), 1U);

    TestClient second(daemon.port(), secret_bytes());
    ASSERT_TRUE(second.valid());
    ASSERT_TRUE(second.send_hello(0, 1));
    ASSERT_TRUE(second.start_obfuscation(2));
    ASSERT_TRUE(second.send_message(Bytes(32, 0x42)));
    ASSERT_EQ(me.future().wait_for(12000ms), std::future_status::ready)
        << "the ME never received the recycled client's request";
    const auto observation = me.future().get();
    EXPECT_TRUE(observation.ok);
    EXPECT_EQ(observation.frames, 1U);
    Bytes response;
    ASSERT_TRUE(second.read_message(response, 5000))
        << "recycled client did not receive its answer";
    EXPECT_EQ(response.size(), 8U);
    EXPECT_GE(telemetry.reuses.load(std::memory_order_relaxed), 1U);
    const auto dc = me_dc(daemon.services.stats, "2");
    EXPECT_GE(dc.proxy_ans_delivered_total, 1U);
    EXPECT_LE(dc.ready_queue_depth, dc.ready_queue_clients);
}

// Sustained req_pq-shaped load from NEW logical clients: every request must
// round-trip through the shared ME writer within bounded turns.
TEST(Runtime, SustainedReqPqAcrossNewClientsThroughFakeMe) {
    constexpr std::size_t kClients = 40;
    constexpr std::size_t kPerClient = 3;
    FakeMe me{me_secret(), kClients * kPerClient, 0ms, 1, 0ms, 0ms, true, 0, 5000, 0};
    Daemon daemon(me.port(), true, [](mtdd::Config& c) {
        c.max_connections = 128;
        c.max_handshakes = 128;
        c.connection_queue_bytes = 256U * 1024U;
        c.global_buffer_bytes = 64U * 1024U * 1024U;
        c.handshake_timeout = 10s;
        c.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    std::vector<std::unique_ptr<TestClient>> clients;
    clients.reserve(kClients);
    for (std::size_t index = 0; index < kClients; ++index) {
        auto client = std::make_unique<TestClient>(daemon.port(), secret_bytes());
        ASSERT_TRUE(client->valid()) << "client " << index;
        ASSERT_TRUE(client->send_hello(0, static_cast<std::uint8_t>(index)));
        ASSERT_TRUE(client->start_obfuscation(2));
        for (std::size_t message = 0; message < kPerClient; ++message) {
            Bytes request(32, 0x11);
            request[0] = static_cast<std::uint8_t>(index);
            request[1] = static_cast<std::uint8_t>(message);
            ASSERT_TRUE(client->send_message(request));
        }
        clients.push_back(std::move(client));
    }
    for (std::size_t index = 0; index < clients.size(); ++index) {
        for (std::size_t message = 0; message < kPerClient; ++message) {
            Bytes response;
            ASSERT_TRUE(clients[index]->read_message(response, 5000))
                << "client " << index << " reply " << message;
            EXPECT_EQ(response.size(), 8U);
        }
    }
    ASSERT_EQ(me.future().wait_for(10s), std::future_status::ready);
    const auto observation = me.future().get();
    EXPECT_TRUE(observation.ok);
    EXPECT_EQ(observation.frames, kClients * kPerClient);
    const auto dc = me_dc(daemon.services.stats, "2");
    EXPECT_GE(dc.proxy_ans_delivered_total, kClients * kPerClient);
    EXPECT_EQ(dc.ready_queue_depth, 0U);
}

// Two signed DCs must keep independent queues and answer counters. No queue or
// conn id may cross the DC boundary.
TEST(Runtime, SeparateSignedDcQueuesAndAnswersStayIsolated) {
    FakeMe dc2{me_secret(), 4, 0ms, 1, 0ms, 0ms, true, 0, 5000, 0};
    FakeMe dc4{me_secret(), 4, 0ms, 1, 0ms, 0ms, true, 0, 5000, 0};
    Daemon daemon(dc2.port(), true, [&](mtdd::Config& c) {
        std::ofstream file{c.me_config_path, std::ios::binary};
        file << "proxy_for 2 127.0.0.1:" << dc2.port() << ";\n";
        file << "proxy_for 4 127.0.0.1:" << dc4.port() << ";\n";
        c.max_connections = 32;
        c.max_handshakes = 32;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    // The signed-DC route must be installed by the reactor before a client can
    // be authenticated: a client that reaches relay while metadata_snapshot_ is
    // still empty is rejected with reason="other" (cold-start race, ~6% flaky
    // under ASan before this wait).
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 5s));

    // ME connections are opened on demand (or lazily warmed one DC at a time),
    // so the second DC only connects once a client asks for it below.
    TestClient two(daemon.port(), secret_bytes());
    ASSERT_TRUE(two.valid());
    ASSERT_TRUE(two.send_hello(0, 0));
    ASSERT_TRUE(two.start_obfuscation(2));
    TestClient four(daemon.port(), secret_bytes());
    ASSERT_TRUE(four.valid());
    ASSERT_TRUE(four.send_hello(0, 1));
    ASSERT_TRUE(four.start_obfuscation(4));
    for (int index = 0; index < 2; ++index) {
        Bytes request(32, 0x22);
        request[0] = static_cast<std::uint8_t>(index);
        ASSERT_TRUE(two.send_message(request));
        ASSERT_TRUE(four.send_message(request));
    }
    for (int index = 0; index < 2; ++index) {
        Bytes response;
        ASSERT_TRUE(two.read_message(response, 5000));
        ASSERT_TRUE(four.read_message(response, 5000));
    }
    ASSERT_TRUE(wait_for([&] {
        const auto snapshot = daemon.services.stats.snapshot();
        return snapshot.me_dcs.at("2").connected && snapshot.me_dcs.at("4").connected;
    }, 5s));
    const auto snapshot = daemon.services.stats.snapshot();
    EXPECT_GE(snapshot.me_dcs.at("2").proxy_ans_delivered_total, 2U);
    EXPECT_GE(snapshot.me_dcs.at("4").proxy_ans_delivered_total, 2U);
    // Socket byte counters are published on the 1 Hz gauge tick.
    EXPECT_TRUE(wait_for([&] {
        const auto now = daemon.services.stats.snapshot();
        return now.me_dcs.at("2").tx_bytes_total >= 1U &&
               now.me_dcs.at("4").tx_bytes_total >= 1U;
    }, 3000ms));
    EXPECT_EQ(snapshot.me_dcs.at("2").ready_queue_depth, 0U);
    EXPECT_EQ(snapshot.me_dcs.at("4").ready_queue_depth, 0U);
}

} // namespace

namespace {
// Fetches `count` 128 KiB answers from media DC -2, one request at a time, and
// returns the elapsed time (or a negative duration on failure).
std::chrono::milliseconds fetch_media(std::uint64_t user_kbps, std::size_t count,
                                      std::uint64_t* throttled = nullptr) {
    constexpr std::size_t kAnswer = 128U * 1024U;
    FakeMe me{me_secret(), 100000, 0ms, 1, 0ms, 0ms, true, kAnswer, 30000};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for -2 127.0.0.1:" << me.port() << ";\n";
        config.shaping.media_download.user_kbps = user_kbps;
        config.idle_timeout = 60s;
    });
    if (!daemon.services.add_user("alice", std::string(kSecretHex))) return -1ms;
    if (!wait_for([&] { return daemon.services.stats.ready(); }, 4s)) return -1ms;
    TestClient client(daemon.port(), secret_bytes());
    if (!client.valid() || !client.send_hello() || !client.start_obfuscation(-2)) return -1ms;
    const auto started = std::chrono::steady_clock::now();
    for (std::size_t index = 0; index < count; ++index) {
        if (!client.send_message(burst_payload(index))) return -1ms;
        Bytes response;
        if (!client.read_message(response, 10000) || response.size() != kAnswer) return -1ms;
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    if (throttled != nullptr) *throttled = daemon.services.stats.snapshot().media_throttled_total;
    return elapsed;
}
} // namespace

TEST(Runtime, MediaUserRateLimitSlowsDownloadsWithoutDroppingThem) {
    // 12 x 128 KiB = 1.5 MiB. Unlimited this is a loopback copy.
    const auto unlimited = fetch_media(0, 12);
    ASSERT_GE(unlimited.count(), 0);
    EXPECT_LT(unlimited, 1500ms);
    // 4000 kbit/s = 500 KB/s with a one-second burst: >= ~2 s for the rest.
    std::uint64_t throttled = 0;
    const auto limited = fetch_media(4000, 12, &throttled);
    ASSERT_GE(limited.count(), 0) << "a shaped download must complete, not be dropped";
    EXPECT_GE(limited, 1800ms);
    EXPECT_LT(limited, 8000ms);
    EXPECT_GE(throttled, 1U);
}

TEST(Runtime, MediaUserRateIsSplitEvenlyAcrossConnections) {
    // Two parallel media connections of one user share a 4000 kbit/s
    // (500 KB/s) limit. Each fetches 1 MiB: neither may starve the other, and
    // together they cannot beat the user limit by much.
    constexpr std::size_t kAnswer = 128U * 1024U;
    constexpr std::size_t kCount = 8;
    FakeMe me{me_secret(), 100000, 0ms, 2, 0ms, 0ms, true, kAnswer, 30000};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for -2 127.0.0.1:" << me.port() << ";\n";
        config.shaping.media_download.user_kbps = 4000;
        config.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
    std::array<std::chrono::milliseconds, 2> elapsed{-1ms, -1ms};
    const auto start = std::chrono::steady_clock::now();
    const auto fetch = [&](std::size_t slot, std::uint8_t variant) {
        TestClient client(daemon.port(), secret_bytes());
        if (!client.valid() || !client.send_hello(0, variant) || !client.start_obfuscation(-2)) {
            return;
        }
        for (std::size_t index = 0; index < kCount; ++index) {
            if (!client.send_message(burst_payload(index))) return;
            Bytes response;
            if (!client.read_message(response, 15000) || response.size() != kAnswer) return;
        }
        elapsed[slot] = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start);
    };
    std::thread first(fetch, 0, 0);
    std::thread second(fetch, 1, 1);
    first.join();
    second.join();
    ASSERT_GE(elapsed[0].count(), 0) << "first connection did not complete";
    ASSERT_GE(elapsed[1].count(), 0) << "second connection did not complete";
    const auto slowest = std::max(elapsed[0], elapsed[1]);
    const auto fastest = std::min(elapsed[0], elapsed[1]);
    // 2 MiB at 500 KB/s with a one-second burst per connection: >= ~2 s.
    EXPECT_GE(slowest, 1800ms);
    EXPECT_LT(slowest, 12000ms);
    // Even split: the two connections finish close together.
    EXPECT_LT(static_cast<double>(slowest.count()),
              2.0 * static_cast<double>(fastest.count()))
        << "fastest=" << fastest.count() << "ms slowest=" << slowest.count() << "ms";
}

namespace {
struct MediaFetch {
    std::chrono::milliseconds elapsed{-1};
    std::uint64_t throttled{0};
    std::uint64_t idle_closes{0};
};

// Fetches `count` 128 KiB answers from media DC `dc` for "alice" (created with
// `policy`), one request at a time, under `shaping` and `idle_timeout`.
MediaFetch fetch_media_shaped(const mtdd::ShapingConfig& shaping, std::size_t count,
                              std::int16_t dc = -2,
                              const mtdd::control::UserPolicy& policy = {},
                              std::chrono::seconds idle_timeout = 60s) {
    constexpr std::size_t kAnswer = 128U * 1024U;
    MediaFetch out;
    FakeMe me{me_secret(), 100000, 0ms, 1, 0ms, 0ms, true, kAnswer, 30000};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for " << dc << " 127.0.0.1:" << me.port() << ";\n";
        config.shaping = shaping;
        config.idle_timeout = idle_timeout;
    });
    mtdd::control::CreateUserRequest request;
    request.name = "alice";
    request.secret = std::string(kSecretHex);
    request.policy = policy;
    if (!daemon.services.store->create_user(request).ok()) return out;
    if (!wait_for([&] { return daemon.services.stats.ready(); }, 4s)) return out;
    TestClient client(daemon.port(), secret_bytes());
    if (!client.valid() || !client.send_hello() || !client.start_obfuscation(dc)) return out;
    const auto started = std::chrono::steady_clock::now();
    for (std::size_t index = 0; index < count; ++index) {
        if (!client.send_message(burst_payload(index))) return out;
        Bytes response;
        if (!client.read_message(response, 15000) || response.size() != kAnswer) return out;
    }
    out.elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    const auto snapshot = daemon.services.stats.snapshot();
    out.throttled = snapshot.media_throttled_total;
    out.idle_closes = snapshot.relay_closes_total[static_cast<std::size_t>(
        mtdd::control::RelayCloseReason::idle_timeout)];
    return out;
}

mtdd::ShapingConfig download_rule(std::uint64_t user_kbps, std::uint64_t burst_kib = 0,
                                  std::vector<std::int16_t> dcs = {}) {
    mtdd::ShapingConfig shaping;
    shaping.media_download.user_kbps = user_kbps;
    shaping.media_download.burst_kib = burst_kib;
    shaping.media_download.dcs = std::move(dcs);
    return shaping;
}
} // namespace

TEST(Runtime, MediaBurstLetsShortTransfersThroughAndPacesLongOnes) {
    // 4000 kbit/s = 500 KB/s with a 1 MiB burst. Six answers (768 KiB) fit in
    // the burst: a loopback copy. Sixteen (2 MiB) spend the burst and then
    // move the remaining 1 MiB at the rate: about two seconds.
    const auto short_fetch = fetch_media_shaped(download_rule(4000, 1024), 6);
    ASSERT_GE(short_fetch.elapsed.count(), 0);
    EXPECT_LT(short_fetch.elapsed, 1000ms);
    EXPECT_EQ(short_fetch.throttled, 0U);

    const auto long_fetch = fetch_media_shaped(download_rule(4000, 1024), 16);
    ASSERT_GE(long_fetch.elapsed.count(), 0) << "a shaped download must complete";
    EXPECT_GE(long_fetch.elapsed, 1500ms);
    EXPECT_LT(long_fetch.elapsed, 8000ms);
    EXPECT_GE(long_fetch.throttled, 1U);
}

TEST(Runtime, MediaRuleCoversOnlyItsSelectedDcs) {
    // A 100 KB/s rule for DC -3 leaves a DC -2 download alone.
    const auto other = fetch_media_shaped(download_rule(800, 0, {-3}), 12, -2);
    ASSERT_GE(other.elapsed.count(), 0);
    EXPECT_LT(other.elapsed, 1500ms);
    EXPECT_EQ(other.throttled, 0U);
    // The same rule selecting DC -2 does throttle it.
    const auto selected = fetch_media_shaped(download_rule(4000, 0, {-3, -2}), 12, -2);
    ASSERT_GE(selected.elapsed.count(), 0);
    EXPECT_GE(selected.elapsed, 1800ms);
    EXPECT_GE(selected.throttled, 1U);
}

TEST(Runtime, PersonalMediaLimitOverridesTheRule) {
    // 0 exempts the user from the rule's per-user limit.
    mtdd::control::UserPolicy exempt;
    exempt.media_rate_limit_down_bytes_per_sec = 0;
    const auto free_fetch = fetch_media_shaped(download_rule(800), 12, -2, exempt);
    ASSERT_GE(free_fetch.elapsed.count(), 0);
    EXPECT_LT(free_fetch.elapsed, 1500ms);
    EXPECT_EQ(free_fetch.throttled, 0U);
    // A personal value limits the user even when the rule sets no user limit.
    mtdd::control::UserPolicy limited;
    limited.media_rate_limit_down_bytes_per_sec = 500U * 1000U;
    const auto slow = fetch_media_shaped(mtdd::ShapingConfig{}, 12, -2, limited);
    ASSERT_GE(slow.elapsed.count(), 0);
    EXPECT_GE(slow.elapsed, 1800ms);
    EXPECT_GE(slow.throttled, 1U);
}

TEST(Runtime, RatePausedConnectionOutlivesIdleTimeout) {
    // 128 kbit/s = 16 KB/s: each 128 KiB answer pauses this connection's
    // requests for about four seconds, twice the idle timeout. The pause is
    // the proxy's doing, so the connection must not be closed as idle.
    const auto fetch = fetch_media_shaped(download_rule(128), 2, -2, {}, 2s);
    ASSERT_GE(fetch.elapsed.count(), 0) << "the paused connection was closed";
    EXPECT_GE(fetch.elapsed, 3000ms);
    EXPECT_EQ(fetch.idle_closes, 0U);
}

TEST(Runtime, MediaTotalIsSharedPerUserBeforePerConnection) {
    // A 500 KB/s total: alice downloads on two connections, bob on one. The
    // total goes to users first, so bob gets about as much as alice, not half.
    constexpr std::size_t kAnswer = 128U * 1024U;
    FakeMe me{me_secret(), 100000, 0ms, 3, 0ms, 0ms, true, kAnswer, 30000};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for -2 127.0.0.1:" << me.port() << ";\n";
        config.shaping.media_download.total_kbps = 4000;
        config.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(daemon.services.add_user("bob", "101112131415161718191a1b1c1d1e1f"));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
    std::atomic<bool> stop{false};
    std::atomic<int> failures{0};
    // Counted by the clients as each answer arrives: the per-user payload
    // counters are published in batches and lag by whole answers, which on a
    // slow runner skews a few-second window.
    std::atomic<std::uint64_t> alice_received{0};
    std::atomic<std::uint64_t> bob_received{0};
    const auto fetch = [&](const A16& secret, std::uint8_t variant, std::atomic<std::uint64_t>& received) {
        TestClient client(daemon.port(), secret);
        if (!client.valid() || !client.send_hello(0, variant) || !client.start_obfuscation(-2)) {
            failures.fetch_add(1);
            return;
        }
        for (std::size_t index = 0; !stop.load(); ++index) {
            if (!client.send_message(burst_payload(index % 200))) break;
            Bytes response;
            if (!client.read_message(response, 15000) || response.size() != kAnswer) {
                if (!stop.load()) failures.fetch_add(1);
                return;
            }
            received.fetch_add(response.size());
        }
    };
    std::thread alice_one(fetch, secret_bytes(), 0, std::ref(alice_received));
    std::thread alice_two(fetch, secret_bytes(), 1, std::ref(alice_received));
    std::thread bob(fetch, bob_secret_bytes(), 2, std::ref(bob_received));
    std::this_thread::sleep_for(2000ms);  // past the bursts and the first split
    const std::uint64_t alice0 = alice_received.load();
    const std::uint64_t bob0 = bob_received.load();
    // About 30 answers of 128 KiB at the total: long enough that being one or
    // two whole answers apart does not decide the ratio.
    constexpr double kWindowSeconds = 8.0;
    std::this_thread::sleep_for(8000ms);
    const auto alice_bytes = static_cast<double>(alice_received.load() - alice0);
    const auto bob_bytes = static_cast<double>(bob_received.load() - bob0);
    stop.store(true);
    alice_one.join();
    alice_two.join();
    bob.join();
    ASSERT_EQ(failures.load(), 0);
    ASSERT_GT(bob_bytes, 0.0);
    // Per connection the split would give alice twice bob's bytes.
    EXPECT_LT(alice_bytes / bob_bytes, 1.5) << "alice=" << alice_bytes << " bob=" << bob_bytes;
    EXPECT_GT(alice_bytes / bob_bytes, 0.6) << "alice=" << alice_bytes << " bob=" << bob_bytes;
    // Together they stay near the total (ME answers are whole, so allow slack).
    EXPECT_LT((alice_bytes + bob_bytes) / kWindowSeconds, 500000.0 * 1.4);
}

TEST(Runtime, MediaShareUnusedByALightConnectionGoesToTheHeavyOne) {
    // alice has a 500 KB/s media limit and two connections: one downloads
    // continuously, the other fetches one 128 KiB answer a second (light).
    // An equal split would cap the heavy one at 250 KB/s; the work-conserving
    // split gives it what the light one leaves, about 370 KB/s.
    constexpr std::size_t kAnswer = 128U * 1024U;
    FakeMe me{me_secret(), 100000, 0ms, 2, 0ms, 0ms, true, kAnswer, 30000};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for -2 127.0.0.1:" << me.port() << ";\n";
        config.shaping.media_download.user_kbps = 4000;
        config.idle_timeout = 60s;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
    std::atomic<bool> stop{false};
    std::atomic<int> failures{0};
    std::atomic<std::uint64_t> heavy_bytes{0};
    const auto run = [&](std::uint8_t variant, bool heavy) {
        TestClient client(daemon.port(), secret_bytes());
        if (!client.valid() || !client.send_hello(0, variant) || !client.start_obfuscation(-2)) {
            failures.fetch_add(1);
            return;
        }
        for (std::size_t index = 0; !stop.load(); ++index) {
            if (!client.send_message(burst_payload(index % 200))) break;
            Bytes response;
            if (!client.read_message(response, 15000) || response.size() != kAnswer) {
                if (!stop.load()) failures.fetch_add(1);
                return;
            }
            if (heavy) {
                heavy_bytes.fetch_add(response.size());
            } else {
                std::this_thread::sleep_for(1000ms);
            }
        }
    };
    std::thread light_thread(run, 0, false);
    std::thread heavy_thread(run, 1, true);
    std::this_thread::sleep_for(3000ms);  // bursts spent, demand classified
    // Live counters while both are running.
    const auto during = daemon.services.stats.snapshot();
    const auto metrics_text = daemon.services.stats.prometheus_text();
    const std::uint64_t start = heavy_bytes.load();
    const auto t0 = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(5000ms);
    const double seconds =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    const double heavy_rate = static_cast<double>(heavy_bytes.load() - start) / seconds;
    stop.store(true);
    light_thread.join();
    heavy_thread.join();
    ASSERT_EQ(failures.load(), 0);
    EXPECT_GT(heavy_rate, 300000.0) << heavy_rate;
    EXPECT_LT(heavy_rate, 500000.0 * 1.2) << heavy_rate;

    const auto& download = during.shaping[1];
    EXPECT_EQ(download.user_rate_bytes_per_sec, 500000U);
    EXPECT_EQ(download.active_users, 1);
    EXPECT_EQ(download.heavy_users, 1);
    EXPECT_GT(download.light_bytes_per_sec, 0U);
    const auto& alice = during.users.at("alice");
    EXPECT_EQ(alice.rate_active_connections, 2);
    EXPECT_EQ(alice.rate_heavy_connections[1], 1);
    EXPECT_GT(alice.rate_share_bytes_per_sec[1], 250000U);
    for (const char* needle :
         {"mtdd_shaping_active_users{class=\"media_download\"} 1",
          "mtdd_shaping_heavy_users{class=\"media_download\"} 1",
          "mtdd_shaping_limit_bytes_per_second{class=\"media_download\",scope=\"user\"} 500000",
          "mtdd_user_rate_heavy_connections{user=\"alice\",direction=\"s2c\"} 1",
          "mtdd_user_rate_share_bytes_per_second{user=\"alice\",direction=\"s2c\"}"}) {
        EXPECT_NE(metrics_text.find(needle), std::string::npos) << needle;
    }
}

TEST(Runtime, MediaTotalHoldsUnderConnectionChurnAndPipelinedRequests) {
    // The load that broke the per-connection-only limit: many short media
    // connections, each sending three requests at once (as Telegram does for
    // file parts) and closing after the answers. Every new connection used to
    // start with a fresh budget, and requests already forwarded to the ME are
    // answered regardless, so the total ran several times over the limit.
    constexpr std::size_t kAnswer = 128U * 1024U;
    constexpr double kTotal = 4000.0 * 125.0;  // 4000 kbit/s = 500000 B/s
    FakeMe me{me_secret(), 1000000, 0ms, 4, 0ms, 0ms, true, kAnswer, 30000};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for -2 127.0.0.1:" << me.port() << ";\n";
        config.shaping.media_download.total_kbps = 4000;
        config.idle_timeout = 60s;
        config.max_connections = 512;
        config.max_handshakes = 512;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
    std::atomic<bool> stop{false};
    std::atomic<std::uint32_t> sequence{0};
    std::atomic<std::uint64_t> sessions{0};
    const auto churn = [&] {
        const auto base = static_cast<std::uint32_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());
        while (!stop.load()) {
            // A distinct (timestamp, variant) per hello: no replay rejects.
            const std::uint32_t n = sequence.fetch_add(1);
            TestClient client(daemon.port(), secret_bytes());
            if (!client.valid() ||
                !client.send_hello(base - (n / 256U) % 100U, static_cast<std::uint8_t>(n % 256U)) ||
                !client.start_obfuscation(-2)) {
                continue;
            }
            bool ok = true;
            for (std::size_t index = 0; index < 3 && ok; ++index) {
                ok = client.send_message(burst_payload(index));
            }
            for (std::size_t index = 0; index < 3 && ok && !stop.load(); ++index) {
                Bytes response;
                ok = client.read_message(response, 3000) && response.size() == kAnswer;
            }
            if (ok) sessions.fetch_add(1);
        }
    };
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) threads.emplace_back(churn);
    const auto metrics = daemon.services.stats.user("alice");
    std::this_thread::sleep_for(2000ms);  // past the first second of tolerance
    const std::uint64_t start = metrics->payload_s2c_bytes();
    const std::uint64_t sessions_start = sessions.load();
    const auto t0 = std::chrono::steady_clock::now();
    std::this_thread::sleep_for(6000ms);
    const double seconds =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    const double rate = static_cast<double>(metrics->payload_s2c_bytes() - start) / seconds;
    const std::uint64_t completed = sessions.load() - sessions_start;
    stop.store(true);
    for (auto& thread : threads) thread.join();
    // Media keeps flowing (connections are served, not starved) ...
    EXPECT_GT(rate, kTotal * 0.5) << rate;
    EXPECT_GE(completed, 3U);
    // ... but the total holds despite the churn.
    EXPECT_LT(rate, kTotal * 1.3) << rate << " B/s over " << completed << " sessions";
}

TEST(Runtime, MediaShapingBenchmark) {
    const char* setting = std::getenv("MTDD_SHAPING_BENCH_CLIENTS");
    if (!setting) GTEST_SKIP() << "set MTDD_SHAPING_BENCH_CLIENTS=1..64 to run";
    const std::string_view text{setting};
    std::size_t clients = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), clients);
    ASSERT_TRUE(parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() &&
                clients >= 1 && clients <= 64) << "expected 1..64 download clients";

    constexpr std::size_t kFrames = 256;
    constexpr std::size_t kAnswer = 128U * 1024U;
    constexpr std::size_t kRequest = 64;
    constexpr unsigned kKbps = 32000;
    FakeMe me{me_secret(), kFrames, 0ms, 1, 0ms, 0ms, true, kAnswer, 30000, kRequest};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for -2 127.0.0.1:" << me.port() << ";\n";
        config.shaping.media_download.total_kbps = kKbps;
        config.max_connections = 256;
        config.max_handshakes = 128;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
    ASSERT_EQ(daemon.workers(), 1U);

    Bytes expected(kAnswer, 0x5a);
    const Bytes prefix{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44};
    std::copy(prefix.begin(), prefix.end(), expected.begin());
    const Bytes request(kRequest, 0x11);
    std::vector<std::unique_ptr<TestClient>> downloads;
    for (std::size_t i = 0; i < clients; ++i) {
        auto client = std::make_unique<TestClient>(daemon.port(), secret_bytes());
        ASSERT_TRUE(client->valid());
        ASSERT_TRUE(client->send_hello(0, static_cast<std::uint8_t>(i)));
        ASSERT_TRUE(client->start_obfuscation(-2));
        downloads.push_back(std::move(client));
    }

    using Clock = std::chrono::steady_clock;
    std::vector<double> hello_ms;
    const auto cpu_start = std::clock();
    ASSERT_NE(cpu_start, static_cast<std::clock_t>(-1));
    const double reactor_start = thread_cpu_seconds(daemon.worker_tid());
    ASSERT_GE(reactor_start, 0.0);
    const auto start = Clock::now();
    std::vector<std::jthread> workers;
    for (std::size_t i = 0; i < clients; ++i) {
        workers.emplace_back([&, i] {
            for (std::size_t frame = i; frame < kFrames; frame += clients) {
                SCOPED_TRACE(frame);
                ASSERT_TRUE(downloads[i]->send_message(request));
                Bytes answer;
                ASSERT_TRUE(downloads[i]->read_message(answer, 15000));
                ASSERT_EQ(answer.size(), kAnswer);
                ASSERT_TRUE(answer == expected) << "corrupt ME response";
            }
        });
    }
    // Reserve disjoint hello variants for probes so even same-second hellos are unique.
    std::jthread probes([&](std::stop_token stop) {
        for (unsigned variant = 64; variant < 256; ++variant) {
            std::this_thread::sleep_for(50ms);
            if (stop.stop_requested()) return;
            const auto sent = Clock::now();
            TestClient probe(daemon.port(), secret_bytes());
            ASSERT_TRUE(probe.valid());
            ASSERT_TRUE(probe.send_hello(0, static_cast<std::uint8_t>(variant)));
            hello_ms.push_back(std::chrono::duration<double, std::milli>(Clock::now() - sent).count());
        }
    });
    for (auto& worker : workers) worker.join();
    const double wall = std::chrono::duration<double>(Clock::now() - start).count();
    const auto cpu_end = std::clock();
    const double reactor_end = thread_cpu_seconds(daemon.worker_tid());
    probes.request_stop();
    probes.join();
    ASSERT_FALSE(HasFailure());
    ASSERT_GE(cpu_end, cpu_start);
    ASSERT_GE(reactor_end, reactor_start);
    ASSERT_EQ(me.future().wait_for(2s), std::future_status::ready);
    ASSERT_TRUE(me.future().get().ok);
    ASSERT_EQ(me.future().get().frames, kFrames);
    const auto snapshot = daemon.services.stats.snapshot();
    ASSERT_EQ(snapshot.workers.size(), 1U);
    const auto& loop = snapshot.workers.front().loop;
    const auto throttles = snapshot.media_throttled_total;
    EXPECT_GT(loop.epoll_wait, 0U);
    EXPECT_GT(loop.rate_resume_scanned, 0U);
    EXPECT_EQ(loop.epoll_ctl_errors, 0U);
    ASSERT_GT(throttles, 0U);
    ASSERT_FALSE(hello_ms.empty());
    std::sort(hello_ms.begin(), hello_ms.end());
    std::cout << "media_shaping clients=" << clients << " limit_kbps=" << kKbps
              << " verified_bytes=" << kFrames * kAnswer << " wall_s=" << wall
              << " process_cpu_s=" << static_cast<double>(cpu_end - cpu_start) / CLOCKS_PER_SEC
              << " reactor_cpu_s=" << reactor_end - reactor_start
              << " payload_mbps=" << kFrames * kAnswer * 8.0 / wall / 1e6
              << " epoll_wait=" << loop.epoll_wait
              << " zero_timeout=" << loop.epoll_zero_timeout
              << " no_progress=" << loop.epoll_no_progress
              << " resume_scanned=" << loop.rate_resume_scanned
              << " throttles=" << throttles << " hellos=" << hello_ms.size()
              << " hello_p50_ms=" << hello_ms[(hello_ms.size() - 1) / 2]
              << " hello_p95_ms=" << hello_ms[(95 * hello_ms.size() - 1) / 100]
              << " hello_max_ms=" << hello_ms.back() << '\n';
}

TEST(Runtime, DeviceLimitClosesNewAuthKeyOnTheMiddleEndPath) {
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true);
    mtdd::control::CreateUserRequest request;
    request.name = "alice";
    request.secret = std::string(kSecretHex);
    request.policy.max_devices = 1;
    ASSERT_TRUE(daemon.services.store->create_user(request).ok());
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    // burst_payload(0) starts with a non-zero auth_key_id (00 01 01 ...).
    const auto keyed = [](std::uint8_t key) {
        Bytes payload = burst_payload(0);
        if (key != 0) payload[1] = key;
        return payload;
    };

    TestClient first(daemon.port(), secret_bytes());
    ASSERT_TRUE(first.valid());
    ASSERT_TRUE(first.send_hello());
    ASSERT_TRUE(first.start_obfuscation(2));
    const Bytes first_request = keyed(0);
    ASSERT_TRUE(first.send_message(first_request));
    ASSERT_EQ(me.future().wait_for(5s), std::future_status::ready);
    EXPECT_EQ(me.future().get().inner, first_request);
    EXPECT_EQ(daemon.services.stats.user("alice")->devices(), 1U);

    TestClient second(daemon.port(), secret_bytes());
    ASSERT_TRUE(second.valid());
    ASSERT_TRUE(second.send_hello(0, 1));
    ASSERT_TRUE(second.start_obfuscation(2));
    ASSERT_TRUE(second.send_message(keyed(0x22)));
    EXPECT_TRUE(second.wait_closed_for(3000));
    const auto snapshot = daemon.services.stats.snapshot();
    EXPECT_EQ(snapshot.relay_closes_total[static_cast<std::size_t>(
                  mtdd::control::RelayCloseReason::device_limit)],
              1U);
    EXPECT_EQ(snapshot.users.at("alice").devices, 1U);
}

// A quick ack alone would be a TLS record with a 4-byte body, which real TLS
// never sends (AEAD overhead alone is 17 bytes). It must reach the client in
// the same record as the next answer, even when the answer arrives in a later
// ME read.
TEST(Runtime, MiddleEndQuickAckRidesWithTheNextAnswer) {
    FakeMe me{me_secret(), 1, 0ms, 1, 0ms, 0ms, false, 0, 1500, kBurstSize, true, 0, false,
              "127.0.0.1", 200ms};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    ASSERT_TRUE(client.send_message(burst_payload(0)));

    // The ack is in flight 200 ms before the answer: nothing may reach the
    // client meanwhile.
    EXPECT_FALSE(client.peer_sent_data(120));

    Bytes response;
    ASSERT_TRUE(client.read_message(response));
    EXPECT_EQ(response, (Bytes{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}));
    ASSERT_EQ(client.quick_acks().size(), 1u);
    EXPECT_EQ(client.quick_acks()[0], rd32(Bytes(kFakeMeQuickAck.begin(), kFakeMeQuickAck.end()), 0));
    // Ack and answer share one record: 4 (ack) + 4 (length) + 8 + 0..15 padding.
    ASSERT_EQ(client.record_lengths().size(), 1u);
    EXPECT_GE(client.record_lengths()[0], 16u);
    EXPECT_LE(client.record_lengths()[0], 16u + mtdd::protocol::kSecureMaxPadding);
    ASSERT_EQ(me.future().wait_for(5s), std::future_status::ready);
    EXPECT_TRUE(me.future().get().ok);
}

// s2c_padding_max_bytes = 15 (the production default) reaches the ME answer
// path: whole padding words appear after MTProto-sized answers, never more
// than three; a transport-code-sized answer keeps at most 3 padding bytes.
TEST(Runtime, MiddleEndAnswersCarryUpToFifteenPaddingBytes) {
    constexpr std::size_t kAnswers = 64;
    for (const std::size_t answer_bytes : {std::size_t{40}, std::size_t{0}}) {
        // response_bytes 0 = the fixture's plain 8-byte answer (< 24: a code).
        const std::size_t size = answer_bytes == 0 ? 8 : answer_bytes;
        FakeMe me{me_secret(), kAnswers, 0ms, 1, 0ms, 0ms, true, answer_bytes, 1500};
        Daemon daemon(me.port(), true,
                      [](mtdd::Config& c) { c.s2c_padding_max_bytes = 15; });
        ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
        ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

        TestClient client(daemon.port(), secret_bytes());
        ASSERT_TRUE(client.valid());
        ASSERT_TRUE(client.send_hello());
        ASSERT_TRUE(client.start_obfuscation(2));
        const Bytes prefix{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44};
        std::size_t with_padding_words = 0;
        for (std::size_t i = 0; i < kAnswers; ++i) {
            ASSERT_TRUE(client.send_message(burst_payload(i)));
            Bytes response;
            ASSERT_TRUE(client.read_message(response)) << i;
            ASSERT_GE(response.size(), size) << i;
            // TestClient keeps whole padding words, as tdlib does.
            EXPECT_LE(response.size() - size, 12u) << i;
            EXPECT_EQ(Bytes(response.begin(), response.begin() + 8), prefix) << i;
            if (response.size() > size) ++with_padding_words;
        }
        if (size >= mtdd::protocol::kMinMtprotoMessage) {
            // P(no padding >= 4 in 64 answers) = (1/4)^64.
            EXPECT_GT(with_padding_words, 0u);
        } else {
            EXPECT_EQ(with_padding_words, 0u) << "a transport code got >= 4 padding bytes";
        }
        ASSERT_EQ(me.future().wait_for(5s), std::future_status::ready);
        EXPECT_TRUE(me.future().get().ok);
    }
}

namespace {
std::uint64_t max_age_closes(const mtdd::control::Statistics& stats) {
    return stats.snapshot().relay_closes_total[static_cast<std::size_t>(
        mtdd::control::RelayCloseReason::max_age)];
}

void short_max_age(mtdd::Config& c) {
    c.relay_max_age_min = 1s;
    c.relay_max_age_max = 1s;
    c.relay_max_age_idle = 1s;
    c.idle_timeout = 60s;
}
} // namespace

// Past its drawn lifetime, a silent session is closed (FIN) with reason
// max_age; the client simply reconnects.
TEST(RelayMaxAge, SilentSessionPastItsLifetimeIsClosed) {
    FakeMe me{me_secret(), 1, 0ms, 1, 0ms, 0ms, false, 0, 10000};
    Daemon daemon(me.port(), true, short_max_age);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    ASSERT_TRUE(client.send_message(burst_payload(0)));
    Bytes response;
    ASSERT_TRUE(client.read_message(response));
    EXPECT_TRUE(client.wait_closed_for(6000)) << "lifetime 1 s + 1 s of silence + sweep";
    EXPECT_TRUE(wait_for([&] { return max_age_closes(daemon.services.stats) == 1U; }, 2s));
}

// A session that keeps talking is never cut, however old; it goes once quiet.
TEST(RelayMaxAge, ActiveSessionIsKeptUntilItFallsSilent) {
    constexpr std::size_t kMessages = 12;
    FakeMe me{me_secret(), kMessages, 0ms, 1, 0ms, 0ms, true, 0, 15000};
    Daemon daemon(me.port(), true, short_max_age);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    // ~4.4 s of traffic every 400 ms: well past the 1 s lifetime, never 1 s quiet.
    for (std::size_t i = 0; i < kMessages - 1; ++i) {
        ASSERT_TRUE(client.send_message(burst_payload(i))) << i;
        Bytes response;
        ASSERT_TRUE(client.read_message(response)) << i;
        std::this_thread::sleep_for(400ms);
    }
    EXPECT_EQ(max_age_closes(daemon.services.stats), 0U);
    EXPECT_TRUE(client.wait_closed_for(5000)) << "closed once it fell silent";
    EXPECT_EQ(max_age_closes(daemon.services.stats), 1U);
}

// Two sessions of one address past their lifetime: one is retired, the other
// only after the 30..90 s per-address spacing.
TEST(RelayMaxAge, SessionsOfOneAddressAreRetiredOneAtATime) {
    FakeMe me{me_secret(), 2, 0ms, 1, 0ms, 0ms, true, 0, 15000, kBurstSize, false};
    Daemon daemon(me.port(), true, short_max_age);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    TestClient a(daemon.port(), secret_bytes());
    TestClient b(daemon.port(), secret_bytes());
    std::uint8_t variant = 1;
    for (auto* client : {&a, &b}) {
        ASSERT_TRUE(client->valid());
        // Distinct hellos: an identical second one would be a replay.
        ASSERT_TRUE(client->send_hello(0, variant++));
        ASSERT_TRUE(client->start_obfuscation(2));
        ASSERT_TRUE(client->send_message(burst_payload(0)));
        Bytes response;
        ASSERT_TRUE(client->read_message(response));
    }
    ASSERT_TRUE(wait_for([&] { return max_age_closes(daemon.services.stats) == 1U; }, 6s));
    // The other one survives well past its own lifetime and silence.
    std::this_thread::sleep_for(3s);
    EXPECT_EQ(max_age_closes(daemon.services.stats), 1U);
    const bool a_closed = a.wait_closed_for(100);
    const bool b_closed = b.wait_closed_for(100);
    EXPECT_NE(a_closed, b_closed) << "exactly one of the two was retired";
}

// Many connections of one secret fetching small media ("photos") under a
// shared limit: real bytes are far below the limit's budget for the run, so
// every fetch must finish promptly. Unused 128 KiB request pre-payments of
// waiting connections must not starve everyone (they once froze all
// downloads for tens of seconds, whatever the configured rate).
TEST(MediaShaping, SmallFetchesOfManyConnectionsAreNotStarvedByPrepayments) {
    constexpr std::size_t kClients = 24;
    constexpr std::size_t kFetches = 4;
    constexpr std::size_t kAnswer = 8U * 1024U;
    FakeMe me{me_secret(), 100000, 0ms, 1, 0ms, 0ms, true, kAnswer, 60000};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for -2 127.0.0.1:" << me.port() << ";\n";
        config.shaping.media_download.total_kbps = 1600;  // 200 KB/s
        config.idle_timeout = 120s;
        config.max_connections = 64;
        config.max_handshakes = 64;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
    std::array<std::int64_t, kClients> slowest_ms{};
    std::array<bool, kClients> done{};
    const auto start = std::chrono::steady_clock::now();
    const auto fetch = [&](std::size_t slot) {
        TestClient client(daemon.port(), secret_bytes());
        if (!client.valid() || !client.send_hello(0, static_cast<std::uint8_t>(slot)) ||
            !client.start_obfuscation(-2)) {
            return;
        }
        std::int64_t worst = 0;
        for (std::size_t index = 0; index < kFetches; ++index) {
            const auto asked = std::chrono::steady_clock::now();
            if (!client.send_message(burst_payload(index))) return;
            Bytes response;
            if (!client.read_message(response, 40000) || response.size() < kAnswer) return;
            worst = std::max<std::int64_t>(
                worst, std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - asked)
                           .count());
        }
        slowest_ms[slot] = worst;
        done[slot] = true;
    };
    std::vector<std::thread> threads;
    for (std::size_t slot = 0; slot < kClients; ++slot) threads.emplace_back(fetch, slot);
    for (auto& thread : threads) thread.join();
    const auto total = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);
    std::int64_t worst = 0;
    for (std::size_t slot = 0; slot < kClients; ++slot) {
        EXPECT_TRUE(done[slot]) << "client " << slot << " never got its photos";
        worst = std::max(worst, slowest_ms[slot]);
    }
    // 24 x 4 x 8 KiB = 768 KiB at 200 KB/s (+ a one-second burst): ~3-4 s.
    EXPECT_LT(total, 10000ms) << "total=" << total.count() << "ms";
    EXPECT_LT(worst, 5000) << "a single small fetch waited " << worst << "ms";
}
