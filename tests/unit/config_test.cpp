#include "mtdd/config.hpp"
#include "mtdd/metadata.hpp"
#include "../../src/shaping_override.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <string>
#include <nlohmann/json.hpp>
#include <sys/stat.h>
#include <unistd.h>

namespace {

nlohmann::json minimal_config() {
    return {{"tls_domain", "example.org"},
            {"ad_tag", "00112233445566778899aabbccddeeff"}};
}

TEST(Config, MinimalConfigHasUnlimitedConnectionDefaults) {
    const auto config = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(config.control_host, "127.0.0.1");
    EXPECT_EQ(config.control_port, 9090);
    EXPECT_EQ(config.workers, 0U);
    EXPECT_EQ(config.max_connections, 0U);
    EXPECT_EQ(config.max_handshakes, 0U);
    EXPECT_EQ(config.users_path, "/work/users.json");
    EXPECT_LT(config.connection_queue_bytes, config.global_buffer_bytes);
    EXPECT_EQ(config.ad_tag.front(), 0x00);
    EXPECT_EQ(config.ad_tag.back(), 0xff);
}

TEST(Config, ProxyProtocolIsOffByDefaultWithALoopbackAllowlist) {
    const auto config = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_FALSE(config.proxy_protocol);
    EXPECT_EQ(config.proxy_protocol_allow, (std::vector<std::string>{"127.0.0.0/8", "::1"}));
    EXPECT_FALSE(config.public_view()["proxy_protocol"].get<bool>());

    auto value = minimal_config();
    value["proxy_protocol"] = true;
    value["proxy_protocol_allow"] = {"10.0.0.0/8", "fd00::/8"};
    const auto enabled = mtdd::Config::parse(value, "/work");
    EXPECT_TRUE(enabled.proxy_protocol);
    EXPECT_EQ(enabled.proxy_protocol_allow.size(), 2U);
    EXPECT_EQ(enabled.security_posture()["proxy_protocol"]["allowlist_entries"], 2);

    value["proxy_protocol_allow"] = nlohmann::json::array();
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["proxy_protocol_allow"] = {"not-an-address"};
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value.erase("proxy_protocol_allow");
    value["proxy_protocol"] = "yes";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, UpstreamsParseLikeTelemtAndHideCredentials) {
    auto value = minimal_config();
    value["upstreams"] = nlohmann::json::parse(R"([
        {"name": "donor", "type": "socks5", "address": "10.200.0.1:1080",
         "username": "u", "password": "p", "weight": 10},
        {"type": "socks5", "address": "[2001:db8::1]:41080", "interface": "mtpawg"},
        {"type": "direct", "scopes": "local,fetch", "weight": 1},
        {"type": "direct", "bind_address": "10.8.0.2", "enabled": false}
    ])");
    value["masking_scope"] = "local";
    value["me_nat_ip"] = "203.0.113.9";
    const auto config = mtdd::Config::parse(value, "/work");
    ASSERT_EQ(config.upstreams.size(), 3U);  // the disabled one is dropped
    const auto& donor = config.upstreams[0];
    EXPECT_EQ(donor.type, mtdd::UpstreamConfig::Type::socks5);
    EXPECT_EQ(donor.host, "10.200.0.1");
    EXPECT_EQ(donor.port, 1080);
    EXPECT_EQ(donor.username, "u");
    EXPECT_EQ(donor.weight, 10U);
    EXPECT_EQ(config.upstreams[1].host, "2001:db8::1");
    EXPECT_EQ(config.upstreams[1].interface, "mtpawg");
    EXPECT_EQ(config.upstreams[2].scopes, (std::vector<std::string>{"local", "fetch"}));
    EXPECT_EQ(config.masking_scope, "local");
    EXPECT_EQ(config.me_nat_ip, "203.0.113.9");

    const auto view = config.public_view();
    EXPECT_EQ(view["upstreams"][0]["address"], "10.200.0.1:1080");
    EXPECT_EQ(view["upstreams"][0]["auth"], true);
    EXPECT_EQ(view["upstreams"][1]["address"], "[2001:db8::1]:41080");
    EXPECT_EQ(view.dump().find("\"p\""), std::string::npos);  // the password never shows

    EXPECT_TRUE(mtdd::Config::parse(minimal_config(), "/work").upstreams.empty());
}

TEST(Config, InvalidUpstreamsAreRefused) {
    const std::vector<std::string> bad = {
        R"({"upstreams": {}})",
        R"({"upstreams": [{"type": "http"}]})",
        R"({"upstreams": [{"type": "socks5"}]})",
        R"({"upstreams": [{"type": "socks5", "address": "proxy.example:1080"}]})",
        R"({"upstreams": [{"type": "socks5", "address": "2001:db8::1:1080"}]})",
        R"({"upstreams": [{"type": "socks5", "address": "127.0.0.1:0"}]})",
        R"({"upstreams": [{"type": "socks5", "address": "127.0.0.1:1080", "username": "u"}]})",
        R"({"upstreams": [{"type": "socks5", "address": "127.0.0.1:1080", "username": 5, "password": "p"}]})",
        R"({"upstreams": [{"type": "direct", "address": "127.0.0.1:1080"}]})",
        R"({"upstreams": [{"type": "direct", "interface": "bad iface"}]})",
        R"({"upstreams": [{"type": "direct", "bind_address": "host.example"}]})",
        R"({"upstreams": [{"type": "direct", "weight": 0}]})",
        R"({"upstreams": [{"type": "direct", "scopes": ["bad scope"]}]})",
        R"({"upstreams": [{"type": "direct", "scopes": ["local"]}]})",  // no default scope
        R"({"upstreams": [{"type": "direct", "colour": "red"}]})",
        R"({"masking_scope": "local"})",                                // no such scope
        R"({"me_nat_ip": "0.0.0.0"})",
        R"({"me_nat_ip": "nat.example"})",
    };
    for (const auto& patch : bad) {
        SCOPED_TRACE(patch);
        auto value = minimal_config();
        value.update(nlohmann::json::parse(patch));
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
}

TEST(Config, SuspectsAndFingerprintAreOffByDefault) {
    const auto config = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_FALSE(config.suspects);
    EXPECT_FALSE(config.fingerprint);
    auto on = minimal_config();
    on["suspects"] = true;
    on["fingerprint"] = true;
    const auto enabled = mtdd::Config::parse(on, "/work");
    EXPECT_TRUE(enabled.suspects);
    EXPECT_TRUE(enabled.fingerprint);
}

TEST(Config, Ja4IsOffByDefaultAndExposedInPublicView) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_FALSE(defaults.ja4);
    EXPECT_FALSE(defaults.public_view().at("ja4").get<bool>());

    auto value = minimal_config();
    value["ja4"] = true;
    const auto enabled = mtdd::Config::parse(value, "/work");
    EXPECT_TRUE(enabled.ja4);
    EXPECT_TRUE(enabled.public_view().at("ja4").get<bool>());

    value["ja4"] = false;
    const auto disabled = mtdd::Config::parse(value, "/work");
    EXPECT_FALSE(disabled.ja4);
    EXPECT_FALSE(disabled.public_view().at("ja4").get<bool>());

    value["ja4"] = "yes";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, CpuAffinityIsOnByDefaultAndCanBeDisabled) {
    EXPECT_TRUE(mtdd::Config::parse(minimal_config(), "/work").cpu_affinity);
    auto off = minimal_config();
    off["cpu_affinity"] = false;
    EXPECT_FALSE(mtdd::Config::parse(off, "/work").cpu_affinity);
}

TEST(Config, WorkerCpusPreservesOrderAndRejectsAmbiguousPlacement) {
    auto value = minimal_config();
    value["worker_cpus"] = "";
    EXPECT_TRUE(mtdd::Config::parse(value, "/work").worker_cpu_ids().empty());
    value["worker_cpus"] = "0";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["workers"] = 3;
    value["worker_cpus"] = "16,4-5";
    const auto config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.worker_cpu_ids(), (std::vector<int>{16, 4, 5}));
    EXPECT_EQ(config.public_view().at("worker_cpus"), "16,4-5");
    for (const auto* bad : {"1-2", "1-4", "1-2,2", "-1,0,1", "3-1", "1,2,3,", "1,,2,3",
                            "1-3x", "0,1,99999999999999"}) {
        value["worker_cpus"] = bad;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << bad;
    }
    value["worker_cpus"] = "1-3";
    value["cpu_affinity"] = false;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, MetricsListenerDefaultsToLoopbackWithoutToken) {
    const auto config = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(config.metrics_host, "127.0.0.1");
    EXPECT_EQ(config.metrics_port, 9091);
    EXPECT_TRUE(config.metrics_token_env.empty());
    EXPECT_TRUE(config.api_read_token_env.empty());
    EXPECT_EQ(config.metrics_allow, (std::vector<std::string>{"127.0.0.0/8", "::1"}));
    EXPECT_TRUE(config.control_allow.empty());
}

TEST(Config, MetricsAndTokenOptionsAreValidated) {
    auto value = minimal_config();
    value["api_read_token_env"] = "MTDD_API_READ_TOKEN";
    value["metrics_token_env"] = "MTDD_METRICS_TOKEN";
    value["metrics_host"] = "0.0.0.0";
    value["metrics_allow"] = {"10.0.0.0/8", "2001:db8::/32", "192.0.2.1"};
    value["control_allow"] = {"127.0.0.1/32"};
    const auto config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.api_read_token_env, "MTDD_API_READ_TOKEN");
    EXPECT_EQ(config.metrics_allow.size(), 3U);
    EXPECT_EQ(config.control_allow.front(), "127.0.0.1/32");

    value = minimal_config();
    value["metrics_port"] = 0;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").metrics_port, 0);

    const auto rejects = [](nlohmann::json bad) {
        EXPECT_THROW(mtdd::Config::parse(bad, "/work"), std::invalid_argument) << bad.dump();
    };
    auto bad = minimal_config();
    bad["metrics_allow"] = {"10.0.0.0/33"};
    rejects(bad);
    bad["metrics_allow"] = "127.0.0.1";
    rejects(bad);
    bad = minimal_config();
    bad["metrics_allow"] = nlohmann::json::array();
    rejects(bad);  // neither token nor allowlist
    bad = minimal_config();
    bad["metrics_host"] = "0.0.0.0";
    rejects(bad);  // public exporter must opt in explicitly
    bad = minimal_config();
    bad["metrics_port"] = 9090;
    rejects(bad);  // collides with control_port
    bad = minimal_config();
    bad["metrics_token_env"] = "MTDD_API_TOKEN";
    rejects(bad);
    bad = minimal_config();
    bad["api_read_token_env"] = "X";
    bad["metrics_token_env"] = "X";
    rejects(bad);
    bad = minimal_config();
    bad["api_read_token_env"] = "BAD-NAME";
    rejects(bad);
}

TEST(Config, PublicLinkAddressIsValidatedAndPortDefaultsToListener) {
    auto value = minimal_config();
    value["proxy_port"] = 1234;
    value["public_host"] = "2001:db8::1";
    auto config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.public_port, 1234);
    value["public_port"] = 443;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").public_port, 443);
    for (const auto* invalid : {"0.0.0.0", "::", "host/?x=1", "bad host"}) {
        value["public_host"] = invalid;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
    value["public_host"] = "proxy.example.org";
    value["public_port"] = 0;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, RejectsUnknownOptionsInsteadOfSilentlyIgnoringThem) {
    auto value = minimal_config();
    value["use_direct"] = true;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, AdTagIsOptionalButValidatedWhenSet) {
    // Absent ad_tag is allowed and means "no sponsored channel" (all-zero).
    auto value = minimal_config();
    value.erase("ad_tag");
    const auto no_tag = mtdd::Config::parse(value, "/work");
    EXPECT_TRUE(std::all_of(no_tag.ad_tag.begin(), no_tag.ad_tag.end(),
                            [](auto b) { return b == 0; }));
    EXPECT_FALSE(no_tag.public_view()["ad_tag_set"].get<bool>());
    // When present it must be 32 hex characters and not all zero.
    value = minimal_config();
    value["ad_tag"] = "bad";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["ad_tag"] = std::string(32, '0');
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["ad_tag"] = "00112233445566778899aabbccddeefZ";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value = minimal_config();
    value["tls_domain"] = "example.org\r\nInjected: yes";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, RejectsUnboundedAndMistypedLimits) {
    for (const auto& invalid : {nlohmann::json(-1), nlohmann::json(0),
                                nlohmann::json(true), nlohmann::json(1.5)}) {
        auto value = minimal_config();
        value["max_connections"] = invalid;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
    auto value = minimal_config();
    value["workers"] = 257;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, ReactorBackendDefaultsToEpollAndReportsConfiguredMode) {
    EXPECT_EQ(mtdd::Config{}.reactor_backend, mtdd::ReactorBackend::epoll);
    auto value = minimal_config();
    const auto defaults = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(defaults.reactor_backend, mtdd::ReactorBackend::epoll);
    EXPECT_EQ(defaults.public_view().at("reactor_backend"), "epoll");

    const auto check = [&](const char* name, mtdd::ReactorBackend expected) {
        value["reactor_backend"] = name;
        const auto config = mtdd::Config::parse(value, "/work");
        EXPECT_EQ(config.reactor_backend, expected);
        EXPECT_EQ(config.public_view().at("reactor_backend"), name);
    };
    check("epoll", mtdd::ReactorBackend::epoll);
    check("io_uring", mtdd::ReactorBackend::io_uring);
    check("auto", mtdd::ReactorBackend::automatic);
}

TEST(Config, ReactorBackendRejectsUnknownNamesAndNonStrings) {
    auto value = minimal_config();
    const auto invalid = nlohmann::json::array({"", "EPOLL", "automatic", "io-uring", "auto ",
                                               nullptr, false, 1, nlohmann::json::array(), nlohmann::json::object()});
    for (const auto& backend : invalid) {
        value["reactor_backend"] = backend;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << backend;
    }
}

TEST(Config, AcceptSteeringDefaultsToHashAndNeedsPinnedReactors) {
    auto value = minimal_config();
    EXPECT_EQ(mtdd::Config::parse(value, "/work").accept_steering, mtdd::AcceptSteering::hash);
    for (const char* name : {"hash", "cpu", "numa"}) {
        value["accept_steering"] = name;
        EXPECT_EQ(mtdd::Config::parse(value, "/work").public_view().at("accept_steering"), name);
    }
    value["cpu_affinity"] = false;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["accept_steering"] = "hash";
    EXPECT_NO_THROW(mtdd::Config::parse(value, "/work"));
    for (const nlohmann::json& bad : {nlohmann::json("CPU"), nlohmann::json(""), nlohmann::json(true)}) {
        value["accept_steering"] = bad;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << bad;
    }
}

TEST(Config, WorkerCountAutoByDefaultAndExplicitlyBounded) {
    EXPECT_EQ(mtdd::Config::parse(minimal_config(), "/work").workers, 0U);
    for (const auto workers : {1U, 2U, 4U}) {
        auto value = minimal_config();
        value["workers"] = workers;
        EXPECT_EQ(mtdd::Config::parse(value, "/work").workers, workers);
    }
    auto maximum = minimal_config();
    maximum["workers"] = 256;
    maximum["max_frame_bytes"] = 4096;
    maximum["connection_queue_bytes"] = 4096;
    maximum["global_buffer_bytes"] = 256 * (2 * 4096 + 2 * 4096 + 65536);
    EXPECT_EQ(mtdd::Config::parse(maximum, "/work").workers, 256U);
    auto value = minimal_config();
    value["workers"] = -1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, MeConnectionsPerDcIsBounded) {
    EXPECT_EQ(mtdd::Config::parse(minimal_config(), "/work").me_connections_per_dc, 16U);
    for (const auto connections : {1U, 4U, 8U, 12U, 13U, 24U}) {
        auto value = minimal_config();
        value["me_connections_per_dc"] = connections;
        EXPECT_EQ(mtdd::Config::parse(value, "/work").me_connections_per_dc,
                  connections);
    }
    for (const auto invalid : {0, 25, -1}) {
        auto value = minimal_config();
        value["me_connections_per_dc"] = invalid;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
}

TEST(Config, MeClientsPerWriterIsConfigurableAndBounded) {
    EXPECT_EQ(mtdd::Config::parse(minimal_config(), "/work").me_clients_per_writer, 400U);
    auto value = minimal_config();
    value["me_clients_per_writer"] = 42;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").me_clients_per_writer, 42U);
    value["me_clients_per_writer"] = 0;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, ClientLivenessTimeoutsHaveDefaultsAndBounds) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.client_keepalive.count(), 60);
    EXPECT_EQ(defaults.client_ack_timeout.count(), 90);
    auto value = minimal_config();
    value["client_keepalive_seconds"] = 0;
    value["client_ack_timeout_seconds"] = 0;
    const auto disabled = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(disabled.client_keepalive.count(), 0);
    EXPECT_EQ(disabled.client_ack_timeout.count(), 0);
    value["client_ack_timeout_seconds"] = 5;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["client_ack_timeout_seconds"] = 3601;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["client_ack_timeout_seconds"] = 30;
    value["client_keepalive_seconds"] = -1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, ExplicitWorkersRequirePerReactorBufferBudget) {
    auto value = minimal_config();
    value["workers"] = 4;
    value["max_frame_bytes"] = 4096;
    value["connection_queue_bytes"] = 4096;
    value["global_buffer_bytes"] = 4 * (2 * 4096 + 2 * 4096 + 65536) - 1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["global_buffer_bytes"] = 4 * (2 * 4096 + 2 * 4096 + 65536);
    EXPECT_NO_THROW(mtdd::Config::parse(value, "/work"));
}

TEST(Config, RemoteControlRequiresExplicitOptIn) {
    auto value = minimal_config();
    value["control_host"] = "0.0.0.0";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["allow_remote_control"] = true;
    EXPECT_NO_THROW(mtdd::Config::parse(value, "/work"));
}

TEST(Config, RejectsListenerCollisionsIncludingWildcardBindings) {
    auto value = minimal_config();
    value["proxy_port"] = 9090;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["proxy_host"] = "0.0.0.0";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["proxy_host"] = "::";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, ExplicitConnectionAndHandshakeCapsAreIndependent) {
    auto value = minimal_config();
    value["max_connections"] = 1;
    auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.max_connections, 1U);
    EXPECT_EQ(parsed.max_handshakes, 0U);
    value["max_handshakes"] = 3;
    parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.max_connections, 1U);
    EXPECT_EQ(parsed.max_handshakes, 3U);
}

TEST(Config, ServerHelloDelayIsOffByDefaultAndBounded) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.server_hello_delay_min.count(), 0);
    EXPECT_EQ(defaults.server_hello_delay_max.count(), 0);
    EXPECT_EQ(defaults.public_view()["server_hello_delay_max_ms"].get<std::int64_t>(), 0);

    auto value = minimal_config();
    value["server_hello_delay_min_ms"] = 8;
    value["server_hello_delay_max_ms"] = 24;
    const auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.server_hello_delay_min, std::chrono::milliseconds(8));
    EXPECT_EQ(parsed.server_hello_delay_max, std::chrono::milliseconds(24));
    EXPECT_EQ(parsed.public_view()["server_hello_delay_min_ms"].get<std::int64_t>(), 8);
    EXPECT_EQ(parsed.public_view()["server_hello_delay_max_ms"].get<std::int64_t>(), 24);

    value["server_hello_delay_max_ms"] = 1000;
    EXPECT_NO_THROW(mtdd::Config::parse(value, "/work"));
    value["server_hello_delay_max_ms"] = 1001;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["server_hello_delay_max_ms"] = 5;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << "min > max";
    value["server_hello_delay_max_ms"] = -1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value.erase("server_hello_delay_max_ms");
    EXPECT_EQ(mtdd::Config::parse(value, "/work").server_hello_delay_max,
              std::chrono::milliseconds(8))
        << "a minimum alone is a fixed delay";
    value["server_hello_delay_min_ms"] = 1001;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, HelloHoldIsOffByDefaultAndBounded) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.hello_hold_min.count(), 0);
    EXPECT_EQ(defaults.hello_hold_max.count(), 0);
    EXPECT_EQ(defaults.public_view()["hello_hold_max_ms"].get<std::int64_t>(), 0);

    auto value = minimal_config();
    value["hello_hold_min_ms"] = 1000;
    value["hello_hold_max_ms"] = 3000;
    const auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.hello_hold_min, std::chrono::milliseconds(1000));
    EXPECT_EQ(parsed.hello_hold_max, std::chrono::milliseconds(3000));
    EXPECT_EQ(parsed.public_view()["hello_hold_min_ms"].get<std::int64_t>(), 1000);
    EXPECT_EQ(parsed.public_view()["hello_hold_max_ms"].get<std::int64_t>(), 3000);

    value["hello_hold_max_ms"] = 5001;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["hello_hold_max_ms"] = 999;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << "min > max";
    value.erase("hello_hold_max_ms");
    EXPECT_EQ(mtdd::Config::parse(value, "/work").hello_hold_max,
              std::chrono::milliseconds(1000))
        << "a minimum alone is a fixed hold";
}

TEST(Config, HelloHoldRejectsProxyProtocol) {
    auto value = minimal_config();
    value["hello_hold_min_ms"] = 1000;
    value["proxy_protocol"] = true;
    value["proxy_protocol_allow"] = nlohmann::json::array({"10.0.0.0/8"});
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, S2cPaddingMaxDefaultsToFifteenAndIsBounded) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.s2c_padding_max_bytes, 15U);
    EXPECT_EQ(defaults.public_view()["s2c_padding_max_bytes"].get<std::uint32_t>(), 15U);

    auto value = minimal_config();
    value["s2c_padding_max_bytes"] = 3;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").s2c_padding_max_bytes, 3U);
    value["s2c_padding_max_bytes"] = 0;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").s2c_padding_max_bytes, 0U);
    value["s2c_padding_max_bytes"] = 16;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["s2c_padding_max_bytes"] = -1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, HelloMaskingTimeoutDefaultsToFiveSecondsAndIsBounded) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.hello_masking_timeout, std::chrono::milliseconds(5000));
    EXPECT_EQ(defaults.public_view()["hello_masking_timeout_ms"].get<std::int64_t>(), 5000);
    auto value = minimal_config();
    value["hello_masking_timeout_ms"] = 0;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").hello_masking_timeout.count(), 0);
    value["hello_masking_timeout_ms"] = 60000;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").hello_masking_timeout.count(), 60000);
    value["hello_masking_timeout_ms"] = 60001;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, HelloThrottleScanIntervalAndRevokedRetentionAreBounded) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.hello_throttle_scan_interval, std::chrono::milliseconds(1000));
    EXPECT_EQ(defaults.public_view()["hello_throttle_scan_interval_ms"].get<std::int64_t>(), 1000);
    EXPECT_EQ(defaults.revoked_secrets_retention_days, 30U);
    EXPECT_EQ(defaults.public_view()["revoked_secrets_retention_days"].get<std::int64_t>(), 30);
    auto value = minimal_config();
    value["hello_throttle_scan_interval_ms"] = 0;
    value["revoked_secrets_retention_days"] = 0;
    const auto off = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(off.hello_throttle_scan_interval.count(), 0);
    EXPECT_EQ(off.revoked_secrets_retention_days, 0U);
    value["hello_throttle_scan_interval_ms"] = 3600001;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["hello_throttle_scan_interval_ms"] = 3600000;
    value["revoked_secrets_retention_days"] = 3651;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, RelayMaxAgeIsOffByDefaultAndValidated) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.relay_max_age_max.count(), 0);
    EXPECT_EQ(defaults.relay_max_age_idle.count(), 5);
    auto value = minimal_config();
    value["relay_max_age_min_seconds"] = 1200;
    auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.relay_max_age_min.count(), 1200);
    EXPECT_EQ(parsed.relay_max_age_max.count(), 1200) << "max defaults to min";
    value["relay_max_age_max_seconds"] = 3600;
    value["relay_max_age_idle_seconds"] = 10;
    parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.relay_max_age_max.count(), 3600);
    EXPECT_EQ(parsed.relay_max_age_idle.count(), 10);
    EXPECT_EQ(parsed.public_view()["relay_max_age_max_seconds"].get<std::int64_t>(), 3600);
    value["relay_max_age_max_seconds"] = 600;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << "min > max";
    value["relay_max_age_max_seconds"] = 3600;
    value["relay_max_age_idle_seconds"] = 0;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, ServerHelloDelayAutoIsOnByDefaultAndBoolean) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_TRUE(defaults.server_hello_delay_auto);
    EXPECT_TRUE(defaults.public_view()["server_hello_delay_auto"].get<bool>());

    auto value = minimal_config();
    value["server_hello_delay_auto"] = false;
    const auto off = mtdd::Config::parse(value, "/work");
    EXPECT_FALSE(off.server_hello_delay_auto);
    EXPECT_FALSE(off.public_view()["server_hello_delay_auto"].get<bool>());

    // Manual bounds may be set alongside it (they win at runtime).
    value["server_hello_delay_auto"] = true;
    value["server_hello_delay_min_ms"] = 5;
    value["server_hello_delay_max_ms"] = 10;
    EXPECT_TRUE(mtdd::Config::parse(value, "/work").server_hello_delay_auto);

    for (const auto& bad : {nlohmann::json(1), nlohmann::json("true"), nlohmann::json(nullptr)}) {
        value["server_hello_delay_auto"] = bad;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << bad.dump();
    }
    EXPECT_EQ(mtdd::Config::kMaxAutoServerHelloDelay, std::chrono::milliseconds(100));
}

TEST(Config, RequiresEnoughGlobalMemoryForOneMaximumFrameAndQueues) {
    auto value = minimal_config();
    value["global_buffer_bytes"] = 262144;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, FallbackDefaultsDisabledAndAcceptsFixedLoopback) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.fallback_host, "127.0.0.1");
    EXPECT_EQ(defaults.fallback_port, 0);
    EXPECT_TRUE(defaults.masking);
    auto value = minimal_config();
    value["fallback_port"] = 18443;
    auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.fallback_host, "127.0.0.1");
    EXPECT_EQ(parsed.fallback_port, 18443);
    value["fallback_host"] = "::1";
    EXPECT_EQ(mtdd::Config::parse(value, "/work").fallback_host, "::1");
}

TEST(Config, WebIsOffByDefaultAndValidatedWhenEnabled) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_FALSE(defaults.web.enabled);
    EXPECT_EQ(defaults.web.token_key_path, "/work/web-token.key");

    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    const auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_TRUE(parsed.web.enabled);
    EXPECT_EQ(parsed.web.hosts, std::vector<std::string>{"example.org"});  // tls_domain
    EXPECT_EQ(parsed.web.listen_host, "127.0.0.1");
    EXPECT_EQ(parsed.web.listen_port, 18080);
    EXPECT_EQ(parsed.web.decoy_port, 18081);
    EXPECT_EQ(parsed.web.carrier, "websocket");
    EXPECT_EQ(parsed.web.max_sessions, 0U) << "no global session limit by default";
    EXPECT_EQ(parsed.web.queue_high_water_bytes, 0U);
    value["web"]["queue_high_water_bytes"] = 1048576;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").public_view()["web"]["queue_high_water_bytes"], 1048576);
    value["web"]["queue_high_water_bytes"] = -1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    EXPECT_EQ(parsed.web.max_sessions_per_user, 0U) << "one shared secret may serve thousands";
    EXPECT_EQ(parsed.public_view().at("web").at("decoy"), "127.0.0.1:18081");

    value["web"] = {{"enabled", true},
                    {"decoy", "127.0.0.1:18081"},
                    {"hosts", {"Proxy.Example.COM"}},
                    {"base_path", "a/b-c"},
                    {"carrier", "https"},
                    {"listen", "[::1]:18090"}};
    const auto custom = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(custom.web.hosts, std::vector<std::string>{"proxy.example.com"});
    EXPECT_EQ(custom.web.base_path, "a/b-c");
    EXPECT_EQ(custom.web.listen_host, "::1");

    const std::vector<nlohmann::json> bad = {
        {{"enabled", true}},                                                       // no decoy
        {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"listen", "0.0.0.0:18080"}},
        {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"carrier", "quic"}},
        {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"base_path", "/x"}},
        {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"hosts", {"bad host"}}},
        {{"enabled", true}, {"decoy", "127.0.0.1:18080"}},                         // decoy == listen
        {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"surprise", 1}},
        {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"long_poll_seconds", 1}},
    };
    for (const auto& web : bad) {
        auto broken = minimal_config();
        broken["web"] = web;
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << web.dump();
    }
}

TEST(Config, ModesDefaultFromWebAndDecideItWhenGiven) {
    EXPECT_EQ(mtdd::Config::parse(minimal_config(), "/work").modes, mtdd::kModeEe);
    auto legacy = minimal_config();
    legacy["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    EXPECT_EQ(mtdd::Config::parse(legacy, "/work").modes, mtdd::kModeEe | mtdd::kModeWeb)
        << "without the key: ee, plus web when web.enabled";

    auto value = minimal_config();
    value["modes"] = {"web", "dd"};
    value["web"] = {{"decoy", "127.0.0.1:18081"}};
    const auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.modes, mtdd::kModeDd | mtdd::kModeWeb);
    EXPECT_TRUE(parsed.web.enabled) << "modes turns WEB on";
    EXPECT_EQ(parsed.public_view().at("modes"), nlohmann::json::array({"dd", "web"}));

    value["modes"] = {"ee"};
    EXPECT_FALSE(mtdd::Config::parse(value, "/work").web.enabled) << "and off";

    // No FakeTLS, no FakeTLS domain needed; with ee it stays required.
    auto web_only = minimal_config();
    web_only.erase("tls_domain");
    web_only["modes"] = {"web"};
    web_only["web"] = {{"decoy", "127.0.0.1:18081"}, {"hosts", {"web.example.org"}}};
    EXPECT_TRUE(mtdd::Config::parse(web_only, "/work").tls_domain.empty());
    web_only["modes"] = {"ee", "web"};
    EXPECT_THROW(mtdd::Config::parse(web_only, "/work"), std::invalid_argument);

    const std::vector<std::pair<nlohmann::json, nlohmann::json>> bad = {
        {nlohmann::json::array(), nullptr},
        {{"ee", "ee"}, nullptr},
        {{"tls"}, nullptr},
        {"ee", nullptr},
        {{"web"}, nullptr},                                                   // no web section
        {{"web"}, {{"enabled", false}, {"decoy", "127.0.0.1:18081"}}},       // contrary
        {{"ee"}, {{"enabled", true}, {"decoy", "127.0.0.1:18081"}}},        // contrary
        {{"web"}, {{"enabled", true}}},                                      // web section incomplete
    };
    for (const auto& [modes, web] : bad) {
        auto broken = minimal_config();
        broken["modes"] = modes;
        if (!web.is_null()) broken["web"] = web;
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << modes.dump() << web.dump();
    }
}

TEST(Config, WebRotationRangesDefaultOffAndValidate) {
    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    const auto off = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(off.web.rotate_kib_max, 0U);
    EXPECT_EQ(off.web.rotate_seconds_max.count(), 0);

    value["web"]["rotate_kib_min"] = 4096;
    value["web"]["rotate_kib_max"] = 16384;
    value["web"]["rotate_seconds_min"] = 300;
    const auto on = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(on.web.rotate_kib_min, 4096U);
    EXPECT_EQ(on.web.rotate_kib_max, 16384U);
    EXPECT_EQ(on.web.rotate_seconds_min.count(), 300);
    EXPECT_EQ(on.web.rotate_seconds_max.count(), 300) << "max defaults to min";
    EXPECT_EQ(on.public_view().at("web").at("rotate_kib_max"), 16384U);

    const std::vector<std::pair<const char*, nlohmann::json>> bad = {
        {"rotate_kib_min", 32},                // below 64 KiB
        {"rotate_kib_max", 1ULL << 30},        // above 16 GiB
        {"rotate_seconds_min", 90000},         // above a day
        {"rotate_seconds_min", -1},
    };
    for (const auto& [key, number] : bad) {
        auto broken = minimal_config();
        broken["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {key, number}};
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << key;
    }
    auto inverted = minimal_config();
    inverted["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"rotate_seconds_min", 60},
                       {"rotate_seconds_max", 30}};
    EXPECT_THROW(mtdd::Config::parse(inverted, "/work"), std::invalid_argument);
    inverted["web"]["rotate_seconds_max"] = 0;  // an explicit 0 under a minimum
    EXPECT_THROW(mtdd::Config::parse(inverted, "/work"), std::invalid_argument);
}

TEST(Config, WebPaddingAndCoalescingDefaultOffAndValidate) {
    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    const auto off = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(off.web.pad_bucket_max, 0U);
    EXPECT_EQ(off.web.coalesce.count(), 0);
    value["web"]["pad_bucket_max_bytes"] = 4096;
    value["web"]["coalesce_ms"] = 5;
    const auto on = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(on.web.pad_bucket_max, 4096U);
    EXPECT_EQ(on.web.coalesce.count(), 5);
    EXPECT_EQ(on.public_view().at("web").at("coalesce_ms"), 5);
    for (const auto& [key, number] : std::vector<std::pair<const char*, int>>{
             {"pad_bucket_max_bytes", 64}, {"pad_bucket_max_bytes", 3000}, {"pad_bucket_max_bytes", 32768},
             {"coalesce_ms", 51}}) {
        auto broken = minimal_config();
        broken["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {key, number}};
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << key << "=" << number;
    }
}

TEST(Config, WebStallDetectionIsOnByDefaultAndValidates) {
    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    const auto defaults = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(defaults.web.stall.count(), 10);
    EXPECT_EQ(defaults.web.stall_rotate_seconds_min.count(), 30);
    EXPECT_EQ(defaults.web.stall_rotate_seconds_max.count(), 90);
    EXPECT_EQ(defaults.public_view().at("web").at("stall_seconds"), 10);
    value["web"]["stall_seconds"] = 0;
    value["web"]["stall_rotate_seconds_min"] = 0;
    const auto off = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(off.web.stall.count(), 0);
    EXPECT_EQ(off.web.stall_rotate_seconds_max.count(), 0);  // max defaults to min
    value["web"]["stall_seconds"] = 5;
    value["web"]["stall_rotate_seconds_min"] = 20;
    value["web"]["stall_rotate_seconds_max"] = 40;
    const auto custom = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(custom.web.stall.count(), 5);
    EXPECT_EQ(custom.web.stall_rotate_seconds_min.count(), 20);
    EXPECT_EQ(custom.web.stall_rotate_seconds_max.count(), 40);
    for (const auto& [key, number] : std::vector<std::pair<const char*, int>>{
             {"stall_seconds", 2}, {"stall_seconds", 121}, {"stall_rotate_seconds_max", 86401}}) {
        auto broken = minimal_config();
        broken["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {key, number}};
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << key << "=" << number;
    }
    auto reversed = minimal_config();
    reversed["web"] = {{"enabled", true},
                       {"decoy", "127.0.0.1:18081"},
                       {"stall_rotate_seconds_min", 60},
                       {"stall_rotate_seconds_max", 30}};
    EXPECT_THROW(mtdd::Config::parse(reversed, "/work"), std::invalid_argument);
}

TEST(Config, WebIdleGraceIsOffByDefaultAndOutlastsTheReconnectGrace) {
    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    const auto off = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(off.web.idle_grace.count(), 0);
    EXPECT_EQ(off.public_view().at("web").at("idle_grace_seconds"), 0);
    value["web"]["idle_grace_seconds"] = 600;
    const auto on = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(on.web.idle_grace.count(), 600);
    EXPECT_EQ(on.public_view().at("web").at("idle_grace_seconds"), 600);
    for (const auto& [grace, idle] : std::vector<std::pair<int, int>>{{120, 120}, {120, 60}, {300, 200}, {120, 86401}}) {
        auto broken = minimal_config();
        broken["web"] = {{"enabled", true},
                         {"decoy", "127.0.0.1:18081"},
                         {"reconnect_grace_seconds", grace},
                         {"idle_grace_seconds", idle}};
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << grace << " " << idle;
    }
}

TEST(Config, WebStripingIsOffByDefaultAndValidates) {
    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    const auto defaults = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(defaults.web.stripes, 0U);
    EXPECT_EQ(defaults.web.stripe_kib_min, 8U);
    EXPECT_EQ(defaults.web.stripe_kib_max, 12U);
    EXPECT_EQ(defaults.web.stripe_resend.count(), 2000);
    value["web"]["stripes"] = 4;
    value["web"]["stripe_kib_min"] = 16;
    value["web"]["stripe_resend_ms"] = 1500;
    const auto on = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(on.web.stripes, 4U);
    EXPECT_EQ(on.web.stripe_kib_max, 16U) << "max follows a min above its default";
    EXPECT_EQ(on.web.stripe_resend.count(), 1500);
    EXPECT_EQ(on.public_view().at("web").at("stripes"), 4);
    for (const auto& [key, number] : std::vector<std::pair<const char*, int>>{{"stripes", 1},
                                                                               {"stripes", 9},
                                                                               {"stripe_kib_min", 3},
                                                                               {"stripe_kib_max", 4097},
                                                                               {"stripe_resend_ms", 299},
                                                                               {"stripe_resend_ms", 30001}}) {
        auto broken = minimal_config();
        broken["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {key, number}};
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << key << "=" << number;
    }
    auto reversed = minimal_config();
    reversed["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"stripe_kib_min", 20}, {"stripe_kib_max", 10}};
    EXPECT_THROW(mtdd::Config::parse(reversed, "/work"), std::invalid_argument);
}

TEST(Config, WebRtcRequiresTheBuildOptionAndCompatibleConfiguration) {
    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    EXPECT_TRUE(mtdd::Config::parse(value, "/work").web.rtc_listen.empty());
    value["web"]["rtc_listen"] = "0.0.0.0:443";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["web"]["rtc_public_ip"] = "203.0.113.10";
    value["web"]["max_rtc_associations_per_user"] = 256;
#ifdef MTDD_WEBRTC
    const auto on = mtdd::Config::parse(value, "/work");
    ASSERT_EQ(on.web.rtc_listen.size(), 1U);
    EXPECT_EQ(on.web.rtc_listen[0].port, 443);
    EXPECT_EQ(on.web.rtc_return, std::chrono::seconds(15));
    EXPECT_EQ(on.web.max_rtc_associations_per_user, 256U);
    EXPECT_EQ(on.public_view()["web"]["rtc_public_ip"], "203.0.113.10");
    EXPECT_EQ(on.public_view()["web"]["rtc_listen"], "0.0.0.0:443");
    // A second port: one more host candidate.
    auto two = value;
    two["web"]["rtc_listen"] = {"0.0.0.0:443", "0.0.0.0:3478"};
    two["web"]["rtc_return_seconds"] = 30;
    const auto both = mtdd::Config::parse(two, "/work");
    ASSERT_EQ(both.web.rtc_listen.size(), 2U);
    EXPECT_EQ(both.web.rtc_listen[1].port, 3478);
    EXPECT_EQ(both.web.rtc_return, std::chrono::seconds(30));
    EXPECT_EQ(on.web.rtc_buffer_kib, 1024U);
    for (const auto& [kib, ok] : {std::pair{4096, true}, std::pair{32, false}, std::pair{32768, false}}) {
        auto sized = value;
        sized["web"]["rtc_buffer_kib"] = kib;
        if (ok) {
            EXPECT_EQ(mtdd::Config::parse(sized, "/work").web.rtc_buffer_kib, 4096U);
        } else {
            EXPECT_THROW(mtdd::Config::parse(sized, "/work"), std::invalid_argument) << kib;
        }
    }
    EXPECT_EQ(both.public_view()["web"]["rtc_listen"], nlohmann::json({"0.0.0.0:443", "0.0.0.0:3478"}));
    for (const auto& bad : {nlohmann::json::array(), nlohmann::json({"0.0.0.0:443", "0.0.0.0:443"}),
                            nlohmann::json({"0.0.0.0:1", "0.0.0.0:2", "0.0.0.0:3", "0.0.0.0:4", "0.0.0.0:5"}),
                            nlohmann::json({"[::]:443"})}) {
        auto broken = value;
        broken["web"]["rtc_listen"] = bad;
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << bad.dump();
    }
    auto striped = value;
    striped["web"]["stripes"] = 2;
    EXPECT_THROW(mtdd::Config::parse(striped, "/work"), std::invalid_argument);
    value["web"]["rtc_public_ip"] = "::1";
#endif
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, WebCarriersSetTheOrderAndHttp2IsOptIn) {
    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}};
    const auto defaults = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(defaults.web.carriers, (std::vector<std::string>{"websocket", "https"}));
    EXPECT_EQ(defaults.web.carrier, "websocket");
    EXPECT_TRUE(defaults.web.https_fallback);
    EXPECT_FALSE(defaults.web.rtc_fallback);
    EXPECT_FALSE(defaults.web.http2);
    auto legacy = value;
    legacy["web"]["carrier"] = "https";
    const auto https = mtdd::Config::parse(legacy, "/work");
    EXPECT_EQ(https.web.carriers, (std::vector<std::string>{"https"}));
    EXPECT_FALSE(https.web.https_fallback);

    auto ordered = value;
    ordered["web"]["carriers"] = {"websocket"};
    ordered["web"]["http2"] = true;
    // h2 lives on the native TLS front only: without its PEM the flag is an error.
    EXPECT_THROW(mtdd::Config::parse(ordered, "/work"), std::invalid_argument);
    ordered["web"]["tls_cert_path"] = "web.crt";
    ordered["web"]["tls_key_path"] = "web.key";
    const auto only_ws = mtdd::Config::parse(ordered, "/work");
    EXPECT_EQ(only_ws.web.carrier, "websocket");
    EXPECT_FALSE(only_ws.web.https_fallback);
    EXPECT_TRUE(only_ws.web.http2);
    EXPECT_EQ(only_ws.public_view()["web"]["carriers"], nlohmann::json({"websocket"}));
    ordered["web"]["carriers"] = {"https", "websocket"};
    EXPECT_EQ(mtdd::Config::parse(ordered, "/work").web.carrier, "https");

    for (const auto& bad : {nlohmann::json::array(), nlohmann::json({"websocket", "websocket"}),
                            nlohmann::json({"quic"}), nlohmann::json({"webrtc"}), nlohmann::json("websocket")}) {
        auto broken = value;
        broken["web"]["carriers"] = bad;
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << bad.dump();
    }
    auto both = value;
    both["web"]["carrier"] = "websocket";
    both["web"]["carriers"] = {"websocket"};
    EXPECT_THROW(mtdd::Config::parse(both, "/work"), std::invalid_argument);
    // webrtc needs its sockets, and h2 would put all stripes on one connection.
    auto rtc = value;
    rtc["web"]["carriers"] = {"websocket", "webrtc"};
    EXPECT_THROW(mtdd::Config::parse(rtc, "/work"), std::invalid_argument);
    auto striped = value;
    striped["web"]["stripes"] = 3;
    striped["web"]["http2"] = true;
    EXPECT_THROW(mtdd::Config::parse(striped, "/work"), std::invalid_argument);
#ifdef MTDD_WEBRTC
    rtc["web"]["rtc_listen"] = "0.0.0.0:443";
    rtc["web"]["rtc_public_ip"] = "203.0.113.10";
    const auto fallback = mtdd::Config::parse(rtc, "/work");
    EXPECT_TRUE(fallback.web.rtc_fallback);
    EXPECT_FALSE(fallback.web.https_fallback);
    rtc["web"]["carriers"] = {"webrtc", "websocket", "https"};
    const auto preferred = mtdd::Config::parse(rtc, "/work");
    EXPECT_FALSE(preferred.web.rtc_fallback);
    EXPECT_TRUE(preferred.web.https_fallback);
    rtc["web"].erase("carriers");
    const auto implied = mtdd::Config::parse(rtc, "/work");
    EXPECT_EQ(implied.web.carriers, (std::vector<std::string>{"webrtc", "websocket", "https"}));
    EXPECT_FALSE(implied.web.rtc_fallback);
    rtc["web"]["carriers"] = {"websocket", "https"};
    EXPECT_THROW(mtdd::Config::parse(rtc, "/work"), std::invalid_argument) << "rtc_listen without webrtc";
    rtc["web"]["carriers"] = {"https", "webrtc"};
    EXPECT_THROW(mtdd::Config::parse(rtc, "/work"), std::invalid_argument) << "WebRTC starts on a WebSocket";
#endif
}

TEST(Config, HelloPaceIsOffByDefaultAndBounded) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.hello_pace_burst, 0U);
    EXPECT_EQ(defaults.hello_pace_refill, std::chrono::milliseconds(6000));
    EXPECT_EQ(defaults.hello_pace_wait_max, std::chrono::milliseconds(10000));
    auto value = minimal_config();
    value["hello_pace_burst"] = 3;
    value["hello_pace_refill_ms"] = 4000;
    value["hello_pace_wait_max_ms"] = 0;
    const auto on = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(on.hello_pace_burst, 3U);
    EXPECT_EQ(on.hello_pace_refill, std::chrono::milliseconds(4000));
    EXPECT_EQ(on.hello_pace_wait_max, std::chrono::milliseconds(0));
    EXPECT_EQ(on.public_view().at("hello_pace_burst"), 3);
    for (const auto& [key, number] : std::vector<std::pair<const char*, int>>{
             {"hello_pace_burst", 65}, {"hello_pace_refill_ms", 50}, {"hello_pace_wait_max_ms", 60001}}) {
        auto bad = minimal_config();
        bad[key] = number;
        EXPECT_THROW(mtdd::Config::parse(bad, "/work"), std::invalid_argument) << key;
    }
}

TEST(Config, ServerHelloChopIsOffByDefaultAndBounded) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.server_hello_chop_bytes, 0U);
    EXPECT_EQ(defaults.server_hello_chop_limit_bytes, 8192U);
    auto value = minimal_config();
    value["server_hello_chop_bytes"] = 92;
    value["server_hello_chop_limit_bytes"] = 4096;
    const auto on = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(on.server_hello_chop_bytes, 92U);
    EXPECT_EQ(on.server_hello_chop_limit_bytes, 4096U);
    EXPECT_EQ(on.public_view().at("server_hello_chop_bytes"), 92);
    for (const auto& [key, number] : std::vector<std::pair<const char*, int>>{
             {"server_hello_chop_bytes", 8}, {"server_hello_chop_bytes", 1401},
             {"server_hello_chop_limit_bytes", 0}, {"server_hello_chop_limit_bytes", 65537}}) {
        auto broken = minimal_config();
        broken[key] = number;
        EXPECT_THROW(mtdd::Config::parse(broken, "/work"), std::invalid_argument) << key << "=" << number;
    }
}

TEST(Config, ServerHelloSplitIsOffByDefaultAndExclusiveWithChop) {
    using Split = mtdd::Config::ServerHelloSplit;
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.server_hello_split, Split::off);
    EXPECT_EQ(defaults.public_view().at("server_hello_split"), "off");
    for (const auto& [name, mode] :
         std::vector<std::pair<const char*, Split>>{{"record", Split::record}, {"after_record", Split::after_record}}) {
        auto value = minimal_config();
        value["server_hello_split"] = name;
        const auto parsed = mtdd::Config::parse(value, "/work");
        EXPECT_EQ(parsed.server_hello_split, mode);
        EXPECT_EQ(parsed.public_view().at("server_hello_split"), name);
        value["server_hello_chop_bytes"] = 92;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << "one way to cut, not two";
    }
    auto bad = minimal_config();
    bad["server_hello_split"] = "inside";
    EXPECT_THROW(mtdd::Config::parse(bad, "/work"), std::invalid_argument);
}

TEST(Config, FallbackProxyProtocolNeedsAFixedTarget) {
    EXPECT_FALSE(mtdd::Config::parse(minimal_config(), "/work").fallback_proxy_protocol);
    auto value = minimal_config();
    value["fallback_proxy_protocol"] = true;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["fallback_port"] = 18443;
    const auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_TRUE(parsed.fallback_proxy_protocol);
    EXPECT_EQ(parsed.public_view().at("fallback_proxy_protocol"), true);
    value["fallback_proxy_protocol"] = "yes";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, OwnTlsServesTheFakeTlsDomainWithoutWeb) {
    EXPECT_FALSE(mtdd::Config::parse(minimal_config(), "/work").own_tls.enabled());
    auto value = minimal_config();
    value["own_tls"] = {{"cert_path", "tls/fullchain.pem"}, {"key_path", "/etc/tls/key.pem"},
                        {"site", "127.0.0.1:18081"}};
    const auto parsed = mtdd::Config::parse(value, "/work");
    ASSERT_TRUE(parsed.own_tls.enabled());
    EXPECT_EQ(parsed.own_tls.cert_path, "/work/tls/fullchain.pem");
    EXPECT_EQ(parsed.own_tls.key_path, "/etc/tls/key.pem");
    EXPECT_EQ(parsed.own_tls.site_host, "127.0.0.1");
    EXPECT_EQ(parsed.own_tls.site_port, 18081);
    EXPECT_EQ(parsed.modes, mtdd::kModeEe) << "own_tls needs no web section";
    EXPECT_EQ(parsed.public_view().at("own_tls").at("site"), "127.0.0.1:18081");
    EXPECT_TRUE(mtdd::Config::parse(minimal_config(), "/work").public_view().at("own_tls").is_null());
    value["own_tls"]["site"] = "[::1]:18081";
    EXPECT_EQ(mtdd::Config::parse(value, "/work").own_tls.site_host, "::1");
}

TEST(Config, OwnTlsRejectsIncompleteOrLoopingSetups) {
    const auto rejects = [](const std::function<void(nlohmann::json&)>& change) {
        auto value = minimal_config();
        value["own_tls"] = {{"cert_path", "/c.pem"}, {"key_path", "/k.pem"}, {"site", "127.0.0.1:18081"}};
        change(value);
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << value.dump();
    };
    rejects([](auto& v) { v["own_tls"].erase("key_path"); });
    rejects([](auto& v) { v["own_tls"]["cert_path"] = ""; });
    rejects([](auto& v) { v["own_tls"].erase("site"); });
    rejects([](auto& v) { v["own_tls"]["site"] = "localhost:80"; });
    rejects([](auto& v) { v["own_tls"]["site"] = "0.0.0.0:80"; });
    rejects([](auto& v) { v["own_tls"]["site"] = "127.0.0.1:0"; });
    rejects([](auto& v) { v["own_tls"]["unknown"] = 1; });
    rejects([](auto& v) { v["own_tls"] = "yes"; });
    rejects([](auto& v) { v["masking"] = false; });
    rejects([](auto& v) {
        v["proxy_host"] = "127.0.0.1";
        v["proxy_port"] = 14443;
        v["own_tls"]["site"] = "127.0.0.1:14443";
    });
    rejects([](auto& v) {
        v["modes"] = {"web"};
        v["web"] = {{"hosts", {"web.example.com"}}, {"decoy", "127.0.0.1:18082"}};
    });
}

TEST(Config, FallbackAcceptsRemoteMaskingTargets) {
    for (const auto* host : {"1.1.1.1", "::1", "127.0.0.1", "github.com", "localhost",
                             "127.0.0.1.example.org"}) {
        auto value = minimal_config();
        value["fallback_host"] = host;
        value["fallback_port"] = 18443;
        EXPECT_EQ(mtdd::Config::parse(value, "/work").fallback_host, host);
    }
}

TEST(Config, FallbackRejectsWildcardAndListenerPorts) {
    for (const auto* host : {"0.0.0.0", "::", "-bad.example.org", "bad_.example.org"}) {
        auto value = minimal_config();
        value["fallback_host"] = host;
        value["fallback_port"] = 18443;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
    for (const auto& port : {nlohmann::json(-1), nlohmann::json(65536), nlohmann::json(true),
                            nlohmann::json(1.5), nlohmann::json(14443), nlohmann::json(9090)}) {
        auto value = minimal_config();
        value["fallback_port"] = port;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
}

TEST(Config, MaskingToggleParsesAndRejectsNonBoolean) {
    auto value = minimal_config();
    value["masking"] = false;
    EXPECT_FALSE(mtdd::Config::parse(value, "/work").masking);
    value["masking"] = "off";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, UniqueIpHistoryPathIsOptionalResolvedAndSeparateFromUsers) {
    EXPECT_TRUE(mtdd::Config::parse(minimal_config(), "/work").unique_ip_stats_path.empty());
    auto value = minimal_config();
    value["unique_ip_stats_path"] = "stats/unique-ips.json";
    EXPECT_EQ(mtdd::Config::parse(value, "/work").unique_ip_stats_path,
              "/work/stats/unique-ips.json");
    value["unique_ip_stats_path"] = "users.json";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["unique_ip_stats_path"] = 123;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["unique_ip_stats_path"] = "";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, ClientClockSkewDefaultsTo120AndIsRangeChecked) {
    EXPECT_EQ(mtdd::Config::parse(minimal_config(), "/work").client_clock_skew_seconds, 120U);
    auto value = minimal_config();
    value["client_clock_skew_seconds"] = 0;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").client_clock_skew_seconds, 0U);
    value["client_clock_skew_seconds"] = 600;
    const auto parsed = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(parsed.client_clock_skew_seconds, 600U);
    EXPECT_EQ(parsed.public_view().at("client_clock_skew_seconds"), 600);
    value["client_clock_skew_seconds"] = 86400;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").client_clock_skew_seconds, 86400U);
    value["client_clock_skew_seconds"] = 86401;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["client_clock_skew_seconds"] = -1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["client_clock_skew_seconds"] = "120";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, UniqueIpMinBytesDefaultsToOneMiBAndIsRangeChecked) {
    EXPECT_EQ(mtdd::Config::parse(minimal_config(), "/work").unique_ip_min_bytes, 1048576U);
    auto value = minimal_config();
    value["unique_ip_min_bytes"] = 0;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").unique_ip_min_bytes, 0U);
    value["unique_ip_min_bytes"] = 1ULL << 40;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").unique_ip_min_bytes, 1ULL << 40);
    value["unique_ip_min_bytes"] = (1ULL << 40) + 1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["unique_ip_min_bytes"] = -1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    value["unique_ip_min_bytes"] = "100";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Metadata, ParsesSignedDcRoutesAndDeduplicates) {
    const auto endpoints = mtdd::parse_me_config(
        "# comment\ndefault 2;\nproxy_for 2 149.154.167.91:8888;\n"
        "proxy_for -2 [2001:db8::1]:443;\nproxy_for 2 149.154.167.91:8888;\n");
    ASSERT_EQ(endpoints.size(), 2U);
    EXPECT_EQ(endpoints[0].dc, 2);
    EXPECT_EQ(endpoints[1].dc, -2);
    EXPECT_EQ(endpoints[1].host, "2001:db8::1");
}

TEST(Metadata, RejectsMalformedAndEmptyRoutes) {
    for (const auto* bad : {"", "proxy_for 0 127.0.0.1:443;",
                            "proxy_for 2 localhost:443;", "proxy_for 2 1.2.3.4:0;",
                            "proxy_for 2 1.2.3.4:443; surprise 5;"}) {
        EXPECT_THROW(mtdd::parse_me_config(bad), std::invalid_argument);
    }
}

class ConfigFiles : public ::testing::Test {
protected:
    void SetUp() override {
        auto pattern = (std::filesystem::temp_directory_path() / "mtdd-config-XXXXXX").string();
        const auto* created = ::mkdtemp(pattern.data());
        ASSERT_NE(created, nullptr);
        directory = created;
    }
    void TearDown() override { std::filesystem::remove_all(directory); }
    void write(const char* name, const std::string& bytes) {
        std::ofstream file(directory / name, std::ios::binary);
        file << bytes;
        ASSERT_TRUE(file.good());
    }
    mtdd::Config metadata_config() {
        auto config = mtdd::Config::parse(minimal_config(), directory);
        config.me_config_path = directory / "me.conf";
        config.me_secret_path = directory / "me.secret";
        return config;
    }
    std::filesystem::path directory;
};

TEST_F(ConfigFiles, LoadResolvesPathsAndRejectsInvalidOrOversizedFiles) {
    write("config.json", minimal_config().dump());
    EXPECT_EQ(mtdd::Config::load(directory / "config.json").users_path, directory / "users.json");
    write("config.json", "{");
    EXPECT_THROW(mtdd::Config::load(directory / "config.json"), std::invalid_argument);
    write("config.json", std::string(65537, ' '));
    EXPECT_THROW(mtdd::Config::load(directory / "config.json"), std::invalid_argument);
    EXPECT_THROW(mtdd::Config::load(directory / "absent.json"), std::runtime_error);
}

TEST_F(ConfigFiles, MetadataUsesBoundedRegularFilesOnly) {
    const auto config = metadata_config();
    write("me.conf", "default 2; proxy_for 2 127.0.0.1:8888;");
    write("me.secret", std::string(128, '\x42'));
    const auto result = mtdd::load_me_metadata(config);
    ASSERT_EQ(result.endpoints.size(), 1U);
    EXPECT_EQ(result.secret.size(), 128U);
    write("me.secret", "short");
    EXPECT_THROW(mtdd::load_me_metadata(config), std::invalid_argument);
    std::filesystem::remove(config.me_config_path);
    ASSERT_EQ(::mkfifo(config.me_config_path.c_str(), 0600), 0);
    EXPECT_THROW(mtdd::load_me_metadata(config), std::runtime_error);
    std::filesystem::remove(config.me_config_path);
    std::filesystem::create_symlink(directory / "me.secret", config.me_config_path);
    EXPECT_THROW(mtdd::load_me_metadata(config), std::runtime_error);
}

TEST_F(ConfigFiles, CancelledMetadataLoadDoesNotStartIO) {
    std::stop_source stop;
    stop.request_stop();
    EXPECT_THROW(mtdd::load_me_metadata(metadata_config(), stop.get_token()), std::runtime_error);
}

TEST_F(ConfigFiles, MissingOptionalIpv6ListCountsOnlyPartialFailure) {
    auto config = metadata_config();
    config.me_ipv6 = mtdd::Config::MeIpv6::on;
    config.me_config_v6_path = directory / "missing-v6.conf";
    write("me.conf", "default 2; proxy_for 2 127.0.0.1:8888;");
    write("me.secret", std::string(128, '\x42'));
    mtdd::MetadataProvider provider(config);
    for (int i = 0; i < 200 && !provider.snapshot(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_TRUE(provider.snapshot());
    EXPECT_EQ(provider.failures(), 0U);
    EXPECT_EQ(provider.ipv6_failures(), 1U);
}

TEST_F(ConfigFiles, Ipv6MetadataIsOptionalAndNeverCostsIpv4Routes) {
    auto config = metadata_config();
    write("me.conf", "default 2; proxy_for 2 127.0.0.1:8888;");
    write("me.secret", std::string(128, '\x42'));
    // Local IPv4 metadata without a local IPv6 file: no IPv6 list, no download.
    auto result = mtdd::load_me_metadata(config);
    EXPECT_EQ(result.endpoints.size(), 1U);
    EXPECT_TRUE(result.endpoints_v6.empty());

    config.me_config_v6_path = directory / "me6.conf";
    write("me6.conf", "default 2; proxy_for 2 [2001:b28:f23d:f001::d]:8888;\n"
                      "proxy_for -2 [2001:67c:4e8:f002::d]:80;");
    result = mtdd::load_me_metadata(config);
    ASSERT_EQ(result.endpoints_v6.size(), 2U);
    EXPECT_EQ(result.endpoints_v6[0].host, "2001:b28:f23d:f001::d");
    EXPECT_EQ(result.endpoints_v6[1].dc, -2);
    EXPECT_EQ(result.endpoints.size(), 1U);

    // A broken IPv6 list keeps the previous one (or none) and the IPv4 routes.
    const auto previous = result.endpoints_v6;
    write("me6.conf", "proxy_for 2 nonsense;");
    result = mtdd::load_me_metadata(config, {}, &previous);
    EXPECT_EQ(result.endpoints.size(), 1U);
    EXPECT_EQ(result.endpoints_v6, previous);
    result = mtdd::load_me_metadata(config);
    EXPECT_EQ(result.endpoints.size(), 1U);
    EXPECT_TRUE(result.endpoints_v6.empty());
    std::filesystem::remove(config.me_config_v6_path);
    result = mtdd::load_me_metadata(config, {}, &previous);
    EXPECT_EQ(result.endpoints_v6, previous);

    // "off" never reads the IPv6 list.
    write("me6.conf", "proxy_for 2 [2001:db8::1]:443;");
    config.me_ipv6 = mtdd::Config::MeIpv6::off;
    EXPECT_TRUE(mtdd::load_me_metadata(config).endpoints_v6.empty());
    // The IPv4 list stays mandatory in every mode.
    config.me_ipv6 = mtdd::Config::MeIpv6::on;
    write("me.conf", "");
    EXPECT_THROW(mtdd::load_me_metadata(config), std::invalid_argument);
}
} // namespace

TEST(Config, MeWaitLimitIsPositiveAndBounded) {
    auto value = minimal_config();
    EXPECT_EQ(mtdd::Config::parse(value, "/work").me_wait_limit, 128U);
    for (const int limit : {1, 1000000}) {
        value["me_wait_limit"] = limit;
        EXPECT_EQ(mtdd::Config::parse(value, "/work").public_view().at("me_wait_limit"), limit);
    }
    for (const int limit : {0, 1000001}) {
        value["me_wait_limit"] = limit;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
}

TEST(Config, MeHighLoadOptionsAreIndependentAndOptIn) {
    for (const char* key : {"me_stall_reserve", "me_media_spare", "me_output_progress"}) {
        auto value = minimal_config();
        EXPECT_EQ(mtdd::Config::parse(value, "/work").public_view().at(key), false);
        value[key] = true;
        const auto config = mtdd::Config::parse(value, "/work");
        EXPECT_EQ(config.me_stall_reserve, std::string_view(key) == "me_stall_reserve");
        EXPECT_EQ(config.me_media_spare, std::string_view(key) == "me_media_spare");
        EXPECT_EQ(config.me_output_progress, std::string_view(key) == "me_output_progress");
        value[key] = 1;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
}

TEST(Config, MeWriterCapDefaultsOffAndIsBounded) {
    auto value = minimal_config();
    auto config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.me_connections_per_dc_total, 0U);
    EXPECT_EQ(config.public_view()["me_connections_per_dc_total"], 0U);
    for (const std::uint32_t valid : {0U, 1U, 64U, 1024U}) {
        value["me_connections_per_dc_total"] = valid;
        EXPECT_EQ(mtdd::Config::parse(value, "/work").me_connections_per_dc_total, valid);
    }
    value["me_connections_per_dc_total"] = 48;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").public_view()["me_connections_per_dc_total"], 48U);
    for (const auto* invalid : {"1025", "-1", "\"8\"", "1.5"}) {
        auto bad = value;
        bad["me_connections_per_dc_total"] = nlohmann::json::parse(invalid);
        EXPECT_THROW(mtdd::Config::parse(bad, "/work"), std::invalid_argument) << invalid;
    }
}

TEST(Config, MeIpv6ModesAndLocalIpv6List) {
    auto value = minimal_config();
    auto config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.me_ipv6, mtdd::Config::MeIpv6::automatic);
    EXPECT_TRUE(config.me_config_v6_path.empty());
    EXPECT_EQ(config.public_view()["me_ipv6"], "auto");
    value["me_ipv6"] = "on";
    EXPECT_EQ(mtdd::Config::parse(value, "/work").me_ipv6, mtdd::Config::MeIpv6::on);
    value["me_ipv6"] = "off";
    config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.me_ipv6, mtdd::Config::MeIpv6::off);
    EXPECT_EQ(config.public_view()["me_ipv6"], "off");
    value["me_ipv6"] = "auto";
    value["me_config_v6_path"] = "me6.txt";
    config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.me_config_v6_path, std::filesystem::path("/work/me6.txt"));
    EXPECT_EQ(config.public_view()["me_config_v6_path"], "/work/me6.txt");
    for (const auto* patch : {R"({"me_ipv6": "yes"})", R"({"me_ipv6": true})",
                              R"({"me_ipv6": "off", "me_config_v6_path": "me6.txt"})",
                              R"({"me_config_v6_path": "x.bin", "unique_ip_stats_path": "x.bin"})",
                              R"({"me_config_v6_path": "q.json", "usage_state_path": "q.json"})"}) {
        auto bad = minimal_config();
        bad.update(nlohmann::json::parse(patch));
        EXPECT_THROW(mtdd::Config::parse(bad, "/work"), std::invalid_argument) << patch;
    }
}

TEST(Config, DirectFallbackIsOptInAndOnlyAcceptsSignedDcOneToFive) {
    auto value = minimal_config();
    auto config = mtdd::Config::parse(value, "/work");
    EXPECT_FALSE(config.direct_fallback_enabled);
    EXPECT_TRUE(config.direct_fallback_dcs.empty());

    value["direct_fallback_enabled"] = true;
    value["direct_fallback_dcs"] = {1, 2, -2, 5};
    config = mtdd::Config::parse(value, "/work");
    EXPECT_TRUE(config.direct_fallback_enabled);
    ASSERT_EQ(config.direct_fallback_dcs.size(), 4U);
    EXPECT_EQ(config.direct_fallback_dcs[2], -2);

    for (const auto invalid : {0, 6, -6, 203, -203}) {
        auto bad = value;
        bad["direct_fallback_dcs"] = {invalid};
        EXPECT_THROW(mtdd::Config::parse(bad, "/work"), std::invalid_argument)
            << "direct DC " << invalid;
    }
    auto duplicate = value;
    duplicate["direct_fallback_dcs"] = {2, 2};
    EXPECT_THROW(mtdd::Config::parse(duplicate, "/work"), std::invalid_argument);
    auto not_array = value;
    not_array["direct_fallback_dcs"] = 2;
    EXPECT_THROW(mtdd::Config::parse(not_array, "/work"), std::invalid_argument);
}

TEST(Config, PublicViewOmitsAdTagAndReportsPosture) {
    mtdd::Config config;
    config.ad_tag[0] = 0xab;
    config.api_token_env = "MTDD_API_TOKEN";
    const auto view = config.public_view();
    EXPECT_EQ(view["ad_tag_set"], true);
    EXPECT_FALSE(view.contains("ad_tag"));
    EXPECT_EQ(view["api_token_env"], "MTDD_API_TOKEN");
    const auto posture = config.security_posture();
    EXPECT_EQ(posture["api"]["loopback_only"], true);
    EXPECT_EQ(posture["metrics"]["enabled"], true);
    EXPECT_EQ(posture["metrics"]["token"], false);
    config.metrics_port = 0;
    EXPECT_TRUE(config.security_posture()["metrics"]["host"].is_null());
}

namespace {

// Builds a fake /proc + /sys tree under a fresh temporary directory.
class MemoryRoot {
public:
    MemoryRoot() {
        std::string pattern =
            (std::filesystem::temp_directory_path() / "mtdd-memory-XXXXXX").string();
        const char* made = ::mkdtemp(pattern.data());
        if (made == nullptr) throw std::runtime_error("mkdtemp failed");
        root_ = made;
    }
    ~MemoryRoot() {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }
    MemoryRoot(const MemoryRoot&) = delete;
    MemoryRoot& operator=(const MemoryRoot&) = delete;

    void write(const std::string& relative, const std::string& text) const {
        const auto path = root_ / relative;
        std::filesystem::create_directories(path.parent_path());
        std::ofstream(path) << text;
    }
    const std::filesystem::path& path() const { return root_; }

private:
    std::filesystem::path root_;
};

constexpr std::uint64_t kGiB = 1ULL << 30;

} // namespace

TEST(Config, DefaultBufferBudgetIsAQuarterOfMemoryWithinBounds) {
    EXPECT_EQ(mtdd::default_global_buffer_bytes(0), 256ULL << 20);
    EXPECT_EQ(mtdd::default_global_buffer_bytes(128ULL << 20), 64ULL << 20);
    EXPECT_EQ(mtdd::default_global_buffer_bytes(16 * kGiB), 4 * kGiB);
    EXPECT_EQ(mtdd::default_global_buffer_bytes(1024 * kGiB), mtdd::kMaxGlobalBufferBytes);
}

TEST(Config, MemoryLimitIsMemTotalWithoutCgroupLimits) {
    MemoryRoot root;
    root.write("proc/meminfo", "MemFree:  1000 kB\nMemTotal:  8388608 kB\n");
    root.write("proc/self/cgroup", "0::/system.slice/mtdd.service\n");
    root.write("sys/fs/cgroup/system.slice/mtdd.service/memory.max", "max\n");
    EXPECT_EQ(mtdd::detect_memory_limit_bytes(root.path()), 8 * kGiB);
}

TEST(Config, MemoryLimitHonoursTheTightestCgroupOnThePath) {
    MemoryRoot root;
    root.write("proc/meminfo", "MemTotal:  16777216 kB\n");
    root.write("proc/self/cgroup", "0::/system.slice/mtdd.service\n");
    // The unit's own MemoryMax= and a looser ancestor limit.
    root.write("sys/fs/cgroup/system.slice/mtdd.service/memory.max", "2147483648\n");
    root.write("sys/fs/cgroup/system.slice/memory.max", "4294967296\n");
    EXPECT_EQ(mtdd::detect_memory_limit_bytes(root.path()), 2 * kGiB);
    // An ancestor tighter than the leaf wins as well (container limit).
    root.write("sys/fs/cgroup/system.slice/memory.max", "1073741824\n");
    EXPECT_EQ(mtdd::detect_memory_limit_bytes(root.path()), 1 * kGiB);
}

TEST(Config, MemoryLimitReadsCgroupV1MemoryController) {
    MemoryRoot root;
    root.write("proc/meminfo", "MemTotal:  16777216 kB\n");
    root.write("proc/self/cgroup", "4:cpu,cpuacct:/docker/abc\n3:memory:/docker/abc\n");
    root.write("sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes", "3221225472\n");
    EXPECT_EQ(mtdd::detect_memory_limit_bytes(root.path()), 3 * kGiB);
}

TEST(Config, MemoryLimitStaysInsideTheMountedHierarchy) {
    MemoryRoot root;
    root.write("proc/meminfo", "MemTotal:  16777216 kB\n");
    // A cgroup namespace can report a path above its root; nothing outside
    // sys/fs/cgroup may be read.
    root.write("proc/self/cgroup", "0::/../../outside\n");
    root.write("sys/fs/outside/memory.max", "1048576\n");
    root.write("sys/fs/cgroup/memory.max", "max\n");
    EXPECT_EQ(mtdd::detect_memory_limit_bytes(root.path()), 16 * kGiB);
}

TEST(Config, MemoryLimitIsUnknownWithoutMeminfo) {
    MemoryRoot root;
    EXPECT_EQ(mtdd::detect_memory_limit_bytes(root.path()), 0U);
}

TEST(Config, OmittedBufferBudgetIsDerivedAndMarkedAuto) {
    const auto derived = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_TRUE(derived.global_buffer_auto);
    EXPECT_EQ(derived.global_buffer_bytes,
              mtdd::default_global_buffer_bytes(mtdd::detect_memory_limit_bytes()));
    auto value = minimal_config();
    value["global_buffer_bytes"] = 64U << 20;
    const auto explicit_value = mtdd::Config::parse(value, "/work");
    EXPECT_FALSE(explicit_value.global_buffer_auto);
    EXPECT_EQ(explicit_value.global_buffer_bytes, 64U << 20);
}

TEST(Config, AutoBufferBudgetCoversExplicitWorkers) {
    // 256 reactors need far more than a quarter of a small host: the derived
    // budget grows to the per-reactor minimum instead of failing the config.
    auto value = minimal_config();
    value["workers"] = 256;
    const auto config = mtdd::Config::parse(value, "/work");
    EXPECT_GE(config.global_buffer_bytes / 256,
              2 * config.max_frame_bytes + 2 * config.connection_queue_bytes + 65536);
}

TEST(Config, BufferBudgetAcceptsMoreThanOneGibibyte) {
    auto value = minimal_config();
    value["global_buffer_bytes"] = 8 * kGiB;
    EXPECT_EQ(mtdd::Config::parse(value, "/work").global_buffer_bytes, 8 * kGiB);
    value["global_buffer_bytes"] = mtdd::kMaxGlobalBufferBytes + 1;
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}

TEST(Config, ShapingIsOffByDefaultAndParsesBothMediaRules) {
    const auto defaults = mtdd::Config::parse(minimal_config(), "/work");
    EXPECT_EQ(defaults.shaping, mtdd::ShapingConfig{});
    EXPECT_EQ(defaults.public_view()["shaping"]["media_download"]["user_kbps"], 0U);

    auto value = minimal_config();
    value["shaping"] = {
        {"media_download", {{"user_kbps", 8000}, {"total_kbps", 400000},
                            {"burst_kib", 4096}, {"dcs", {-2, -4}}}},
        {"media_upload", {{"user_kbps", 2000}}}};
    const auto config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.shaping.media_download.user_kbps, 8000U);
    EXPECT_EQ(config.shaping.media_download.total_kbps, 400000U);
    EXPECT_EQ(config.shaping.media_download.burst_kib, 4096U);
    EXPECT_EQ(config.shaping.media_download.dcs, (std::vector<std::int16_t>{-2, -4}));
    EXPECT_EQ(config.shaping.media_upload.user_kbps, 2000U);
    EXPECT_TRUE(config.shaping.media_upload.dcs.empty());
    const auto view = config.public_view()["shaping"];
    EXPECT_EQ(view["media_download"]["burst_kib"], 4096U);
    EXPECT_EQ(view["media_download"]["dcs"], nlohmann::json::array({-2, -4}));
    EXPECT_EQ(view["media_upload"]["user_kbps"], 2000U);
}

TEST(Config, LegacyMediaRateKeysFillTheDownloadRule) {
    auto value = minimal_config();
    value["media_user_rate_kbps"] = 4000;
    value["media_total_rate_kbps"] = 100000;
    const auto config = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(config.shaping.media_download.user_kbps, 4000U);
    EXPECT_EQ(config.shaping.media_download.total_kbps, 100000U);
    EXPECT_EQ(config.shaping.media_upload, mtdd::MediaShapingRule{});

    // Mixing the legacy keys with the new download rule is ambiguous.
    value["shaping"] = {{"media_download", {{"user_kbps", 1}}}};
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    // ... but an upload rule next to them is fine.
    value["shaping"] = {{"media_upload", {{"user_kbps", 1}}}};
    EXPECT_NO_THROW(mtdd::Config::parse(value, "/work"));
}

TEST(Config, InvalidShapingIsRefused) {
    const std::vector<nlohmann::json> bad{
        nlohmann::json::array(),
        {{"media_video", nlohmann::json::object()}},
        {{"media_download", 5}},
        {{"media_download", {{"rate", 1}}}},
        {{"media_download", {{"user_kbps", -1}}}},
        {{"media_download", {{"user_kbps", mtdd::kMaxShapingRateKbps + 1}}}},
        {{"media_download", {{"burst_kib", 8}}}},
        {{"media_download", {{"burst_kib", mtdd::kMaxShapingBurstKib + 1}}}},
        {{"media_download", {{"dcs", -2}}}},
        {{"media_download", {{"dcs", {2}}}}},
        {{"media_download", {{"dcs", {-6}}}}},
        {{"media_download", {{"dcs", {-2, -2}}}}},
        {{"media_upload", {{"dcs", {"-2"}}}}}};
    for (const auto& shaping : bad) {
        auto value = minimal_config();
        value["shaping"] = shaping;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << shaping.dump();
    }
    auto value = minimal_config();
    value["shaping"] = {{"media_download", {{"burst_kib", 0}}}};
    EXPECT_NO_THROW(mtdd::Config::parse(value, "/work"));
}

namespace {
mtdd::ShapingConfig sample_shaping() {
    mtdd::ShapingConfig shaping;
    shaping.media_download = {8000, 400000, 4096, {-2, -4}};
    shaping.media_upload = {2000, 0, 0, {}};
    return shaping;
}
} // namespace

TEST(Config, ParseShapingMergesOntoBase) {
    const auto base = sample_shaping();
    // A partial rule keeps the base's other fields and the untouched rule.
    auto merged = mtdd::parse_shaping({{"media_download", {{"user_kbps", 6000}}}}, base);
    EXPECT_EQ(merged.media_download.user_kbps, 6000U);
    EXPECT_EQ(merged.media_download.total_kbps, 400000U);
    EXPECT_EQ(merged.media_download.burst_kib, 4096U);
    EXPECT_EQ(merged.media_download.dcs, (std::vector<std::int16_t>{-2, -4}));
    EXPECT_EQ(merged.media_upload, base.media_upload);
    // An empty object changes nothing.
    EXPECT_EQ(mtdd::parse_shaping(nlohmann::json::object(), base), base);
    // A given "dcs" replaces the list; [] means every media DC.
    merged = mtdd::parse_shaping({{"media_download", {{"dcs", {-1}}}}}, base);
    EXPECT_EQ(merged.media_download.dcs, (std::vector<std::int16_t>{-1}));
    merged = mtdd::parse_shaping({{"media_download", {{"dcs", nlohmann::json::array()}}}}, base);
    EXPECT_TRUE(merged.media_download.dcs.empty());
    EXPECT_EQ(merged.media_download.user_kbps, 8000U);
}

TEST(Config, ParseShapingWithBaseNamesTheBadKey) {
    const auto base = sample_shaping();
    const auto message = [&](const nlohmann::json& value) {
        try {
            (void)mtdd::parse_shaping(value, base);
        } catch (const std::invalid_argument& error) {
            return std::string{error.what()};
        }
        return std::string{"no error"};
    };
    EXPECT_NE(message({{"media_video", nlohmann::json::object()}}).find("shaping.media_video"),
              std::string::npos);
    EXPECT_NE(message({{"media_upload", {{"rate", 1}}}}).find("shaping.media_upload.rate"),
              std::string::npos);
    EXPECT_NE(message({{"media_download", {{"burst_kib", 8}}}}).find("burst_kib"),
              std::string::npos);
}

TEST(ShapingOverride, PatchMergesOntoEffectiveAndResetReturnsToConfig) {
    std::vector<mtdd::ShapingConfig> applied;
    mtdd::ShapingOverride state{sample_shaping(),
                                [&applied](const mtdd::ShapingConfig& s) { applied.push_back(s); }};
    EXPECT_FALSE(state.overridden());
    EXPECT_EQ(state.view()["source"], "config");

    state.patch({{"media_download", {{"user_kbps", 6000}}}});
    ASSERT_EQ(applied.size(), 1U);
    EXPECT_EQ(applied.back().media_download.user_kbps, 6000U);
    EXPECT_EQ(applied.back().media_download.burst_kib, 4096U);
    // A second patch builds on the first one, not on the config file.
    state.patch({{"media_upload", {{"total_kbps", 1000}}}});
    EXPECT_EQ(applied.back().media_download.user_kbps, 6000U);
    EXPECT_EQ(applied.back().media_upload.total_kbps, 1000U);
    const auto view = state.view();
    EXPECT_EQ(view["source"], "api");
    EXPECT_EQ(view["effective"]["media_download"]["user_kbps"], 6000U);
    EXPECT_EQ(view["configured"]["media_download"]["user_kbps"], 8000U);

    EXPECT_TRUE(state.reset());
    EXPECT_EQ(applied.back(), sample_shaping());
    EXPECT_FALSE(state.overridden());
    EXPECT_FALSE(state.reset());
}

TEST(ShapingOverride, InvalidPatchLeavesStateAndRuntimeUntouched) {
    std::vector<mtdd::ShapingConfig> applied;
    mtdd::ShapingOverride state{sample_shaping(),
                                [&applied](const mtdd::ShapingConfig& s) { applied.push_back(s); }};
    EXPECT_THROW(state.patch({{"media_download", {{"user_kbps", -1}}}}), std::invalid_argument);
    EXPECT_THROW(state.patch({{"other", nlohmann::json::object()}}), std::invalid_argument);
    EXPECT_TRUE(applied.empty());
    EXPECT_FALSE(state.overridden());
    EXPECT_EQ(state.effective(), sample_shaping());
}

TEST(ShapingOverride, ReloadWhileOverriddenKeepsTheOverride) {
    std::vector<mtdd::ShapingConfig> applied;
    mtdd::ShapingOverride state{sample_shaping(),
                                [&applied](const mtdd::ShapingConfig& s) { applied.push_back(s); }};
    // Without an override a reload applies the new file's rules.
    mtdd::ShapingConfig reloaded;
    reloaded.media_download.user_kbps = 1000;
    EXPECT_FALSE(state.reload(reloaded));
    EXPECT_EQ(applied.back(), reloaded);

    state.patch({{"media_upload", {{"user_kbps", 500}}}});
    const auto overridden = applied.back();
    mtdd::ShapingConfig newer;
    newer.media_download.user_kbps = 2000;
    EXPECT_TRUE(state.reload(newer));
    EXPECT_EQ(applied.back(), overridden);
    EXPECT_EQ(state.view()["configured"]["media_download"]["user_kbps"], 2000U);
    EXPECT_EQ(state.view()["effective"]["media_download"]["user_kbps"], 1000U);

    // Dropping the override lands on the newest configured rules.
    EXPECT_TRUE(state.reset());
    EXPECT_EQ(applied.back(), newer);
}

TEST(Config, WebListenRejectsPortOverlapWithProxyControlAndMetrics) {
    // Same host/port as control
    {
        auto value = minimal_config();
        value["control_host"] = "127.0.0.1";
        value["control_port"] = 8443;
        value["web"] = {{"enabled", true}, {"listen_host", "127.0.0.1"}, {"listen_port", 8443},
                        {"hosts", {"example.com"}}};
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
    // Wildcard proxy overlaps specific web.listen_host on same port
    {
        auto value = minimal_config();
        value["proxy_host"] = "::0";
        value["proxy_port"] = 8443;
        value["web"] = {{"enabled", true}, {"listen_host", "127.0.0.1"}, {"listen_port", 8443},
                        {"hosts", {"example.com"}}};
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
    // Same host/port as metrics
    {
        auto value = minimal_config();
        value["metrics_host"] = "0:0:0:0:0:0:0:1";
        value["metrics_port"] = 9090;
        value["web"] = {{"enabled", true}, {"listen_host", "::1"}, {"listen_port", 9090},
                        {"hosts", {"example.com"}}};
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
}

TEST(Config, CanonicalIpDetectionHandlesAlternateIpv6Spellings) {
    // Alternate wildcard / loopback spellings are detected via inet_pton.
    for (const char* wildcard_host : {"::0", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0"}) {
        auto value = minimal_config();
        value["proxy_host"] = wildcard_host;
        value["proxy_port"] = 9443;
        value["control_host"] = "127.0.0.1";
        value["control_port"] = 9443;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << wildcard_host;
    }
    for (const char* loopback_host : {"0:0:0:0:0:0:0:1", "::ffff:127.0.0.1"}) {
        auto value = minimal_config();
        value["control_host"] = loopback_host;
        const auto cfg = mtdd::Config::parse(value, "/work");
        EXPECT_EQ(cfg.security_posture()["api"]["loopback_only"], true) << loopback_host;
    }
}

TEST(Config, WebRangeRejectsZeroFloorBypassAndPreservesDefaultMin) {
    // Setting rotate_kib_max without rotate_kib_min must not bypass the 64 KiB floor.
    {
        auto value = minimal_config();
        value["web"] = {{"enabled", true}, {"hosts", {"example.com"}},
                        {"decoy", "127.0.0.1:8080"}, {"rotate_kib_max", 512}};
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
    // Setting only stall_rotate_seconds_max preserves the default min = 30.
    {
        auto value = minimal_config();
        value["web"] = {{"enabled", true}, {"hosts", {"example.com"}},
                        {"decoy", "127.0.0.1:8080"}, {"stall_rotate_seconds_max", 120}};
        const auto cfg = mtdd::Config::parse(value, "/work");
        EXPECT_EQ(cfg.web.stall_rotate_seconds_min, std::chrono::seconds{30});
        EXPECT_EQ(cfg.web.stall_rotate_seconds_max, std::chrono::seconds{120});
    }
}

TEST(Config, RejectsEmbeddedNulBytesInStringListsNetworksAndSocksCredentials) {
    {
        auto value = minimal_config();
        value["control_allow_networks"] = {std::string("127.0.0.1\0/32", 13)};
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
    {
        auto value = minimal_config();
        value["web"] = {{"enabled", true},
                        {"hosts", {std::string("example.com\0evil", 16)}}};
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
    {
        auto value = minimal_config();
        value["upstream"] = {{"type", "socks5"},
                             {"host", "127.0.0.1"},
                             {"port", 1080},
                             {"username", std::string("user\0x", 6)},
                             {"password", "pass"}};
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
    }
}

TEST_F(ConfigFiles, LoadRejectsSymlinksAndFifos) {
    write("real.json", minimal_config().dump());
    std::filesystem::create_symlink(directory / "real.json", directory / "link.json");
    EXPECT_THROW(mtdd::Config::load(directory / "link.json"), std::runtime_error);

    const auto fifo = directory / "config.fifo";
    ASSERT_EQ(::mkfifo(fifo.c_str(), 0600), 0);
    EXPECT_THROW(mtdd::Config::load(fifo), std::runtime_error);
}

TEST(Config, WebTlsSessionTicketsAreOnByDefaultAndCanBeTurnedOff) {
    auto value = minimal_config();
    value["web"] = {{"enabled", true}, {"decoy", "127.0.0.1:18081"}, {"tls_cert_path", "web.crt"},
                    {"tls_key_path", "web.key"}};
    const auto defaults = mtdd::Config::parse(value, "/work");
    EXPECT_TRUE(defaults.web.tls_session_tickets);
    EXPECT_EQ(defaults.public_view()["web"]["tls_session_tickets"], true);
    value["web"]["tls_session_tickets"] = false;
    const auto off = mtdd::Config::parse(value, "/work");
    EXPECT_FALSE(off.web.tls_session_tickets);
    EXPECT_EQ(off.public_view()["web"]["tls_session_tickets"], false);
    value["web"]["tls_session_tickets"] = "yes";
    EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument);
}
