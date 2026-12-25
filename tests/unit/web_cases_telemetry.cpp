#include "mtdd/config.hpp"
#include "mtdd/web.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <unistd.h>

#include <filesystem>
#include <fstream>

// web.node_id: carried in tokens, configured or derived from the machine id.

namespace {

using mtdd::web::TokenKind;
using mtdd::web::TokenSigner;

const mtdd::web::RandomBytes kRandom = [](std::span<std::uint8_t> out) {
    std::uint8_t n = 0;
    for (auto& b : out) b = ++n;
};

nlohmann::json web_config() {
    return {{"tls_domain", "example.org"},
            {"ad_tag", "00112233445566778899aabbccddeeff"},
            {"web", {{"enabled", true}, {"decoy", "127.0.0.1:18081"}}}};
}

}  // namespace

TEST(WebTokenNode, IssuedNodeComesBackFromVerifyUnderTheMac) {
    std::array<std::uint8_t, 32> key{};
    key[3] = 7;
    const TokenSigner signer(key);
    const auto token = signer.issue(TokenKind::session, 3, kRandom, 0xBEEF);
    EXPECT_EQ(token[2], 0xBE);
    EXPECT_EQ(token[3], 0xEF);
    const auto info = signer.verify(token);
    ASSERT_TRUE(info);
    EXPECT_EQ(info->kind, TokenKind::session);
    EXPECT_EQ(info->owner, 3);
    EXPECT_EQ(info->node, 0xBEEF);
    // The node bytes are under the MAC: another node id is a forgery.
    auto moved = token;
    moved[3] ^= 1;
    EXPECT_FALSE(signer.verify(moved));
    // A token of an older node (these bytes were reserved, zero) still verifies, as node 0.
    const auto old = signer.issue(TokenKind::bootstrap, 0, kRandom);
    EXPECT_EQ(old[2], 0);
    EXPECT_EQ(old[3], 0);
    const auto old_info = signer.verify(old);
    ASSERT_TRUE(old_info);
    EXPECT_EQ(old_info->node, 0);
}

TEST(WebNodeId, DerivedFromTheMachineIdStableAndNeverZero) {
    EXPECT_EQ(mtdd::web_node_id_from("abc"), mtdd::web_node_id_from("abc"));
    EXPECT_NE(mtdd::web_node_id_from("abc"), mtdd::web_node_id_from("abd"));
    for (int i = 0; i < 100000; ++i) EXPECT_NE(mtdd::web_node_id_from(std::to_string(i)), 0) << i;

    const auto root = std::filesystem::temp_directory_path() / ("mtdd-node-id-" + std::to_string(::getpid()));
    std::filesystem::create_directories(root / "etc");
    std::filesystem::create_directories(root / "var/lib/dbus");
    {
        std::ofstream(root / "var/lib/dbus/machine-id") << "0123456789abcdef0123456789abcdef\n";
    }
    EXPECT_EQ(mtdd::default_web_node_id(root), mtdd::web_node_id_from("0123456789abcdef0123456789abcdef"));
    {
        std::ofstream(root / "etc/machine-id") << "  fedcba9876543210fedcba9876543210 \n";
    }
    EXPECT_EQ(mtdd::default_web_node_id(root), mtdd::web_node_id_from("fedcba9876543210fedcba9876543210"));
    {
        std::ofstream(root / "etc/machine-id") << "uninitialized\n";
    }
    EXPECT_EQ(mtdd::default_web_node_id(root), mtdd::web_node_id_from("0123456789abcdef0123456789abcdef"));
    std::filesystem::remove_all(root);
    // Without a machine id: the host name, still never 0.
    EXPECT_NE(mtdd::default_web_node_id(root), 0);
}

TEST(WebNodeId, ConfiguredInRangeOrDefaultedAndShown) {
    auto value = web_config();
    const auto defaulted = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(defaulted.web.node_id, mtdd::default_web_node_id());
    EXPECT_NE(defaulted.web.node_id, 0);
    value["web"]["node_id"] = 65535;
    const auto set = mtdd::Config::parse(value, "/work");
    EXPECT_EQ(set.web.node_id, 65535);
    EXPECT_EQ(set.public_view()["web"]["node_id"], 65535);
    for (const auto& bad : {nlohmann::json(0), nlohmann::json(65536), nlohmann::json(-1), nlohmann::json("1")}) {
        value["web"]["node_id"] = bad;
        EXPECT_THROW(mtdd::Config::parse(value, "/work"), std::invalid_argument) << bad;
    }
}
