#include "mtdd/web.hpp"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace mtdd::web {
namespace {

using Bytes = std::vector<std::uint8_t>;

Bytes from_hex(std::string_view hex) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16)));
    }
    return out;
}

Bytes text(std::string_view value) { return Bytes(value.begin(), value.end()); }

// ---------------------------------------------------------------------------

TEST(WebCodec, Base64AndCanonicalBase64Url) {
    EXPECT_EQ(base64(text("")), "");
    EXPECT_EQ(base64(text("f")), "Zg==");
    EXPECT_EQ(base64(text("fo")), "Zm8=");
    EXPECT_EQ(base64(text("foobar")), "Zm9vYmFy");
    EXPECT_EQ(base64url(Bytes{0xfb, 0xff}), "-_8");
    EXPECT_EQ(base64url_decode("-_8"), (Bytes{0xfb, 0xff}));
    EXPECT_EQ(base64url_decode(""), Bytes{});
    EXPECT_FALSE(base64url_decode("-_8="));   // padding
    EXPECT_FALSE(base64url_decode("-_9"));    // stray low bits: a second spelling
    EXPECT_FALSE(base64url_decode("ab+/"));   // standard alphabet
    EXPECT_FALSE(base64url_decode("abcde"));  // length % 4 == 1
    for (int n = 0; n < 40; ++n) {
        Bytes data(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) data[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(i * 37 + n);
        EXPECT_EQ(base64url_decode(base64url(data)), data) << n;
    }
}

TEST(WebCodec, CapabilityVectorsFromTheProtocol) {
    struct Case {
        const char* secret;
        const char* path;
        const char* expected;
    };
    const Case cases[] = {
        {"000102030405060708090a0b0c0d0e0f", "", "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk"},
        {"dd000102030405060708090a0b0c0d0e0f", "", "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA"},
        {"000102030405060708090a0b0c0d0e0f", "dobry-cola-super-app",
         "hHz99Xs93EN1j91G9gpNepXwGNNt5YdAFkEVk_LlqdQ"},
        {"dd000102030405060708090a0b0c0d0e0f", "dobry-cola-super-app",
         "TGUkZaevsavLbHvlNWipnRoYxgzZ51ioWvbxgGT3wHo"},
    };
    for (const auto& c : cases) {
        EXPECT_EQ(base64url(derive_capability(from_hex(c.secret), "proxy.example.com", c.path)),
                  c.expected)
            << c.secret << " " << c.path;
    }
}

TEST(WebCodec, BasePathSyntaxAndLinkSecret) {
    for (const char* good : {"", "a", "t7k2xw", "dobry-cola-super-app", "a/b_c/D-9"}) {
        EXPECT_TRUE(valid_base_path(good)) << good;
    }
    for (const char* bad : {"/a", "a/", "a//b", "-a", "a/.b", "a b", "a%2f", "ä"}) {
        EXPECT_FALSE(valid_base_path(bad)) << bad;
    }
    EXPECT_FALSE(valid_base_path(std::string(129, 'a')));
    EXPECT_TRUE(valid_base_path(std::string(128, 'a')));

    const auto secret = from_hex("8561944064fc730cbfa4473562d8ec59");
    EXPECT_EQ(link_secret(secret, false), "8561944064fc730cbfa4473562d8ec59");
    EXPECT_EQ(link_secret(secret, true), "cIVhlEBk_HMMv6RHNWLY7Fk");  // README vector
}

TEST(WebCodec, FramesRoundTripAtEverySplit) {
    Bytes wire;
    append_frame(wire, FrameType::hello, 0, Bytes{0x01});
    append_frame(wire, FrameType::open, 7);
    append_frame(wire, FrameType::data, 7, text("payload"));
    append_window(wire, 7, 65536);
    append_frame(wire, FrameType::close, 0xffffff);
    append_frame(wire, FrameType::pong, 0, text("token"));
    for (std::size_t split = 0; split <= wire.size(); ++split) {
        std::vector<FrameView> frames;
        Bytes buffer(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(split));
        auto drain = [&] {
            std::size_t pos = 0;
            while (true) {
                FrameView frame;
                std::size_t used = 0;
                const auto status = parse_frame(std::span<const std::uint8_t>(buffer).subspan(pos), frame, used);
                ASSERT_NE(status, FrameStatus::invalid);
                if (status == FrameStatus::need_more) break;
                frames.push_back(frame);
                pos += used;
            }
            // Keep copies valid: the test only inspects type/stream here.
            buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(pos));
        };
        drain();
        buffer.insert(buffer.end(), wire.begin() + static_cast<std::ptrdiff_t>(split), wire.end());
        drain();
        ASSERT_EQ(frames.size(), 6U) << split;
        EXPECT_EQ(frames[0].type, FrameType::hello);
        EXPECT_EQ(frames[1].type, FrameType::open);
        EXPECT_EQ(frames[1].stream, 7U);
        EXPECT_EQ(frames[2].type, FrameType::data);
        EXPECT_EQ(frames[3].type, FrameType::window);
        EXPECT_EQ(frames[4].stream, 0xffffffU);
        EXPECT_EQ(frames[5].type, FrameType::pong);
        EXPECT_TRUE(buffer.empty());
    }
}

TEST(WebCodec, FrameRulesRejectMalformedFrames) {
    const auto invalid = [](const Bytes& wire) {
        FrameView frame;
        std::size_t used = 0;
        return parse_frame(wire, frame, used) == FrameStatus::invalid;
    };
    const auto frame = [](std::uint8_t type, std::uint32_t stream, const Bytes& payload) {
        Bytes out;
        append_frame(out, static_cast<FrameType>(type), stream, payload);
        return out;
    };
    EXPECT_TRUE(invalid(frame(0x07, 1, {})));                    // unknown type
    EXPECT_TRUE(invalid(frame(0x01, 0, {})));                    // OPEN on stream 0
    EXPECT_TRUE(invalid(frame(0x10, 3, {0x01})));                // HELLO on a stream
    EXPECT_TRUE(invalid(frame(0x02, 1, {})));                    // empty DATA
    EXPECT_TRUE(invalid(frame(0x01, 1, {0x00})));                // OPEN with payload
    EXPECT_TRUE(invalid(frame(0x04, 1, {0, 0, 0, 0})));          // zero WINDOW
    EXPECT_TRUE(invalid(frame(0x04, 1, {0, 0, 1})));             // short WINDOW
    EXPECT_TRUE(invalid(frame(0x10, 0, {0x02})));                // HELLO version
    EXPECT_TRUE(invalid(frame(0x06, 0, Bytes(65, 1))));          // oversized PONG
    Bytes huge{0x02, 0, 0, 1, 0x00, 0x10, 0x00, 0x01};          // DATA of 1 MiB + 1
    EXPECT_TRUE(invalid(huge));
}

TEST(WebCodec, TokensVerifyOnlyUnderTheirKey) {
    std::array<std::uint8_t, 32> key{};
    key[0] = 1;
    TokenSigner signer(key);
    std::uint8_t counter = 0;
    const RandomBytes random = [&counter](std::span<std::uint8_t> out) {
        for (auto& b : out) b = ++counter;
    };
    const auto bootstrap = signer.issue(TokenKind::bootstrap, 0, random);
    const auto session = signer.issue(TokenKind::session, 5, random);
    EXPECT_NE(bootstrap, session);
    const auto a = signer.verify(bootstrap);
    ASSERT_TRUE(a);
    EXPECT_EQ(a->kind, TokenKind::bootstrap);
    const auto b = signer.verify(session);
    ASSERT_TRUE(b);
    EXPECT_EQ(b->kind, TokenKind::session);
    EXPECT_EQ(b->owner, 5);
    for (std::size_t i = 0; i < session.size(); ++i) {
        auto altered = session;
        altered[i] ^= 0x40;
        EXPECT_FALSE(signer.verify(altered)) << i;
    }
    key[0] = 2;
    TokenSigner other(key);
    EXPECT_FALSE(other.verify(session));
    EXPECT_FALSE(signer.verify(std::span<const std::uint8_t>(session).first(31)));
}

// ---------------------------------------------------------------------------

TEST(WebHttp, ParsesAStrictRequestHead) {
    const auto wire = text("POST /api/v1/up HTTP/1.1\r\nHost: Proxy.Example.com\r\n"
                           "Authorization: Bearer abc \r\nContent-Length: 5\r\n"
                           "X-Up-Seq: 1\r\n\r\nhello");
    for (std::size_t cut = 0; cut + 5 < wire.size(); ++cut) {
        HttpRequest request;
        std::size_t used = 0;
        EXPECT_EQ(parse_request_head(std::span<const std::uint8_t>(wire).first(cut), request, used),
                  HttpStatus::need_more)
            << cut;
    }
    HttpRequest request;
    std::size_t used = 0;
    ASSERT_EQ(parse_request_head(wire, request, used), HttpStatus::ok);
    EXPECT_EQ(used, wire.size() - 5);
    EXPECT_EQ(request.method, "POST");
    EXPECT_EQ(request.target, "/api/v1/up");
    ASSERT_TRUE(request.header("authorization"));
    EXPECT_EQ(*request.header("authorization"), "Bearer abc");
    EXPECT_EQ(*request.header("host"), "Proxy.Example.com");
    EXPECT_EQ(request.content_length, 5U);
    EXPECT_TRUE(request.keep_alive);
}

TEST(WebHttp, RejectsAmbiguousOrMalformedHeads) {
    const char* bad[] = {
        "GET / HTTP/1.1\r\n\r\n",                                           // no Host
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",                     // two Hosts
        "GET / HTTP/2.0\r\nHost: a\r\n\r\n",                                // version
        "GET  / HTTP/1.1\r\nHost: a\r\n\r\n",                               // double space
        "GET / HTTP/1.1\r\nHost : a\r\n\r\n",                               // space before colon
        "GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",                     // obs-fold
        "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\x01\r\n\r\n",
        "G(T / HTTP/1.1\r\nHost: a\r\n\r\n",
    };
    for (const char* head : bad) {
        HttpRequest request;
        std::size_t used = 0;
        EXPECT_EQ(parse_request_head(text(head), request, used), HttpStatus::invalid) << head;
    }
    // An endless head stops at the limit.
    std::string endless = "GET / HTTP/1.1\r\nHost: a\r\nX: ";
    endless.append(kMaxRequestHead, 'a');
    HttpRequest request;
    std::size_t used = 0;
    EXPECT_EQ(parse_request_head(text(endless), request, used), HttpStatus::invalid);
}

TEST(WebHttp, ConnectionSemantics) {
    HttpRequest request;
    std::size_t used = 0;
    ASSERT_EQ(parse_request_head(text("GET / HTTP/1.1\r\nHost: a\r\nConnection: Close\r\n\r\n"),
                                 request, used),
              HttpStatus::ok);
    EXPECT_FALSE(request.keep_alive);
    ASSERT_EQ(parse_request_head(text("GET / HTTP/1.0\r\n\r\n"), request, used), HttpStatus::ok);
    EXPECT_FALSE(request.keep_alive);
    ASSERT_EQ(parse_request_head(text("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"), request, used),
              HttpStatus::ok);
    EXPECT_TRUE(request.keep_alive);
}

TEST(WebHttp, BodyDecoderLengthAndChunkedByteByByte) {
    HttpRequest request;
    std::size_t used = 0;
    ASSERT_EQ(parse_request_head(text("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"),
                                 request, used),
              HttpStatus::ok);
    const auto chunked = text("5;ext=1\r\nhello\r\n3\r\n, w\r\n0\r\nTrailer: x\r\n\r\nNEXT");
    {
        BodyDecoder decoder(request, 1024);
        Bytes body;
        std::size_t total = 0;
        HttpStatus status = HttpStatus::need_more;
        for (std::size_t i = 0; i < chunked.size() && status != HttpStatus::ok; ++i) {
            std::size_t n = 0;
            status = decoder.feed(std::span<const std::uint8_t>(chunked).subspan(i, 1), body, n);
            ASSERT_NE(status, HttpStatus::invalid) << i;
            total += n;
        }
        EXPECT_EQ(status, HttpStatus::ok);
        EXPECT_EQ(body, text("hello, w"));
        EXPECT_EQ(total, chunked.size() - 4);  // "NEXT" belongs to the next request
    }
    {
        BodyDecoder decoder(request, 4);
        Bytes body;
        std::size_t n = 0;
        EXPECT_EQ(decoder.feed(chunked, body, n), HttpStatus::invalid);  // over the limit
    }
    {
        BodyDecoder decoder(request, 1024);
        Bytes body;
        std::size_t n = 0;
        EXPECT_EQ(decoder.feed(text("zz\r\n"), body, n), HttpStatus::invalid);
    }
    request.chunked = false;
    request.content_length = 3;
    BodyDecoder fixed(request, 1024);
    Bytes body;
    std::size_t n = 0;
    EXPECT_EQ(fixed.feed(text("ab"), body, n), HttpStatus::need_more);
    EXPECT_EQ(fixed.feed(text("cdef"), body, n), HttpStatus::ok);
    EXPECT_EQ(n, 1U);
    EXPECT_EQ(body, text("abc"));
}

TEST(WebHttp, ResponseSerialization) {
    HttpResponse response;
    response.status = 404;
    response.headers.emplace_back("Cache-Control", "no-store");
    const auto wire = response.serialize(false);
    EXPECT_EQ(std::string(wire.begin(), wire.end()),
              "HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\nContent-Length: 0\r\n"
              "Connection: close\r\n\r\n");
    response.status = 204;
    const auto empty = response.serialize(true);
    EXPECT_EQ(std::string(empty.begin(), empty.end()),
              "HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\n\r\n");
}

// ---------------------------------------------------------------------------

Bytes masked(std::uint8_t first, const Bytes& payload, std::array<std::uint8_t, 4> mask = {1, 2, 3, 4}) {
    Bytes out{first};
    const std::size_t n = payload.size();
    if (n < 126) {
        out.push_back(static_cast<std::uint8_t>(0x80 | n));
    } else if (n <= 0xffff) {
        out.push_back(0x80 | 126);
        out.push_back(static_cast<std::uint8_t>(n >> 8));
        out.push_back(static_cast<std::uint8_t>(n));
    } else {
        out.push_back(0x80 | 127);
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(n) >> shift));
        }
    }
    out.insert(out.end(), mask.begin(), mask.end());
    for (std::size_t i = 0; i < n; ++i) out.push_back(static_cast<std::uint8_t>(payload[i] ^ mask[i & 3]));
    return out;
}

TEST(WebSocket, AcceptKeyFromTheRfc) {
    EXPECT_EQ(websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

TEST(WebSocket, ReassemblesFragmentsAroundAControlFrameByteByByte) {
    Bytes wire = masked(0x02, text("he"));          // binary, not final
    const auto ping = masked(0x89, text("p"));      // ping between fragments
    wire.insert(wire.end(), ping.begin(), ping.end());
    const auto tail = masked(0x80, text("llo"));    // final continuation
    wire.insert(wire.end(), tail.begin(), tail.end());
    const Bytes large(70000, 0x5a);
    const auto big = masked(0x82, large);
    wire.insert(wire.end(), big.begin(), big.end());

    WsReader reader(1 << 20);
    std::vector<WsMessage> messages;
    for (std::size_t i = 0; i < wire.size();) {
        WsMessage message;
        std::size_t used = 0;
        const std::size_t chunk = std::min<std::size_t>(i < 40 ? 1 : 4096, wire.size() - i);
        const auto status = reader.feed(std::span<const std::uint8_t>(wire).subspan(i, chunk), message, used);
        ASSERT_NE(status, WsReader::Status::invalid);
        ASSERT_NE(status, WsReader::Status::too_big);
        i += used;
        if (status == WsReader::Status::ok) messages.push_back(std::move(message));
    }
    ASSERT_EQ(messages.size(), 3U);
    EXPECT_EQ(messages[0].opcode, WsOpcode::ping);
    EXPECT_EQ(messages[0].payload, text("p"));
    EXPECT_EQ(messages[1].opcode, WsOpcode::binary);
    EXPECT_EQ(messages[1].payload, text("hello"));
    EXPECT_EQ(messages[2].payload, large);
}

TEST(WebSocket, RejectsProtocolViolations) {
    const auto status_of = [](const Bytes& wire, std::size_t limit = 1024) {
        WsReader reader(limit);
        WsMessage message;
        std::size_t used = 0;
        return reader.feed(wire, message, used);
    };
    EXPECT_EQ(status_of(Bytes{0x82, 0x01, 0x00}), WsReader::Status::invalid);            // unmasked
    EXPECT_EQ(status_of(masked(0xc2, text("x"))), WsReader::Status::invalid);             // RSV1
    EXPECT_EQ(status_of(masked(0x83, text("x"))), WsReader::Status::invalid);             // opcode 3
    EXPECT_EQ(status_of(masked(0x09, text("x"))), WsReader::Status::invalid);             // fragmented ping
    EXPECT_EQ(status_of(masked(0x89, Bytes(126, 1))), WsReader::Status::invalid);         // big control
    EXPECT_EQ(status_of(masked(0x80, text("x"))), WsReader::Status::invalid);             // lone continuation
    EXPECT_EQ(status_of(masked(0x82, Bytes(2000, 1))), WsReader::Status::too_big);
    // Non-minimal length encoding.
    Bytes non_minimal{0x82, 0x80 | 126, 0x00, 0x05, 1, 2, 3, 4, 0, 0, 0, 0, 0};
    EXPECT_EQ(status_of(non_minimal), WsReader::Status::invalid);
    // A new data message inside a fragmented one.
    Bytes interleaved = masked(0x02, text("a"));
    const auto second = masked(0x82, text("b"));
    interleaved.insert(interleaved.end(), second.begin(), second.end());
    WsReader reader(1024);
    WsMessage message;
    std::size_t used = 0;
    EXPECT_EQ(reader.feed(interleaved, message, used), WsReader::Status::invalid);
}

TEST(WebSocket, ServerFramesUseMinimalHeaders) {
    for (const std::size_t n : {0U, 125U, 126U, 65535U, 65536U}) {
        Bytes direct;
        append_ws_frame(direct, WsOpcode::binary, Bytes(n, 0x33));
        Bytes staged{0xee};  // something already queued before the frame
        const auto start = begin_ws_binary(staged);
        staged.insert(staged.end(), n, 0x33);
        finish_ws_binary(staged, start);
        EXPECT_EQ(Bytes(staged.begin() + 1, staged.end()), direct) << n;
        const std::size_t header = n < 126 ? 2 : n <= 0xffff ? 4 : 10;
        EXPECT_EQ(direct.size(), header + n);
        EXPECT_EQ(direct[0], 0x82);
    }
}

}  // namespace
}  // namespace mtdd::web
