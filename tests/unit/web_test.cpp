#include "mtdd/web.hpp"
#include "../../src/web/h2.hpp"

#include <gtest/gtest.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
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
        "GET / HTTP/1.1\r\nHost: a\r\nX: a\nb\r\n\r\n",                        // bare LF
        "GET / HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n\r\n",                        // bare CR
        "GET /\x0b HTTP/1.1\r\nHost: a\r\n\r\n",                               // control char in target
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
    // Multiple Connection headers: any close disables keep-alive.
    ASSERT_EQ(parse_request_head(
                  text("GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n"),
                  request, used),
              HttpStatus::ok);
    EXPECT_FALSE(request.keep_alive);
    ASSERT_EQ(parse_request_head(
                  text("GET / HTTP/1.0\r\nConnection: X-Other\r\nConnection: keep-alive\r\n\r\n"),
                  request, used),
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

    // RFC 9112 BWS before chunk extension ';' and trailer header count cap.
    HttpRequest chunked_req;
    ASSERT_EQ(parse_request_head(text("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"),
                                 chunked_req, used),
              HttpStatus::ok);
    {
        BodyDecoder dec(chunked_req, 1024);
        Bytes out;
        std::size_t got = 0;
        EXPECT_EQ(dec.feed(text("5 \t;ext=1\r\nhello\r\n0 ;last=1\r\n\r\n"), out, got), HttpStatus::ok);
        EXPECT_EQ(out, text("hello"));
    }
    {
        BodyDecoder dec(chunked_req, 1024);
        std::string flood = "0\r\n";
        for (std::size_t i = 0; i <= kMaxHeaders; ++i) flood += "X-T: v\r\n";
        flood += "\r\n";
        Bytes out;
        std::size_t got = 0;
        EXPECT_EQ(dec.feed(text(flood), out, got), HttpStatus::invalid);
    }
    {
        BodyDecoder dec(chunked_req, 8);
        Bytes out;
        std::size_t got = 0;
        EXPECT_EQ(dec.feed(text("5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n"), out, got), HttpStatus::invalid);
    }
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
    EXPECT_EQ(status_of(masked(0x88, Bytes{0x03})), WsReader::Status::invalid);           // 1-byte close (RFC 6455 §5.5.1)
    EXPECT_EQ(status_of(masked(0x88, Bytes{})), WsReader::Status::ok);                    // 0-byte close
    EXPECT_EQ(status_of(masked(0x88, Bytes{0x03, 0xe8})), WsReader::Status::ok);          // 2-byte close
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

TEST(WebSocket, UnmasksUnalignedAndSplitPayloadsCorrectly) {
    const std::array<std::uint8_t, 4> mask{0x5a, 0xa5, 0x3c, 0xc3};
    for (const std::size_t len : {0U, 1U, 7U, 8U, 9U, 15U, 16U, 17U, 127U, 128U, 129U, 1000U}) {
        Bytes payload(len);
        for (std::size_t i = 0; i < len; ++i) payload[i] = static_cast<std::uint8_t>((i * 29 + 7) & 0xff);
        const Bytes wire = masked(0x82, payload, mask);
        for (const std::size_t step : {1U, 3U, 7U, 13U, 64U}) {
            WsReader reader(4096);
            WsMessage msg;
            bool got = false;
            for (std::size_t pos = 0; pos < wire.size();) {
                std::size_t used = 0;
                const std::size_t take = std::min(step, wire.size() - pos);
                const auto st = reader.feed(std::span<const std::uint8_t>(wire).subspan(pos, take), msg, used);
                ASSERT_NE(st, WsReader::Status::invalid) << len << "/" << step;
                ASSERT_NE(st, WsReader::Status::too_big);
                pos += used;
                if (st == WsReader::Status::ok) {
                    got = true;
                    break;
                }
            }
            ASSERT_TRUE(got) << len << "/" << step;
            EXPECT_EQ(msg.opcode, WsOpcode::binary);
            EXPECT_EQ(msg.payload, payload) << len << "/" << step;
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP/2 framing tests
// ---------------------------------------------------------------------------

struct RawH2Frame {
    std::uint8_t type{0};
    std::uint8_t flags{0};
    std::uint32_t stream{0};
    Bytes payload;
};

Bytes make_h2_frame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream, const Bytes& payload) {
    const std::size_t n = payload.size();
    Bytes out{
        static_cast<std::uint8_t>((n >> 16) & 0xff),
        static_cast<std::uint8_t>((n >> 8) & 0xff),
        static_cast<std::uint8_t>(n & 0xff),
        type,
        flags,
        static_cast<std::uint8_t>((stream >> 24) & 0x7f),
        static_cast<std::uint8_t>((stream >> 16) & 0xff),
        static_cast<std::uint8_t>((stream >> 8) & 0xff),
        static_cast<std::uint8_t>(stream & 0xff),
    };
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::vector<RawH2Frame> parse_h2_frames(const Bytes& wire) {
    std::vector<RawH2Frame> frames;
    std::size_t pos = 0;
    while (pos + 9 <= wire.size()) {
        const std::size_t len = (std::size_t{wire[pos]} << 16) | (std::size_t{wire[pos + 1]} << 8) | wire[pos + 2];
        if (pos + 9 + len > wire.size()) break;
        RawH2Frame f;
        f.type = wire[pos + 3];
        f.flags = wire[pos + 4];
        f.stream = ((std::uint32_t{wire[pos + 5]} & 0x7f) << 24) | (std::uint32_t{wire[pos + 6]} << 16) |
                   (std::uint32_t{wire[pos + 7]} << 8) | wire[pos + 8];
        f.payload.assign(wire.begin() + static_cast<std::ptrdiff_t>(pos + 9),
                         wire.begin() + static_cast<std::ptrdiff_t>(pos + 9 + len));
        frames.push_back(std::move(f));
        pos += 9 + len;
    }
    return frames;
}

void append_hpack_literal(Bytes& out, std::string_view name, std::string_view value) {
    out.push_back(0x00);  // literal header without indexing, new name
    out.push_back(static_cast<std::uint8_t>(name.size()));
    out.insert(out.end(), name.begin(), name.end());
    out.push_back(static_cast<std::uint8_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
}

Bytes h2_client_preface() {
    Bytes wire = text("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    const Bytes settings = make_h2_frame(0x4, 0x0, 0, {});
    wire.insert(wire.end(), settings.begin(), settings.end());
    return wire;
}

Bytes h2_request_block(bool post) {
    Bytes block;
    block.push_back(post ? 0x83 : 0x82);  // :method POST (3) or GET (2)
    block.push_back(0x87);                // :scheme https
    block.push_back(0x84);                // :path /
    // :authority example.com (static index 1, literal without indexing)
    block.push_back(0x01);
    const std::string_view auth = "example.com";
    block.push_back(static_cast<std::uint8_t>(auth.size()));
    block.insert(block.end(), auth.begin(), auth.end());
    return block;
}

TEST(WebH2, DoesNotInjectHostLocalhostAndAdvertises16KiBMaxFrameSize) {
    const RandomBytes random = [](std::span<std::uint8_t> out) {
        for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(i + 1);
    };
    io::UniqueFd upstream_fd;
    H2 h2(
        [](const HttpRequest&) { return false; },
        [&](io::UniqueFd fd, Bytes, std::span<const std::uint8_t>, const HttpRequest&) {
            upstream_fd = std::move(fd);
            return true;
        },
        random, std::chrono::steady_clock::now());
    ASSERT_TRUE(h2.valid());

    Bytes input = h2_client_preface();
    // Stream 1: GET / with END_HEADERS | END_STREAM
    const Bytes req = make_h2_frame(0x1, 0x05, 1, h2_request_block(false));
    input.insert(input.end(), req.begin(), req.end());
    ASSERT_TRUE(h2.receive(input));

    Bytes out;
    bool more = false;
    ASSERT_TRUE(h2.run(out, more));
    ASSERT_TRUE(upstream_fd.valid());

    // Verify server SETTINGS advertises MAX_FRAME_SIZE == 16384 (setting id 0x0005).
    bool saw_max_frame_size = false;
    for (const auto& f : parse_h2_frames(out)) {
        if (f.type != 0x4 || (f.flags & 0x1) != 0) continue;
        for (std::size_t i = 0; i + 6 <= f.payload.size(); i += 6) {
            const std::uint16_t id = static_cast<std::uint16_t>((f.payload[i] << 8) | f.payload[i + 1]);
            const std::uint32_t val = (std::uint32_t{f.payload[i + 2]} << 24) |
                                      (std::uint32_t{f.payload[i + 3]} << 16) |
                                      (std::uint32_t{f.payload[i + 4]} << 8) | f.payload[i + 5];
            if (id == 0x0005) {
                saw_max_frame_size = true;
                EXPECT_EQ(val, 16384U);
            }
        }
    }
    EXPECT_TRUE(saw_max_frame_size);

    // Send a response near kMaxRequestHead (no Host header) to verify no Host: localhost injection
    // and no spurious failure near kMaxRequestHead.
    std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nX-Pad: ";
    resp.append(kMaxRequestHead - resp.size() - 6, 'z');
    resp += "\r\n\r\nok";
    ASSERT_EQ(::send(upstream_fd.get(), resp.data(), resp.size(), MSG_NOSIGNAL),
              static_cast<ssize_t>(resp.size()));
    upstream_fd.close();

    Bytes resp_wire;
    for (int round = 0; round < 4; ++round) {
        ASSERT_TRUE(h2.run(resp_wire, more));
    }
    const auto frames = parse_h2_frames(resp_wire);
    bool saw_headers = false;
    Bytes body;
    for (const auto& f : frames) {
        if (f.stream != 1) continue;
        if (f.type == 0x1 || f.type == 0x9) {
            saw_headers = true;
            const std::string_view raw(reinterpret_cast<const char*>(f.payload.data()), f.payload.size());
            EXPECT_EQ(raw.find("localhost"), std::string_view::npos) << "must not leak host: localhost";
        } else if (f.type == 0x0) {
            body.insert(body.end(), f.payload.begin(), f.payload.end());
        }
    }
    EXPECT_TRUE(saw_headers);
    EXPECT_EQ(body, text("ok"));
}

TEST(WebH2, PaddedDataConsumesFlowControlWindowAndTrailersAreBounded) {
    const RandomBytes random = [](std::span<std::uint8_t> out) {
        for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(i + 1);
    };
    std::vector<io::UniqueFd> upstreams;
    H2 h2(
        [](const HttpRequest&) { return false; },
        [&](io::UniqueFd fd, Bytes, std::span<const std::uint8_t>, const HttpRequest&) {
            upstreams.push_back(std::move(fd));
            return true;
        },
        random, std::chrono::steady_clock::now());
    ASSERT_TRUE(h2.valid());

    Bytes init = h2_client_preface();
    // Stream 1: POST / without END_STREAM
    const Bytes post1 = make_h2_frame(0x1, 0x04, 1, h2_request_block(true));
    init.insert(init.end(), post1.begin(), post1.end());
    ASSERT_TRUE(h2.receive(init));
    Bytes out;
    bool more = false;
    ASSERT_TRUE(h2.run(out, more));
    ASSERT_EQ(upstreams.size(), 1U);

    // Send 320 padded DATA frames (each 1 byte payload + 250 bytes padding = 252 bytes total > 64 KiB window).
    bool saw_stream_window_update = false;
    Bytes padded_payload;
    padded_payload.push_back(250);        // Pad Length
    padded_payload.push_back('x');        // 1 byte data
    padded_payload.resize(252, 0);        // 250 bytes padding
    const Bytes data_frame = make_h2_frame(0x0, 0x08, 1, padded_payload);  // PADDED
    std::array<std::uint8_t, 4096> drain_buf{};
    for (int i = 0; i < 320; ++i) {
        ASSERT_TRUE(h2.receive(data_frame)) << "flow control stalled at frame " << i;
        out.clear();
        ASSERT_TRUE(h2.run(out, more));
        while (::recv(upstreams[0].get(), drain_buf.data(), drain_buf.size(), 0) > 0) {
        }
        for (const auto& f : parse_h2_frames(out)) {
            if (f.type == 0x8 && f.stream == 1) saw_stream_window_update = true;
        }
    }
    EXPECT_TRUE(saw_stream_window_update);

    // Stream 3: POST / followed by excessive trailer HEADERS (> kMaxHeaders) must trigger RST_STREAM.
    const Bytes post3 = make_h2_frame(0x1, 0x04, 3, h2_request_block(true));
    Bytes trailers;
    for (std::size_t i = 0; i <= kMaxHeaders + 5; ++i) append_hpack_literal(trailers, "x-tr", "v");
    const Bytes trailer_frame = make_h2_frame(0x1, 0x05, 3, trailers);
    Bytes batch = post3;
    batch.insert(batch.end(), trailer_frame.begin(), trailer_frame.end());
    ASSERT_TRUE(h2.receive(batch));
    out.clear();
    ASSERT_TRUE(h2.run(out, more));
    bool saw_rst_stream3 = false;
    for (const auto& f : parse_h2_frames(out)) {
        if (f.type == 0x3 && f.stream == 3) saw_rst_stream3 = true;
    }
    EXPECT_TRUE(saw_rst_stream3);
}

}  // namespace
}  // namespace mtdd::web
