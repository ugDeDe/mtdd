#include "../support/runtime_fixture.hpp"

#include "mtdd/runtime_support.hpp"
#include "mtdd/web_gateway.hpp"

#include <sys/epoll.h>
#include <sys/socket.h>

#include <atomic>
#include <mutex>
#include <thread>

// ---------------------------------------------------------------------------
// What a closing peer still delivers: the tail of a large ME answer to a WEB
// stream when the ME closes the connection right after it, the last request
// of a client that came with its reset, and the device limit under a global
// eviction that releases the shard lock.
// ---------------------------------------------------------------------------

namespace {

std::uint64_t relay_closes(const mtdd::control::Statistics& stats,
                           mtdd::control::RelayCloseReason reason) {
    return stats.snapshot().relay_closes_total[static_cast<std::size_t>(reason)];
}

// The client half of a socketless WEB stream (dd mode): its init and the
// obfuscated2 ciphers.
class WebClientCrypto {
public:
    explicit WebClientCrypto(std::uint8_t salt) {
        const A16 secret = secret_bytes();
        Bytes raw(64);
        for (std::size_t i = 0; i < raw.size(); ++i) {
            raw[i] = static_cast<std::uint8_t>(i + salt);
        }
        for (std::size_t i = 0; i < 4; ++i) raw[56 + i] = 0xdd;
        raw[60] = 2;
        raw[61] = 0;
        Bytes key_input(raw.begin() + 8, raw.begin() + 40);
        append(key_input, secret);
        A16 c2s_iv{};
        std::copy_n(raw.begin() + 40, 16, c2s_iv.begin());
        Bytes reversed;
        for (int i = 55; i >= 8; --i) reversed.push_back(raw[static_cast<std::size_t>(i)]);
        Bytes enc_input(reversed.begin(), reversed.begin() + 32);
        append(enc_input, secret);
        A16 s2c_iv{};
        std::copy_n(reversed.begin() + 32, 16, s2c_iv.begin());
        c2s_.emplace(mtdd::protocol::crypto::sha256(key_input), c2s_iv);
        s2c_.emplace(mtdd::protocol::crypto::sha256(enc_input), s2c_iv);
        Bytes encrypted = raw;
        c2s_->apply(encrypted);
        init_.assign(raw.begin(), raw.begin() + 56);
        init_.insert(init_.end(), encrypted.begin() + 56, encrypted.end());
    }

    // The init followed by one message.
    Bytes opening(std::span<const std::uint8_t> payload) {
        Bytes frame;
        put32(frame, static_cast<std::uint32_t>(payload.size()));
        append(frame, payload);
        c2s_->apply(frame);
        Bytes wire = init_;
        append(wire, frame);
        return wire;
    }

    // Payloads of the complete messages in `wire` (relay output, in order).
    std::vector<Bytes> messages(Bytes wire) {
        s2c_->apply(wire);
        std::vector<Bytes> out;
        std::size_t at = 0;
        while (wire.size() - at >= 4) {
            const std::uint32_t length = rd32(wire, at);
            if (wire.size() - at - 4 < length) break;
            const std::size_t keep = length - (length % 4);  // secure padding
            out.emplace_back(wire.begin() + static_cast<std::ptrdiff_t>(at + 4),
                             wire.begin() + static_cast<std::ptrdiff_t>(at + 4 + keep));
            at += 4 + length;
        }
        return out;
    }

private:
    Bytes init_;
    std::optional<mtdd::protocol::crypto::AesCtr> c2s_;
    std::optional<mtdd::protocol::crypto::AesCtr> s2c_;
};

// A gateway port whose room() behaves like a WEB session's: the stream's
// credit, at most one relay frame (kMaxRelayData) per call.
class RecordingPort final : public mtdd::WebStreamPort {
public:
    explicit RecordingPort(std::size_t credit) : credit_(credit) {}
    std::size_t room() override {
        const std::lock_guard lock{mutex_};
        return std::min(credit_, mtdd::web::kMaxRelayData);
    }
    void push(std::span<const std::uint8_t> data) override {
        const std::lock_guard lock{mutex_};
        credit_ -= std::min(credit_, data.size());
        received_.insert(received_.end(), data.begin(), data.end());
    }
    void want_input() override {}
    void closed() override { closed_.store(true); }

    bool is_closed() const { return closed_.load(); }
    Bytes received() const {
        const std::lock_guard lock{mutex_};
        return received_;
    }

private:
    mutable std::mutex mutex_;
    std::size_t credit_;
    Bytes received_;
    std::atomic<bool> closed_{false};
};

// FNV-1a as DeviceTable::shard_index: picks users outside a given shard.
std::size_t device_shard(std::string_view user) {
    std::uint64_t hash = 0xcbf29ce484222325ULL;
    for (const char c : user) {
        hash ^= static_cast<std::uint8_t>(c);
        hash *= 0x100000001b3ULL;
    }
    return static_cast<std::size_t>(hash) & 31U;
}

} // namespace

// The ME answers 100 KiB and closes the connection in the same read. The WEB
// stream's port takes at most one relay frame per room() call; the whole tail
// must still reach it, not only the first 64 KiB. (From kS2cBatchFlushBytes
// on, an answer is queued mid-read and drains through the queue instead.)
TEST(RelayCloseTail, WebStreamGetsTheWholeAnswerBeforeARemoteClose) {
    constexpr std::size_t kAnswer = 100U * 1024U;
    static_assert(kAnswer > mtdd::web::kMaxRelayData);
    static_assert(kAnswer < mtdd::detail::kS2cBatchFlushBytes);
    FakeMe me{me_secret(), 1, 0ms, 1, 0ms, 0ms, false, kAnswer};
    me.close_after_answer();
    RecordingPort port(4U << 20);  // outlives the daemon, which ends the stream
    WebClientCrypto crypto(17);
    const int loop_fd = ::epoll_create1(EPOLL_CLOEXEC);
    ASSERT_GE(loop_fd, 0);
    {
        Daemon daemon(me.port(), true);
        ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
        ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
        mtdd::web::GatewayDeps deps;
        daemon.attach_web_gateway(deps);
        // Driver callbacks run on the reactor thread only.
        Bytes input = crypto.opening(burst_payload(0));
        mtdd::WebStream* stream = nullptr;
        bool opened = false;
        mtdd::WebLoopDriver driver;
        driver.fd = [loop_fd](std::size_t) { return loop_fd; };
        driver.ready = [](std::size_t) {};
        driver.tick = [&](std::size_t index) {
            if (!opened) {
                opened = true;
                stream = deps.open(index, port, mtdd::io::Endpoint{"203.0.113.7", 40001},
                                   "alice", mtdd::WebSecretMode::dd);
            }
            if (stream == nullptr || port.is_closed() || input.empty()) return;
            const std::size_t taken = stream->input(input);
            input.erase(input.begin(), input.begin() + static_cast<std::ptrdiff_t>(taken));
        };
        driver.flush = [](std::size_t) {};
        driver.stop = [](std::size_t) {};
        driver.queued = [](std::size_t) { return std::uint64_t{0}; };
        daemon.set_web_driver(std::move(driver));

        ASSERT_EQ(me.future().wait_for(10s), std::future_status::ready);
        EXPECT_TRUE(me.future().get().ok);
        ASSERT_TRUE(wait_for([&] { return port.is_closed(); }, 5s))
            << "the remote close must end the stream";
        EXPECT_GE(relay_closes(daemon.services.stats,
                               mtdd::control::RelayCloseReason::remote_close), 1U);
        daemon.stop();
    }
    ::close(loop_fd);
    const auto messages = crypto.messages(port.received());
    ASSERT_EQ(messages.size(), 1U) << "received " << port.received().size() << " bytes";
    ASSERT_EQ(messages[0].size(), kAnswer);
    EXPECT_EQ(messages[0][0], 0xaa);
    EXPECT_EQ(messages[0].back(), 0x5a);
}

// A client sends its last request and resets at once: the request and the
// RST reach the proxy together (EPOLLIN|EPOLLHUP|EPOLLERR). The queued request
// is read and relayed before the close, and the close counts as a client
// error, not "other".
TEST(RelayHangup, RequestQueuedBeforeAResetStillGoesUpstream) {
    FakeMe me{me_secret(), 2, 0ms, 1, 0ms, 0ms, true, 0, 5000};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    ASSERT_TRUE(client.send_message(burst_payload(0)));
    Bytes answer;
    ASSERT_TRUE(client.read_message(answer));  // the session is relaying
    ASSERT_TRUE(client.send_message(burst_payload(1)));
    const linger abortive{1, 0};
    ASSERT_EQ(::setsockopt(client.fd(), SOL_SOCKET, SO_LINGER, &abortive, sizeof(abortive)), 0);
    client.close();
    ASSERT_EQ(me.future().wait_for(10s), std::future_status::ready);
    EXPECT_TRUE(me.future().get().ok) << "the request sent with the reset was lost";
    EXPECT_TRUE(wait_for([&] {
        return relay_closes(daemon.services.stats,
                            mtdd::control::RelayCloseReason::client_error) >= 1U;
    }, 3s));
    EXPECT_EQ(relay_closes(daemon.services.stats, mtdd::control::RelayCloseReason::other), 0U);
}

// Every admit of a new key finds the global cap full and no idle key in its
// own shard, so it releases the shard lock to evict elsewhere. Concurrent
// admits of one user's new keys must still respect max_devices.
TEST(DeviceTable, ConcurrentAdmitsWithGlobalEvictionKeepTheDeviceLimit) {
    using Table = mtdd::detail::DeviceTable;
    constexpr std::size_t kThreads = 8;
    constexpr std::uint32_t kMaxDevices = 2;
    const auto peer = mtdd::protocol::Endpoint::v4({10, 0, 0, 7}, 4000);
    const auto now = std::chrono::steady_clock::now();
    const std::string user = "limited";
    std::vector<std::string> fillers;
    for (std::size_t i = 0; fillers.size() < 64; ++i) {
        std::string name = "filler" + std::to_string(i);
        if (device_shard(name) != device_shard(user)) fillers.push_back(std::move(name));
    }
    std::size_t violations = 0;
    for (int round = 0; round < 200; ++round) {
        Table table(Table::kHardCapPerUser, fillers.size());
        Table::Count devices;
        for (std::size_t i = 0; i < fillers.size(); ++i) {
            ASSERT_EQ(table.admit(fillers[i], 2, i + 1, peer, mtdd::detail::Platform::android, 0,
                                  now, 60s, devices),
                      Table::Admit::ok);
            table.release(fillers[i], 2, i + 1, now, 60s, devices);  // idle: evictable
        }
        std::atomic<std::size_t> ready{0};
        std::atomic<std::size_t> admitted{0};
        std::vector<std::thread> threads;
        for (std::size_t t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t] {
                ready.fetch_add(1);
                while (ready.load() < kThreads) std::this_thread::yield();
                Table::Count count;
                if (table.admit(user, 2, 1000 + t, peer, mtdd::detail::Platform::android,
                                kMaxDevices, now, 60s, count) == Table::Admit::ok) {
                    admitted.fetch_add(1);
                }
            });
        }
        for (auto& thread : threads) thread.join();
        if (admitted.load() != kMaxDevices) ++violations;
        // All admitted keys stay open: the user's count is exactly the limit.
        const auto listed = table.list(user, now, 60s);
        EXPECT_EQ(listed.size(), kMaxDevices) << "round " << round;
    }
    EXPECT_EQ(violations, 0U);
}
