#pragma once

#include "signaling.hpp"

#include <chrono>
#include <memory>
#include <optional>

namespace mtdd::web::rtc {

using Clock = std::chrono::steady_clock;
using Bytes = std::vector<std::uint8_t>;
inline constexpr std::string_view kOwnerCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

struct Address {
    std::uint32_t ip;
    std::uint16_t port;
    std::uint64_t key() const { return (static_cast<std::uint64_t>(ip) << 16) | port; }
    bool operator==(const Address&) const = default;
};

// A candidate pair as the server sees it: the client's address and which of
// our UDP sockets (web.rtc_listen entries) it reached.
struct Path {
    Address address;
    std::uint8_t socket;
    std::uint64_t key() const { return address.key() | (static_cast<std::uint64_t>(socket) << 48); }
    bool operator==(const Path&) const = default;
};

// The paths of one association that passed an authenticated STUN check, and
// the one the server sends on. The browser (ICE controlling) moves its
// traffic to another pair after a NAT rebinding or a network change: a new
// nomination (USE-CANDIDATE) or DTLS arriving on another checked path moves
// ours along.
class Paths {
public:
    static constexpr std::size_t kMax = 4;
    struct Change {
        bool added{false};            // `from` became a path of the association
        std::optional<Path> evicted;  // ...and pushed this older one out
        bool selected{false};         // the first path to send on
        bool moved{false};            // sending moved to another path
    };

    // An authenticated Binding request. `may_add`: no other association
    // holds the path.
    Change checked(Path from, bool nominated, bool may_add, Clock::time_point now);
    // DTLS from `from`; nullopt when it is not a checked path.
    std::optional<Change> received(Path from, Clock::time_point now);
    bool known(Path path) const;
    bool empty() const { return entries_.empty(); }
    std::optional<Path> selected() const { return selected_; }
    std::vector<Path> all() const;
    Clock::time_point consent() const { return consent_; }        // last check on the selected path
    Clock::time_point selected_at() const { return selected_at_; }  // first selection

private:
    struct Entry {
        Path path;
        Clock::time_point seen;
    };
    void select(Path path, Clock::time_point now, Clock::time_point checked_at, Change& change);

    std::vector<Entry> entries_;
    std::optional<Path> selected_;
    Clock::time_point consent_{};
    Clock::time_point selected_at_{};
};

class Udp {
public:
    struct ReceivedPacket {
        Address from{};
        std::size_t size{0};
        std::array<std::uint8_t, 2048> data{};
    };

    Udp(std::string_view ip, std::uint16_t port);
    ~Udp();
    int fd() const;
    std::uint16_t port() const;
    std::size_t receive(std::span<std::uint8_t> buffer, Address& from);
    std::size_t receive_batch(std::span<ReceivedPacket> batch);
    void send(std::span<const std::uint8_t> packet, Address to);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class Peer;

class Context {
public:
    // sctp_buffer: each association's SCTP send and receive buffer (usrsctp
    // keeps 256 KiB and 128 KiB otherwise).
    explicit Context(std::size_t sctp_buffer = 1 << 20);
    ~Context();
    Fingerprint fingerprint() const;
    // SCTP timers of every association (whichever reactor calls it first).
    void tick(Clock::time_point now);
    // Peers created with `owner` whose SCTP queued packets since the last
    // call, e.g. from a timer run by another reactor's tick: they need a
    // tick() to send them. Replaces the contents of `out`.
    void take_ready(std::size_t owner, std::vector<Peer*>& out);

private:
    friend class Peer;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class Peer {
public:
    enum class Send { sent, blocked, failed };
    // Why the association is over (none: it is not).
    enum class Failure : std::uint8_t {
        none,
        no_udp,   // no authenticated STUN check arrived in time
        ice,      // checks arrived, but the browser selected no pair
        dtls,     // handshake, fingerprint, alert or record error
        sctp,     // SCTP error
        consent,  // the selected path stopped answering (RFC 7675)
        closed,   // the browser closed it (DTLS close_notify, SCTP shutdown or abort)
    };
    struct Checked {
        bool answered{false};
        Paths::Change change;
    };

    // `sockets`: our UDP sockets, indexed by Path::socket.
    Peer(Context& context, std::vector<Udp*> sockets, const Offer& offer, std::size_t owner,
         Clock::time_point now);
    ~Peer();
    const std::string& ufrag() const;
    const std::string& password() const;
    const Fingerprint& fingerprint() const;
    const Paths& paths() const;
    Checked binding(std::span<const std::uint8_t> packet, const Binding& request, Path from, bool may_add,
                    Clock::time_point now);
    // DTLS from `from`: nullopt when the path is not one of ours.
    std::optional<Paths::Change> datagram(std::span<const std::uint8_t> packet, Path from, Clock::time_point now);
    void tick(Clock::time_point now);
    bool failed() const;
    Failure failure() const;
    Send send(std::span<const std::uint8_t> data);
    // At most one message drains from SCTP each call. Callers hold one pending
    // message if v2 backpressure prevents it from being applied.
    bool receive(Bytes& message);

private:
    friend class Context;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace mtdd::web::rtc
