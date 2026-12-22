#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace mtdd::io {

// Single issuer: construct, submit, reap and destroy on the reactor thread.
// Tag zero is reserved for cancel completions. A positive accept result
// transfers fd ownership to the caller; recycle every selected buffer once.
class ReactorRing final {
public:
    static constexpr std::size_t buffer_count = 512;
    static constexpr std::size_t buffer_size = 4096;
    static constexpr std::uint64_t accept_tag = 1;

    struct Completion {
        std::uint64_t tag;
        int result;
        bool more;
        int buffer_id;  // -1 when no provided buffer was consumed
        bool notif{false};
    };

    ReactorRing();
    ~ReactorRing();
    ReactorRing(const ReactorRing&) = delete;
    ReactorRing& operator=(const ReactorRing&) = delete;

    [[nodiscard]] bool has_send() const noexcept;
    [[nodiscard]] bool has_send_zc() const noexcept;
    bool register_fixed_files(std::uint32_t capacity) noexcept;
    bool update_fixed_file(std::uint32_t slot, int fd) noexcept;

    void poll_readable(int fd, std::uint64_t tag);
    void accept(int fd, std::uint64_t tag);
    void receive(int fd, std::uint64_t tag, int fixed_slot = -1);
    void receive_multishot(int fd, std::uint64_t tag, int fixed_slot = -1);
    void receive_into(int fd, std::uint8_t* buf, std::size_t len, std::uint64_t tag,
                      int fixed_slot = -1);
    void send_from(int fd, const std::uint8_t* buf, std::size_t len, std::uint64_t tag,
                   bool zero_copy = false, int fixed_slot = -1);
    void cancel(std::uint64_t tag);
    void submit();
    // Cancels and reaps everything still in flight, for at most a second.
    // False: the kernel may still use memory given to send_from() or
    // receive_into(), so the caller must keep it. The ring is unusable after.
    [[nodiscard]] bool close() noexcept;
    std::size_t wait(std::span<Completion> completions, int timeout_ms);
    std::span<const std::uint8_t> buffer(int id) const noexcept;
    void recycle(int id) noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace mtdd::io
