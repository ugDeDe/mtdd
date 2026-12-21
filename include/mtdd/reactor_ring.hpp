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
    };

    ReactorRing();
    ~ReactorRing();
    ReactorRing(const ReactorRing&) = delete;
    ReactorRing& operator=(const ReactorRing&) = delete;

    void poll_readable(int fd, std::uint64_t tag);
    void accept(int fd, std::uint64_t tag);
    void receive(int fd, std::uint64_t tag);
    void cancel(std::uint64_t tag);
    void submit();
    std::size_t wait(std::span<Completion> completions, int timeout_ms);
    std::span<const std::uint8_t> buffer(int id) const noexcept;
    void recycle(int id) noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace mtdd::io
