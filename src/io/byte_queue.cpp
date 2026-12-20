#include "mtdd/io.hpp"

#include <sys/socket.h>
#include <sys/uio.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <new>

namespace mtdd::io {

namespace {

constexpr std::size_t kMaxIovecs = ByteQueue::kMaxIovecs;
/// Bounds signal-storm spinning inside one flush; data is never dropped.
constexpr int kMaxEintrRetries = 8;
static_assert(ByteQueue::kRetainedIdleChunks == 1,
              "spare_ implements exactly one retained idle block");

/// Bounded per-thread freelist of 16 KiB ByteQueue chunks (at most 1 MiB per
/// worker thread). Fixed-size std::array guarantees pool_put() never allocates.
struct ChunkPool {
    static constexpr std::size_t kMaxChunks = 64U;
    std::array<std::vector<std::uint8_t>, kMaxChunks> chunks{};
    std::size_t count{0};
    bool alive{true};

    ~ChunkPool() noexcept {
        alive = false;
        for (std::size_t i = 0; i < count; ++i) {
            std::vector<std::uint8_t>().swap(chunks[i]);
        }
        count = 0;
    }
};

thread_local ChunkPool g_chunk_pool;

void pool_put(std::vector<std::uint8_t>&& data) noexcept {
    if (data.capacity() != ByteQueue::kChunkBytes) return;
    if (!g_chunk_pool.alive || g_chunk_pool.count >= ChunkPool::kMaxChunks) return;
    data.clear();
    g_chunk_pool.chunks[g_chunk_pool.count++] = std::move(data);
}

std::vector<std::uint8_t> pool_take() {
    if (g_chunk_pool.alive && g_chunk_pool.count > 0) {
        std::vector<std::uint8_t> chunk = std::move(g_chunk_pool.chunks[--g_chunk_pool.count]);
        chunk.clear();
        return chunk;
    }
    std::vector<std::uint8_t> chunk;
    chunk.reserve(ByteQueue::kChunkBytes);
    return chunk;
}

}  // namespace

ByteQueue::~ByteQueue() noexcept {
    for (std::size_t i = head_; i < chunks_.size(); ++i) {
        pool_put(std::move(chunks_[i].data));
    }
    pool_put(std::move(spare_));
}

ByteQueue::ByteQueue(ByteQueue&& other) noexcept
    : chunks_(std::move(other.chunks_)),
      head_(other.head_),
      spare_(std::move(other.spare_)),
      bytes_(other.bytes_),
      max_bytes_(other.max_bytes_) {
    other.chunks_.clear();
    other.head_ = 0;
    other.bytes_ = 0;
    other.max_bytes_ = 0;
}

ByteQueue& ByteQueue::operator=(ByteQueue&& other) noexcept {
    if (this != &other) {
        chunks_ = std::move(other.chunks_);
        head_ = other.head_;
        spare_ = std::move(other.spare_);
        bytes_ = other.bytes_;
        max_bytes_ = other.max_bytes_;
        other.chunks_.clear();
        other.head_ = 0;
        other.bytes_ = 0;
        other.max_bytes_ = 0;
    }
    return *this;
}

std::size_t ByteQueue::capacity_bytes() const noexcept {
    std::size_t total = spare_.capacity();
    for (std::size_t i = head_; i < chunks_.size(); ++i) {
        total += chunks_[i].data.capacity();
    }
    return total;
}

void ByteQueue::pop_front_chunk() noexcept {
    ++head_;
    if (head_ == chunks_.size()) {
        // Empty again: reuse the slots from the start (no deallocation).
        chunks_.clear();
        head_ = 0;
    } else if (head_ >= 32 && head_ * 2 >= chunks_.size()) {
        // A long queue drained at the front: move the live tail down so the
        // dead prefix cannot grow without bound. Amortized O(1) per chunk.
        chunks_.erase(chunks_.begin(), chunks_.begin() + static_cast<std::ptrdiff_t>(head_));
        head_ = 0;
    }
}

ByteQueue::Chunk& ByteQueue::tail_chunk() {
    if (no_chunks() || chunks_.back().data.size() >= kChunkBytes) {
        if (head_ > 0 && chunks_.size() == chunks_.capacity()) {
            // Reclaim drained front slots before growing chunks_ on the heap.
            chunks_.erase(chunks_.begin(), chunks_.begin() + static_cast<std::ptrdiff_t>(head_));
            head_ = 0;
        }
        Chunk chunk;
        if (spare_.capacity() >= kChunkBytes) {
            chunk.data = std::move(spare_);
            chunk.data.clear();
        } else {
            // Take a warm 16 KiB block from the thread-local freelist or
            // reserve a fixed block once so appends never reallocate it.
            chunk.data = pool_take();
        }
        chunks_.push_back(std::move(chunk));
    }
    return chunks_.back();
}

AppendStatus ByteQueue::append(std::span<const std::uint8_t> data) {
    if (data.empty()) {
        return AppendStatus::ok;
    }
    // Invariant: bytes_ <= max_bytes_, so the subtraction cannot underflow.
    if (data.size() > max_bytes_ - bytes_) {
        return AppendStatus::exceeds_capacity;
    }

    const std::size_t previous_bytes = bytes_;
    try {
        std::size_t offset = 0;
        while (offset < data.size()) {
            Chunk& tail = tail_chunk();
            const std::size_t room = kChunkBytes - tail.data.size();
            const std::size_t take = std::min(room, data.size() - offset);
            const std::uint8_t* begin = data.data() + offset;
            tail.data.insert(tail.data.end(), begin, begin + take);
            offset += take;
        }
    } catch (...) {
        // Strong guarantee: undo partial chunk growth and capacity changes.
        trim_to(previous_bytes);
        return AppendStatus::allocation_failure;
    }

    bytes_ += data.size();
    return AppendStatus::ok;
}

void ByteQueue::consume(std::size_t count) noexcept {
    const std::size_t requested = count;
    while (count > 0 && !no_chunks()) {
        Chunk& front = chunks_[head_];
        const std::size_t available = front.data.size() - front.offset;
        const std::size_t take = std::min(available, count);
        front.offset += take;
        count -= take;

        if (front.offset == front.data.size()) {
            front.data.clear();
            front.offset = 0;
            // Keep at most one drained block on the queue; return extras to
            // the bounded thread-local freelist instead of freeing per burst.
            if (front.data.capacity() >= kChunkBytes) {
                if (spare_.capacity() < kChunkBytes) {
                    spare_ = std::move(front.data);
                } else {
                    pool_put(std::move(front.data));
                }
            }
            pop_front_chunk();
        }
    }
    bytes_ = bytes_ >= requested ? bytes_ - requested : 0;
}

void ByteQueue::trim_to(std::size_t target) noexcept {
    std::size_t total = 0;
    for (std::size_t i = head_; i < chunks_.size(); ++i) {
        total += chunks_[i].data.size() - chunks_[i].offset;
    }

    while (total > target && !no_chunks()) {
        Chunk& tail = chunks_.back();
        const std::size_t excess = total - target;
        const std::size_t removable = tail.data.size() - tail.offset;
        const std::size_t take = std::min(excess, removable);
        if (take == 0) {
            break;
        }
        tail.data.resize(tail.data.size() - take);
        total -= take;

        if (tail.data.size() == tail.offset) {
            tail.data.clear();
            tail.offset = 0;
            if (tail.data.capacity() >= kChunkBytes) {
                if (spare_.capacity() < kChunkBytes) {
                    spare_ = std::move(tail.data);
                } else {
                    pool_put(std::move(tail.data));
                }
            }
            chunks_.pop_back();
            if (no_chunks()) {
                chunks_.clear();
                head_ = 0;
            }
        }
    }
    bytes_ = target;
}

std::size_t ByteQueue::peek(std::span<std::uint8_t> out) const noexcept {
    std::size_t copied = 0;
    for (std::size_t i = head_; i < chunks_.size(); ++i) {
        const Chunk& chunk = chunks_[i];
        if (copied == out.size()) break;
        const std::size_t available = chunk.data.size() - chunk.offset;
        const std::size_t take = std::min(available, out.size() - copied);
        std::copy_n(chunk.data.begin() + static_cast<std::ptrdiff_t>(chunk.offset), take,
                    out.begin() + static_cast<std::ptrdiff_t>(copied));
        copied += take;
    }
    return copied;
}

std::size_t ByteQueue::drain_to(const std::function<std::size_t(std::span<const std::uint8_t>)>& sink,
                               std::size_t byte_budget) {
    std::size_t taken = 0;
    while (bytes_ != 0 && taken < byte_budget && !no_chunks()) {
        Chunk& front = chunks_[head_];
        const std::size_t available = front.data.size() - front.offset;
        const std::size_t offer = std::min(available, byte_budget - taken);
        if (offer == 0) {
            consume(0);
            break;
        }
        const std::size_t accepted =
            std::min(offer, sink(std::span<const std::uint8_t>(front.data.data() + front.offset, offer)));
        if (accepted == 0) break;
        consume(accepted);
        taken += accepted;
        if (accepted < offer) break;
    }
    return taken;
}

FlushResult ByteQueue::flush_to(int fd, std::size_t byte_budget) {
    FlushResult result;
    if (bytes_ == 0) {
        return result;  // drained
    }
    if (byte_budget == 0) {
        result.status = FlushStatus::budget_exhausted;
        return result;
    }
    if (fd < 0) {
        result.status = FlushStatus::error;
        result.error = EBADF;
        return result;
    }

    int eintr_retries = 0;
    while (result.bytes_written < byte_budget && bytes_ > 0) {
        const std::size_t budget_left = byte_budget - result.bytes_written;

        iovec iov[kMaxIovecs];
        std::size_t iov_count = 0;
        std::size_t wanted = 0;
        for (std::size_t i = head_; i < chunks_.size(); ++i) {
            Chunk& chunk = chunks_[i];
            if (iov_count == kMaxIovecs || wanted == budget_left) {
                break;
            }
            const std::size_t available = chunk.data.size() - chunk.offset;
            if (available == 0) {
                continue;
            }
            const std::size_t take = std::min(available, budget_left - wanted);
            iov[iov_count].iov_base = chunk.data.data() + chunk.offset;
            iov[iov_count].iov_len = take;
            ++iov_count;
            wanted += take;
        }
        if (iov_count == 0) {
            // Unreachable while bytes_ > 0; fail loudly instead of reporting a
            // retryable state that could spin the caller's event loop.
            result.status = FlushStatus::error;
            result.error = EIO;
            return result;
        }

        // MSG_NOSIGNAL turns a closed peer into EPIPE instead of SIGPIPE.
        ssize_t written = 0;
        if (iov_count == 1) {
            written = ::send(fd, iov[0].iov_base, iov[0].iov_len, MSG_NOSIGNAL | MSG_DONTWAIT);
        } else {
            msghdr msg{};
            msg.msg_iov = iov;
            msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(iov_count);
            written = ::sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        }
        if (written < 0) {
            const int error = errno;
            if (error == EINTR) {
                // No bytes were accepted. Retry a bounded number of times so a
                // signal storm cannot monopolize the worker; the unaccepted
                // bytes stay queued and the caller retries on writability.
                if (++eintr_retries > kMaxEintrRetries) {
                    result.status = FlushStatus::would_block;
                    return result;
                }
                continue;
            }
            if (error == EAGAIN || error == EWOULDBLOCK) {
                result.status = FlushStatus::would_block;
                return result;
            }
            result.status = FlushStatus::error;
            result.error = error;
            return result;
        }
        if (written == 0) {
            // Defensive: never loop forever on a zero-length send.
            result.status = FlushStatus::would_block;
            return result;
        }

        const auto accepted = static_cast<std::size_t>(written);
        consume(accepted);
        result.bytes_written += accepted;

        if (accepted < wanted) {
            // Short write: the socket buffer is saturated. The unaccepted
            // remainder stays queued for the next writability event.
            result.status = FlushStatus::would_block;
            return result;
        }
    }

    result.status = bytes_ == 0 ? FlushStatus::drained : FlushStatus::budget_exhausted;
    return result;
}

void ByteQueue::release_idle() noexcept {
    if (bytes_ != 0) return;
    // Only the retained idle block can exist for an empty queue: consume()
    // pops every fully drained chunk. The chunk slots go too.
    if (chunks_.capacity() != 0) std::vector<Chunk>().swap(chunks_);
    head_ = 0;
    spare_.clear();
    if (spare_.capacity() == 0) return;
    std::vector<std::uint8_t>().swap(spare_);
}

void ByteQueue::clear() noexcept {
    // Keep at most one retained block on the queue; recycle any additional
    // drained blocks into the bounded thread-local freelist.
    for (std::size_t i = head_; i < chunks_.size(); ++i) {
        if (chunks_[i].data.capacity() >= kChunkBytes) {
            if (spare_.capacity() < kChunkBytes) {
                chunks_[i].data.clear();
                spare_ = std::move(chunks_[i].data);
            } else {
                pool_put(std::move(chunks_[i].data));
            }
        }
    }
    chunks_.clear();
    head_ = 0;
    bytes_ = 0;
    // clear() is non-allocating: keep the single retained block as-is. The
    // spare never exceeds kChunkBytes (only reserved blocks are recycled).
    spare_.clear();
}

}  // namespace mtdd::io
