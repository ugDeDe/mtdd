// Raw io_uring reactor ring (no liburing); contract in mtdd/reactor_ring.hpp.
//
// Setup. The constructor throws std::system_error, and the runtime stays on
// epoll, unless all of this works on the calling thread:
//   * io_uring_setup(SUBMIT_ALL | SINGLE_ISSUER | DEFER_TASKRUN | CQSIZE).
//     EINVAL means a kernel older than 6.1; EPERM or ENOSYS a seccomp profile
//     (containers), kernel.io_uring_disabled or io_uring compiled out; ENOMEM
//     can be RLIMIT_MEMLOCK, which newer kernels charge for ring memory;
//   * IORING_FEAT_NODROP, FAST_POLL, POLL_32BITS and EXT_ARG;
//   * opcodes NOP, POLL_ADD, ACCEPT, ASYNC_CANCEL and RECV (REGISTER_PROBE);
//   * the provided-buffer ring (REGISTER_PBUF_RING);
//   * a NOP round trip and an EXT_ARG wait through io_uring_enter(), which
//     catches filters that allow io_uring_setup() but deny the other calls.
//
// Completions. DEFER_TASKRUN runs the kernel's completion work only while
// the creating thread waits in io_uring_enter(GETEVENTS), i.e. inside wait();
// any other thread gets EEXIST. With IORING_FEAT_NODROP a completion that
// finds the CQ full is kept in a kernel overflow list and moved into the ring
// by a later wait(), in order. A multishot accept cannot post through that
// list: it then ends, and its last CQE (more == false) may carry a socket.
//
// Shutdown. close(), or else the destructor, forgets SQEs it never submitted,
// cancels every
// request still in flight (IORING_ASYNC_CANCEL_ANY, the multishot accept
// included) and reaps until each one has posted its final CQE, closing
// accepted sockets that wait() never returned. Only then are the rings and
// the buffers unmapped; if the kernel does not finish in time the buffer
// memory is leaked rather than unmapped under a live request.

#include "mtdd/reactor_ring.hpp"

#include "mtdd/io.hpp"
#include "uring_abi.hpp"

#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace mtdd::io {

namespace {

namespace abi = uring_abi;

// The kernel rounds both up to powers of two. 512 SQEs hold a large batch of
// re-armed receives between automatic submits; 4096 CQEs let completions
// collect for one wait() before they spill into the kernel overflow list.
constexpr std::uint32_t kSubmissionEntries = 2048;
constexpr std::uint32_t kCompletionEntries = 4096;
constexpr std::uint16_t kBufferGroup = 0;

constexpr std::uint32_t kSetupFlags = abi::setup_submit_all | abi::setup_single_issuer |
                                      abi::setup_defer_taskrun | abi::setup_cqsize;
constexpr std::uint32_t kRequiredFeatures =
    abi::feat_nodrop | abi::feat_fast_poll | abi::feat_poll_32bits | abi::feat_ext_arg;

// How long the destructor waits for cancelled requests to complete.
constexpr std::chrono::milliseconds kShutdownBudget{1000};

static_assert((ReactorRing::buffer_count & (ReactorRing::buffer_count - 1)) == 0,
              "a provided-buffer ring has a power-of-two size");
static_assert(ReactorRing::buffer_count < 65536, "buffer ids and the ring tail are 16-bit");
static_assert(ReactorRing::buffer_size <= 0xFFFFFFFFU);

[[noreturn]] void fail(int error, const char* what) {
    throw std::system_error(error, std::generic_category(), what);
}

std::uint32_t load_acquire(std::uint32_t& value) noexcept {
    return std::atomic_ref<std::uint32_t>(value).load(std::memory_order_acquire);
}

void store_release(std::uint32_t& value, std::uint32_t next) noexcept {
    std::atomic_ref<std::uint32_t>(value).store(next, std::memory_order_release);
}

// poll32_events layout: big-endian kernels read the 16-bit halves swapped.
constexpr std::uint32_t poll_events(std::uint32_t events) noexcept {
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return (events << 16) | (events >> 16);
#else
    return events;
#endif
}

// io_uring_enter(GETEVENTS) outcomes that only mean "nothing new" are fine.
// A dropped completion (EBADR: the kernel could not allocate an overflow
// entry) or any other error makes the ring unusable.
void check_wait(int result) {
    if (result >= 0 || result == -EINTR || result == -ETIME || result == -EAGAIN ||
        result == -EBUSY) {
        return;
    }
    if (result == -EBADR) fail(EBADR, "io_uring dropped completions");
    fail(-result, "io_uring_enter (wait)");
}

// Tag 0 marks cancel completions; accept_tag marks sockets the destructor may
// close. Neither may name another request.
void check_tag(std::uint64_t tag) {
    if (tag == 0) throw std::invalid_argument("ReactorRing: tag 0 is reserved for cancel completions");
    if (tag == ReactorRing::accept_tag) {
        throw std::invalid_argument("ReactorRing: accept_tag is reserved for accept()");
    }
}

// One mmap()ed range, unmapped on destruction unless leaked.
class Mapping {
public:
    Mapping() noexcept = default;
    ~Mapping() {
        if (address_ != nullptr) (void)::munmap(address_, size_);
    }
    Mapping(const Mapping&) = delete;
    Mapping& operator=(const Mapping&) = delete;

    void map(std::size_t size, int map_flags, int fd, std::int64_t offset, const char* what) {
        void* const address = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, map_flags, fd,
                                     static_cast<off_t>(offset));
        if (address == MAP_FAILED) fail(errno, what);
        address_ = address;
        size_ = size;
    }

    [[nodiscard]] std::uint8_t* bytes() const noexcept { return static_cast<std::uint8_t*>(address_); }

    // Keeps the range mapped for the rest of the process.
    void leak() noexcept {
        address_ = nullptr;
        size_ = 0;
    }

private:
    void* address_{nullptr};
    std::size_t size_{0};
};

}  // namespace

struct ReactorRing::Impl {
    Impl();
    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;

    void map_rings(const abi::Params& params);
    void probe_opcodes();
    void provide_buffers();
    void probe_round_trip();

    abi::Sqe& prepare(std::uint8_t opcode, int fd, std::uint64_t user_data);
    std::uint32_t publish() noexcept;
    [[nodiscard]] std::uint32_t sq_pending() noexcept { return sq_local_tail - load_acquire(*sq_head); }
    [[nodiscard]] std::uint32_t cq_ready() noexcept { return load_acquire(*cq_tail) - cq_local_head; }
    int flush();
    void make_room();
    void enter_wait(int timeout_ms);
    std::size_t reap(std::span<Completion> out) noexcept;
    int account(const abi::Cqe& cqe) noexcept;
    void stage_buffer(std::uint16_t id, std::uint16_t ahead) noexcept;
    void publish_buffers(std::uint16_t count) noexcept;
    void shutdown() noexcept;
    void discard_completions() noexcept;
    void drain_for_shutdown() noexcept;

    // Declared first, destroyed last: requests write into the buffers until
    // they complete. The descriptor is closed first.
    Mapping buffers;
    Mapping sq_ring;
    Mapping cq_ring;  // unused with IORING_FEAT_SINGLE_MMAP
    Mapping sqe_ring;
    UniqueFd ring_fd;

    std::uint32_t* sq_head{nullptr};
    std::uint32_t* sq_tail{nullptr};
    std::uint32_t sq_mask{0};
    std::uint32_t sq_entries{0};
    abi::Sqe* sqes{nullptr};
    // SQEs up to here are prepared; the kernel sees them once published.
    std::uint32_t sq_local_tail{0};

    std::uint32_t* cq_head{nullptr};
    std::uint32_t* cq_tail{nullptr};
    std::uint32_t cq_mask{0};
    abi::Cqe* cqes{nullptr};
    std::uint32_t cq_local_head{0};

    abi::BufRingEntry* buf_ring{nullptr};
    std::uint8_t* buf_data{nullptr};
    std::uint16_t buf_tail{0};
    // True while a completion has handed the buffer to the caller.
    std::array<bool, buffer_count> buf_out{};

    // Prepared requests whose final CQE (no IORING_CQE_F_MORE) is not reaped.
    std::size_t inflight{0};
    bool has_send{false};
    bool has_send_zc{false};
    std::uint32_t fixed_files_cap{0};
    bool closed{false};
};

ReactorRing::Impl::Impl() {
    abi::Params params{};
    params.flags = kSetupFlags;
    params.cq_entries = kCompletionEntries;
    const int fd = abi::sys_setup(kSubmissionEntries, &params);
    if (fd < 0) fail(-fd, "io_uring_setup");
    ring_fd.reset(fd);
    if ((params.features & kRequiredFeatures) != kRequiredFeatures) {
        fail(EOPNOTSUPP, "io_uring_setup: no NODROP, FAST_POLL, POLL_32BITS or EXT_ARG");
    }
    map_rings(params);
    probe_opcodes();
    provide_buffers();
    probe_round_trip();
}

void ReactorRing::Impl::map_rings(const abi::Params& params) {
    const std::size_t sq_bytes =
        params.sq_off.array + std::size_t{params.sq_entries} * sizeof(std::uint32_t);
    const std::size_t cq_bytes = params.cq_off.cqes + std::size_t{params.cq_entries} * sizeof(abi::Cqe);
    const bool single = (params.features & abi::feat_single_mmap) != 0;
    constexpr int kShared = MAP_SHARED | MAP_POPULATE;
    sq_ring.map(single ? std::max(sq_bytes, cq_bytes) : sq_bytes, kShared, ring_fd.get(),
                abi::off_sq_ring, "io_uring mmap (SQ ring)");
    std::uint8_t* const sq = sq_ring.bytes();
    std::uint8_t* cq = sq;
    if (!single) {
        cq_ring.map(cq_bytes, kShared, ring_fd.get(), abi::off_cq_ring, "io_uring mmap (CQ ring)");
        cq = cq_ring.bytes();
    }
    sqe_ring.map(std::size_t{params.sq_entries} * sizeof(abi::Sqe), kShared, ring_fd.get(),
                 abi::off_sqes, "io_uring mmap (SQEs)");

    const auto field = [](std::uint8_t* base, std::uint32_t offset) {
        return reinterpret_cast<std::uint32_t*>(base + offset);
    };
    sq_head = field(sq, params.sq_off.head);
    sq_tail = field(sq, params.sq_off.tail);
    sq_mask = *field(sq, params.sq_off.ring_mask);
    sq_entries = *field(sq, params.sq_off.ring_entries);
    // Slot i of the indirection array always names SQE i.
    std::uint32_t* const array = field(sq, params.sq_off.array);
    for (std::uint32_t index = 0; index < sq_entries; ++index) array[index] = index;
    sqes = reinterpret_cast<abi::Sqe*>(sqe_ring.bytes());
    sq_local_tail = load_acquire(*sq_tail);

    cq_head = field(cq, params.cq_off.head);
    cq_tail = field(cq, params.cq_off.tail);
    cq_mask = *field(cq, params.cq_off.ring_mask);
    cqes = reinterpret_cast<abi::Cqe*>(cq + params.cq_off.cqes);
    cq_local_head = load_acquire(*cq_head);
}

void ReactorRing::Impl::probe_opcodes() {
    struct Probe {
        abi::ProbeHeader header;
        std::array<abi::ProbeOp, 64> ops;
    } probe{};
    static_assert(sizeof(Probe) == sizeof(abi::ProbeHeader) + 64 * sizeof(abi::ProbeOp));
    const int result = abi::sys_register(ring_fd.get(), abi::register_probe, &probe,
                                         static_cast<unsigned>(probe.ops.size()));
    if (result < 0) fail(-result, "io_uring_register (probe)");
    for (const std::uint8_t op :
         {abi::op_nop, abi::op_poll_add, abi::op_accept, abi::op_async_cancel, abi::op_recv}) {
        if (op >= probe.header.ops_len || (probe.ops[op].flags & abi::probe_op_supported) == 0) {
            fail(EOPNOTSUPP, "io_uring_register (probe): opcode not supported");
        }
    }
    has_send = abi::op_send < probe.header.ops_len &&
               (probe.ops[abi::op_send].flags & abi::probe_op_supported) != 0;
    has_send_zc = abi::op_send_zc < probe.header.ops_len &&
                  (probe.ops[abi::op_send_zc].flags & abi::probe_op_supported) != 0;
}

void ReactorRing::Impl::provide_buffers() {
    // One private mapping: the page-aligned ring of entries, then the payload.
    constexpr std::size_t kRingBytes = buffer_count * sizeof(abi::BufRingEntry);
    buffers.map(kRingBytes + buffer_count * buffer_size, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0,
                "mmap (provided buffers)");
    buf_ring = reinterpret_cast<abi::BufRingEntry*>(buffers.bytes());
    buf_data = buffers.bytes() + kRingBytes;
    abi::BufReg registration{};
    registration.ring_addr = reinterpret_cast<std::uintptr_t>(buf_ring);
    registration.ring_entries = static_cast<std::uint32_t>(buffer_count);
    registration.bgid = kBufferGroup;
    const int result = abi::sys_register(ring_fd.get(), abi::register_pbuf_ring, &registration, 1);
    if (result < 0) fail(-result, "io_uring_register (provided buffer ring)");
    for (std::size_t id = 0; id < buffer_count; ++id) {
        stage_buffer(static_cast<std::uint16_t>(id), static_cast<std::uint16_t>(id));
    }
    publish_buffers(static_cast<std::uint16_t>(buffer_count));
}

void ReactorRing::Impl::probe_round_trip() {
    (void)prepare(abi::op_nop, -1, 0);
    int result = abi::sys_enter(ring_fd.get(), publish(), 0, 0, nullptr, 0);
    if (result < 0) fail(-result, "io_uring_enter (submit)");
    if (result != 1) fail(EAGAIN, "io_uring_enter (submit)");
    abi::KernelTimespec timeout{1, 0};
    abi::GeteventsArg arg{};
    arg.ts = reinterpret_cast<std::uintptr_t>(&timeout);
    result = abi::sys_enter(ring_fd.get(), 0, 1, abi::enter_getevents | abi::enter_ext_arg, &arg,
                            sizeof(arg));
    if (result < 0) fail(-result, "io_uring_enter (wait)");
    if (cq_ready() == 0) fail(ETIME, "io_uring_enter (wait)");
    const abi::Cqe& cqe = cqes[cq_local_head & cq_mask];
    const int status = cqe.res;
    (void)account(cqe);
    store_release(*cq_head, ++cq_local_head);
    if (status < 0) fail(-status, "io_uring NOP");
}

abi::Sqe& ReactorRing::Impl::prepare(std::uint8_t opcode, int fd, std::uint64_t user_data) {
    if (sq_pending() >= sq_entries) make_room();
    abi::Sqe& sqe = sqes[sq_local_tail & sq_mask];
    sqe = abi::Sqe{};
    sqe.opcode = opcode;
    sqe.fd = fd;
    sqe.user_data = user_data;
    ++sq_local_tail;
    ++inflight;
    return sqe;
}

std::uint32_t ReactorRing::Impl::publish() noexcept {
    store_release(*sq_tail, sq_local_tail);
    return sq_pending();
}

// Hands every prepared SQE to the kernel without waiting. Returns 0, or the
// transient errno (EAGAIN, EBUSY: no request memory) that left some queued
// for the next submit() or wait().
int ReactorRing::Impl::flush() {
    for (int attempt = 0; attempt < 4; ++attempt) {
        const std::uint32_t pending = publish();
        if (pending == 0) return 0;
        const int result = abi::sys_enter(ring_fd.get(), pending, 0, 0, nullptr, 0);
        if (result > 0 || result == -EINTR) continue;
        if (result == 0) return EAGAIN;
        if (result == -EAGAIN || result == -EBUSY) return -result;
        fail(-result, "io_uring_enter (submit)");
    }
    return sq_pending() == 0 ? 0 : EAGAIN;
}

// The SQ is full. Submit it; if the kernel takes nothing, run deferred
// completion work without sleeping (it can release request memory) and try
// once more before reporting the queue as full.
void ReactorRing::Impl::make_room() {
    (void)flush();
    if (sq_pending() < sq_entries) return;
    check_wait(abi::sys_enter(ring_fd.get(), 0, 0, abi::enter_getevents, nullptr, 0));
    const int error = flush();
    if (sq_pending() < sq_entries) return;
    fail(error != 0 ? error : EAGAIN, "io_uring submission queue full");
}

void ReactorRing::Impl::enter_wait(int timeout_ms) {
    abi::KernelTimespec timeout{};
    abi::GeteventsArg arg{};
    std::uint32_t flags = abi::enter_getevents;
    std::uint32_t min_complete = 0;
    const void* arg_pointer = nullptr;
    std::size_t arg_size = 0;
    if (timeout_ms != 0) {
        // Sleep for one completion; a negative timeout waits without a limit.
        min_complete = 1;
        flags |= abi::enter_ext_arg;
        if (timeout_ms > 0) {
            timeout.tv_sec = timeout_ms / 1000;
            timeout.tv_nsec = static_cast<std::int64_t>(timeout_ms % 1000) * 1'000'000;
            arg.ts = reinterpret_cast<std::uintptr_t>(&timeout);
        }
        arg_pointer = &arg;
        arg_size = sizeof(arg);
    }
    bool submit = true;
    for (int attempt = 0; attempt < 3; ++attempt) {
        const std::uint32_t to_submit = submit ? publish() : 0;
        const int result =
            abi::sys_enter(ring_fd.get(), to_submit, min_complete, flags, arg_pointer, arg_size);
        if (result >= 0) {
            // The kernel skips the wait when it took only part of the queue.
            if (to_submit == 0 || sq_pending() == 0 || cq_ready() != 0) return;
            submit = false;
            continue;
        }
        if ((result == -EAGAIN || result == -EBUSY) && submit) {
            // Nothing was submitted: wait for completions, submit next time.
            submit = false;
            continue;
        }
        check_wait(result);
        return;
    }
}

std::size_t ReactorRing::Impl::reap(std::span<Completion> out) noexcept {
    const std::uint32_t tail = load_acquire(*cq_tail);
    std::uint32_t head = cq_local_head;
    std::size_t count = 0;
    while (head != tail && count < out.size()) {
        const abi::Cqe& cqe = cqes[head & cq_mask];
        Completion& completion = out[count++];
        completion.tag = cqe.user_data;
        completion.result = cqe.res;
        completion.more = (cqe.flags & abi::cqe_more) != 0;
        completion.notif = (cqe.flags & abi::cqe_notif) != 0;
        completion.buffer_id = account(cqe);
        ++head;
    }
    if (head != cq_local_head) {
        cq_local_head = head;
        store_release(*cq_head, head);
    }
    return count;
}

// Bookkeeping for one reaped CQE: one without F_MORE ends its request, one
// with F_BUFFER lends that buffer to the caller until recycle(). Returns the
// buffer id, or -1.
int ReactorRing::Impl::account(const abi::Cqe& cqe) noexcept {
    if ((cqe.flags & abi::cqe_more) == 0 && inflight != 0) --inflight;
    if ((cqe.flags & abi::cqe_buffer) == 0) return -1;
    const std::uint32_t id = cqe.flags >> abi::cqe_buffer_shift;
    if (id >= buffer_count) return -1;
    buf_out[id] = true;
    return static_cast<int>(id);
}

// Writes buffer `id` into the ring slot `ahead` entries past the tail. Never
// touches the entry's `resv`: in entry 0 that field is the ring tail.
void ReactorRing::Impl::stage_buffer(std::uint16_t id, std::uint16_t ahead) noexcept {
    abi::BufRingEntry& entry =
        buf_ring[static_cast<std::uint16_t>(buf_tail + ahead) & (buffer_count - 1)];
    entry.addr = reinterpret_cast<std::uintptr_t>(buf_data + std::size_t{id} * buffer_size);
    entry.len = static_cast<std::uint32_t>(buffer_size);
    entry.bid = id;
}

void ReactorRing::Impl::publish_buffers(std::uint16_t count) noexcept {
    buf_tail = static_cast<std::uint16_t>(buf_tail + count);
    std::atomic_ref<std::uint16_t>(buf_ring[0].resv).store(buf_tail, std::memory_order_release);
}

void ReactorRing::Impl::shutdown() noexcept {
    if (std::exchange(closed, true)) return;
    // SQEs the kernel never consumed are simply forgotten.
    const std::uint32_t consumed = load_acquire(*sq_head);
    inflight -= std::min<std::size_t>(inflight, sq_local_tail - consumed);
    sq_local_tail = consumed;
    store_release(*sq_tail, consumed);
    if (inflight != 0) {
        abi::Sqe& sqe = sqes[sq_local_tail & sq_mask];
        sqe = abi::Sqe{};
        sqe.opcode = abi::op_async_cancel;
        sqe.fd = -1;
        sqe.op_flags = abi::cancel_any;
        ++sq_local_tail;
        ++inflight;
        drain_for_shutdown();
    }
    // A request that never completed may still own a provided buffer.
    if (inflight != 0) buffers.leak();
}

// Reaps everything posted so far, closing accepted sockets nobody received.
void ReactorRing::Impl::discard_completions() noexcept {
    const std::uint32_t tail = load_acquire(*cq_tail);
    for (; cq_local_head != tail; ++cq_local_head) {
        const abi::Cqe& cqe = cqes[cq_local_head & cq_mask];
        if (cqe.user_data == accept_tag && cqe.res >= 0) (void)::close(cqe.res);
        (void)account(cqe);
    }
    store_release(*cq_head, cq_local_head);
}

void ReactorRing::Impl::drain_for_shutdown() noexcept {
    using Clock = std::chrono::steady_clock;
    constexpr std::uint32_t kFlags = abi::enter_getevents | abi::enter_ext_arg;
    const Clock::time_point deadline = Clock::now() + kShutdownBudget;
    for (;;) {
        discard_completions();
        if (inflight == 0) return;
        const Clock::duration left = deadline - Clock::now();
        if (left <= Clock::duration::zero()) return;
        const std::int64_t nanoseconds =
            std::chrono::duration_cast<std::chrono::nanoseconds>(left).count();
        abi::KernelTimespec timeout{nanoseconds / 1'000'000'000, nanoseconds % 1'000'000'000};
        abi::GeteventsArg arg{};
        arg.ts = reinterpret_cast<std::uintptr_t>(&timeout);
        const std::uint32_t to_submit = publish();
        int result = abi::sys_enter(ring_fd.get(), to_submit, 1, kFlags, &arg, sizeof(arg));
        if ((result == -EAGAIN || result == -EBUSY) && to_submit != 0) {
            result = abi::sys_enter(ring_fd.get(), 0, 1, kFlags, &arg, sizeof(arg));
        }
        if (result < 0 && result != -EINTR && result != -ETIME && result != -EAGAIN &&
            result != -EBUSY && result != -EBADR) {
            return;  // e.g. EEXIST: destroyed off the reactor thread
        }
    }
}

ReactorRing::ReactorRing() : impl_(std::make_unique<Impl>()) {}

ReactorRing::~ReactorRing() {
    if (impl_) impl_->shutdown();
}

bool ReactorRing::close() noexcept {
    impl_->shutdown();
    return impl_->inflight == 0;
}

void ReactorRing::poll_readable(int fd, std::uint64_t tag) {
    check_tag(tag);
    abi::Sqe& sqe = impl_->prepare(abi::op_poll_add, fd, tag);
    sqe.op_flags = poll_events(POLLIN);
}

void ReactorRing::accept(int fd, std::uint64_t tag) {
    if (tag != accept_tag) throw std::invalid_argument("ReactorRing::accept() takes accept_tag");
    abi::Sqe& sqe = impl_->prepare(abi::op_accept, fd, tag);
    sqe.ioprio = abi::accept_multishot;
    sqe.op_flags = static_cast<std::uint32_t>(SOCK_NONBLOCK | SOCK_CLOEXEC);
}

bool ReactorRing::has_send() const noexcept { return impl_->has_send; }
bool ReactorRing::has_send_zc() const noexcept { return impl_->has_send_zc; }

bool ReactorRing::register_fixed_files(std::uint32_t capacity) noexcept {
    if (capacity == 0 || impl_->fixed_files_cap != 0) return false;
    abi::RsrcRegister reg{};
    reg.nr = capacity;
    reg.flags = abi::rsrc_register_sparse;
    const int result = abi::sys_register(impl_->ring_fd.get(), abi::register_files2, &reg,
                                         static_cast<unsigned>(sizeof(reg)));
    if (result < 0) return false;
    impl_->fixed_files_cap = capacity;
    return true;
}

bool ReactorRing::update_fixed_file(std::uint32_t slot, int fd) noexcept {
    if (slot >= impl_->fixed_files_cap) return false;
    const std::int32_t raw = fd;
    abi::FilesUpdate update{};
    update.offset = slot;
    update.fds = reinterpret_cast<std::uintptr_t>(&raw);
    const int result =
        abi::sys_register(impl_->ring_fd.get(), abi::register_files_update, &update, 1);
    return result == 1;
}

void ReactorRing::receive(int fd, std::uint64_t tag, int fixed_slot) {
    check_tag(tag);
    const bool use_fixed = fixed_slot >= 0 && static_cast<std::uint32_t>(fixed_slot) < impl_->fixed_files_cap;
    abi::Sqe& sqe = impl_->prepare(abi::op_recv, use_fixed ? fixed_slot : fd, tag);
    sqe.flags = abi::sqe_buffer_select | (use_fixed ? abi::sqe_fixed_file : std::uint8_t{0});
    sqe.ioprio = abi::recvsend_poll_first;
    sqe.len = static_cast<std::uint32_t>(buffer_size);
    sqe.buf_group = kBufferGroup;
}

void ReactorRing::receive_multishot(int fd, std::uint64_t tag, int fixed_slot) {
    check_tag(tag);
    const bool use_fixed = fixed_slot >= 0 && static_cast<std::uint32_t>(fixed_slot) < impl_->fixed_files_cap;
    abi::Sqe& sqe = impl_->prepare(abi::op_recv, use_fixed ? fixed_slot : fd, tag);
    sqe.flags = abi::sqe_buffer_select | (use_fixed ? abi::sqe_fixed_file : std::uint8_t{0});
    sqe.ioprio = abi::recvsend_poll_first | abi::recv_multishot;
    sqe.len = 0;
    sqe.buf_group = kBufferGroup;
}

void ReactorRing::receive_into(int fd, std::uint8_t* buf, std::size_t len, std::uint64_t tag,
                               int fixed_slot) {
    check_tag(tag);
    if (len > 0xFFFFFFFFU) throw std::invalid_argument("ReactorRing::receive_into(): len overflow");
    const bool use_fixed = fixed_slot >= 0 && static_cast<std::uint32_t>(fixed_slot) < impl_->fixed_files_cap;
    abi::Sqe& sqe = impl_->prepare(abi::op_recv, use_fixed ? fixed_slot : fd, tag);
    if (use_fixed) sqe.flags |= abi::sqe_fixed_file;
    sqe.ioprio = abi::recvsend_poll_first;
    sqe.addr = reinterpret_cast<std::uintptr_t>(buf);
    sqe.len = static_cast<std::uint32_t>(len);
}

void ReactorRing::send_from(int fd, const std::uint8_t* buf, std::size_t len, std::uint64_t tag,
                            bool zero_copy, int fixed_slot) {
    check_tag(tag);
    if (len > 0xFFFFFFFFU) throw std::invalid_argument("ReactorRing::send_from(): len overflow");
    const bool use_fixed = fixed_slot >= 0 && static_cast<std::uint32_t>(fixed_slot) < impl_->fixed_files_cap;
    const std::uint8_t op = (zero_copy && impl_->has_send_zc) ? abi::op_send_zc : abi::op_send;
    abi::Sqe& sqe = impl_->prepare(op, use_fixed ? fixed_slot : fd, tag);
    if (use_fixed) sqe.flags |= abi::sqe_fixed_file;
    sqe.addr = reinterpret_cast<std::uintptr_t>(buf);
    sqe.len = static_cast<std::uint32_t>(len);
    sqe.op_flags = static_cast<std::uint32_t>(MSG_NOSIGNAL | MSG_DONTWAIT);
}

void ReactorRing::cancel(std::uint64_t tag) {
    if (tag == 0) throw std::invalid_argument("ReactorRing::cancel(): tag 0 names no request");
    abi::Sqe& sqe = impl_->prepare(abi::op_async_cancel, -1, 0);
    sqe.addr = tag;
    sqe.op_flags = abi::cancel_all;
}

void ReactorRing::submit() { (void)impl_->flush(); }

std::size_t ReactorRing::wait(std::span<Completion> completions, int timeout_ms) {
    Impl& ring = *impl_;
    if (completions.empty()) {
        (void)ring.flush();
        return 0;
    }
    // Completions already in the ring need no system call unless SQEs wait.
    if (ring.cq_ready() == 0 || ring.sq_pending() != 0) {
        ring.enter_wait(ring.cq_ready() == 0 ? timeout_ms : 0);
    }
    return ring.reap(completions);
}

std::span<const std::uint8_t> ReactorRing::buffer(int id) const noexcept {
    if (id < 0 || static_cast<std::size_t>(id) >= buffer_count) return {};
    return {impl_->buf_data + static_cast<std::size_t>(id) * buffer_size, buffer_size};
}

void ReactorRing::recycle(int id) noexcept {
    if (id < 0 || static_cast<std::size_t>(id) >= buffer_count) return;
    Impl& ring = *impl_;
    bool& lent = ring.buf_out[static_cast<std::size_t>(id)];
    // Only a lent buffer goes back, and only once: a duplicate ring entry
    // would let two receives fill the same memory.
    if (!lent) return;
    lent = false;
    ring.stage_buffer(static_cast<std::uint16_t>(id), 0);
    ring.publish_buffers(1);
}

}  // namespace mtdd::io
