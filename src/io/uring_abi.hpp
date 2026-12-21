#pragma once

// Private io_uring kernel ABI for reactor_ring.cpp; not a public header.
//
// Self-contained on purpose: the static musl toolchain ships Linux 5.4 UAPI
// headers, whose <linux/io_uring.h> predates every flag the reactor needs
// (SINGLE_ISSUER 6.0, DEFER_TASKRUN 6.1; provided-buffer rings, multishot
// accept, RECVSEND_POLL_FIRST and ASYNC_CANCEL_ANY 5.19). The layouts are
// stable kernel ABI and the static_asserts below pin sizes and offsets.
//
// Without syscall numbers (-DMTDD_NO_IO_URING, or an architecture this file
// does not know combined with headers older than Linux 5.1) every wrapper
// returns -ENOSYS, so ReactorRing() throws and the caller stays on epoll.

#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>

#if defined(MTDD_NO_IO_URING)
#define MTDD_IO_URING_SYSCALLS 0
#elif defined(__NR_io_uring_setup) && defined(__NR_io_uring_enter) && \
    defined(__NR_io_uring_register)
#define MTDD_IO_URING_SYSCALLS 1
#define MTDD_NR_IO_URING_SETUP __NR_io_uring_setup
#define MTDD_NR_IO_URING_ENTER __NR_io_uring_enter
#define MTDD_NR_IO_URING_REGISTER __NR_io_uring_register
#elif (defined(__x86_64__) && !defined(__ILP32__)) || defined(__i386__) || \
    defined(__aarch64__) || defined(__arm__) || defined(__riscv) || defined(__loongarch__)
// Linux 5.1 numbered io_uring identically on every architecture that uses the
// unified syscall table (all but alpha, ia64 and mips).
#define MTDD_IO_URING_SYSCALLS 1
#define MTDD_NR_IO_URING_SETUP 425
#define MTDD_NR_IO_URING_ENTER 426
#define MTDD_NR_IO_URING_REGISTER 427
#else
#define MTDD_IO_URING_SYSCALLS 0
#endif

namespace mtdd::io::uring_abi {

// io_uring_setup() flags.
inline constexpr std::uint32_t setup_cqsize = 1U << 3;          // 5.5
inline constexpr std::uint32_t setup_submit_all = 1U << 7;      // 5.18
inline constexpr std::uint32_t setup_single_issuer = 1U << 12;  // 6.0
inline constexpr std::uint32_t setup_defer_taskrun = 1U << 13;  // 6.1

// io_uring_params::features.
inline constexpr std::uint32_t feat_single_mmap = 1U << 0;
inline constexpr std::uint32_t feat_nodrop = 1U << 1;
inline constexpr std::uint32_t feat_fast_poll = 1U << 5;
inline constexpr std::uint32_t feat_poll_32bits = 1U << 6;
inline constexpr std::uint32_t feat_ext_arg = 1U << 8;

// io_uring_enter() flags.
inline constexpr std::uint32_t enter_getevents = 1U << 0;
inline constexpr std::uint32_t enter_ext_arg = 1U << 3;

// Opcodes (enum io_uring_op).
inline constexpr std::uint8_t op_nop = 0;
inline constexpr std::uint8_t op_poll_add = 6;
inline constexpr std::uint8_t op_accept = 13;
inline constexpr std::uint8_t op_async_cancel = 14;
inline constexpr std::uint8_t op_send = 26;
inline constexpr std::uint8_t op_recv = 27;
inline constexpr std::uint8_t op_send_zc = 47;

// Sqe::flags.
inline constexpr std::uint8_t sqe_fixed_file = 1U << 0;
inline constexpr std::uint8_t sqe_buffer_select = 1U << 5;

// Sqe::ioprio of ACCEPT and RECV.
inline constexpr std::uint16_t accept_multishot = 1U << 0;
inline constexpr std::uint16_t recvsend_poll_first = 1U << 0;
inline constexpr std::uint16_t recv_multishot = 1U << 1;

// Sqe::op_flags of ASYNC_CANCEL. The default key is user_data (Sqe::addr).
inline constexpr std::uint32_t cancel_all = 1U << 0;
inline constexpr std::uint32_t cancel_any = 1U << 2;

// Cqe::flags.
inline constexpr std::uint32_t cqe_buffer = 1U << 0;
inline constexpr std::uint32_t cqe_more = 1U << 1;
inline constexpr std::uint32_t cqe_notif = 1U << 3;
inline constexpr unsigned cqe_buffer_shift = 16;

// mmap() offsets of the ring regions.
inline constexpr std::int64_t off_sq_ring = 0;
inline constexpr std::int64_t off_cq_ring = 0x8000000;
inline constexpr std::int64_t off_sqes = 0x10000000;

// io_uring_register() opcodes.
inline constexpr unsigned register_files_update = 6;
inline constexpr unsigned register_probe = 8;
inline constexpr unsigned register_files2 = 13;
inline constexpr unsigned register_pbuf_ring = 22;

inline constexpr std::uint32_t rsrc_register_sparse = 1U << 0;

inline constexpr std::uint16_t probe_op_supported = 1U << 0;

// struct io_uring_sqe, with the unions this reactor uses named by role.
struct Sqe {
    std::uint8_t opcode;
    std::uint8_t flags;
    std::uint16_t ioprio;
    std::int32_t fd;
    std::uint64_t off;        // off / addr2
    std::uint64_t addr;       // addr / cancel key
    std::uint32_t len;
    std::uint32_t op_flags;   // poll32_events / msg_flags / accept_flags / cancel_flags
    std::uint64_t user_data;
    std::uint16_t buf_group;  // buf_index / buf_group
    std::uint16_t personality;
    std::int32_t file_index;  // file_index / splice_fd_in
    std::uint64_t addr3;
    std::uint64_t pad;
};

// struct io_uring_cqe (16-byte entries: no IORING_SETUP_CQE32).
struct Cqe {
    std::uint64_t user_data;
    std::int32_t res;
    std::uint32_t flags;
};

struct SqRingOffsets {
    std::uint32_t head;
    std::uint32_t tail;
    std::uint32_t ring_mask;
    std::uint32_t ring_entries;
    std::uint32_t flags;
    std::uint32_t dropped;
    std::uint32_t array;
    std::uint32_t resv1;
    std::uint64_t user_addr;
};

struct CqRingOffsets {
    std::uint32_t head;
    std::uint32_t tail;
    std::uint32_t ring_mask;
    std::uint32_t ring_entries;
    std::uint32_t overflow;
    std::uint32_t cqes;
    std::uint32_t flags;
    std::uint32_t resv1;
    std::uint64_t user_addr;
};

// struct io_uring_params.
struct Params {
    std::uint32_t sq_entries;
    std::uint32_t cq_entries;
    std::uint32_t flags;
    std::uint32_t sq_thread_cpu;
    std::uint32_t sq_thread_idle;
    std::uint32_t features;
    std::uint32_t wq_fd;
    std::uint32_t resv[3];
    SqRingOffsets sq_off;
    CqRingOffsets cq_off;
};

// struct io_uring_probe header; IORING_REGISTER_PROBE fills ProbeOp entries after it.
struct ProbeHeader {
    std::uint8_t last_op;
    std::uint8_t ops_len;
    std::uint16_t resv;
    std::uint32_t resv2[3];
};

struct ProbeOp {
    std::uint8_t op;
    std::uint8_t resv;
    std::uint16_t flags;
    std::uint32_t resv2;
};

// struct io_uring_buf. The ring tail is the 16-bit `resv` of entry 0, so the
// application never writes that field of an entry.
struct BufRingEntry {
    std::uint64_t addr;
    std::uint32_t len;
    std::uint16_t bid;
    std::uint16_t resv;
};

// struct io_uring_buf_reg (6.1 calls `flags` pad; later kernels add min_left).
struct BufReg {
    std::uint64_t ring_addr;
    std::uint32_t ring_entries;
    std::uint16_t bgid;
    std::uint16_t flags;
    std::uint32_t resv[6];
};

// struct io_uring_rsrc_register (IORING_REGISTER_FILES2 with SPARSE).
struct RsrcRegister {
    std::uint32_t nr;
    std::uint32_t flags;
    std::uint64_t resv2;
    std::uint64_t data;
    std::uint64_t tags;
};

// struct io_uring_files_update (IORING_REGISTER_FILES_UPDATE).
struct FilesUpdate {
    std::uint32_t offset;
    std::uint32_t resv;
    std::uint64_t fds;
};

// struct __kernel_timespec.
struct KernelTimespec {
    std::int64_t tv_sec;
    std::int64_t tv_nsec;
};

// struct io_uring_getevents_arg (IORING_ENTER_EXT_ARG).
struct GeteventsArg {
    std::uint64_t sigmask;
    std::uint32_t sigmask_sz;
    std::uint32_t min_wait_usec;  // `pad` before 6.12: must stay zero
    std::uint64_t ts;
};

static_assert(sizeof(Sqe) == 64);
static_assert(offsetof(Sqe, fd) == 4);
static_assert(offsetof(Sqe, addr) == 16);
static_assert(offsetof(Sqe, len) == 24);
static_assert(offsetof(Sqe, op_flags) == 28);
static_assert(offsetof(Sqe, user_data) == 32);
static_assert(offsetof(Sqe, buf_group) == 40);
static_assert(offsetof(Sqe, file_index) == 44);
static_assert(offsetof(Sqe, addr3) == 48);
static_assert(sizeof(Cqe) == 16);
static_assert(sizeof(SqRingOffsets) == 40);
static_assert(sizeof(CqRingOffsets) == 40);
static_assert(sizeof(Params) == 120);
static_assert(offsetof(Params, sq_off) == 40);
static_assert(offsetof(Params, cq_off) == 80);
static_assert(sizeof(ProbeHeader) == 16);
static_assert(sizeof(ProbeOp) == 8);
static_assert(sizeof(BufRingEntry) == 16);
static_assert(offsetof(BufRingEntry, resv) == 14);
static_assert(sizeof(BufReg) == 40);
static_assert(sizeof(RsrcRegister) == 32);
static_assert(offsetof(RsrcRegister, data) == 16);
static_assert(offsetof(RsrcRegister, tags) == 24);
static_assert(sizeof(FilesUpdate) == 16);
static_assert(offsetof(FilesUpdate, offset) == 0);
static_assert(offsetof(FilesUpdate, fds) == 8);
static_assert(sizeof(KernelTimespec) == 16);
static_assert(sizeof(GeteventsArg) == 24);
static_assert(offsetof(GeteventsArg, ts) == 16);

// Raw system calls. Each returns the kernel result, or -errno on failure.

inline int sys_setup(std::uint32_t entries, Params* params) noexcept {
#if MTDD_IO_URING_SYSCALLS
    const long result = ::syscall(MTDD_NR_IO_URING_SETUP, static_cast<long>(entries), params);
    return result < 0 ? -errno : static_cast<int>(result);
#else
    (void)entries;
    (void)params;
    return -ENOSYS;
#endif
}

inline int sys_enter(int fd, std::uint32_t to_submit, std::uint32_t min_complete,
                     std::uint32_t flags, const void* arg, std::size_t arg_size) noexcept {
#if MTDD_IO_URING_SYSCALLS
    const long result = ::syscall(MTDD_NR_IO_URING_ENTER, static_cast<long>(fd),
                                  static_cast<long>(to_submit), static_cast<long>(min_complete),
                                  static_cast<long>(flags), arg, arg_size);
    return result < 0 ? -errno : static_cast<int>(result);
#else
    (void)fd;
    (void)to_submit;
    (void)min_complete;
    (void)flags;
    (void)arg;
    (void)arg_size;
    return -ENOSYS;
#endif
}

inline int sys_register(int fd, unsigned opcode, const void* arg, unsigned nr_args) noexcept {
#if MTDD_IO_URING_SYSCALLS
    const long result = ::syscall(MTDD_NR_IO_URING_REGISTER, static_cast<long>(fd),
                                  static_cast<long>(opcode), arg, static_cast<long>(nr_args));
    return result < 0 ? -errno : static_cast<int>(result);
#else
    (void)fd;
    (void)opcode;
    (void)arg;
    (void)nr_args;
    return -ENOSYS;
#endif
}

}  // namespace mtdd::io::uring_abi
