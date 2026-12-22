# Reactor backend

Set `reactor_backend` at the top level of the JSON configuration. Omitting
the key is equivalent to `"reactor_backend": "epoll"`.

| Value | Startup behavior |
| --- | --- |
| `"epoll"` | Use epoll without attempting io_uring setup. |
| `"io_uring"` | Require io_uring. If setup fails, mtdd fails to start. |
| `"auto"` | Try io_uring and fall back to epoll if setup fails. |

The strings are case-sensitive. There is no environment variable override.
Restart mtdd to switch modes. SIGHUP validates the file but keeps the startup
mode. `GET /v1/config` reports that configured mode, so `"auto"` alone does
not tell you which backend is running.

`--check-config` validates the setting without testing io_uring availability.
Kernel support, container seccomp rules, and service resource limits can all
affect setup. Test startup under the same restrictions as the deployed service.
Use `"io_uring"` when a fallback would invalidate a test, or set `"epoll"`
and restart to return to the default. Automatic fallback applies only during
setup; it does not switch backends after a runtime error.

## Optional Direct Proactor Relay (Experimental)

By default, `"io_uring"` and `"auto"` run in hybrid mode (only handshake reads
and listening-socket accepts use `io_uring`, while established relays stay on
`epoll`). Direct relay I/O (`IORING_RECV_MULTISHOT` + `PBUF_RING` for relay
clients, direct 256 KiB `IORING_OP_RECV` for ME sockets, async `IORING_OP_SEND`
for client `s2c_batch` and ME writes, sparse `IORING_REGISTER_FILES2` fixed
files, and optional pipelined `IORING_OP_SEND_ZC`) is controlled by environment
flags when `reactor_backend` is `"io_uring"` or `"auto"`:

- `MTDD_IO_URING_DIRECT_RELAY=1` (default `0`): enable direct relay I/O.
- `MTDD_IO_URING_FIXED_FILES=0` (default `1`): disable sparse fixed-file slots.
- `MTDD_IO_URING_SEND_ZC=1` (default `0`): enable pipelined `IORING_OP_SEND_ZC`
  for client writes ≥ 16 KiB (auto-disables on `-EOPNOTSUPP`).

On shutdown the ring keeps running while connections drain, so reads and sends
already in flight still reach their stream; new writes are synchronous. With
`SEND_ZC`, exit can take up to one second longer while the kernel waits for slow
clients to acknowledge.

### Loopback A/B Summary (Linux 7.2.9, Ryzen 7 6800H, `tp100_1`)

| Mode | `rx` (Gb/s) | Thread `CPU-s/GiB` | `cpu2` `user` / `sys` / `softirq` | Notes |
|---|---:|---:|---|---|
| `epoll` (default) | **13.45–13.70** | 0.515–0.530 | `29.9% / 52.1% / 17.6%` | Lowest `sys` on loopback |
| `io_uring` hybrid | **13.70** | **0.514** | — | **`hs1` +4.5%** (28.3k vs 27.1k hs/s) |
| `direct_relay=1` (`SEND`) | 12.21–12.46 | 0.569–0.584 | `27.7% / 55.3% / 16.4%` | `recvfrom` −99.9%, `epoll_wait` −99.7%; `fixed_files` +2.0% |
| `direct_relay=1` (`SEND_ZC`) | 10.98–11.40 | 0.445–0.446 | `19.4% / 37.5% / 42.7%` | Loopback shifts +25.1 pp into `softirq` (`zerocopy` unpin) |

Keep `"epoll"` as the default; test `MTDD_IO_URING_DIRECT_RELAY=1` and
`MTDD_IO_URING_SEND_ZC=1` on real physical NICs where hardware TX zero-copy
avoids loopback `softirq` unpinning overhead.
