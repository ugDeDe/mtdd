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
`epoll`). In direct mode small messages of established clients go through the
ring as well: `IORING_RECV_MULTISHOT` with provided buffers for clients,
`IORING_OP_RECV` for ME sockets, `IORING_OP_SEND` for writes up to 8 KiB.

Bulk data does not. A larger write is made at once, while its bytes are still in
the CPU cache; a socket that fills a whole receive buffer (4 KiB for a client,
32 KiB for ME) is read by `epoll` until 16 reads in a row are below 4 KiB.
Queued in the ring, bulk data left the cache before the kernel copied it, which
cost more than the system call it saved.

Direct mode is controlled by environment flags when `reactor_backend` is `"io_uring"` or `"auto"`:

- `MTDD_IO_URING_DIRECT_RELAY=1` (default `0`): enable direct relay I/O.
- `MTDD_IO_URING_SEND_ZC=1` (default `0`): enable pipelined `IORING_OP_SEND_ZC`
  for client writes ≥ 16 KiB (auto-disables on `-EOPNOTSUPP`).

On shutdown the ring keeps running while connections drain, so reads and sends
already in flight still reach their stream; new writes are synchronous. With
`SEND_ZC`, exit can take up to one second longer while the kernel waits for slow
clients to acknowledge.

### Loopback A/B (Linux 7.2.9, Ryzen 7 6800H, one reactor)

CPU per unit of work against `epoll`, medians of paired runs: 4 pairs per load
before, 6 to 15 now. Single pairs differ by up to 20%, and by more at 10,000
messages/s, where the core is mostly idle. Treat a few percent as equal.

| Load | Direct before | Direct now |
|---|---:|---:|
| Download, 100 clients, 64 KiB answers | +6.5% | +2% |
| Upload, 100 clients, 64 KiB messages | +17.3% | −1% |
| Handshakes | +5.0% | +0.5% |
| 1 KiB messages, 40,000/s | +4.5% | +2% |
| 1 KiB messages, 10,000/s | not clear | +9% |

"Before" queued bulk data in the ring too. Sparse messages stay more expensive:
the ring makes about a third of the system calls, but every message still pays for
its own ring requests, and few of them share a call. Not waking up for finished
sends did not change that. `SEND_ZC` was not repeated: loopback copies zero-copy
sends, so only a real NIC can show its effect.

System calls are about 1% of the CPU time for media and 3–4% for small messages;
encryption, copying and the TCP stack take the rest. Removing them cannot give
more than that. Keep `"epoll"` as the default.
