# Offline media shaping benchmark

Run the Release test binary directly, with the entire process pinned to one
allowed logical CPU. Pick an idle CPU from `taskset -pc $$` (replace `2` below).
Affinity constrains the runtime, fake ME and load generator together; it does
not reserve the CPU. No Telegram connection, credentials or external server
are needed.

```sh
cmake -S . -B build-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-release --target runtime_tests -j2
taskset -pc $$
cpu=2
for n in 1 8 32 64; do
  MTDD_SHAPING_BENCH_CLIENTS=$n taskset -c "$cpu" build-release/runtime_tests \
    --gtest_filter=Runtime.MediaShapingBenchmark --gtest_repeat=3
done
```

The test skips unless `MTDD_SHAPING_BENCH_CLIENTS` is set (integer 1–64).
Compare medians at matching concurrency on the same host, CPU and build flags.
Use the direct invocation to avoid the suite's per-test timeout.

One real runtime worker relays loopback FakeTLS sessions for one user to a
shared fake ME on DC −2. A 32,000 kbit/s aggregate download rule shapes 256
answers of 128 KiB each (32 MiB total). Clients split requests round-robin,
one outstanding 64-byte request each. The test checks every answer byte,
the ME frame count and nonzero throttling. Fake ME answers are identical,
so byte checks cannot detect swaps between clients.

Read the `media_shaping` line for each successful run:

- `wall_s` covers launching the download threads through their completion,
  excluding daemon startup, initial client setup and teardown. `payload_mbps`
  counts verified answer bytes in decimal Mbit/s, including initial burst
  effects. `throttles` counts runtime media throttle events.
- `process_cpu_s` includes clients, probes and fake ME. `reactor_cpu_s` is
  the single runtime reactor's user + system CPU time from Linux `/proc`
  (tick resolution). Divide by `wall_s` for the fraction of one CPU.
- `hellos` counts independent probes started during the transfer, spaced
  by 50 ms after each completion, up to 192. `hello_p50_ms`, `hello_p95_ms`
  and `hello_max_ms` measure TCP connect through receipt of the FakeTLS
  server hello, excluding obfuscation and ME requests.
- `epoll_wait`, `zero_timeout`, `no_progress` and `resume_scanned` are
  reactor counters from the last 1 Hz snapshot, including startup. They are
  diagnostic counts, not exact deltas over `wall_s`. A writable event
  without progress can be a transient would-block; investigate sustained
  growth together with CPU, throughput and hello latency.
