# How mtdd works {#mtdd-runtime}

mtdd has two client entry points and one relay core. A native Telegram connection arrives over TCP. A WEB stream arrives through a session in the gateway. The owning worker authenticates the input and relays it to Telegram Middle-End or to a configured direct route.

- A worker owns the client, its queues and its upstream route. A WEB stream uses the same worker without an extra socket.
- A Middle-End writer carries many clients. Loss of that writer ends those sessions; a replacement writer serves new ones.
- A WEB session can outlive a carrier failure. Its v2 sequence numbers and acknowledgements preserve logical streams while the carrier changes.
- Configuration, user revisions, upstream metadata and resource limits determine what the worker can admit and keep running.

@answer scope="Linux · dev · commit 355f25c"
@meta locale=en style=editorial feedback_links=false repo_url=https://github.com/ugDeDe/mtdd repo_revision=355f25c8626df928535eb6d89702bb01dc2fae7b repo_link_mode=local-only
@source startup title="Startup: management, metrics and WEB gateway" path=src/main.cpp lines=214:266
@source reactor title="Main reactor loop" path=src/runtime.cpp lines=513:573
@source admission title="Accept and check the relay budget" path=src/runtime/client.cpp lines=161:197
@source hello title="ClientHello authentication and replay handling" path=src/runtime/client.cpp lines=688:725
@source raw title="TCP dd transport" path=docs/TECHNICAL.md lines=339:353
@source relay-choice title="Direct selection and exact signed DC lookup" path=src/runtime/client.cpp lines=1650:1692
@source direct title="Direct route policy" path=src/runtime/direct.cpp lines=115:149
@source enqueue title="Encode and batch requests for ME" path=src/runtime/client_relay.cpp lines=331:394
@source reply title="Find the client and deliver the ME payload" path=src/runtime/me_relay.cpp lines=437:479
@source writers title="Writer scaling, liveness and rotation" path=docs/TECHNICAL.md lines=142:202
@source writer-loss title="Writer loss and client cleanup" path=src/runtime/me_connection.cpp lines=214:272
@source metadata title="Read and publish Telegram metadata" path=src/metadata.cpp lines=207:266
@source readiness title="Worker readiness and recovery" path=src/runtime/state.cpp lines=184:210
@source cutover title="Refresh a pool without losing the serving generation" path=src/runtime/state.cpp lines=87:110
@source gateway title="WEB HTTP routing and host check" path=src/web/gateway.cpp lines=980:1028
@source web-auth title="WEB capability, token and session rules" path=docs/web-proxy.md lines=293:341
@source web-owner title="WEB owner routing and virtual client input" path=docs/web-proxy.md lines=219:249
@source web-pipe title="Runtime virtual stream input, output and notifications" path=src/runtime/web_pipe.cpp lines=29:78
@source web-tls title="Native TLS to kTLS handoff" path=src/runtime/web_tls.cpp lines=145:170
@source carrier-v2 title="WebSocket v2 session resume" path=docs/web-proxy.md lines=362:407
@source https-owner title="HTTPS v2 carrier takeover" path=src/web/gateway.cpp lines=1639:1680
@source stripes title="WebSocket stripes and sequence ordering" path=docs/web-proxy.md lines=518:550
@source rtc-life title="WebRTC setup, cutover and return" path=docs/webrtc-transport.md lines=225:277
@source rtc-owner title="WebRTC worker ownership and build support" path=docs/webrtc-transport.md lines=294:336
@source buffers title="Relay buffer accounting and limits" path=docs/TECHNICAL.md lines=433:492
@source policy title="User quotas, traffic shaping and read pauses" path=docs/TECHNICAL.md lines=591:617
@source revisions title="Apply user revisions to live clients" path=src/runtime/state.cpp lines=39:69
@source api title="Management API, ETags and asynchronous apply" path=docs/API.md lines=48:102
@source lifetime title="Timeouts and graceful shutdown" path=docs/TECHNICAL.md lines=559:572
@source metrics title="Prometheus endpoint and aggregation rules" path=docs/METRICS.md lines=25:57

## What belongs to the mtdd process? {#overview}

Jump to: [TCP and FakeTLS](block:tcp-entry) · [Middle-End](block:middle-end) · [WEB](block:web-entry) · [WEB recovery](block:web-carriers) · [Buffer limits](block:backpressure) · [Management API](block:control-plane) · [Troubleshooting](block:observability).

@diagram architecture id=runtime-map source=mtdd-en.json title="Native ee uplink and process boundaries"

The arrows follow a native `ee` uplink. The process boundary encloses eight runtime components. The management boundary groups the API and user registry; they publish state consumed by the workers. WEB, direct DC connections and metadata refresh are described in their own panels.

@steps id=runtime-map-steps
| map-ingress | TCP ingress | The kernel assigns a connection to a listener. The worker admits it and reads the initial bytes. | runtime-map | tcp-ingress |
| map-protocol | Client protocol | FakeTLS authenticates the proxy user before the relay sees MTProto transport frames. | runtime-map | client-protocol |
| map-relay | MTProto relay | The worker checks transport format, signed DC and policy, then picks the upstream route. | runtime-map | relay |
| map-middle | Middle-End pool | A writer carries logical clients over one authenticated upstream connection. | runtime-map | me-pool |

## Who owns what at runtime? {#ownership}

| Owner | State and responsibility |
| --- | --- |
| Linux kernel | Distributes accepts via `SO_REUSEPORT` when there are multiple listeners. `epoll` reports readiness; the worker controls when to read and write. |
| Worker reactor | Owns accepted clients, their queues, deadlines and writer pools. Worker zero runs on the calling thread; other workers have their own threads. |
| WEB gateway loop | Runs inside its worker’s event loop. A token identifies the session owner, so another loop can hand it the socket and already-read bytes.[](source:web-owner) |
| Control and metadata threads | The control API handles mutations. The metadata provider performs blocking fetches away from relay work. Workers read published snapshots.[](source:startup) [](source:metadata) |
| Process-wide state | Holds admission counters, the replay cache and shared user policy accounting. Client transport state stays with the owner. |

The reactor drains readiness events, delivers deferred work and processes due deadlines. It can stop reading a socket by withdrawing read interest while still draining queued output.[](source:reactor)

## How does a TCP client reach the relay? {#tcp-entry}

@sequence id=tcp-flow title="Native ee admission and handshake"
| actor tcp-client | Telegram client | external |
| actor tcp-worker | TCP worker | backend | source:admission |
| actor tcp-auth | FakeTLS | security | source:hello |
| actor tcp-relay | Relay | backend | source:relay-choice |
| role security | Authentication |
| tcp-client | tcp-worker | TCP connect |
| tcp-worker | tcp-auth | ClientHello |
| tcp-auth | tcp-client | FakeTLS server flight | return |
| tcp-client | tcp-auth | obfuscated2 setup |
| tcp-auth | tcp-relay | Transport and signed DC | emphasis |

@steps id=tcp-flow-steps
| tcp-accept | TCP worker | Accept the socket if the listener has room. Connection, handshake and relay-buffer limits govern admission. | tcp-flow | tcp-worker |
| tcp-verify | FakeTLS | Parse the ClientHello, match the enabled user’s secret and check freshness and replay. A hello split across records can be reassembled. | tcp-flow | tcp-auth |
| tcp-decode | Relay | Decode the obfuscated2 setup. The accepted format and nonzero signed DC decide which route can carry traffic. | tcp-flow | tcp-relay |

| Other input | Result |
| --- | --- |
| Native `dd` enabled | A supported TCP client can start with obfuscated2 instead of a TLS-shaped handshake. It enters the same relay with the secure transport tag.[](source:raw) |
| Handshake rejected | The connection closes or follows the configured non-proxy fallback. It never acquires an authenticated Telegram route.[](source:hello) |
| Ordinary TLS for native WEB | With the WEB TLS frontend configured, the process can terminate real TLS. After the handshake it installs kTLS and hands the socket to the WEB gateway.[](source:web-tls) |

## How does one Middle-End writer carry many clients? {#middle-end}

@sequence id=me-flow title="A request and reply on a ready ME writer"
| actor me-client | Telegram client | external |
| actor me-relay | Relay | backend | source:relay-choice |
| actor me-writer | ME writer | backend | source:enqueue |
| actor me-peer | Telegram ME | external | source:reply |
| me-client | me-relay | Transport bytes |
| me-relay | me-writer | Payload and connection ID |
| me-writer | me-peer | RPC_PROXY_REQ | emphasis |
| me-peer | me-writer | Reply and connection ID | return |
| me-writer | me-relay | Route by connection ID | return |
| me-relay | me-client | Client transport reply | return |

@steps id=me-flow-steps
| me-decode | Relay | Decode client frames, attach to the exact signed DC pool and enqueue a logical request. | me-flow | me-relay |
| me-mux | ME writer | Build the ME message from the logical connection ID and payload. Include the user’s ad tag if configured, then stage the encoded bytes for a batched socket write. | me-flow | me-writer |
| me-response | Telegram ME | Return the reply on the same writer. mtdd identifies the client by connection ID and wraps the reply for its transport. | me-flow | me-peer |

Writers are long-lived TCP connections with their own ME handshake. Each worker keeps a separate pool for each signed DC: `2` and `-2` are different pools. The request path resumes once a usable writer is ready. Quick acknowledgements and remote close notifications also use the writer.[](source:enqueue) [](source:writers)

## When does traffic go Direct instead? {#direct-route}

The worker selects Direct for a signed DC allowed by configuration. It creates a separate upstream connection for that client using the direct DC table. It converts the client transport to the DC transport and wraps replies for the client again. Direct does not carry an ME ad tag.[](source:direct) [](source:relay-choice)

| Situation | Result |
| --- | --- |
| Direct enabled for the requested DC | Start a direct dial. Count a successful handshake only after the upstream connection succeeds. |
| ME selected and no exact signed DC route exists | Reject the session. A missing route does not select Direct or substitute a different DC. |
| Unauthenticated connection | May go to a non-proxy fallback endpoint. That path does not connect the client to a Telegram DC. |

@code source=relay-choice language=cpp

## How do writers scale and survive metadata changes? {#upstream-pools}

| Trigger | Worker response |
| --- | --- |
| First demand or startup warm-up | Keep a floor of one writer per active pool. Each wire connection negotiates its own ME session. |
| Client count or queue pressure grows | Raise the target within `me_connections_per_dc`. Creation also checks relay buffer space and process-wide slot policy. |
| A writer becomes idle | Stop attaching new clients to a scale-down candidate and wait for its sessions and queues to drain. |
| A serving writer dies | Close its bound clients with `me_lost`. Retry the writer slot with backoff and jitter; clients reconnect and start new sessions. |
| Endpoint list or ME secret changes | Bring up a successor before diverting new clients. The previous generation drains its existing clients until empty or its deadline. |
| A DC disappears | No successor is possible; the old pool drains. A temporary failure fetching metadata does not erase the last good snapshot. |

The provider reads Telegram HTTPS metadata or local files. The optional IPv6 list can fail independently of IPv4. `me_ipv6` controls preferred address family; consecutive failures can shift new dials to the other family. That choice still uses the same signed DC.[](source:metadata) [](source:writers) [](source:cutover) [](source:writer-loss)

The pool checks its scaling target every 10 seconds. A writer stays in its pool slot during retry; retry delay starts at 500 ms with exponential backoff and jitter. A replaced writer has a 300-second hard drain deadline. These timers apply to different events: scaling, failure and metadata cutover.[](source:writers)

## How does a WEB stream reach the same core? {#web-entry}

@sequence id=web-flow title="From browser bridge to a socketless stream"
| actor web-bridge | Browser bridge | frontend |
| actor web-gateway | WEB gateway | security | source:gateway |
| actor web-session | WEB session | backend | source:web-auth |
| actor web-core | Relay | backend | source:web-pipe |
| role security | Runtime entry |
| web-bridge | web-gateway | Bridge request |
| web-gateway | web-bridge | Page and bootstrap token | return |
| web-bridge | web-session | HELLO |
| web-session | web-bridge | WELCOME and session token | return |
| web-bridge | web-session | OPEN and DATA |
| web-session | web-core | Virtual stream and bytes | emphasis |
| web-core | web-session | Relay output | return |
| web-session | web-bridge | DATA within credit | return |

@steps id=web-flow-steps
| web-route | WEB gateway | Match the configured host and the user’s WEB capability. A valid capability can bootstrap a session; ordinary web requests go to a decoy. | web-flow | web-gateway |
| web-open | WEB session | Exchange HELLO and WELCOME. OPEN creates a logical stream under the session user; rejection closes that stream, leaving the session available. | web-flow | web-session |
| web-relay | Relay | Process obfuscated2 inside a socketless Client. The normal route choice, policy and buffer checks apply. The session carries output back to the bridge. | web-flow | web-core |

An external TLS frontend such as Caddy can forward HTTP to the gateway. In native TLS mode the process hands over a kTLS socket. The WEB session and its streams stay on one reactor in either deployment.[](source:web-tls) [](source:web-owner)

Valid WEB credentials on malformed requests receive a local error. Before forwarding ordinary traffic to the decoy, the gateway checks for matching credentials in the request so it does not pass them to that site. Disabling a user or rotating the secret ends the revoked WEB sessions.[](source:web-auth)

## What survives a WEB carrier failure? {#web-carriers}

In v2, the session is the durable in-memory state within the reconnect grace period. A carrier is the current channel for `BATCH` and `ACK`. Each sender retains its unacknowledged batches. The receiver tracks sequence progress and uses it to discard repeats and recover missing batches.[](source:carrier-v2)

| Carrier | What happens when it changes |
| --- | --- |
| WebSocket v2 | Reconnect with the last received sequence. The server sends the missing downlink and its uplink position. The bridge replays unacknowledged uplink. |
| HTTPS v2 | If configured, the bridge can continue over POST and long-poll with the same v2 positions. A run number prevents delayed requests from an old carrier taking over the session again. |
| WebRTC DataChannel | With build, server and browser support, the bridge negotiates ICE, DTLS and SCTP. It switches after the channel proves it can exchange ACKs. On failure it returns to WebSocket or HTTPS v2. |
| v1 compatibility | Losing a v1 WebSocket ends that session. HTTPS v1 has its own sequence and cursor rules and does not share v2 carrier state. |
| Striped WebSocket | An optional v2 mode sends batches over several sockets with in-order application by sequence. It cannot switch that session to HTTPS v2 or DataChannel.[](source:stripes) |

A new carrier can preserve logical streams only while the same session exists. Expired grace, revocation or a protocol error can end the whole session. Carrier recovery cannot restore a stream whose ME writer already closed.[](source:web-auth) [](source:https-owner) [](source:rtc-life) [](source:rtc-owner)

## What happens when a consumer is slower than its producer? {#backpressure}

| Boundary | Pressure signal | Effect |
| --- | --- | --- |
| TCP client → Relay | Pending input, rate limit or buffer pressure | Pause socket reads until there is room. Each client queue is bounded. |
| Relay → ME writer | Writer not ready or output at capacity | Hold pending requests. If an already decoded message would exceed the relay budget, close that logical client with backpressure. |
| Telegram → TCP client | Client output cannot drain | Use a bounded queue and write readiness. Continued pressure can end the affected relay. |
| Gateway → WEB stream | Relay consumes only part of the input | Retain the remainder and withhold `WINDOW` credit. The reactor later tells the gateway when input can resume. |
| WEB stream → Gateway | Client credit or downlink storage is exhausted | Stop producing for the session until credit or space returns. The v2 journal counts toward session downlink storage. |

`global_buffer_bytes` is an accounting budget for relay buffers divided across workers. It includes queue capacity; it is not an RSS ceiling. Kernel socket buffers, allocator overhead and control-plane memory have separate costs. `max_frame_bytes` limits frame assembly and `connection_queue_bytes` limits connection output.[](source:buffers) [](source:enqueue) [](source:web-pipe)

## How do policy changes reach open connections? {#control-plane}

The management API uses Bearer tokens from the environment, with separate scopes for administration, reads and metrics. It is separate from the public Telegram and WEB listeners. The exporter can use its own listener.[](source:startup) [](source:api)

| Change | Effect |
| --- | --- |
| Create, edit or rotate a user | Update the user store and publish a new revision. `If-Match` protects against stale writes; `412` means the submitted revision no longer matches. |
| Mutation returns `202` | The store has accepted the change. The runtime has not yet acknowledged it across the workers. |
| Disable, remove or rotate the secret | A worker applying the new snapshot closes connections for absent, disabled or obsolete user generations. WEB applies the analogous revocation. |
| Edit rate or quota policy | Rate changes reach open sessions. Expiry and quota are enforced at admission and checked again during service. A rate pause is not treated as ordinary client inactivity. |

Traffic usage persists separately from user configuration. Workers can share policy budgets while retaining per-connection rate state. This lets several flows share a limit without changing the user revision for every byte.[](source:revisions) [](source:policy)

## When is the service ready, and what can close a session? {#lifecycle}

| Event | Runtime behavior |
| --- | --- |
| Startup | Load config and users, start listeners and workers, obtain metadata and warm the ME pools. A listening port by itself does not prove readiness. |
| Ready worker | Has an enabled user, usable metadata and at least one authenticated ready ME writer. Connecting, handshaking and draining alone do not count as ready. |
| Client idle or handshake deadline | Defaults are 1,800 seconds of idle time and 15 seconds for the handshake. Where applicable, unfinished unauthenticated traffic follows the configured fallback. |
| EOF or planned retirement | Drain pending output where possible. Optional relay maximum age and shutdown each have separate limits. |
| Writer loss vs. WEB carrier loss | A lost writer closes its clients. A lost resumable carrier keeps the WEB session and its surviving streams until the grace period expires. |
| Shutdown signal | The primary reactor coordinates stop and workers drain within the configured shutdown window, 10 seconds by default. |

`/v1/ready` is a service signal. It does not certify every signed DC or any individual WEB carrier. Check the relevant pool or session metrics when only one route is failing.[](source:readiness) [](source:lifetime) [](source:api)

## Where are the trust and dependency boundaries? {#dependencies}

| Boundary | Assumption |
| --- | --- |
| Public client network | TCP and WEB inputs are untrusted. A native proxy secret or a WEB capability must identify the user before a Telegram stream is opened. |
| Deployment frontend | With external TLS termination, the frontend terminates HTTPS. Forwarded client addresses are valid only from a trusted frontend. Native TLS depends on Linux kTLS. |
| Telegram services | ME and direct DCs are upstreams. The metadata provider validates HTTPS when fetching configuration; local metadata files are an operator-controlled trust input. |
| Non-proxy site | TCP fallback and the WEB decoy are separate from Telegram upstreams. WEB routing keeps recognized credentials at the gateway. |
| Operator and host | Treat control API tokens, user credentials, TLS keys and persistent state as operator data. Linux provides `epoll`, `eventfd` and TCP. OpenSSL supplies crypto and TLS; libevent serves management HTTP. |
| Optional WebRTC | Browser support, reachable UDP and the `MTDD_WEBRTC` build are required for DataChannel. OpenSSL handles DTLS and usrsctp handles SCTP. |

mtdd handles the proxy transport. MTProto payload encryption between the Telegram client and Telegram stays in place. The code links on this page show the pinned `dev` revision and work as local source excerpts.[](source:web-owner) [](source:metadata) [](source:rtc-owner)

## Which signals narrow down a failure? {#observability}

| What the operator sees | Where to look next |
| --- | --- |
| TCP accepts but authentication fails | `mtdd_handshakes_total{result}` and `mtdd_handshakes_pending`. Separate failure, timeout and replay. Native WEB TLS has its own handshake counter. |
| Traffic stalls or closes under load | `mtdd_buffer_budget_refusals_total{kind}`, `mtdd_buffer_bytes{state}` and `mtdd_relay_closes_total{reason}`. Compare pressure on accept, client reads and ME dials. |
| One DC is unavailable | Compare `mtdd_me_pool_ready`, `mtdd_me_pool_target`, `mtdd_me_bound_clients` and `mtdd_me_ping_rtt_us` for that DC. For Direct check `mtdd_direct_connect_fail_total`. |
| WEB reconnects but does not recover | Compare `mtdd_web_sessions{carrier}`, `mtdd_web_ws_resumes_total`, `mtdd_web_https_resumes_total` and `mtdd_web_session_ends_total{reason}`. |
| WebRTC never becomes the carrier | Compare offers, established channels and `mtdd_web_rtc_setup_failures_total{reason}`. A live WebSocket or HTTPS session can still carry traffic. |
| A management change appears delayed | Compare the response status and user revision with runtime state. A `202` is pending apply; a `412` requires a fresh revision. |

`/v1/status` gives a point-in-time summary. `/metrics` supplies Prometheus counters and gauges. Look at changes over time for counters and segment by DC, carrier or close reason where the metric exposes it.[](source:metrics) [](source:api)
