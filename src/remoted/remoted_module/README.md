# remoted module (C++ worker bridge)

A self-contained C++17 module that `remoted` launches in its own thread, receiving a
configuration struct to initialize itself. It mirrors the pattern `modulesd` uses for
`inventory_sync` / `vulnerability_scanner`, but integrates via **direct link** (like
`router`) instead of `dlopen`, and passes configuration as a **typed C struct** instead of
a serialized `cJSON`.

This is the isolation boundary between remoted's C code and C++: everything under this
directory is C++, and the only file remoted's C sources include is
[`include/remoted_module.h`](include/remoted_module.h).

## Layout

```
remoted_module/
├── include/                        # public surface (the only C↔C++ contact)
│   ├── remoted_module.h            # C-ABI: config struct + start/stop
│   └── remotedModule.hpp           # public C++ Singleton facade
├── src/
│   ├── remotedModule.cpp           # extern "C" shims + facade delegation + log sink definition
│   ├── remotedModuleFacade.hpp     # worker thread + lifecycle; owns the HTTP server + auth + endpoints
│   ├── auth/                       # ns remoted::auth — framework-agnostic AES-CMAC auth (see below)
│   ├── http_server/                # ns remoted::http — transport-agnostic HTTP(S) sub-layer (see below)
│   └── endpoints/                  # ns remoted::endpoints — endpoint contract + auth gateway (see below)
├── test/unit/                      # GoogleTest tests (C-ABI black-box + HTTP server + auth + gateway)
└── tools/
    └── send_stateless.py           # CLI to sign + POST /stateless for manual/E2E testing (see below)
```

Each internal concern is a folder under `src/` (namespaced, PRIVATE, reachable by prefix —
`"auth/...`", `"http_server/...`", `"endpoints/...`" — since `src/` is on the include path). New
endpoints get their own folder under `src/endpoints/<name>/`.

## HTTP(S) server sub-layer (`src/http_server/`)

Transport only. The module exposes an HTTPS endpoint behind a **transport-agnostic interface** so
the underlying library (today RESTinio, likely `Boost.Beast + Boost.Asio` later) can be swapped
without touching any registered endpoint.

```
src/http_server/
├── IHttpServer.hpp          # neutral interface + types (Method/HttpRequest/HttpResponse/
│                            #   IHttpResponder/HttpServerConfig). No transport types leak here.
├── inFlightBudget.hpp       # global in-flight byte budget + RAII Reservation (backpressure/429)
├── httpServerConfig.hpp/.cpp# buildHttpServerConfig(): C-ABI struct -> HttpServerConfig (+ fallbacks)
├── httpServerFactory.hpp    # makeHttpServer() -> the single transport swap point
└── RestinioHttpServer.hpp/.cpp # RESTinio + OpenSSL implementation (PImpl hides RESTinio in the .cpp)
```

- **Endpoint registration:** `addRoute(Method, path, handler)` before `start()`.
- **Async handlers (non-blocking I/O threads):** a raw handler is
  `void(std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder>)`. Each request is
  dispatched to a bounded worker pool with a **deferred response**, so RESTinio's I/O threads never
  block on slow handler work (disk, calls to other APIs). A handler may respond inline or capture the
  request and responder, offload the blocking work, and call `responder->send(...)` later from any
  thread. The request is a `shared_ptr<const>` so it can travel across deferred pipeline stages;
  keeping it alive keeps its in-flight byte reservation charged (see below).
- **Memory management (layered):** the worker-pool queue is unbounded on its own, so three layers
  bound memory:
    1. **In-flight byte budget** — the transport reserves each request's payload (`body + a small
       per-request overhead`) against a global budget *before* handing it to the worker pool. When
       the budget is exhausted the request is shed with **`503 Service Unavailable` + `Retry-After`**
       (server-capacity load-shedding, not per-client rate-limiting) instead of queueing, giving the
       backpressure the raw asio pool lacks. The reservation is an RAII token living in the request's
       shared context alongside the single payload copy; it is released the instant the context's
       last owner drops it. The **handler controls that**: dropping the request shared_ptr (or calling
       `AuthenticatedRequest::payload.release()`) frees the payload buffer AND the reservation together
       — even while a deferred reply is still outstanding, since the responder no longer co-owns the
       buffer (see *Single-copy payload*). Configured via remoted (`max_inflight_bytes`). Routes
       registered with `countAgainstBudget=false` (the liveness `GET /`) are **exempt**, so the probe
       stays `200` under memory pressure instead of being shed (which would make an LB pull the node).
    2. **`maxBodySize`** — per-request read-phase cap (RESTinio rejects an oversized `Content-Length`
       early by closing the connection). *Note:* RESTinio 0.7.9 has no dynamic pre-body hook, so the
       budget is charged once the body is already buffered; `maxBodySize` is what bounds a single
       request's peak.
    3. **`maxParallelConnections`** — bounds simultaneous connections, so the read-phase peak (bodies
       still arriving, before they reach the budget) is bounded by `maxParallelConnections *
       maxBodySize`.
    4. **Deferred-work limiter** (`max_deferred_requests`) — a **count**-based sibling of the byte
       budget (`downstream/deferredWorkLimiter.hpp`) that bounds how many requests are **parked
       awaiting a downstream service**. A `Slot` is acquired before forwarding and held (RAII) until
       the reply is sent; when full, the endpoint sheds with the same **`503 + Retry-After`**. This is
       the second phase of a two-phase backpressure: the byte budget covers *receive + send* (and is
       released once the payload has been sent), the deferred limiter covers *the wait*.
- **Single-copy payload + early release:** the payload is copied exactly **once** — into the shared
  `RequestContext`. RESTinio's original buffer is freed on the I/O thread right after (the responder
  is a pre-created `response_builder` that no longer holds the request handle), the auth middleware
  streams the AES-CMAC **without buffering** the body, and `AuthenticatedRequest::payload` is a
  zero-copy `string_view` into that single copy (kept alive by a keep-alive to the context). A
  handler can therefore **forward the payload, release it + its budget, and still reply later**:
  `payload.release()` (or dropping the request) drops the buffer + reservation while the responder
  survives to answer the agent when a downstream service responds. The small identity fields
  (`agentId`, `method`, `requestTarget`) are owned, so they outlive an early release.
  > Because the byte budget is released at forward, a request *parked waiting on a downstream service*
  > no longer counts against `max_inflight_bytes` — the **deferred-work limiter** (above) is what
  > bounds that phase.
- **Configuration** (via the C-ABI struct; each numeric field falls back to a built-in default when
  `<=0`): `port`, `certificate_path`, `private_key_path`, `io_threads`, `http_worker_threads`,
  `max_inflight_bytes` (bytes; default 256 MiB), `max_parallel_connections` (default 512),
  `max_deferred_requests` (default 256) and `retry_after_seconds` (default 2). The
  memory-management fields come from remoted's config **only** — deliberately not env-driven.
  The transport clamps the budget up to at least one max-size request so a too-small value can't
  reject everything.
  Legacy environment overrides (transport/TLS knobs only, slated for deprecation):
  `WAZUH_REMOTED_HTTPS_{ADDRESS,PORT,IO_THREADS,WORKER_THREADS,MAX_BODY_SIZE,CERTIFICATE,PRIVATE_KEY}`.
- **Restart-friendly bind:** the RESTinio acceptor sets `SO_REUSEADDR`
  (`acceptor_options_setter`), so a manager restart rebinds the port immediately instead of
  failing with `EADDRINUSE` while the previous socket lingers in `TIME_WAIT`.
- **Swapping the library:** implement a new `IHttpServer` and return it from `makeHttpServer()`;
  nothing else changes.

## Endpoints (`src/endpoints/`)

Ties the transport and the auth layer together and defines the endpoint contract; future endpoints
each get a folder here.

```
src/endpoints/
├── endpoint.hpp             # shared contract: type aliases (Method/HttpResponse/IHttpResponder/
│                            #   AuthenticatedRequest) + the async AuthenticatedHandler typedef
└── authGateway.hpp/.cpp     # runs the auth middleware, then hands the verified request + responder
                             #   to the endpoint handler
```

- **Endpoint handler (async):**
  `using AuthenticatedHandler = std::function<void(std::shared_ptr<const remoted::auth::AuthenticatedRequest>, std::shared_ptr<IHttpResponder>)>;`
  It runs on the worker pool after auth succeeds and **owns delivering the response** — inline or
  later (async), by calling `responder->send(...)` exactly once. The verified request is a
  `shared_ptr<const>` so the handler can retain it across deferred stages; its body is a zero-copy
  `payload.bytes()` view, and `payload.release()` frees the body + byte budget early (keeping the
  responder) once it has been forwarded — see *Single-copy payload* above.
- **`AuthGateway`** owns one `AuthMiddleware` and exposes
  `addAuthenticatedRoute(IHttpServer&, Method, path, AuthenticatedHandler)`. It registers a raw
  async route whose worker-thread body runs the full validation (`beginSession → update → finish`,
  always synchronous — AES-CMAC over CPU, off the I/O threads), maps any `AuthError` through
  `publicErrorFor()` to the client status/message on failure, and on success calls the handler with
  the verified `AuthenticatedRequest` and the responder. The facade registers a **dummy
  `POST /stateless`** this way: it acquires a deferred-work slot (`503 + Retry-After` when full),
  then validates the request (auth only) and answers `200` **without** parsing the H/E payload or
  ingesting anything; `400`/`401`/`413` come straight from the gateway.
- **Handler exceptions → 500:** if an endpoint handler throws, the gateway catches it, logs a
  warning and answers `500` (`{"error":"Internal server error","code":500}`), so an exception never
  escapes onto the worker-pool thread (which would `std::terminate`). The responder's send-once
  guarantee makes the 500 a no-op if the handler had already replied.

## Planned: deferred forwarding (async UDS) — `src/downstream/`

Several endpoints will process a request, forward it to another service over a Unix-domain HTTP
socket, and reply to the agent once that service answers. The confirmed first target is the engine's
event ingress — `queue/sockets/queue-http.sock`, `POST /events/enriched` (HTTP over UDS; replies
`200` accepted / `400` bad batch / `500` orchestrator down) — and a `/stateless` body already **is**
the H/E batch it expects, so the forwarder is near pass-through with auth in front.

Only `deferredWorkLimiter.hpp` exists today; the rest is designed but not yet implemented:

- **`IDownstreamClient`** (interface) — `sendAsync(request, bodyKeepAlive, onComplete)`. Chosen tech:
  **async on standalone Asio** (`asio::local::stream_protocol`), request framed by hand, response
  parsed with the vendored **llhttp**. It is the only option that (a) frees the payload the moment the
  **send** completes (not the round-trip), (b) parks **no** thread per in-flight request (one small
  `io_context` serves thousands), and (c) sends **zero-copy** from our single buffer. The client holds
  `bodyKeepAlive` only until the write completes, then drops it → the payload + byte budget are freed.
- **`DeferredForwarder`** — acquires a `DeferredWorkLimiter::Slot` (→ `503 + Retry-After` when full),
  calls the client, and on completion maps the downstream result to the client response via a
  per-endpoint mapper, then replies and releases the slot. Default mapper: send/connect/timeout →
  `503 + Retry-After`; downstream `2xx` → `202 Accepted`; `4xx` → `4xx` (neutral body); `5xx` →
  `503 + Retry-After`.
- **Lifecycle**: the async client owns its own `io_context` + thread(s) (RESTinio keeps its loop
  private), started/stopped with the module. The builder-only responder is thread-safe, so the reply
  is delivered from the client's completion thread.

## Agent<->manager auth middleware (`src/auth/`)

Framework-agnostic implementation of the agent<->manager request authentication protocol:
canonical request construction, incremental AES-CMAC, timestamp window and constant-time
comparison. `authTypes.hpp` holds the shared contract (`AuthenticatedRequest`/`Payload`/`AuthError`/
`publicErrorFor`/`AuthConfig`) and `iAgentKeystore.hpp` the key-lookup interface; `authMiddleware`,
`cmac`, `keystore` are the implementation. It knows nothing about RESTinio or sockets
-- the `AuthGateway` (in `endpoints/`) is the only adapter between it and our transport. Depends on
OpenSSL (linked into `remoted_module`). The middleware **streams** the AES-CMAC and never buffers the
body: the verified body is exposed as a zero-copy `Payload` view that the `AuthGateway` attaches from
the transport's single request buffer.

Unit tests under `test/unit/` (`cmac_test.cpp`, `authMiddleware_test.cpp`,
`keystore_test.cpp`); `authMiddleware_test.cpp` exercises `AuthMiddleware` against a
scratch `client.keys` file it writes to `/tmp`, through `Keystore` -- there is no
in-memory stand-in.

**Agent key lookup:** `Keystore` reads `etc/client.keys` directly and parses it
the same way the manager's own `OS_ReadKeys()` does (id/name/ip/key columns, `#`/`!`-marked removed
entries skipped), independent of remoted's C `keystore`. This was a deliberate choice over reaching
into remoted's live `keystore`: remoted loads it in `W_ENCRYPTION_KEY` mode (see `secure.c`), which
never keeps the raw pre-shared key in memory -- only a derived key for the legacy message cipher --
so the raw key needed for signing has to come from the file itself. The key column is treated as
lowercase hex and hex-decoded as-is (no further derivation); it must decode to 16, 24 or 32 bytes to
work as an AES-CMAC key. client.keys has no "disabled but present" state -- a removed entry is simply
absent -- so `AuthError` has no separate inactive-agent case; an unknown and a removed agent are
indistinguishable and both resolve to `AuthError::UnknownAgent`.

## Contract

```c
void remoted_module_start(full_log_fnc_t callbackLog, const remoted_module_config_t* configuration);
void remoted_module_stop(void);
```

- `start()` launches the worker thread and returns immediately; the module owns the thread.
- `stop()` signals the worker (atomic flag + condition_variable) and joins it. Safe to call
  when never started.
- All exceptions are caught at the `extern "C"` boundary — nothing throws into C.
- Logging is routed back into remoted's `ossec.log` via the `full_log_fnc_t` callback
  (remoted passes `mtLoggingFunctionsWrapper`) and the `LOGFN_*` macros.

## Integration in remoted

- Build wiring: `add_subdirectory(remoted_module)` + `remoted_module` added to
  `target_link_libraries(remoted_lib ...)` in `src/remoted/CMakeLists.txt`.
- Lifecycle: `HandleSecure()` (in `src/remoted/src/secure.c`) builds a
  `remoted_module_config_t`, calls `remoted_module_start(...)`, and registers
  `remoted_module_stop` with `atexit`.

## Tests

Unit tests (built when `UNIT_TEST` is enabled) live in `test/unit/`: `remotedModule_test.cpp`
(C-ABI black-box), `httpServer_test.cpp` (transport config incl. in-flight-budget/max-connections
resolution + responder contract incl. a shared request surviving a deferred handler),
`inFlightBudget_test.cpp` (reserve/release accounting, exhaustion, RAII move-once, disabled mode,
concurrency), `deferredWorkLimiter_test.cpp` (count-based limiter: acquire-to-capacity, RAII/move
release, disabled mode, concurrency), `payload_test.cpp` (zero-copy `Payload`: view validity,
keep-alive pinning, explicit `release()` + RAII), `authGateway_test.cpp` (gateway: 400/401 paths, valid-auth success + payload
view, payload outliving dispatch + release keeping metadata, handler-exception → 500), plus the auth
core `cmac_test.cpp`, `authMiddleware_test.cpp`, `keystore_test.cpp`.

```bash
ctest --test-dir <build> -R remoted_module_utest -V
```

### Manual / end-to-end (`tools/send_stateless.py`)

Signs and sends `POST /stateless` requests exactly as `AuthMiddleware` expects (AES-CMAC over the
canonical byte sequence, agent key read straight from `client.keys`). Requires
`pip install requests cryptography`.

```bash
python3 tools/send_stateless.py            # one valid signed request -> 200
python3 tools/send_stateless.py --tamper   # modified body -> 401 (InvalidMac)
python3 tools/send_stateless.py --all      # every success/failure scenario with expected codes
# options: --url (default https://127.0.0.1:9443), --agent-id, --body, --client-keys
```
