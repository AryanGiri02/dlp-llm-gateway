# Stages

The project is built in three stages on the same interfaces. Each later stage
adds adapters or features without changing earlier behaviour.

## V0: walking skeleton (merged into `main`)

- Data contracts, field policy with coverage checks, structured protection,
  scoped token store, strict tool-call rehydration and safe tracing.
- The gateway wrapper with the four PDF arguments, and the stand-in three-step
  agent with fake HR tools.
- Free text is not scanned. Tests pin this, and it remains the behaviour when no
  detector is passed.

## V1: submission (merged into `main`)

- Free-text protection through the optional keyword-only `detector=`: local
  patterns, a Presidio adapter that runs offline, a composite detector, and the
  known-value sweep.
- Acceptance tests for F1-F7 and AC1-AC8 on the composed stack, with canary
  checks across model inputs, traces, stdout, stderr and logs.
- Interactive CLI demo: `python -m dlp_gateway.demo`.
- `pyproject.toml` with pinned optional dependencies, and this documentation.

## V2 and V2.1: optional extensions (this version)

Built behind the existing Protocols; the default path is unchanged and offline:

- Shared `TokenStore` contract tests, run against every store.
- A Redis-compatible token store (`redis_store.RedisTokenStore`) with optional
  idle expiry. Evidence: fake-backed (an in-process fake of redis-py 8.2.1).

Deferred, not built:

- The rest of the real-server proof for the Redis store: the live latency
  probe and the final sweep. One opt-in live run is recorded (64/64 passed,
  see [design.md](design.md#recorded-live-run)).
- A two-process proof for the Redis store.
- An atomic Redis delete (a deletion marker checked by a Lua script or a
  `WATCH` transaction), so a write racing `delete_scope` cannot keep raw values
  when `idle_ttl_ms` is off.
- A production trace sink adapter.
- A local browser UI (it needs the gateway extracted into a service first).
- Streaming and async support.
- Inactivity expiry for the in-memory store.

Out of scope in every stage: LLM-based PII detection, deployment, malicious
insider protection and encryption at rest.
