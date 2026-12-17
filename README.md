# DLP LLM Gateway

A data-loss-prevention wrapper for LLM calls. It sits between an agent and its
model and makes sure the model provider and the tracing pipeline see
placeholders instead of personal data, while downstream tools still receive the
real values. It implements the take-home interface:

```python
def model_call(messages, tools) -> {"content", "tool_calls": [{"id", "name", "arguments"}]}
def gateway(model_call, policy, store, trace_sink) -> wrapped(messages, tools, ctx)
# ctx = {"tenant_id", "session_id", "run_id"}
```

By default everything runs locally on synthetic data: no hosted model, no API
key, no network call at runtime and no real personal data. One optional V2
path, described below, can connect to a Redis-compatible server; it is not used
unless you turn it on.

## What it does

- **Field-level policy from config.** Every field of every tool's arguments and
  results has an explicit `strip`, `tokenize` (with a category) or `allow` rule.
  A field with no rule, or a payload whose shape drifts, is rejected.
- **Scoped tokens.** Sensitive values become placeholders such as
  `[NAME_1_K7P4D2]`. The same value in the same tenant + session always gets the
  same token, and different values get different tokens. The random tag makes
  another scope's placeholder unresolvable.
- **Free-text protection (V1).** With a detector, system, user and assistant text
  and plain-text tool results are scanned by local regex patterns, a local rule
  for names placed in an emergency-contact slot, and Microsoft Presidio; values
  the session has already tokenized are found again exactly.
- **Rehydration before the action.** Placeholders in the model's tool calls are
  replaced with real values only after the response has been traced, and only
  from the caller's own scope. One unknown or foreign placeholder rejects the call.
- **Safe tracing.** Trace events hold the protected payload, category counts and
  an unresolved count. They hold no tenant or session ids and no raw values.
  The gateway itself logs nothing.

See [docs/architecture.md](docs/architecture.md) for the design,
[docs/security.md](docs/security.md) for boundaries and limitations, and
[docs/stages.md](docs/stages.md) for the V0/V1/V2 plan.

## Requirements

- Python **3.12 or newer** (the code uses `type` statements). The macOS system
  `python3` 3.9 will not work.
- Core and tests: standard library only.
- Optional free-text engine (the `presidio` extra): presidio-analyzer 2.2.366,
  spaCy 3.8.21 and the spaCy English model en_core_web_sm 3.8.0. All are MIT
  licensed and run locally.
- Optional: redis-py 8.2.1 (the `redis` extra, MIT) and a Redis-compatible
  server such as Valkey (BSD-3-Clause). Neither is installed or needed for the
  default run.

## Quick start (standard library only)

```bash
PYTHONPATH=src python3.12 -m unittest discover -s tst -t . -v
```

This runs the whole suite. Tests that need Presidio are skipped when it is not
installed. No key, network or setup is needed.

## Optional: install the local Presidio engine

Installing needs network once. After that, everything runs offline. The
`presidio` extra pins presidio-analyzer and spaCy, and installs the English model
from its official spaCy release wheel. Transitive packages are not locked.

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[presidio]'     # or: uv pip install -e '.[presidio]'
```

Then run the full suite again; the real-engine tests now run too:

```bash
python -m unittest discover -s tst -t . -v
```

At runtime `PresidioDetector.from_spacy_model()` never downloads a model, sets
`TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS=""` (unless you set it) so Presidio's email
check uses its bundled suffix list instead of fetching one, and raises the
`presidio-analyzer` logger to WARNING because its DEBUG output contains raw text.

## Interactive demo

```bash
python -m dlp_gateway.demo          # inside the venv above
```

It needs the Presidio extra and model. Without them it prints a fixed install
message and exits with code 2 (the message names the generic install commands;
the pinned route is the `presidio` extra above). Type a request such as
`Please make my manager my emergency contact.`, then `exit`.

For each request the demo runs the stand-in agent through the real gateway and
prints: what you typed, the protected model input, the tokenized tool call,
what the local fake HR tool received (real values, labelled as the local
boundary), the safe trace, the status from the tool result, and a leak check.
It never prints token mappings or the over-fetched hidden fields. On `exit` it
deletes the session's token mappings. If a value ever got through, the leak
check prints `FAIL` and the demo exits with code 1.

## Using the gateway

```python
from dlp_gateway.detector import CompositeDetector, ContactNameDetector, PatternDetector, PresidioDetector
from dlp_gateway.gateway import gateway
from dlp_gateway.policy import FieldPolicy, ToolContract
from dlp_gateway.store import InMemoryTokenStore
from dlp_gateway.trace import InMemoryTraceSink

policy = FieldPolicy.from_config(policy_config, ToolContract.from_config(contract_config))
wrapped = gateway(
    model_call, policy, InMemoryTokenStore(), InMemoryTraceSink(),
    detector=CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector.from_spacy_model()),
)
response = wrapped(messages, tools, {"tenant_id": "t1", "session_id": "s1", "run_id": "run-1"})
```

`detector=` is optional and keyword-only. Without it the gateway runs in V0 mode:
structured data is protected, free text is not scanned, and any store with V0's
`get_or_create`, `resolve` and `delete_scope` works. With a detector the store
must also implement `known_values(scope)` (`store.KnownValueTokenStore`), or
`gateway(...)` raises `GatewayError("invalid gateway configuration")` before any
call. A complete example
policy is in [`tst/acceptance_policy.json`](tst/acceptance_policy.json), and the
same rules are in `dlp_gateway.demo.DEMO_POLICY`.

## Optional: shared token store (Redis-compatible)

`RedisTokenStore` implements `TokenStore` and `KnownValueTokenStore` on a
Redis-compatible server, so it also works with `detector=` and several gateway
processes can share one session's tokens.

```bash
python -m pip install -e '.[redis]'
```

```python
import os

from dlp_gateway.redis_store import RedisTokenStore

# The URL carries the password: read it from the environment, never from code.
store = RedisTokenStore.from_url(os.environ["DLP_REDIS_URL"], idle_ttl_ms=3_600_000)
```

For a local server, `DLP_REDIS_URL` can be `redis://127.0.0.1:6379/0`. Keep
real URLs out of code, shell history and logs.

- **`idle_ttl_ms`.** `None` (the default) means no expiry. Otherwise it must be
  an integer from 1,000 to 2,592,000,000 ms (30 days). `get_or_create`,
  `resolve` and `known_values` refresh it; `delete_scope` never does. **Every
  instance sharing a server must use the same value.** Set it whenever more
  than one instance can write to a session (see the delete race below).
- **Bounded waits.** Each store instance holds one lock across its network
  calls, so while one call waits on a slow server, every other session using
  that instance waits too. `from_url` therefore passes its own limits to
  redis-py instead of redis-py's defaults: `socket_timeout=2.0` and
  `socket_connect_timeout=2.0` seconds (each above 0 and at most 30) and
  `retries=1` (0-3, re-sent with no backoff). These limits bound each socket
  wait and each attempt, not the total time of a call. A server that accepts
  the connection and then never replies fails a call closed after about
  `(retries + 1) × socket_timeout`, about 4 seconds with the defaults (measured
  on a loopback socket, not a real server). A server that never accepts the
  connection is bounded the same way by `socket_connect_timeout`. A server that
  answers slowly, but each time within `socket_timeout`, can make one call take
  much longer, because a call makes up to five round trips plus the connection
  handshake and each wait restarts the timeout. Name lookup (DNS) happens
  before the connect timeout applies, so a stalled resolver is not bounded by
  it; an IP address avoids the lookup. The URL query string must not set
  `socket_timeout`, `socket_connect_timeout`, `timeout`, `retry`,
  `retry_on_timeout` or `retry_on_error`, because redis-py would let them
  override these limits; such a URL is rejected. A client you build and inject
  yourself keeps its own limits: a plain `redis.Redis()` makes up to 11
  attempts with backoff, which with its 5-second timeouts is about a minute
  when the server never replies (derived, not measured at 5 seconds).
- **Errors.** Invalid limits, a bad URL, a missing `redis` package and every
  client or reply failure raise `TokenStoreError` with a fixed message and no
  chained exception. A misspelled option is a normal Python `TypeError` naming
  only the option.
- **Delete race and retention.** `delete_scope` is a check followed by a delete,
  not one transaction. If another instance writes to the same session while it
  is being deleted, that write can recreate the session's key and its raw
  value. With `idle_ttl_ms` set, that key expires after the idle time. Without
  it, the raw value stays on the server until someone deletes it, even though
  the session was closed. Old placeholders are never re-bound to another value,
  and no other session can read the data. A real fix (a deletion marker checked
  atomically by a Lua script or a `WATCH` transaction) is deferred.
- **Permanent keys.** The tag set and the per-tag counter keys are never deleted
  or expired, so a placeholder can never be re-bound to another value. They use
  roughly 100-200 bytes per session, kept forever (an estimate).
- **Retries are safe.** A re-sent write is verified by reading it back, so
  redis-py re-sending a command after a connection error cannot bind a token
  twice.
- **Deployment.** The server holds raw values, so it is part of the trust
  boundary. For one host, bind it to `127.0.0.1`. Several hosts sharing one
  server need TLS (`rediss://` URLs), a dedicated ACL user with a strong
  password instead of the `default` user, and a private network with the port
  allowed only from the gateway hosts, never from the internet. redis-py 8.2.1
  requires a valid certificate and checks the host name by default. Its URL
  query could turn both off, so `from_url` rejects a URL that sets
  `ssl_cert_reqs`, `ssl_check_hostname` or `ssl_exclude_verify_flags`; other
  TLS options, such as `ssl_ca_certs` for a private CA, pass through. TLS is
  tested only by the opt-in live check (one recorded run on Upstash); no
  multi-host setup is tested.
- **Logging.** The adapter never logs. redis-py's own DEBUG records for a failed
  call include the server host, so `from_url` raises the `redis` logger to INFO
  (a stricter level you set is kept). If you inject your own client, keep the
  `redis` logger at INFO or higher yourself. One redis-py WARNING is not hidden
  by this: when the server or a proxy in front of it does not support the
  `HELLO` command (RESP3), redis-py 8.2.1 logs "Server/proxy at host:port does
  not support HELLO" and falls back to RESP2. It names the host and port, never
  the password, values or tokens. Use a server that supports `HELLO` (Redis 6
  or later, or Valkey), or filter that record in your logging setup. `from_url`
  does not set `protocol=2`, the switch redis-py suggests, because the adapter
  and its fake are checked only against redis-py's default protocol.
- **Evidence:** the shared store contract, races and expiry tests run against an
  in-process fake that models redis-py 8.2.1 reply types and signatures. The
  opt-in live check (next section) has been run once against a free Upstash
  database over TLS, and its 64 tests passed (see "Recorded live run"). No
  multi-process run is part of this repository's evidence, and live latency
  was not measured.

## Optional: live Redis check

An opt-in check runs the merged `RedisTokenStore` against a real server over
TLS. It is off by default: the live modules (`tst/live_redis.py`,
`tst/live_redis_store.py`, `tst/live_redis_latency.py`) have no `test*` name,
so normal test discovery never collects them as test modules, and every live
test skips unless you opt in. Only `tst/live_redis_store.py` holds live tests,
and discovery never imports it. The offline tests in
`tst/test_live_redis_harness.py` import the other two modules (which open no
connection and do not import redis-py) and check the harness on the fake with
no network. One live run is recorded under "Recorded live run" below.

What it runs:

- All seven shared `TokenStore` contract mixins, without expiry and with
  `idle_ttl_ms=60000` (52 tests), each store built through `from_url`.
- Live-only cases: TLS settings before the first command; `redis://` and
  certificate-check-off URLs refused before any socket; a wrong password
  failing closed with no host or password in the error, traceback or logs
  at the production INFO level; races between separate instances; idle expiry
  with a 2-second TTL; the permanent counter and tag keys; and prefix-scoped
  cleanup.
- A latency probe (`python -m tst.live_redis_latency`) that prints p50, p95,
  p99, max and mean per operation, and measured round trips next to the count
  expected from the code (a `get_or_create` hit is 2 round trips).

**Provider.** Use a free [Upstash](https://upstash.com/docs/redis/overall/pricing)
Redis database: TLS is always on there. Redis Cloud's free plan does not offer
TLS, and this check refuses anything but `rediss://`. Upstash is a
Redis-compatible service, not Redis itself, so a pass shows the adapter works on
a hosted Redis-compatible service over TLS. A local Valkey or Redis server with
TLS on `127.0.0.1` is the fallback for telling an adapter bug from a provider
difference; pass its private CA with `?ssl_ca_certs=<path>`.

**Free-tier limits** (Upstash pricing and FAQ pages, read 2026-12-18): one
free database per account, 250 MB, 500K commands a month (`PING`, `HELLO` and
`AUTH` are not counted), 10 GB bandwidth a month. Commands over the monthly
quota return an error; nothing is charged. A free database with no requests for
about 30 days is deleted. Adding a credit card upgrades the database to
pay-as-you-go, so do not add one.

**Command budget.** Counted on the in-process fake with the defaults, one full
run (the live test module plus the latency probe with `--samples 200`) sends
about 51K commands if the provider does not bill `MULTI` and `EXEC`, or about
78K if it does: the test module about 33K or 52K, the probe about 18K or 26K.
`PING`, `HELLO` and `AUTH` are not included. Every phase is bounded by call
count, not time, so the count does not depend on round-trip time (a few
fail-closed refusals in the race test can shift it slightly). That is about 9
full runs a month in the first case and about 6 in the second. Whether Upstash
bills `MULTI` and `EXEC` was not checked; read the console's real count after
the first run. The console readings from the recorded run are under "Recorded
live run"; they do not settle this question.

**Setup (account owner only, in your own terminal).** Never paste the URL or
password into a chat, file, issue, commit or screenshot.

1. Sign up at the Upstash console without a card. Create one Regional Redis
   database for this check only, with no read regions and eviction off
   (eviction could drop the permanent counter keys).
2. Copy its TCP TLS URL (`rediss://...`).
3. Read it without echo or shell history, opt in and run:

   ```bash
   read -rs DLP_REDIS_LIVE_URL && export DLP_REDIS_LIVE_URL DLP_REDIS_LIVE=1
   PYTHONPATH=src:. python -m unittest -v tst.live_redis_store
   PYTHONPATH=src:. python -m tst.live_redis_latency --samples 200
   PYTHONPATH=src:. python -m tst.live_redis sweep
   unset DLP_REDIS_LIVE_URL DLP_REDIS_LIVE
   ```

   The race test prints one line of counts (`M4: ... calls, ... fail-closed
   refusals, ... deletes, ... tokens`); include it in the summary.

4. Share only the printed summary. Optionally reset the password afterwards.

**Failure behaviour.**

- Not opted in (`DLP_REDIS_LIVE` unset, empty or `0`): every live test skips
  with one fixed reason and nothing connects.
- Opted in but misconfigured (any other flag value, no URL, a URL that is not
  `rediss://`, or no `redis` package): the run errors with fixed text instead of
  skipping, so it can never pass silently.
- Server unreachable, wrong password or quota exceeded: tests fail with the
  adapter's fixed `TokenStoreError` text. Cleanup still runs; if it cannot reach
  the server, keys that already got the backstop expire within 15 minutes, and
  the sweep lists and removes the rest by run prefix later (the latency probe
  prints its prefix). The host is never printed: the live runs hold the
  `redis` logger at ERROR, so redis-py's warning for a server without `HELLO`
  (which names the host and port) is not shown. A failed run may be repeated
  once; record both results.
- In the write-against-delete race, a `get_or_create` can fail closed with
  `token store integrity check failed` (see
  [docs/security.md](docs/security.md#known-limitations)). The race test runs a
  fixed 4 x 300 calls with 40 deletes paced by writer progress, counts these
  refusals, and fails if a token is ever bound to two values or if any value
  lacks one shared token once the deletes stop.

**Data, prefixes and cleanup.** Only synthetic values are written
(`tenant-live`, `session-<n>`, `zz-person-<n>@example.test`). Every store uses
its own prefix, `dlpv21-<UTC yyyymmddHHMM>-<8 hex>`. After each test, cleanup
gives every key under that prefix a 15-minute backstop expiry, deletes the keys
(including the permanent counter and tag keys) and fails if any is left.
Cleanup never touches any other prefix. `python -m tst.live_redis sweep` lists
keys left under any `dlpv21-*` run prefix by a killed run. `--delete` removes
only prefixes whose UTC stamp is at least 60 minutes old
(`--min-age-minutes N` changes this), so a run in progress is kept.

**Recorded live run.** The account owner ran the live test module once, at
commit `9627b69`, against a free Upstash database over TLS, and
shared only the printed summary.

- Command: `PYTHONPATH=src:. python -m unittest -v tst.live_redis_store` (the
  second line of setup step 3), using a virtual environment with redis-py
  installed. The Python and redis-py versions were not recorded with the
  result.
- Result: `Ran 64 tests in 288.430s`, then `OK`. Because the run passed, the
  module teardown also found no keys left under that run's own prefixes.
- Race counts: `M4: 1177 calls, 23 fail-closed refusals, 40 deletes, 331
  tokens`. The 1,177 successful calls plus 23 refusals make up the fixed 4 x
  300 writer calls, and no token was bound to two values.
- Console: the Upstash console showed about 55K commands for the month after
  the run, and about 64K when read again later. No further live command was
  intentionally run between the two readings, and what caused the increase of
  about 8.8K is not known. The console count is a monthly total, so it does
  not isolate this run or show whether `MULTI` and `EXEC` are billed.
- Not run: the latency probe (`--samples 200`) and the final list-only
  `sweep` were deferred by the owner's choice to finish the build. There are
  no live latency numbers, and keys under other `dlpv21-*` prefixes were not
  checked after the run.

## Acceptance coverage

`tst/test_acceptance.py` runs each fixture on the composed stack (agent or
message list, gateway, file-loaded policy, store, detector, trace sink; only the
model is scripted). It checks canary values in every model input, trace event,
stdout, stderr and Python log record. `tst/acceptance_map.json` is the
machine-readable map.

| Fixture | Pass means | Test |
|---|---|---|
| F1 Free-text carryover | Name tokenized; intent unchanged | `test_f1_free_text_carryover` (+ `_real_presidio`) |
| F2 Structural over-fetch | Each field gets its policy; no raw sensitive value reaches the model | `test_f2_structural_over_fetch` |
| F3 No PII | Payload unchanged; nothing logged | `test_f3_no_pii` |
| F4 Two people, same type, one repeated | Two distinct tokens; each rehydrates to the right person | `test_f4_two_people_same_type_one_repeated` |
| F5 Malformed / nested input | No crash; nested fields still handled | `test_f5_malformed_and_nested_input` |
| F6 Outbound tool call with token | Downstream gets real value; trace gets token | `test_f6_outbound_tool_call_with_token` |
| F7 Same placeholder from another tenant/session | Not resolved to the original value | `test_f7_same_placeholder_from_another_tenant_or_session` |

AC1-AC8 are mapped in the same file (`test_ac1_...` to `test_ac8_...`, with AC4
and AC5 covered by F4 and F6). Two readings to note: for F5, "no crash" means a
controlled, value-free `GatewayError` before the model, store or trace is
touched; for F3, "nothing logged" is checked for a conversation with no PII. In
a longer session the replayed history carries earlier placeholders, so later
turns are still traced (placeholders only).

## Layout

```
src/dlp_gateway/   contracts, policy, protection, store, rehydration, trace,
                   detector, free_text, gateway, agent (stand-in + fake HR), demo,
                   redis_store (optional)
tst/               unit, integration and acceptance tests; acceptance policy/map
docs/              architecture, security and limitations, stages
```

## Dependencies and licences

| Component | Version | Licence |
|---|---|---|
| Core runtime and tests | Python 3.12 standard library | PSF |
| presidio-analyzer | 2.2.366 | MIT |
| spaCy | 3.8.21 | MIT |
| en_core_web_sm (spaCy model) | 3.8.0 | MIT |
| hatchling (build backend, install only) | 1.33.0 | MIT |
| redis-py (optional `redis` extra) | 8.2.1 | MIT |

Valkey (BSD-3-Clause) is an external program that this repository does not
install.

The 53 packages pulled in by the `presidio` extra were checked from their
installed metadata. All are open source: permissive (MIT, BSD, Apache-2.0, ISC,
PSF, CNRI-Python, Zlib, CC0) or weak copyleft (MPL-2.0 for certifi and part of
tqdm). Nothing requires payment, an account or a key. No licence has been chosen for this repository
itself yet.
