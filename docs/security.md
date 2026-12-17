# Security boundaries and limitations

## Threat model covered

Following the problem statement, the gateway protects against:

- **The model provider:** model inputs contain placeholders, allowed fields and
  unchanged non-sensitive text only. Stripped fields never leave the gateway.
- **The tracing pipeline:** trace events hold the protected payload, category
  counts and an unresolved count. They carry `run_id` for correlation but no
  tenant or session ids, no token maps and no raw values.
- **Cross-tenant and cross-session bugs:** every store operation is scoped by
  tenant + session, and per-scope random tags make another scope's placeholder
  unresolvable.

Malicious insiders and encryption at rest are out of scope, as stated in the
problem.

## Boundaries

- **Real values exist only inside the process,** in the token store and in the
  rehydrated tool-call arguments returned to the agent for its downstream tools.
- **Authorization is not part of the gateway.** Who may read or change an
  employee record is the HR system's decision. The gateway only reduces what an
  already authorized request sends to the model.
- **Logging.** The gateway modules do not log. Presidio's own logger is raised
  to WARNING because its DEBUG output contains analyzed text. With the optional
  Redis store, `RedisTokenStore.from_url` raises the `redis` logger to INFO,
  because redis-py's DEBUG records for a failed call include the server host;
  keep it there yourself if you inject your own client. redis-py also logs one
  WARNING naming the server host and port (no password, values or tokens) when
  the server or a proxy does not support `HELLO` (RESP3) and it falls back to
  RESP2; use a server that supports it or filter that record. Tests capture root
  DEBUG logs, stdout and stderr and check them for canary values.
- **Errors** carry fixed reasons, never values, tokens or scope ids, and do not
  chain the original exception.
- **Offline by default.** The default path opens no network connection; the
  real-engine tests block socket connects and pass. The optional Redis store
  connects only when you configure it. Installing the optional Presidio extra
  needs network once.
- **Local cache write.** With Presidio, tldextract (used by its email
  recognizer) writes a public-suffix cache file and a lock file outside the
  repository, by default under `~/.cache/python-tldextract/` (or under
  `XDG_CACHE_HOME`). Set `TLDEXTRACT_CACHE` to move it. The files hold the
  public-suffix list, not analyzed text.
- **A Redis server, when used, joins the trust boundary:** it holds raw values in
  token fields. On one host, bind it to `127.0.0.1`. Several hosts sharing one
  server need TLS (`rediss://`; `from_url` rejects URLs that set
  `ssl_cert_reqs`, `ssl_check_hostname` or `ssl_exclude_verify_flags`, so
  redis-py's certificate and host name checks stay on), a dedicated ACL user
  with a strong password
  instead of the `default` user, and a private network that allows the port only
  from the gateway hosts, never from the internet; no multi-host setup is tested
  here. The URL carries the password, so read it from an environment variable
  (the README uses `DLP_REDIS_URL`), never from code. Encryption at rest stays
  out of scope.
- **Data.** All data in the repository is synthetic: `.test` email domains,
  `555` phone numbers, `000-` SSNs, `TEST-` bank accounts and `E-####` ids.

## Known limitations

- **Without a detector (V0 mode), free text is not scanned.** Raw values typed
  into system, user or assistant text reach the model and the trace, and
  plain-text tool results are rejected. Pass `detector=` for V1 behaviour.
- **Free-text detection is best effort.** Measured gaps are listed in
  `dlp_gateway.detector.KNOWN_GAPS`. Presidio with en_core_web_sm often misses
  multi-word names in emergency-contact sentences ("Add a contact with new
  person for X as emergency contact", "Please make X my emergency contact");
  `ContactNameDetector` covers those slots for capitalized 2-4 word names, but a
  name outside such a slot that Presidio misses still reaches the model on its
  first mention. Lower-case names, and non-Latin names outside those slots,
  can be missed; capitalized non-names (for example a department) and id-like
  strings can be flagged as names; a person span can swallow a neighbouring
  word; bare `555-0100` and SSNs Presidio considers invalid are missed.
- **The known-value sweep matches exact text only.** A value the scope has
  already tokenized is found again only when typed exactly as stored (apart
  from leading and trailing whitespace and zero-width characters). It is not
  found in another case (`BLAKE SAMPLE`, `blake sample`), with different
  whitespace or format characters inside it (a no-break space, line break,
  thin or ideographic space, or zero-width character between or inside
  words), or in another Unicode normalization form (a decomposed `é` when the
  composed one was stored). The detectors can miss these variants too: the
  contact-slot rule expects words separated by spaces or tabs, and Presidio
  misses several of them. Such a variant then reaches the model on that
  mention. There is no fuzzy or case-folded identity matching on purpose,
  because it would also redact unrelated text.
- **Over-redaction is possible.** The email pattern is generic, the `E-####`
  pattern also matches other codes, a capitalized multi-word phrase placed in an
  emergency-contact slot (for example a team name) is treated as a name, and the
  known-value sweep redacts every whole-word occurrence of a tokenized value,
  including very short ones. The sweep ignores leading and trailing whitespace
  and zero-width characters on a tokenized value, so a stored `" Blake Sample "`
  also protects `Blake Sample` in text; the typed phrase gets its own
  placeholder, and the padded value keeps its exact one. Values with no letter
  or digit (such as `-` or a blank) are never swept, and a longer detected
  value that overlaps a known value is replaced whole, with the longer value's
  category.
- **Allowed structured fields are not scanned.** A field whose rule is `allow`
  passes as is, even if it happens to contain a name.
- **JSON-looking plain text fails closed.** A plain-text tool result that starts
  with `[` or `{` is treated as JSON; if it is not valid JSON the call is
  rejected.
- **Response content is not rehydrated.** Placeholders in the model's text reply
  are returned literally; unresolved ones are counted in the trace. Whether to
  rehydrate text shown to users is an open product decision.
- **Session cleanup** is explicit (`delete_scope`, the agent's `close()`) or
  happens at process exit. The in-memory store has no inactivity expiry and
  keeps used scope tags for its lifetime; the optional Redis store can expire
  idle scopes (`idle_ttl_ms`).
- **Most Redis evidence comes from a fake.** Its contract, race and expiry
  tests run against an in-process fake. The opt-in live check described below
  has been run once, at commit `9627b69`, against a free Upstash database over
  TLS: its 64 tests passed, including the TLS settings, wrong-password secrecy,
  races between separate instances in one process and idle expiry (README,
  "Recorded live run"). No multi-process or other-provider run has been done,
  and live latency was not measured.
- **Redis can refuse a write during a delete-and-recreate race.** If another
  instance deletes a session and then writes anything into it again (any value)
  between a `get_or_create` call's first read and its token check, that call
  fails closed with `token store integrity check failed`. No token is re-bound
  and no value leaks; the caller can retry. This was reproduced with a scripted
  interleaving on the fake outside the test suite; the suite's boundary test
  accepts this error. Changing the adapter is a separate decision.
- **Redis retention.** The tag set and per-tag counters are kept forever (an
  estimated 100-200 bytes per session), and every instance sharing a server must
  use the same `idle_ttl_ms`.
- **Redis delete races can keep raw values.** `delete_scope` is a check followed
  by a delete, not one transaction. A write from another instance that races the
  delete can recreate the session's key with its raw value, and a scope
  recreated in between can be deleted too. With `idle_ttl_ms` set, a recreated
  key expires after the idle time. Without it, the raw value stays on the server
  indefinitely, until someone deletes the key, even though the session was
  closed, so set `idle_ttl_ms` whenever more than one instance can write to a
  session. The data stays in its own scope, and old placeholders are never
  re-bound to another value. Deferred fix: a deletion marker checked atomically
  by a Lua script or a `WATCH` transaction.
- **Redis waits are bounded per socket wait and attempt, not per call.** One
  lock per store instance is held across network I/O, so a slow server delays
  every session using that instance. `from_url` sets 2-second socket and
  connect timeouts and 1 retry with no backoff (each configurable, capped at 30
  seconds and 3 retries) and rejects URLs that would override them, including
  `retry=`. A server that stops replying fails a call closed after about
  `(retries + 1) × socket_timeout`. A server that answers slowly but within
  the timeout each time has no total deadline, and DNS lookup is not covered
  by the connect timeout. An injected client keeps its own limits (a plain
  `redis.Redis()` retries up to 10 times).
- **Redis value digests are not protection.** Field names use unkeyed SHA-256
  digests of the value. Anyone who can list a hash's fields can test guesses for
  low-entropy values such as phone numbers, and the raw values are in the same
  hash anyway. The digests are lookup keys only; treating them as protection
  would need a keyed HMAC.
- **Traces grow with the session.** Each turn replays the history, so its
  request trace includes earlier placeholders; F3's "nothing logged" holds for a
  conversation with no PII.
- **The agent is a stand-in** for the fake agent the problem statement says is
  provided; its tools, schemas and repository are synthetic.

## Live Redis check

The opt-in live check (README, "Optional: live Redis check") is test tooling,
not a deployment pattern. It talks to a hosted test database over the public
internet, so it may hold only synthetic data; real values belong on a server
reachable only from the gateway hosts.

- **Off by default.** Discovery never collects the live modules as tests or
  imports `tst/live_redis_store.py`, and every live test skips unless
  `DLP_REDIS_LIVE=1`. Once opted in, a misconfiguration
  (an unclear flag value, no URL, a URL that is not `rediss://`, or no `redis`
  package) errors with fixed text instead of skipping.
- **TLS only.** The URL must be `rediss://`. Stores are built only through
  `from_url`, which keeps redis-py's certificate and host name checks and
  refuses URLs that turn them off. A test checks this before the first command.
- **Secrets from the environment only.** The URL is read from
  `DLP_REDIS_LIVE_URL` at call time and handed only to redis-py. It is never
  written to a file, printed or logged; harness errors use fixed text raised
  from `None`; during a live run the `redis` logger is held at ERROR, so
  redis-py's warning for a server without `HELLO` cannot print the host and
  port. A wrong-password test checks
  that no host or password (encoded or decoded) reaches the error, its traceback
  or redis-py's logs at the INFO level `from_url` enforces, and
  its assertions use fixed messages so a failure cannot print them either.
  There is no `.env` file. Only the account owner creates the database and
  handles the URL, in their own terminal.
- **Synthetic data, own prefixes.** Tests write only synthetic values, each
  store under a unique `dlpv21-<UTC stamp>-<8 hex>` prefix in a database used
  for nothing else. Deleted keys may persist for an unknown time in the
  provider's storage or backups, which is why real data is not allowed.
- **Expiry and cleanup.** Cleanup gives every key under one run prefix a
  15-minute backstop expiry before deleting it, fails if any key is left, and
  never touches another prefix. A killed run can leave keys without the
  backstop; `python -m tst.live_redis sweep` lists them, and `--delete` removes
  only run prefixes at least 60 minutes old, so a run in progress is kept.

## Design choices

The problem statement leaves these behaviours open. They are deliberate
choices, implemented and tested:

- A trace-sink failure fails the call closed and is not retried.
- The composition structure described in [architecture.md](architecture.md).
- Python 3.12 as the minimum runtime.
- Response content is not rehydrated (see above).
