# Design

This is the single design document for the DLP LLM Gateway: requirements,
components, the call flow, state, trust boundaries, failure handling,
decisions, limitations and evidence. The [README](../README.md) is the short
reviewer path, [demo.md](demo.md) is the demo script, and
[stages.md](stages.md) is the V0/V1/V2 history.

- [1. Problem and requirements](#1-problem-and-requirements)
- [2. Components and interfaces](#2-components-and-interfaces)
- [3. One call, end to end](#3-one-call-end-to-end)
- [4. The three-step agent flow](#4-the-three-step-agent-flow)
- [5. Token and state lifecycle](#5-token-and-state-lifecycle)
- [6. Threat model and trust boundaries](#6-threat-model-and-trust-boundaries)
- [7. Failure handling](#7-failure-handling)
- [8. Design decisions and alternatives](#8-design-decisions-and-alternatives)
- [Known limitations](#known-limitations)
- [Optional Redis store](#optional-redis-store)
- [Evidence](#evidence)

## 1. Problem and requirements

An agent sends messages and tool schemas to a model, and the model answers
with text and tool calls. Tool results (here, an over-fetched HR record) and
user text carry personal data. The gateway wraps the model call so that the
model provider and the tracing pipeline see placeholders, while the agent's
downstream tools still receive the real values. The take-home interface is:

```python
def model_call(messages, tools) -> {"content", "tool_calls": [{"id", "name", "arguments"}]}
def gateway(model_call, policy, store, trace_sink) -> wrapped(messages, tools, ctx)
# ctx = {"tenant_id", "session_id", "run_id"}
```

The fixture and criterion titles below are the ones recorded in
[`tst/acceptance_map.json`](../tst/acceptance_map.json) (source: PDF page 2
fixtures F1-F7 and page 1 acceptance criteria AC1-AC8). Each test runs on the
composed stack in [`tst/test_acceptance.py`](../tst/test_acceptance.py).

| ID | Pass means | Mechanism | Test |
|---|---|---|---|
| F1 Free-text carryover | Name tokenized; intent unchanged | Detector spans plus known-value sweep, replaced right to left | `test_f1_free_text_carryover` (+ `_pdf_sentence`, `_real_presidio`) |
| F2 Structural over-fetch | Each field gets its policy; no raw sensitive value reaches the model | `FieldPolicy` rule per path, applied by `MessageProtector` | `test_f2_structural_over_fetch` |
| F3 No PII | Payload unchanged; nothing logged | No finding means no trace event; the gateway never logs | `test_f3_no_pii` |
| F4 Two people, same type, one repeated | Two distinct tokens; each rehydrates to the right person | Exact-value two-way map per scope and category | `test_f4_two_people_same_type_one_repeated` |
| F5 Malformed / nested input | No crash; nested fields still handled | Strict contracts, nested paths, fixed `GatewayError` | `test_f5_malformed_and_nested_input` |
| F6 Outbound tool call with token | Downstream gets real value; trace gets token | Trace the response tokenized, then rehydrate | `test_f6_outbound_tool_call_with_token` |
| F7 Same placeholder from another tenant/session | Not resolved to the original value | Tenant + session scope and a random per-scope tag | `test_f7_same_placeholder_from_another_tenant_or_session` |

AC1-AC8 are mapped in the same file (`test_ac1_...` to `test_ac8_...`, with
AC4 and AC5 covered by F4 and F6): AC1 pluggable wrapper, AC2 field-level
policy from config, AC3 tool-call arguments and tool results in both
directions, AC4 distinct and stable tokens, AC5 rehydrated before the
downstream action and redacted in the trace, AC6 state scoped per tenant and
session, AC7 trace redacted before the sink with category-only logs, AC8 every
fixture has a test. The tests check canary values in every model input, trace
event, stdout, stderr and Python log record; only the model is scripted.

Two readings to note. For F5, "no crash" means a controlled, value-free
`GatewayError` before the model, store or trace is touched. For F3, "nothing
logged" is checked for a conversation with no PII. In a longer session the
replayed history carries earlier placeholders, so later turns are still traced
(placeholders only).

The problem statement also sets these constraints: free-text detection may be
best effort, because the core is field-level policy and rehydration;
off-the-shelf detectors are allowed and LLM-based detection is out of scope;
sensitive categories are names, government ids, bank and pay data, contact
details and internal system ids, while department and title may pass; state
may be in memory behind a store scoped by tenant + session so that Redis or a
database can be swapped in; malicious insiders and encryption at rest are out
of scope.

## 2. Components and interfaces

The gateway is plain composition. `gateway(model_call, policy, store,
trace_sink, *, detector=None)` takes its collaborators as arguments and returns
`wrapped(messages, tools, ctx)`, which has the same shape as `model_call` plus
`ctx`. `gateway` is a function, not a class. Each collaborator sits behind a
small `typing.Protocol`, so any object with the right methods can replace it.

A custom store (for example one backed by a shared database) needs
`get_or_create`, `resolve` and `delete_scope` (`TokenStore`, the V0
interface). Free-text mode also needs `known_values(scope)`, which returns that
scope's `(category, value)` pairs only (`KnownValueTokenStore`). Passing
`detector=` with a store that lacks it fails closed at construction with the
fixed `invalid gateway configuration` error; nothing reaches the model, store
or trace.

| Port | Protocol | Bundled implementation |
|---|---|---|
| Model | a callable `model_call(messages, tools)` | supplied by the caller (`agent.scripted_model` in tests and the demo) |
| Field policy | `protection.FieldDecider` | `policy.FieldPolicy`, built from JSON-compatible config |
| Token store | `store.TokenStore`; `store.KnownValueTokenStore` when `detector` is given | `store.InMemoryTokenStore` (thread-safe, per process); `redis_store.RedisTokenStore` (optional; implements both) |
| Trace sink | `trace.TraceSink` | `trace.InMemoryTraceSink` |
| Free-text detector | `detector.Detector` | `PatternDetector`, `ContactNameDetector`, `PresidioDetector`, `CompositeDetector` |

| Module | Responsibility |
|---|---|
| `contracts` | Immutable message, tool-call and context types; JSON validation, depth (64) and cycle limits; `to_plain` / `freeze_json` |
| `policy` | `ToolContract` (fixed field paths per tool and direction) and `FieldPolicy` (one explicit rule per path); startup coverage and drift checks |
| `protection` | Walks one structured payload and applies strip / tokenize / allow to primitive leaves only |
| `store` | Tenant + session scoped two-way token maps, per-category counters, random per-scope tags, `known_values` |
| `free_text` | Known-value sweep, detector call and right-to-left replacement for free text |
| `detector` | Detector Protocol, local regex patterns, contact-slot name rule, Presidio adapter, composite merge, `KNOWN_GAPS` |
| `rehydration` | Strict, all-or-nothing restoration of real values in tool calls |
| `trace` | Immutable trace events, sink Protocol, recorder |
| `gateway` | The wrapper that orders all of the above |
| `agent` | Stand-in three-step agent and fake HR tools; imports nothing from the gateway |
| `demo` | Interactive CLI over the same stack |
| `redis_store` | Optional shared store: one hash per scope, every scope read/write a MULTI/EXEC; permanent tag set and per-tag counters; optional idle expiry |

The class diagram shows only names that exist in `src/dlp_gateway`. The five
Protocols are `@runtime_checkable`. No implementation names a Protocol as its
base class: they match structurally, which is why the diagram uses dashed
realization arrows, not inheritance. The internal parts that `gateway()`
builds check their collaborators with `isinstance` against these Protocols
when they are constructed.

```mermaid
classDiagram
    direction LR
    class FieldDecider {
        <<Protocol>>
        +decide(tool, direction, path) Decision
        +is_container_path(tool, direction, path) bool
    }
    class TokenStore {
        <<Protocol>>
        +get_or_create(scope, category, value) str
        +resolve(scope, token)
        +delete_scope(scope)
    }
    class KnownValueTokenStore {
        <<Protocol>>
        +known_values(scope) tuple
    }
    class Detector {
        <<Protocol>>
        +detect(text) DetectionResult
    }
    class TraceSink {
        <<Protocol>>
        +emit(event)
    }
    class gateway {
        <<function>>
        +gateway(model_call, policy, store, trace_sink, detector) wrapped
    }
    class MessageProtector {
        +protect(payload, tool, direction, scope) ProtectionResult
    }
    class FreeTextProtector {
        +plan(text, scope, extra_known)
        +apply(text, spans, scope) FreeTextResult
        +protect(text, scope) FreeTextResult
    }
    class ToolCallRehydrator {
        +rehydrate(call, scope) ToolCall
    }
    class TraceRecorder {
        +record(run_id, phase, payload, category_counts, unresolved_count) TraceOutcome
    }
    TokenStore <|-- KnownValueTokenStore : declared Protocol subclass
    FieldPolicy ..|> FieldDecider : structural
    InMemoryTokenStore ..|> KnownValueTokenStore : structural
    RedisTokenStore ..|> KnownValueTokenStore : structural
    PatternDetector ..|> Detector : structural
    ContactNameDetector ..|> Detector : structural
    PresidioDetector ..|> Detector : structural
    CompositeDetector ..|> Detector : structural
    CompositeDetector o-- Detector : holds several
    InMemoryTraceSink ..|> TraceSink : structural
    gateway *-- MessageProtector : builds
    gateway *-- FreeTextProtector : builds when detector is given
    gateway *-- ToolCallRehydrator : builds
    gateway *-- TraceRecorder : builds
    MessageProtector --> FieldDecider : uses
    MessageProtector --> TokenStore : uses
    FreeTextProtector --> Detector : uses
    FreeTextProtector --> KnownValueTokenStore : uses
    ToolCallRehydrator --> TokenStore : uses
    TraceRecorder --> TraceSink : uses
```

## 3. One call, end to end

The diagram shows one `wrapped` call in the order of `gateway.py`. Solid
arrows are calls and dashed arrows are returns. The gateway returns tool calls
to the agent; **it never executes a tool**. The agent runs the tool and sends
the result back on its next `wrapped` call.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant W as wrapped (gateway)
    participant P as FieldPolicy
    participant D as Detector
    participant S as TokenStore
    participant T as TraceSink
    participant M as model_call
    A->>W: messages, tools, ctx
    W->>W: validate ctx and normalize messages
    W->>P: dry run over tool results and replayed tool-call arguments
    P-->>W: strip, tokenize (category) or allow per field
    opt detector given
        W->>S: known_values(scope)
        S-->>W: scope's (category, value) pairs
        W->>D: detect(text)
        D-->>W: sensitive spans
    end
    W->>S: get_or_create(scope, category, value)
    S-->>W: placeholder such as NAME_2_TAG
    opt request has findings
        W->>T: emit MODEL_REQUEST event (protected payload, counts)
    end
    W->>M: protected messages, deep copy of tools
    M-->>W: content, tool_calls with placeholders
    W->>S: resolve(scope, token) for placeholders in content
    S-->>W: real value or nothing, used only to count unresolved ones
    opt response has findings
        W->>T: emit MODEL_RESPONSE event (still tokenized, unresolved count)
    end
    W->>W: check each tool call against the tool contract
    W->>S: resolve(scope, token) for placeholders in tool calls
    S-->>W: real value, or nothing for a foreign token
    alt any step fails
        W-->>A: raise GatewayError (fixed reason, nothing returned)
    else all steps pass
        W-->>A: content, rehydrated tool_calls
    end
    Note over A: The agent, not the gateway, runs the tool.
```

The same call as numbered steps:

1. Validate `ctx`: tenant and session must be non-empty; `run_id` must be an
   opaque id (`[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`), because it goes into traces.
2. Normalize the messages (`system`, `user`, `assistant`, `tool`). Tool results
   are matched to their tool by `tool_call_id`.
3. Dry-run the field policy over every structured tool result and replayed
   tool-call argument, recording the values that would be tokenized. Nothing is
   stored yet (the dry run uses an internal store that mints nothing).
4. With a detector, plan free-text spans for every text: first exact values the
   scope already knows (plus those recorded in step 3), then the detectors.
5. Only now mint tokens and build the protected messages.
6. Record the protected request trace, then call `model_call` exactly once with
   the protected messages and a deep copy of `tools`.
7. Validate the response, count placeholders in its content that do not resolve
   in this scope, and record the response trace while it is still tokenized.
8. Check each tool call against the tool contract (the contract is the
   allowlist), then rehydrate it from the caller's scope.
9. Return a plain `{content, tool_calls}` dict. Content is returned as the model
   wrote it.

A trace event is emitted only when it has findings (a category count or an
unresolved placeholder), which is how F3's "nothing logged" holds. Category
counts are counted from the placeholders in the protected payload.

## 4. The three-step agent flow

`agent.StandInAgent` stands in for the fake agent the problem statement says
is provided. It knows only a `model_call(messages, tools)` callable and imports
nothing from the gateway, so the same agent runs against a bare model or a
wrapped one (AC1). The model is `agent.scripted_model`, a deterministic stand-in;
there is no hosted LLM. One workflow:

1. The user asks, for example, `Please make my manager my emergency contact.`
   The model classifies it and asks for `lookup_employee` with
   `{"employee_ref": "self"}`.
2. The agent checks the call against the tool schema and runs it.
   `FakeHRTools.execute` returns the actor's whole record on purpose (the
   over-fetch: SSN, salary, bank account, address, manager, contact). The
   agent appends it as a `tool` message and calls the model again. The gateway
   protects that tool result on this second `wrapped` call.
3. The model copies the manager's placeholders into `update_record`. The
   gateway rehydrates them; the agent runs the update and reports the status
   from the tool result, never from model text.

The agent rejects unknown tools, arguments that break the tool schema, a call
repeated within one workflow and a tool-call id already used in the session,
all before running anything. The model and tool loop is bounded
(`max_model_calls`, default 4). `FakeHRRepository` applies an update once per
operation id: a retry with the same id and arguments returns the first result,
and the same id with different arguments returns `conflict`. Who may change a
record is the HR system's decision and out of scope.

## 5. Token and state lifecycle

- **Scope.** Every store operation takes a `TokenScope(tenant_id, session_id)`
  built from `ctx`. `run_id` is not part of the scope, so tokens survive across
  workflows and turns of one session.
- **Mint.** `get_or_create(scope, category, value)` returns the existing token
  for an identical value in the same category and scope, or mints the next one,
  for example `[NAME_1_K7P4D2]`. The six-character tag is random per scope,
  never contains the scope ids and is never reused.
- **Reuse in free text.** With a detector, `known_values(scope)` lets the sweep
  find values the session already tokenized, even when a detector misses them.
- **Resolve.** `resolve(scope, token)` returns the real value only in the scope
  that minted it. Rehydration resolves every placeholder in a tool call or
  rejects the whole call.
- **End.** `StandInAgent.close()` calls its injected `session_cleanup`, which in
  the demo is `store.delete_scope(scope)`. Otherwise state ends at process exit.
  The in-memory store has no inactivity expiry and keeps used scope tags for
  its lifetime.
- **Redis expiry (optional).** `RedisTokenStore` can expire idle scopes with
  `idle_ttl_ms` (1,000 ms to 30 days). Its tag set and per-tag counters are
  never deleted, so a placeholder is never re-bound to another value. See
  [Optional Redis store](#optional-redis-store).

## 6. Threat model and trust boundaries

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

| Zone | Sees |
|---|---|
| Agent, its tools and the HR repository | Real values (they own them) |
| Gateway process: token store and rehydrated tool calls | Real values, in memory |
| Model provider | Protected messages only |
| Trace sink | Protected payload, category counts, unresolved count, `run_id` |
| Redis server, when used | Raw values in token fields: it joins the trust boundary |

Boundaries:

- **Real values exist only inside the process,** in the token store and in the
  rehydrated tool-call arguments returned to the agent for its downstream tools.
- **Authorization is not part of the gateway.** Who may read or change an
  employee record is the HR system's decision. The gateway only reduces what an
  already authorized request sends to the model.
- **Logging.** The gateway modules do not log. Presidio's own logger is raised
  to WARNING because its DEBUG output contains analyzed text. With the optional
  Redis store, `RedisTokenStore.from_url` raises the `redis` logger to INFO,
  because redis-py's DEBUG records for a failed call include the server host;
  keep it there yourself if you inject your own client. redis-py 8.2.1 also logs one
  WARNING naming the server host and port (no password, values or tokens) when
  the server or a proxy does not support `HELLO` (RESP3) and it falls back to
  RESP2 ("Server/proxy at host:port does not support HELLO"); use a server
  that supports `HELLO` (Redis 6 or later, or Valkey) or filter that record. Tests capture
  root DEBUG logs, stdout and stderr and check them for canary values.
- **Errors** carry fixed reasons, never values, tokens or scope ids, and do not
  chain the original exception.
- **Offline by default.** The default path opens no network connection; the
  real-engine tests block socket connects and pass. The optional Redis store
  connects only when you configure it. Installing the optional Presidio extra
  needs network once. At runtime `PresidioDetector.from_spacy_model()` never
  downloads a model and sets `TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS=""` (unless
  you set it), so Presidio's email check uses its bundled suffix list instead
  of fetching one.
- **Local cache write.** With Presidio, tldextract (used by its email
  recognizer) writes a public-suffix cache file and a lock file outside the
  repository, by default under `~/.cache/python-tldextract/` (or under
  `XDG_CACHE_HOME`). Set `TLDEXTRACT_CACHE` to move it. The files hold the
  public-suffix list, not analyzed text.
- **A Redis server, when used, joins the trust boundary:** it holds raw values
  in token fields. Deployment rules are under
  [Optional Redis store](#optional-redis-store). The URL carries the password,
  so read it from an environment variable (`DLP_REDIS_URL` in the README),
  never from code. Encryption at rest stays out of scope.
- **Data.** All data in the repository is synthetic: `.test` email domains,
  `555` phone numbers, `000-` SSNs, `TEST-` bank accounts and `E-####` ids.

## 7. Failure handling

- **Fixed reasons, no retries.** Any failure raises `GatewayError` with a fixed
  reason and the cause suppressed (`from None`), for example `invalid
  context`, `invalid run_id`, `malformed message`, `model call failure`,
  `malformed model response`, `trace sink failure`, `token store failure` or
  `tool call rejected: ...`. The gateway never retries, and a trace-sink
  failure fails the call closed.
- **Fail-closed configuration.** A non-callable `model_call`, an invalid
  collaborator, or `detector=` with a store that lacks `known_values` raises
  `GatewayError("invalid gateway configuration")` before any call.
- **Validate before mutating.** The dry run and free-text planning happen
  before any token is minted, so a rejected call leaves the store untouched.
- **The contract is the allowlist.** An uncovered field, a drifted payload
  shape, or a tool call outside the tool contract is rejected (`tool call
  rejected: ...`).
- **All-or-nothing rehydration.** One unknown, foreign or malformed placeholder
  rejects the tool call, so no partly restored call reaches a tool.
- **Trace before rehydrate.** A sink failure stops the call before any real
  value is restored.
- **Store failures.** The Redis adapter raises `TokenStoreError` with fixed
  text such as `token store unavailable`, `token store: unexpected reply` or
  `token store integrity check failed`; the gateway does not chain it.
- **Agent side.** `AgentError` has fixed reasons only; a failed
  `session_cleanup` leaves the session open so `close()` can be retried.

## 8. Design decisions and alternatives

The problem statement leaves these behaviours open. They are deliberate
choices, implemented and tested. The last column is the cost each choice
accepts.

| Decision | Chosen | Rejected alternative | Why | Drawback |
|---|---|---|---|---|
| Policy coverage | Explicit, complete policy: rules keyed by exact tool, direction (`tool_input` / `tool_result`) and nested path (`[]` for list items); no default action | A default action for unlisted fields | An uncovered field fails closed, and so does a rule that points at an object or list. Department and title pass only when a rule allows them. `strip` deletes the key. | Every tool field needs a rule before that tool can be used, so a tool schema change is rejected until the config is updated. |
| Token sameness | Exact value, same category and scope | Case folding or fuzzy matching | Merging two people is worse than giving one person two tokens. | The same person written in another case, spacing or Unicode form gets another token or is missed (see [Known limitations](#known-limitations)). |
| Token scope | Tenant + session | Scope per `run_id` | Tokens must survive across workflows and turns of a session. The `[CATEGORY_N_TAG]` format adds a random per-scope tag, so another scope's placeholder cannot resolve. | One person has different placeholders in different sessions, so placeholders cannot be correlated across sessions. |
| Minting | Tokens are minted once ever | Counters stored inside the scope's own data | In the Redis store, per-tag counters live outside the deletable and expiring scope keys. An earlier layout kept them in the scope's data, and a writer racing a delete could restart the counter and re-bind a deleted placeholder to another person; moving the counters out fixed that race, and a regression test reproduces it. | In the Redis store the tag set and per-tag counters are kept forever (an estimated 100-200 bytes per session). |
| Order | Validate before mutating | Mint while walking | A rejected call leaves the store untouched. | Each call walks the structured payloads twice: a dry run, then the real protection pass. |
| Trace order | Trace the response tokenized, then rehydrate | Rehydrate first | A sink failure stops the call before any real value is restored, and the trace never sees real values. | A call whose rehydration is then rejected may already have written its response trace event (tokenized). |
| Rehydration | Strict and all or nothing; JSON-string arguments parsed with duplicate-key rejection and serialized back | Best-effort partial restore | A partly restored call could run a tool with a placeholder in place of a real value. | One unknown or foreign placeholder stops the whole tool call, so a model mistake stops the workflow. |
| Free text | Best effort: patterns, contact-slot rule, Presidio and the known-value sweep | A name directory or LLM-based detection | Patterns cover formats Presidio misses (any email including `.test`, `+1-555-####`, `000-##-####`, `E-####`); `ContactNameDetector` covers capitalized 2-4 word names in an emergency-contact slot, where Presidio's statistical NER is unreliable; the sweep catches names the session already saw. LLM detection is out of scope. | Missed names and over-redaction both remain possible (see [Known limitations](#known-limitations)). |
| Agent coupling | The agent is unaware of the gateway | An agent that calls the gateway's API | The same agent runs with or without the gateway (AC1). | The stand-in agent reports any gateway refusal as its own `model call failed`; the gateway's fixed reason is not passed through. |
| Composition | Plain function composition behind Protocols | A framework or class hierarchy | Any object with the right methods can be swapped in (for example the Redis store). | `isinstance` against a `runtime_checkable` Protocol checks only that the methods exist; a store's behaviour is checked by the shared store contract tests, not at construction. |
| Trace-sink failure | Fail the call closed, no retry | Drop the event and continue | A call that cannot be traced is not sent. | A trace sink outage stops every model call until the sink recovers. |
| Response content | Returned as the model wrote it, not rehydrated | Rehydrate text shown to users | Whether to show real values to users is an open product decision. | Users see placeholders, not real values, in the model's reply text. |
| Runtime | Python 3.12 minimum, standard library core | Older Python or third-party core dependencies | The code uses `type` statements; the core and tests need no install. | The macOS system `python3` 3.9 cannot run it. |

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
  tests run against an in-process fake. The opt-in live check has been run
  once, at commit `9627b69`, against a free Upstash database over TLS: its 64
  tests passed, including the TLS settings, wrong-password secrecy, races
  between separate instances in one process and idle expiry (see
  [Recorded live run](#recorded-live-run)). No multi-process or
  other-provider run has been done, and live latency was not measured.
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
  provided; its tools, schemas and repository are synthetic, and the model is
  scripted (no hosted LLM).

## Optional Redis store

`RedisTokenStore` implements `TokenStore` and `KnownValueTokenStore` on a
Redis-compatible server, so it also works with `detector=` and several gateway
processes can share one session's tokens. Install it with
`python -m pip install -e '.[redis]'` and build it with
`RedisTokenStore.from_url(os.environ["DLP_REDIS_URL"], idle_ttl_ms=3_600_000)`
(the README has the snippet). For a local server, `DLP_REDIS_URL` can be
`redis://127.0.0.1:6379/0`. Keep real URLs out of code, shell history and logs.

- **`idle_ttl_ms`.** `None` (the default) means no expiry. Otherwise it must be
  an integer from 1,000 to 2,592,000,000 ms (30 days). `get_or_create`,
  `resolve` and `known_values` refresh it; `delete_scope` never does. **Every
  instance sharing a server must use the same value.** Set it whenever more
  than one instance can write to a session (see the delete race above).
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
- **Logging.** The adapter never logs. `from_url` raises the `redis` logger to
  INFO (a stricter level you set is kept); see the logging boundary in
  [section 6](#6-threat-model-and-trust-boundaries) for the one redis-py
  `HELLO` WARNING it does not hide. `from_url` does not set `protocol=2`, the
  switch redis-py suggests, because the adapter and its fake are checked only
  against redis-py's default protocol.

## Evidence

Only results recorded in this repository are quoted here. There are no
detector accuracy, latency or throughput numbers.

- **Test suite.** `PYTHONPATH=src python3.12 -m unittest discover -s tst -t . -v`
  runs everything with the standard library; tests that need Presidio or
  redis-py are skipped when they are not installed, and run inside a venv
  with the `presidio` or `redis` extra.
- **Acceptance.** [`tst/acceptance_map.json`](../tst/acceptance_map.json) maps
  F1-F7 and AC1-AC8 to tests in
  [`tst/test_acceptance.py`](../tst/test_acceptance.py) (see
  [section 1](#1-problem-and-requirements)).
- **Store contract.** Shared `TokenStore` contract tests run against every
  store. The Redis contract, race and expiry tests run against an in-process
  fake that models redis-py 8.2.1 reply types and signatures.
- **Demo.** [demo.md](demo.md) has a captured run of the CLI demo with its leak
  check.

### Live Redis check

The opt-in live check runs the merged `RedisTokenStore` against a real server
over TLS. It is test tooling, not a deployment pattern: it talks to a hosted
test database over the public internet, so it may hold only synthetic data;
real values belong on a server reachable only from the gateway hosts.

- **Off by default.** The live modules (`tst/live_redis.py`,
  `tst/live_redis_store.py`, `tst/live_redis_latency.py`) have no `test*` name,
  so normal test discovery never collects them as test modules, and every live
  test skips unless `DLP_REDIS_LIVE=1`. Only `tst/live_redis_store.py` holds
  live tests, and discovery never imports it. The offline tests in
  `tst/test_live_redis_harness.py` import the other two modules (which open no
  connection and do not import redis-py) and check the harness on the fake
  with no network.
- **TLS only.** The URL must be `rediss://`. Stores are built only through
  `from_url`, which keeps redis-py's certificate and host name checks and
  refuses URLs that turn them off. A test checks this before the first command.
- **Secrets from the environment only.** The URL is read from
  `DLP_REDIS_LIVE_URL` at call time and handed only to redis-py. It is never
  written to a file, printed or logged; harness errors use fixed text raised
  from `None`; during a live run the `redis` logger is held at ERROR, so
  redis-py's warning for a server without `HELLO` cannot print the host and
  port. A wrong-password test checks that no host or password (encoded or
  decoded) reaches the error, its traceback or redis-py's logs at the INFO
  level `from_url` enforces, and its assertions use fixed messages so a failure
  cannot print them either. There is no `.env` file. Only the account owner
  creates the database and handles the URL, in their own terminal.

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
the first run. The console readings from the recorded run are under
[Recorded live run](#recorded-live-run); they do not settle this question.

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
  [Known limitations](#known-limitations)). The race test runs a fixed 4 x 300
  calls with 40 deletes paced by writer progress, counts these refusals, and
  fails if a token is ever bound to two values or if any value lacks one shared
  token once the deletes stop.

**Data, prefixes and cleanup.** Only synthetic values are written
(`tenant-live`, `session-<n>`, `zz-person-<n>@example.test`), each store under
its own prefix, `dlpv21-<UTC yyyymmddHHMM>-<8 hex>`, in a database used for
nothing else. Deleted keys may persist for an unknown time in the provider's
storage or backups, which is why real data is not allowed. After each test,
cleanup gives every key under that prefix a 15-minute backstop expiry, deletes
the keys (including the permanent counter and tag keys) and fails if any is
left. Cleanup never touches any other prefix. A killed run can leave keys
without the backstop: `python -m tst.live_redis sweep` lists keys left under
any `dlpv21-*` run prefix, and `--delete` removes only prefixes whose UTC
stamp is at least 60 minutes old (`--min-age-minutes N` changes this), so a run
in progress is kept.

### Recorded live run

The account owner ran the live test module once, at commit `9627b69`, against
a free Upstash database over TLS, and shared only the printed summary.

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
