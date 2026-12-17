# Architecture and design choices

## Shape

The gateway is plain composition. `gateway(model_call, policy, store, trace_sink,
*, detector=None)` takes its collaborators as arguments and returns
`wrapped(messages, tools, ctx)`, which has the same shape as `model_call` plus
`ctx`. Each collaborator sits behind a small `typing.Protocol`, so any object
with the right methods can replace it:

A custom store (for example one backed by a shared database) needs `get_or_create`,
`resolve` and `delete_scope` (`TokenStore`, the V0 interface). Free-text mode
also needs `known_values(scope)`, which returns that scope's `(category, value)`
pairs only (`KnownValueTokenStore`). Passing `detector=` with a store that lacks
it fails closed at construction with the fixed `invalid gateway configuration`
error; nothing reaches the model, store or trace.

| Port | Protocol | Bundled implementation |
|---|---|---|
| Model | a callable `model_call(messages, tools)` | supplied by the caller (`agent.scripted_model` in tests and the demo) |
| Field policy | `protection.FieldDecider` | `policy.FieldPolicy`, built from JSON-compatible config |
| Token store | `store.TokenStore`; `store.KnownValueTokenStore` when `detector` is given | `store.InMemoryTokenStore` (thread-safe, per process); `redis_store.RedisTokenStore` (optional; implements both) |
| Trace sink | `trace.TraceSink` | `trace.InMemoryTraceSink` |
| Free-text detector | `detector.Detector` | `PatternDetector`, `PresidioDetector`, `CompositeDetector` |

## Modules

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

## One call, in order

1. Validate `ctx`: tenant and session must be non-empty; `run_id` must be an
   opaque id (`[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`), because it goes into traces.
2. Normalize the messages (`system`, `user`, `assistant`, `tool`). Tool results
   are matched to their tool by `tool_call_id`.
3. Dry-run the field policy over every structured tool result and replayed
   tool-call argument, recording the values that would be tokenized. Nothing is
   stored yet.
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

Any failure raises `GatewayError` with a fixed reason and the cause suppressed.
There are no retries.

## Design choices

- **Explicit, complete policy.** Rules are keyed by exact tool, direction
  (`tool_input` / `tool_result`) and nested path (`[]` for list items). There is
  no default action: an uncovered field fails closed, and so does a rule that
  points at an object or list. Department and title pass only when a rule allows
  them. `strip` deletes the key.
- **Exact token sameness.** Only an identical value in the same category and
  scope reuses a token. No case folding: merging two people is worse than giving
  one person two tokens.
- **Scope is tenant + session.** `run_id` is excluded so tokens survive across
  workflows and turns of a session. The token format `[CATEGORY_N_TAG]` adds a
  random six-character tag per scope that never contains the scope ids and is
  never reused, so a placeholder from another scope cannot resolve.
- **Tokens are minted once ever.** In the Redis store, per-tag counters live
  outside the deletable and expiring scope keys. An earlier layout kept them in
  the scope's own data, and a writer racing a delete could restart the counter
  and re-bind a deleted placeholder to another person; moving the counters out
  fixed that race, and a regression test reproduces it.
- **Validate before mutating.** Dry runs and planning happen before any token is
  minted, so a rejected call leaves the store untouched.
- **Trace before rehydrate.** The response is traced tokenized, then rehydrated.
  A sink failure stops the call before any real value is restored.
- **Strict rehydration.** Executable tool calls are all or nothing; unknown,
  foreign or malformed placeholders reject the call. JSON-string arguments are
  parsed with duplicate-key rejection and serialized back.
- **Free text is best effort.** Patterns cover formats Presidio misses (any email
  including `.test`, `+1-555-####`, `000-##-####`, `E-####`), and
  `ContactNameDetector` covers capitalized 2-4 word names in an emergency-contact
  slot, where Presidio's statistical NER is unreliable. The known-value
  sweep catches names the session has already seen even when Presidio misses
  them. No name directory and no LLM-based detection.
- **The agent is unaware.** The stand-in agent takes any `model_call(messages,
  tools)` callable; the same agent runs with or without the gateway.
