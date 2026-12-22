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

Design, trust boundaries and limitations: [docs/design.md](docs/design.md).
Demo script: [docs/demo.md](docs/demo.md).

## Architecture

### Overview

The agent works with real values. The gateway sits between it and the model, so
the model gets placeholders in place of detected or policy-marked sensitive values.

```mermaid
flowchart LR
    User["User"]
    Agent["Agent"]
    GW["DLP Gateway"]
    LLM["LLM<br/>(scripted in<br/>the demo)"]
    Tools["HR Tools<br/>(fake data)"]
    Final["Final response"]
    User -->|"1. request"| Agent
    Agent -->|"2. real values"| GW
    GW -->|"3. messages with<br/>placeholders"| LLM
    LLM -->|"4. tool call with<br/>placeholders"| GW
    GW -->|"5. tool call with<br/>real values"| Agent
    Agent -->|"6. run the tool"| Tools
    Tools -->|"7. tool result"| Agent
    Agent -->|"8. done"| Final
```

Steps 2 to 7 run twice in the demo: first to look up the employee, then to
update the record.

### Detailed flow

```mermaid
flowchart LR
    Agent["Agent (StandInAgent)"]
    subgraph Tools["Fake HR tools (FakeHRTools)"]
        Lookup["lookup_employee"]
        Update["update_record"]
    end
    subgraph Gateway["Gateway"]
        W["wrapped(messages,<br/>tools, ctx)<br/>from gateway()"]
        MP["MessageProtector<br/>(structured JSON)"]
        FP["FreeTextProtector<br/>(sentences, only<br/>with a detector)"]
    end
    Policy["FieldPolicy"]
    Store["TokenStore<br/>(InMemoryTokenStore)"]
    Redis[("Redis-compatible<br/>server")]
    Det["Detector<br/>(patterns,<br/>contact-slot rule,<br/>Presidio)"]
    Trace["TraceSink"]
    Model["model_call(<br/>messages, tools)"]
    Agent -->|"1. messages,<br/>tools, ctx"| W
    W -->|"2. tool arguments<br/>and tool results"| MP
    MP -->|"3. decide per field,<br/>returns action<br/>and category"| Policy
    W -->|"4. message text"| FP
    FP -->|"5. known_values(),<br/>returns (category,<br/>value) pairs"| Store
    FP -->|"6. detect(text),<br/>returns spans<br/>(start, end, category)"| Det
    MP -->|"7. get_or_create(),<br/>returns placeholder"| Store
    FP -->|"7. get_or_create(),<br/>returns placeholder"| Store
    MP -.->|"8. protected copy<br/>of the JSON"| W
    FP -.->|"8. protected copy<br/>of the text"| W
    W -->|"9. request event<br/>if it has findings"| Trace
    W -->|"10. protected<br/>messages"| Model
    Model -.->|"11. tool_calls with<br/>placeholders"| W
    W -->|"12. response event<br/>if it has findings,<br/>still tokenized"| Trace
    W -->|"13. resolve(),<br/>returns real value"| Store
    W -.->|"14. rehydrated<br/>tool_calls"| Agent
    Agent -->|"15. execute(call_id,<br/>name, arguments)"| Lookup
    Lookup -.->|"16. tool result,<br/>sent on the next<br/>wrapped call"| Agent
    Agent ==>|"17. next wrapped call:<br/>steps 1 to 14 repeat,<br/>model asks for<br/>update_record"| W
    Agent ==>|"18. execute(call_id,<br/>name, arguments)"| Update
    Update -.->|"19. status,<br/>run ends"| Agent
    Store -.-|"optional<br/>RedisTokenStore"| Redis
```

Solid arrows are calls and point away from the caller; "returns" in a label is
what comes back. Dashed arrows are separate returns. The policy action is
`strip`, `tokenize` or `allow`, and every store call is limited to the caller's
scope (tenant + session). Both protectors swap sensitive values for placeholders;
`MessageProtector` also drops fields marked `strip`. Steps 1 to 16 are the first
wrapped call, where the model asks for `lookup_employee`. The thick arrows (17
and 18) are the second one, where it asks for `update_record`. A trace event is
emitted only when it has findings (a category count or an unresolved placeholder).
**The gateway never runs a tool:** it returns rehydrated tool calls, and the agent runs them.
[docs/design.md](docs/design.md#3-one-call-end-to-end) has the step-by-step
sequence and the interface diagram.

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

## Documentation

- [docs/design.md](docs/design.md): requirements map, components and
  Protocols, the call flow, token lifecycle, trust boundaries, failure
  handling, decisions, known limitations and evidence.
- [docs/demo.md](docs/demo.md): the three-minute CLI demo with captured output.
- [docs/stages.md](docs/stages.md): the V0/V1/V2 plan.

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

This runs the whole suite. Tests that need Presidio or redis-py are skipped
when they are not installed. No key, network or setup is needed.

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

## Optional: run the demo

```bash
printf 'Please make my manager my emergency contact.\nexit\n' | python -m dlp_gateway.demo   # inside the venv above
```

It needs the Presidio extra and model (without them it prints a fixed install
message and exits with code 2) and no Redis server. It prints the protected
model input, the placeholder tool call, what the fake HR tool received (real
values, the local boundary), the safe trace and a leak check, which prints
`PASS` with exit code 0. [docs/demo.md](docs/demo.md) has a captured run and
the three-minute script.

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
processes can share one session's tokens. It is off unless you construct it.

```bash
python -m pip install -e '.[redis]'
```

Then run the full suite again; the offline Redis tests (on an in-process fake,
no server) now run too:

```bash
python -m unittest discover -s tst -t . -v
```

```python
import os

from dlp_gateway.redis_store import RedisTokenStore

# The URL carries the password: read it from the environment, never from code.
store = RedisTokenStore.from_url(os.environ["DLP_REDIS_URL"], idle_ttl_ms=3_600_000)
```

The server holds raw values, so it joins the trust boundary. Expiry
(`idle_ttl_ms`), bounded waits, TLS and deployment rules, the delete race, the
opt-in live check and its one recorded run (64 tests passed over TLS on a free
Upstash database) are in
[docs/design.md](docs/design.md#optional-redis-store). Live latency was not
measured.

## Acceptance coverage

`tst/test_acceptance.py` runs each PDF fixture F1-F7 and criterion AC1-AC8 on
the composed stack (agent or message list, gateway, file-loaded policy, store,
detector, trace sink; only the model is scripted) and checks canary values in
every model input, trace event, stdout, stderr and Python log record.
[`tst/acceptance_map.json`](tst/acceptance_map.json) is the machine-readable
map, and [docs/design.md](docs/design.md#1-problem-and-requirements) has the
fixture table and the two readings to note (F3, F5).

## Layout

```
src/dlp_gateway/   contracts, policy, protection, store, rehydration, trace,
                   detector, free_text, gateway, agent (stand-in + fake HR), demo,
                   redis_store (optional)
tst/               unit, integration and acceptance tests; acceptance policy/map
docs/              design (architecture, security, limitations, evidence), demo, stages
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
