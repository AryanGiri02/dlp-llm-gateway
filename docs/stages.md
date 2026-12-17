# Stages

The project is built in three stages on the same interfaces. Each later stage
adds adapters or features without changing earlier behaviour.

## V0: walking skeleton (tag `v0`)

- Data contracts, field policy with coverage checks, structured protection,
  scoped token store, strict tool-call rehydration and safe tracing.
- The gateway wrapper with the four PDF arguments, and the stand-in three-step
  agent with fake HR tools.
- Free text is not scanned. Tests pin this, and it remains the behaviour when no
  detector is passed.

## V1: submission (`feature/v1-submission`)

- Free-text protection through the optional keyword-only `detector=`: local
  patterns, a Presidio adapter that runs offline, a composite detector, and the
  known-value sweep.
- Acceptance tests for F1-F7 and AC1-AC8 on the composed stack, with canary
  checks across model inputs, traces, stdout, stderr and logs.
- Interactive CLI demo: `python -m dlp_gateway.demo`.
- `pyproject.toml` with pinned optional dependencies, and this documentation.

## V2: optional extensions (not started)

Planned only after the V1 audit, behind the existing Protocols:

- A real model adapter (a `model_call` implementation; no key is committed).
- A shared token store adapter such as Redis, and an inactivity expiry.
- A production trace sink adapter.
- A small local browser UI over the same gateway code.

Out of scope in every stage: LLM-based PII detection, deployment, malicious
insider protection and encryption at rest.
