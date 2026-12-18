# Demo

The CLI demo runs the real stack (stand-in agent, gateway, field policy,
in-memory token store, Presidio plus local pattern detectors, trace sink) on
synthetic HR data. It runs locally: no API key, no hosted model, no network
call at runtime and no Redis server. The model is the deterministic
`agent.scripted_model`. See [design.md](design.md) for how each stage works.

## Prerequisites

- Python 3.12 or newer (the macOS system `python3` 3.9 will not work).
- The `presidio` extra: presidio-analyzer 2.2.366, spaCy 3.8.21 and the
  spaCy English model en_core_web_sm 3.8.0. Installing needs network once;
  the demo itself then runs offline.

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[presidio]'     # or: uv pip install -e '.[presidio]'
```

Without Presidio and the model, the demo prints a fixed install message and
exits with code 2. The message names the generic install commands; the pinned
route is the `presidio` extra above. The test suite is the standard-library-only path (see the
[README](../README.md#quick-start-standard-library-only)).

## Run

Scripted, one request then `exit` (use this for the walkthrough):

```bash
printf 'Please make my manager my emergency contact.\nexit\n' | python -m dlp_gateway.demo
echo "exit code: $?"
```

Interactive: run `python -m dlp_gateway.demo`, type a request such as
`Please make my manager my emergency contact.`, then `exit`.

## Scenario

The actor is employee `E-1001` in the fake HR repository
(`agent._seed_records`). The request asks to make the actor's manager their
emergency contact. The model asks for `lookup_employee`, the tool returns the
whole over-fetched record (SSN, salary, bank account, address, manager,
current contact), and the model then asks for `update_record` with the
manager's name and phone. All names, numbers and ids are synthetic.

## Expected output

Captured on 2026-12-18 from the scripted command above, run with Python
3.12.13, presidio-analyzer 2.2.366, spaCy 3.8.21 and en_core_web_sm 3.8.0, with
the network blocked: a `sitecustomize` module on `PYTHONPATH` replaced
`socket.getaddrinfo`, `socket.create_connection`, `socket.gethostbyname`
and `socket.socket.connect` / `connect_ex` with functions that raise. The run
exited with code 0 and wrote nothing to stderr; a second run that replaced
`getaddrinfo`, `create_connection`, `connect` and `connect_ex` with a counter
recorded 0 attempts and showed that `redis` was never imported. The six characters after the last `_` in each
placeholder (`5Z6TRB` here) are a random per-session tag, so they differ on
every run. The tenant and session ids are random too and are never printed.

```text
DLP gateway demo (local, synthetic data, no network or API key).
Type a request, for example: Please make my manager my emergency contact.
Type exit to end the session.
you> ============================================================
1. You typed (local, as entered): Please make my manager my emergency contact.
2. Model input (protected):
   call 1, last user message: Please make my manager my emergency contact.
   call 2, last tool message: {"employee_id": "[SYS_ID_1_5Z6TRB]", "name": "[NAME_1_5Z6TRB]", "email": "[EMAIL_1_5Z6TRB]", "phone": "[PHONE_1_5Z6TRB]", "home_address": {}, "department": "Platform", "title": "Engineer", "manager": {"employee_id": "[SYS_ID_2_5Z6TRB]", "name": "[NAME_2_5Z6TRB]", "phone": "[PHONE_2_5Z6TRB]"}, "emergency_contact": {"name": "[NAME_3_5Z6TRB]", "phone": "[PHONE_3_5Z6TRB]"}}
3. Model tool calls (tokenized, as the model wrote them):
   lookup_employee: {"employee_ref": "self"}
   update_record: {"employee_id": "[SYS_ID_1_5Z6TRB]", "emergency_contact": {"name": "[NAME_2_5Z6TRB]", "phone": "[PHONE_2_5Z6TRB]"}}
4. Fake HR tool received (local boundary, real rehydrated values):
   lookup_employee: {"employee_ref": "self"}
   update_record: {"employee_id": "E-1001", "emergency_contact": {"name": "Blake Sample", "phone": "+1-555-0200"}}
5. Safe trace (placeholders and category counts only):
   model_request: categories {'EMAIL': 1, 'NAME': 3, 'PHONE': 3, 'SYS_ID': 2}, unresolved 0, placeholders ['[EMAIL_1_5Z6TRB]', '[NAME_1_5Z6TRB]', '[NAME_2_5Z6TRB]', '[NAME_3_5Z6TRB]', '[PHONE_1_5Z6TRB]', '[PHONE_2_5Z6TRB]', '[PHONE_3_5Z6TRB]', '[SYS_ID_1_5Z6TRB]', '[SYS_ID_2_5Z6TRB]']
   model_response: categories {'NAME': 1, 'PHONE': 1, 'SYS_ID': 1}, unresolved 0, placeholders ['[NAME_2_5Z6TRB]', '[PHONE_2_5Z6TRB]', '[SYS_ID_1_5Z6TRB]']
6. Status from the tool result: updated (Emergency contact updated.)
7. Leak check (hidden and rehydrated values absent from model input and trace): PASS
you> Session closed: its token mappings were deleted. Demo complete.
```

How to read it:

- **Stage 2, protected model input.** The user text has no personal data, so it
  is unchanged. In the tool result, names, email, phones and ids are
  placeholders, `department` and `title` pass by policy, and SSN, salary, bank
  account and the address fields are stripped (`home_address` is left empty).
- **Stage 3, placeholder tool call.** The model only ever sees and writes
  placeholders: `update_record` names the manager as `[NAME_2_...]`.
- **Stage 4, rehydrated fake-HR update.** The gateway restored the real values
  before returning the call; the agent, not the gateway, ran the tool. This is
  the local boundary where real values are allowed.
- **Stage 5, safe trace.** Events hold placeholders, category counts and an
  unresolved count only. The first model call (user text, no findings) and its
  plain `lookup_employee` reply emit no event, so two events appear for two
  model calls. The response event is recorded before rehydration.
- **Stage 7 and the last line.** The leak check searches every model input and
  trace payload for the hidden and rehydrated values. On `exit` the session's
  token mappings are deleted.

## PASS or FAIL

| Result | Meaning |
|---|---|
| Stage 7 `PASS`, exit code 0 | Every workflow passed its leak check and session cleanup succeeded |
| Stage 7 `FAIL`, exit code 1 | A hidden or rehydrated value reached the model input or the trace |
| `Workflow stopped: ...`, exit code 1 | The agent or gateway refused the call (fixed reason, no values) |
| `Session cleanup failed.`, exit code 1 | Token mappings could not be deleted after one retry |
| `Demo unavailable: ...`, exit code 2 | Presidio or the spaCy model is not installed |

The demo never prints token mappings or the hidden over-fetched fields.

## Three-minute script

1. **0:00-0:30.** Open the README architecture diagram: the agent calls
   `wrapped`, the gateway calls the model with protected messages and returns
   rehydrated tool calls, and the agent runs the tools.
2. **0:30-1:30.** Run the scripted command. Point at stage 2 (protected model
   input, stripped fields) and stage 3 (the tool call written with
   placeholders).
3. **1:30-2:15.** Stage 4: the fake HR tool got the real manager's name and
   phone. Stage 5: the trace has categories, an unresolved count and
   placeholders only.
4. **2:15-2:45.** Stage 7 `PASS`, `Session closed: its token mappings were
   deleted`, and `exit code: 0`.
5. **2:45-3:00.** Run `python -m unittest discover -s tst -t . -v` in the same
   venv and point at [`tst/acceptance_map.json`](../tst/acceptance_map.json)
   for F1-F7. On 2026-12-18, with the network blocked the same way, it printed
   `Ran 535 tests` and `OK (skipped=15)` in about 6 seconds: 14 skipped tests
   need the optional `redis` extra, which that venv does not have, and one
   checks the install message shown only when Presidio is missing.
