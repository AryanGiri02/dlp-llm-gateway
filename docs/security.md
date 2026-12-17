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
  to WARNING because its DEBUG output contains analyzed text. Tests capture root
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
  token fields. Bind it to localhost; encryption at rest stays out of scope.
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
- **The Redis evidence is fake-only.** Its contract, race and expiry tests run
  against an in-process fake; no real server or multi-process proof has been
  run.
- **Redis retention.** The tag set and per-tag counters are kept forever (an
  estimated 100-200 bytes per session), and every instance sharing a server must
  use the same `idle_ttl_ms`.
- **Redis delete races.** After a delete, a writer that was already in flight can
  carry its data into the session's next lifetime, within the same scope only.
  `delete_scope` is a check followed by a delete, not one transaction, so a
  scope recreated in between can be deleted too. Old placeholders are never
  re-bound to another value.
- **Traces grow with the session.** Each turn replays the history, so its
  request trace includes earlier placeholders; F3's "nothing logged" holds for a
  conversation with no PII.
- **The agent is a stand-in** for the fake agent the problem statement says is
  provided; its tools, schemas and repository are synthetic.

## Design choices

The problem statement leaves these behaviours open. They are deliberate
choices, implemented and tested:

- A trace-sink failure fails the call closed and is not retried.
- The composition structure described in [architecture.md](architecture.md).
- Python 3.12 as the minimum runtime.
- Response content is not rehydrated (see above).
