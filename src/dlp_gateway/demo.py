"""Interactive local demo: python3.12 -m dlp_gateway.demo

Runs the production stack (gateway, stand-in agent, fake HR tools, field
policy, in-memory token store, Presidio + pattern detector, trace sink) on
synthetic data only. Nothing leaves the machine: no API key, no hosted model,
no network. The model is the deterministic stand-in (agent.scripted_model).

For each request it prints the stages: what you typed, what the model saw
(protected), the model's tool call (tokenized), what the local fake HR tool
received (rehydrated real values, a local boundary), the safe trace
(placeholders and counts), the status from the tool result, and a leak check.
It never prints token mappings or the hidden over-fetched fields (SSN,
salary, bank account, address). Stage data comes from observing wrappers
around the model callable, the tools and the trace sink; logs are not read.

Presidio is imported only when the default detector is built, so importing
this module stays light. Errors print fixed text only.
"""

from __future__ import annotations

import json
import secrets
import sys
from collections.abc import Callable, Iterable, Iterator
from typing import Any, TextIO

from dlp_gateway.agent import (
    AgentError,
    FakeHRRepository,
    FakeHRTools,
    StandInAgent,
    scripted_model,
)
from dlp_gateway.contracts import to_plain
from dlp_gateway.detector import (
    CompositeDetector,
    ContactNameDetector,
    Detector,
    DetectorError,
    PatternDetector,
    PresidioDetector,
)
from dlp_gateway.gateway import gateway
from dlp_gateway.policy import FieldPolicy, ToolContract
from dlp_gateway.store import InMemoryTokenStore, KnownValueTokenStore, TokenScope, find_tokens
from dlp_gateway.trace import InMemoryTraceSink

__all__ = ["DEMO_POLICY", "DemoSession", "default_detector", "main", "run_demo"]

_LOOKUP_RESULT_RULES = (
    ("employee_id", "tokenize", "SYS_ID"),
    ("name", "tokenize", "NAME"),
    ("email", "tokenize", "EMAIL"),
    ("phone", "tokenize", "PHONE"),
    ("ssn", "strip", None),
    ("salary", "strip", None),
    ("bank_account", "strip", None),
    ("home_address.street", "strip", None),
    ("home_address.city", "strip", None),
    ("department", "allow", None),
    ("title", "allow", None),
    ("manager.employee_id", "tokenize", "SYS_ID"),
    ("manager.name", "tokenize", "NAME"),
    ("manager.phone", "tokenize", "PHONE"),
    ("emergency_contact.name", "tokenize", "NAME"),
    ("emergency_contact.phone", "tokenize", "PHONE"),
    ("status", "allow", None),
)


def _rule(tool: str, direction: str, path: str, action: str, category: str | None = None) -> dict[str, str]:
    rule = {"tool": tool, "direction": direction, "path": path, "action": action}
    if category:
        rule["category"] = category
    return rule


DEMO_POLICY: dict[str, Any] = {
    "contract": {
        "tools": {
            "lookup_employee": {
                "tool_input": ["employee_ref"],
                "tool_result": [path for path, _, _ in _LOOKUP_RESULT_RULES],
            },
            "update_record": {
                "tool_input": ["employee_id", "emergency_contact.name", "emergency_contact.phone"],
                "tool_result": ["status"],
            },
        }
    },
    "policy": {
        "rules": [
            _rule("lookup_employee", "tool_input", "employee_ref", "allow"),
            *(_rule("lookup_employee", "tool_result", p, a, c) for p, a, c in _LOOKUP_RESULT_RULES),
            _rule("update_record", "tool_input", "employee_id", "tokenize", "SYS_ID"),
            _rule("update_record", "tool_input", "emergency_contact.name", "tokenize", "NAME"),
            _rule("update_record", "tool_input", "emergency_contact.phone", "tokenize", "PHONE"),
            _rule("update_record", "tool_result", "status", "allow"),
        ]
    },
}
"""Field policy for the fake HR tools, as plain JSON-compatible config."""

_HIDDEN_ACTIONS = {"strip", "tokenize"}
_UNAVAILABLE = (
    "Demo unavailable: the local detector needs presidio-analyzer and the "
    "spaCy model en_core_web_sm (pip install presidio-analyzer, then "
    "python -m spacy download en_core_web_sm)."
)


def default_detector() -> Detector:
    """Local patterns, the contact-slot name rule and the offline Presidio engine."""
    return CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector.from_spacy_model())


class _ObservedModel:
    """Model wrapper that records what the model saw and what it returned."""

    def __init__(self, model: Callable[..., Any]) -> None:
        self._model = model
        self.calls: list[tuple[str, Any]] = []

    def __call__(self, messages: list[dict[str, Any]], tools: Any) -> Any:
        response = self._model(messages, tools)
        self.calls.append((json.dumps(messages, ensure_ascii=False), json.loads(json.dumps(response))))
        return response


class _ObservedTools(FakeHRTools):
    """Fake HR tools that record each call's name, arguments and result."""

    def __init__(self, repository: FakeHRRepository, actor: str) -> None:
        super().__init__(repository, actor)
        self.calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

    def execute(self, call_id: str, name: str, arguments: Any) -> dict[str, Any]:
        result = super().execute(call_id, name, arguments)
        self.calls.append((name, json.loads(json.dumps(arguments)), json.loads(json.dumps(result))))
        return result


class DemoSession:
    """One demo session: a tenant/session scope whose state spans requests."""

    def __init__(
        self,
        detector: Detector,
        *,
        out: TextIO,
        store: KnownValueTokenStore | None = None,
        repository: FakeHRRepository | None = None,
        model: Callable[..., Any] = scripted_model,
        tenant_id: str | None = None,
        session_id: str | None = None,
        actor: str = "E-1001",
    ) -> None:
        self._out = out
        self.tenant_id = tenant_id or f"demo-tenant-{secrets.token_hex(3)}"
        self.session_id = session_id or f"demo-session-{secrets.token_hex(3)}"
        self.store = store or InMemoryTokenStore()
        self.sink = InMemoryTraceSink()
        self.repository = repository or FakeHRRepository()
        self.model = _ObservedModel(model)
        self.tools = _ObservedTools(self.repository, actor)
        self.scope = TokenScope(self.tenant_id, self.session_id)
        policy = FieldPolicy.from_config(DEMO_POLICY["policy"], ToolContract.from_config(DEMO_POLICY["contract"]))
        wrapped = gateway(self.model, policy, self.store, self.sink, detector=detector)
        self._runs = 0

        def model_call(messages: list[dict[str, Any]], tools: Any) -> Any:
            self._runs += 1
            ctx = {"tenant_id": self.tenant_id, "session_id": self.session_id, "run_id": f"run-{self._runs}"}
            return wrapped(messages, tools, ctx)

        self.agent = StandInAgent(model_call, self.tools, session_cleanup=lambda: self.store.delete_scope(self.scope))

    def say(self, line: str = "") -> None:
        self._out.write(line + "\n")

    def handle(self, request: str) -> bool:
        """Run one workflow and print its stages; return True if it completed."""
        model_start, tool_start, trace_start = len(self.model.calls), len(self.tools.calls), len(self.sink.events())
        self.say("=" * 60)
        self.say(f"1. You typed (local, as entered): {request}")
        try:
            result = self.agent.run(request)
        except AgentError as error:
            self.say(f"Workflow stopped: {error.reason}.")
            return False
        except Exception:
            self.say("Workflow stopped: internal error.")
            return False
        model_calls = self.model.calls[model_start:]
        tool_calls = self.tools.calls[tool_start:]
        events = self.sink.events()[trace_start:]
        self._show_model_input(model_calls)
        self._show_tool_calls(model_calls, tool_calls)
        self._show_trace(events)
        self.say(f"6. Status from the tool result: {result.status} ({result.message})")
        leaked = self._leak_check(model_calls, tool_calls, events)
        self.say(f"7. Leak check (hidden and rehydrated values absent from model input and trace): {'FAIL' if leaked else 'PASS'}")
        return not leaked

    def close(self) -> bool:
        """End the session; retries the cleanup once if it fails."""
        for _ in range(2):
            try:
                self.agent.close()
            except AgentError:
                self.say("Session cleanup failed; retrying.")
                continue
            self.say("Session closed: its token mappings were deleted. Demo complete.")
            return True
        self.say("Session cleanup failed.")
        return False

    def _show_model_input(self, model_calls: list[tuple[str, Any]]) -> None:
        self.say("2. Model input (protected):")
        for index, (seen, _) in enumerate(model_calls, start=1):
            last = json.loads(seen)[-1]
            content = last.get("content")
            shown = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
            self.say(f"   call {index}, last {last['role']} message: {shown}")

    def _show_tool_calls(self, model_calls: list[tuple[str, Any]], tool_calls: list[tuple[str, Any, Any]]) -> None:
        self.say("3. Model tool calls (tokenized, as the model wrote them):")
        for _, response in model_calls:
            for call in response.get("tool_calls") or []:
                self.say(f"   {call['name']}: {json.dumps(call['arguments'], ensure_ascii=False)}")
        self.say("4. Fake HR tool received (local boundary, real rehydrated values):")
        for name, arguments, _ in tool_calls:
            self.say(f"   {name}: {json.dumps(arguments, ensure_ascii=False)}")
        if not tool_calls:
            self.say("   (no tool ran)")

    def _show_trace(self, events: Any) -> None:
        self.say("5. Safe trace (placeholders and category counts only):")
        if not events:
            self.say("   (nothing to trace: no sensitive data found)")
        for event in events:
            placeholders = sorted(set(find_tokens(json.dumps(to_plain(event.payload), ensure_ascii=False))))
            self.say(
                f"   {event.phase.value}: categories {dict(event.category_counts)}, "
                f"unresolved {event.unresolved_count}, placeholders {placeholders}"
            )

    def _leak_check(self, model_calls: list[tuple[str, Any]], tool_calls: list[tuple[str, Any, Any]], events: Any) -> bool:
        protected = [seen for seen, _ in model_calls]
        protected += [json.dumps(to_plain(event.payload), ensure_ascii=False) for event in events]
        haystack = "\n".join(protected)
        return any(value in haystack for value in _secrets(tool_calls))


def _secrets(tool_calls: list[tuple[str, Any, Any]]) -> set[str]:
    """Values the model must never see: hidden or tokenized fields, real arguments."""
    actions = {path: action for path, action, _ in _LOOKUP_RESULT_RULES}
    found: set[str] = set()
    for name, arguments, result in tool_calls:
        if name == "lookup_employee":
            for path, value in _leaves(result):
                if actions.get(path) in _HIDDEN_ACTIONS:
                    found.add(str(value))
        elif name == "update_record":
            found.update(str(value) for _, value in _leaves(arguments))
    return {value for value in found if value}


def _leaves(value: Any, prefix: tuple[str, ...] = ()) -> Iterator[tuple[str, Any]]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _leaves(item, (*prefix, key))
    else:
        yield ".".join(prefix), value


def run_demo(
    lines: Iterable[str],
    *,
    out: TextIO,
    detector: Detector | None = None,
    detector_factory: Callable[[], Detector] | None = None,
    **session_options: Any,
) -> int:
    """Run the demo over input lines until "exit" (or the end); return an exit code.

    0 means every workflow passed its leak check and cleanup succeeded, 1 a
    workflow failure or leak or cleanup failure, 2 detector unavailable.
    """
    if detector is None:
        try:
            detector = (detector_factory or default_detector)()
        except DetectorError:
            out.write(_UNAVAILABLE + "\n")
            return 2
    session = DemoSession(detector, out=out, **session_options)
    session.say("DLP gateway demo (local, synthetic data, no network or API key).")
    session.say("Type a request, for example: Please make my manager my emergency contact.")
    session.say("Type exit to end the session.")
    all_ok = True
    for raw in lines:
        request = raw.strip()
        if not request:
            continue
        if request.lower() == "exit":
            break
        all_ok = session.handle(request) and all_ok
    return 0 if session.close() and all_ok else 1


def _prompt_lines(prompt: Callable[[str], str]) -> Iterator[str]:
    while True:
        try:
            yield prompt("you> ")
        except EOFError:
            return


def main(argv: list[str] | None = None) -> int:
    return run_demo(_prompt_lines(input), out=sys.stdout)


if __name__ == "__main__":
    sys.exit(main())
