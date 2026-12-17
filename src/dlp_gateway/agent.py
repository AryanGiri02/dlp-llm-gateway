"""Stand-in for the PDF's provided fake agent (DEC-02), with fake HR tools.

The agent only knows a model-call-compatible callable, model_call(messages,
tools) -> {"content", "tool_calls"}. It imports nothing from the gateway, so
the same agent runs against a bare model or a gateway-wrapped one (AC1).

One workflow follows the PDF's three steps:
1. the model classifies the request and asks for lookup_employee;
2. the agent checks and runs the lookup, which deliberately returns the
   whole over-fetched record, appends it and calls the model again;
3. the model asks for update_record; the agent checks and runs it and
   reports the status from the tool result, never from model text.

The agent rejects unknown tools, arguments that break the tool schema, a
call repeated within one workflow and a tool-call id already used in the
session, all before running anything or adding the call to history. The model and
tool loop is bounded. Authorization (may this user change this record) is the
HR system's job and is out of scope here, as are free-text concerns: V0 sends
user text unscanned, so requests here avoid PII until the V1 detector
(PROP-06). History is in memory and spans workflows; close() ends the session
and calls the injected session_cleanup. AgentError has fixed reasons only.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = [
    "AgentError",
    "AgentResult",
    "FakeHRRepository",
    "FakeHRTools",
    "StandInAgent",
    "TOOL_SCHEMAS",
    "scripted_model",
]

ModelCall = Callable[[list[dict[str, Any]], list[dict[str, Any]]], Any]

SYSTEM_PROMPT = "You are an HR assistant. Use the tools to update records."

TOOL_SCHEMAS: tuple[dict[str, Any], ...] = (
    {
        "name": "lookup_employee",
        "description": "Return the requesting employee's HR record.",
        "parameters": {
            "type": "object",
            "properties": {"employee_ref": {"type": "string", "enum": ["self"]}},
            "required": ["employee_ref"],
            "additionalProperties": False,
        },
    },
    {
        "name": "update_record",
        "description": "Set an employee's emergency contact.",
        "parameters": {
            "type": "object",
            "properties": {
                "employee_id": {"type": "string"},
                "emergency_contact": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "phone": {"type": "string"}},
                    "required": ["name", "phone"],
                    "additionalProperties": False,
                },
            },
            "required": ["employee_id", "emergency_contact"],
            "additionalProperties": False,
        },
    },
)
_SCHEMAS = {tool["name"]: tool["parameters"] for tool in TOOL_SCHEMAS}

_MESSAGES = {
    "updated": "Emergency contact updated.",
    "not_found": "Employee record not found.",
    "no_action": "No action taken.",
}


class AgentError(Exception):
    """The workflow stopped; reason is fixed text only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class AgentResult:
    """Outcome of one workflow; status comes from the update tool result."""

    status: str
    message: str


def _seed_records() -> dict[str, dict[str, Any]]:
    # Synthetic data only: .test domain, 555 numbers, 000- ids.
    return {
        "E-1001": {
            "employee_id": "E-1001",
            "name": "Avery Example",
            "email": "avery.example@hr.test",
            "phone": "+1-555-0100",
            "ssn": "000-00-1001",
            "salary": 101000,
            "bank_account": "TEST-0001-1001",
            "home_address": {"street": "1 Test Lane", "city": "Testville"},
            "department": "Platform",
            "title": "Engineer",
            "manager": {"employee_id": "E-2002", "name": "Blake Sample", "phone": "+1-555-0200"},
            "emergency_contact": {"name": "Casey Placeholder", "phone": "+1-555-0300"},
        },
        "E-3003": {
            "employee_id": "E-3003",
            "name": "Devon Fixture",
            "email": "devon.fixture@hr.test",
            "phone": "+1-555-0400",
            "ssn": "000-00-3003",
            "salary": 99000,
            "bank_account": "TEST-0001-3003",
            "home_address": {"street": "3 Mock Road", "city": "Stubtown"},
            "department": "Finance",
            "title": "Analyst",
            "manager": {"employee_id": "E-4004", "name": "Emery Dummy", "phone": "+1-555-0500"},
            "emergency_contact": {"name": "Finley Stand", "phone": "+1-555-0600"},
        },
    }


class FakeHRRepository:
    """Deterministic in-memory HR records; updates are idempotent per operation.

    An operation id is bound to its arguments: a retry with the same id and
    the same arguments returns the first result, while the same id with
    different arguments returns {"status": "conflict"} and changes nothing.
    """

    def __init__(self) -> None:
        self._records = _seed_records()
        self._operations: dict[str, tuple[str, dict[str, Any]]] = {}
        self.applied_updates = 0

    def lookup(self, employee_id: str) -> dict[str, Any] | None:
        record = self._records.get(employee_id)
        return copy.deepcopy(record) if record is not None else None

    def update_emergency_contact(
        self, operation_id: str, employee_id: str, contact: Mapping[str, str]
    ) -> dict[str, Any]:
        """Apply once per operation_id; a retry returns the first result."""
        request = json.dumps([employee_id, dict(contact)], sort_keys=True)
        if operation_id in self._operations:
            prior_request, result = self._operations[operation_id]
            if prior_request != request:
                return {"status": "conflict"}
            return copy.deepcopy(result)
        record = self._records.get(employee_id)
        if record is None:
            result = {"status": "not_found"}
        else:
            record["emergency_contact"] = {"name": contact["name"], "phone": contact["phone"]}
            self.applied_updates += 1
            result = {"status": "updated"}
        self._operations[operation_id] = (request, result)
        return copy.deepcopy(result)


class FakeHRTools:
    """The only two tools the agent can run."""

    def __init__(self, repository: FakeHRRepository, actor_employee_id: str) -> None:
        self._repository = repository
        self._actor = actor_employee_id

    def execute(self, call_id: str, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if name == "lookup_employee":
            record = self._repository.lookup(self._actor)
            return record if record is not None else {"status": "not_found"}
        if name == "update_record":
            return self._repository.update_emergency_contact(
                call_id, arguments["employee_id"], arguments["emergency_contact"]
            )
        raise AgentError("unknown tool")


class StandInAgent:
    """Runs workflows against model_call and the fake HR tools."""

    def __init__(
        self,
        model_call: ModelCall,
        tools: FakeHRTools,
        *,
        max_model_calls: int = 4,
        session_cleanup: Callable[[], None] | None = None,
    ) -> None:
        if not callable(model_call) or not isinstance(tools, FakeHRTools):
            raise AgentError("invalid agent configuration")
        if not isinstance(max_model_calls, int) or max_model_calls < 1:
            raise AgentError("invalid agent configuration")
        self._model_call = model_call
        self._tools = tools
        self._max_model_calls = max_model_calls
        self._session_cleanup = session_cleanup
        self._history: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
        self._call_ids: set[str] = set()
        self._closed = False

    def history(self) -> list[dict[str, Any]]:
        """Return a copy of the ordered session history."""
        return copy.deepcopy(self._history)

    def run(self, request: str) -> AgentResult:
        """Run one workflow for a user request."""
        if self._closed:
            raise AgentError("session closed")
        if not isinstance(request, str) or not request.strip():
            raise AgentError("invalid request")
        self._history.append({"role": "user", "content": request})
        seen: set[str] = set()
        for _ in range(self._max_model_calls):
            response = self._call_model()
            calls = response["tool_calls"]
            checked = [_check_call(call) for call in calls]
            ids = [call["id"] for call in calls]
            if len(set(ids)) != len(ids) or self._call_ids.intersection(ids):
                raise AgentError("repeated tool call id")
            message: dict[str, Any] = {"role": "assistant", "content": response["content"]}
            if calls:
                message["tool_calls"] = calls
            self._history.append(message)
            if not calls:
                return AgentResult("no_action", _MESSAGES["no_action"])
            self._call_ids.update(ids)
            for call, (name, arguments) in zip(calls, checked):
                signature = json.dumps([name, arguments], sort_keys=True)
                if signature in seen:
                    raise AgentError("repeated tool call")
                seen.add(signature)
                try:
                    result = self._tools.execute(call["id"], name, arguments)
                except Exception:
                    raise AgentError("tool execution failed") from None
                self._history.append({"role": "tool", "tool_call_id": call["id"], "content": result})
                if name == "update_record":
                    status = result.get("status")
                    if status not in ("updated", "not_found"):
                        return AgentResult("failed", "Update failed.")
                    return AgentResult(status, _MESSAGES[status])
        raise AgentError("step limit reached")

    def close(self) -> None:
        """End the session: run the cleanup hook, then clear history.

        If the hook fails the session stays open, so close() can be retried;
        after a successful close, further calls do nothing.
        """
        if self._closed:
            return
        if self._session_cleanup is not None:
            try:
                self._session_cleanup()
            except Exception:
                raise AgentError("session cleanup failed") from None
        self._closed = True
        self._history.clear()
        self._call_ids.clear()

    def _call_model(self) -> dict[str, Any]:
        try:
            raw = self._model_call(copy.deepcopy(self._history), copy.deepcopy(list(TOOL_SCHEMAS)))
        except Exception:
            raise AgentError("model call failed") from None
        if not isinstance(raw, Mapping) or not set(raw) <= {"content", "tool_calls"}:
            raise AgentError("malformed model response")
        content = raw.get("content")
        calls = raw.get("tool_calls") or []
        if (content is not None and not isinstance(content, str)) or not isinstance(calls, list):
            raise AgentError("malformed model response")
        return {"content": content, "tool_calls": copy.deepcopy(calls)}


def _check_call(call: object) -> tuple[str, dict[str, Any]]:
    if not isinstance(call, Mapping) or set(call) != {"id", "name", "arguments"}:
        raise AgentError("malformed tool call")
    if not isinstance(call["id"], str) or not call["id"]:
        raise AgentError("malformed tool call")
    name = call["name"]
    if name not in _SCHEMAS:
        raise AgentError("unknown tool")
    arguments = call["arguments"]
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            raise AgentError("invalid tool arguments") from None
    if not _matches(arguments, _SCHEMAS[name]):
        raise AgentError("invalid tool arguments")
    return name, dict(arguments)


def _matches(value: object, schema: Mapping[str, Any]) -> bool:
    """Check the small JSON Schema subset used by TOOL_SCHEMAS."""
    if schema["type"] == "string":
        if not isinstance(value, str) or not value:
            return False
        return "enum" not in schema or value in schema["enum"]
    if not isinstance(value, Mapping):
        return False
    properties = schema.get("properties", {})
    if not set(schema.get("required", ())) <= set(value):
        return False
    if schema.get("additionalProperties") is False and not set(value) <= set(properties):
        return False
    return all(_matches(item, properties[key]) for key, item in value.items() if key in properties)


def scripted_model(messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic stand-in model for the three-step flow.

    It copies whatever it sees (tokens behind the gateway, raw values without
    it) from the lookup result into the update call. Call ids derive from the
    history length, so they stay unique within a session.
    """
    last = messages[-1]
    call_id = f"call_{len(messages)}"
    if last.get("role") == "user":
        if "emergency contact" not in last.get("content", "").lower():
            return {"content": "I can only update emergency contacts.", "tool_calls": []}
        return {
            "content": None,
            "tool_calls": [{"id": call_id, "name": "lookup_employee", "arguments": {"employee_ref": "self"}}],
        }
    if last.get("role") == "tool":
        record = last["content"]
        if isinstance(record, str):
            record = json.loads(record)
        if "manager" not in record:
            return {"content": "Done.", "tool_calls": []}
        manager = record["manager"]
        return {
            "content": "Setting your manager as emergency contact.",
            "tool_calls": [
                {
                    "id": call_id,
                    "name": "update_record",
                    "arguments": {
                        "employee_id": record["employee_id"],
                        "emergency_contact": {"name": manager["name"], "phone": manager["phone"]},
                    },
                }
            ],
        }
    return {"content": "Done.", "tool_calls": []}
