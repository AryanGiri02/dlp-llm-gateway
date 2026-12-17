import copy
import importlib.util
import json
import logging
import os
import re
import socket
import unittest
from types import SimpleNamespace
from unittest import mock

from dlp_gateway.contracts import to_plain
from dlp_gateway.detector import CompositeDetector, ContactNameDetector, DetectionResult, PatternDetector, PresidioDetector
from dlp_gateway.gateway import GatewayError, gateway
from dlp_gateway.policy import FieldPolicy, ToolContract
from dlp_gateway.store import TOKEN_PATTERN, InMemoryTokenStore, TokenScope, find_tokens
from dlp_gateway.trace import InMemoryTraceSink

NAME = "Alice Canaryname"
EMAIL = "alice.canary@example.com"
EMP_ID = "EMP-778899"
SSN = "999-88-7777"
PHONE = "+1-555-0142"
CANARIES = (NAME, EMAIL, EMP_ID, SSN, PHONE)
TENANT = "tenant-acme"
SESSION = "session-42"
CTX = {"tenant_id": TENANT, "session_id": SESSION, "run_id": "run-1"}
TOOLS = [{"name": "lookup_employee"}, {"name": "update_record"}]


def _rule(tool, direction, path, action, category=None):
    rule = {"tool": tool, "direction": direction, "path": path, "action": action}
    if category:
        rule["category"] = category
    return rule


CONTRACT = {
    "tools": {
        "lookup_employee": {
            "tool_input": ["employee_ref"],
            "tool_result": ["name", "email", "employee_id", "ssn", "title", "department", "contacts.[].phone"],
        },
        "update_record": {
            "tool_input": ["employee_id", "emergency_contact.name", "emergency_contact.phone"],
            "tool_result": ["status"],
        },
        "get_status": {"tool_input": ["scope"], "tool_result": ["status", "count"]},
        "list_departments": {"tool_input": [], "tool_result": ["[]"]},
    }
}
POLICY = {
    "rules": [
        _rule("lookup_employee", "tool_input", "employee_ref", "allow"),
        _rule("lookup_employee", "tool_result", "name", "tokenize", "NAME"),
        _rule("lookup_employee", "tool_result", "email", "tokenize", "EMAIL"),
        _rule("lookup_employee", "tool_result", "employee_id", "tokenize", "SYS_ID"),
        _rule("lookup_employee", "tool_result", "ssn", "strip"),
        _rule("lookup_employee", "tool_result", "title", "allow"),
        _rule("lookup_employee", "tool_result", "department", "allow"),
        _rule("lookup_employee", "tool_result", "contacts.[].phone", "tokenize", "PHONE"),
        _rule("update_record", "tool_input", "employee_id", "tokenize", "SYS_ID"),
        _rule("update_record", "tool_input", "emergency_contact.name", "tokenize", "NAME"),
        _rule("update_record", "tool_input", "emergency_contact.phone", "tokenize", "PHONE"),
        _rule("update_record", "tool_result", "status", "allow"),
        _rule("get_status", "tool_input", "scope", "allow"),
        _rule("get_status", "tool_result", "status", "allow"),
        _rule("get_status", "tool_result", "count", "allow"),
        _rule("list_departments", "tool_result", "[]", "allow"),
    ]
}


def _record():
    return {
        "name": NAME,
        "email": EMAIL,
        "employee_id": EMP_ID,
        "ssn": SSN,
        "title": "Engineer",
        "department": "Platform",
        "contacts": [{"phone": PHONE}],
    }


def _history(record=None, arguments=None):
    return [
        {"role": "system", "content": "You are an HR assistant."},
        {"role": "user", "content": "Set my emergency contact to my own mobile."},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [{"id": "c1", "name": "lookup_employee", "arguments": arguments or {"employee_ref": "me"}}],
        },
        {"role": "tool", "tool_call_id": "c1", "content": _record() if record is None else record},
    ]


class _Events(list):
    """Shared, ordered log of what each collaborator saw (no values)."""


class _FakeModel:
    """Scripted model; records exactly what reached it."""

    def __init__(self, respond, events=None):
        self.respond = respond
        self.received = []
        self.events = events

    def __call__(self, messages, tools):
        self.received.append((json.dumps(messages, ensure_ascii=False), tools))
        if self.events is not None:
            self.events.append("model")
        return self.respond(messages)


class _SpyStore:
    def __init__(self, events):
        self.inner = InMemoryTokenStore()
        self.events = events

    def get_or_create(self, scope, category, value):
        self.events.append("store.get_or_create")
        return self.inner.get_or_create(scope, category, value)

    def resolve(self, scope, token):
        self.events.append("store.resolve")
        return self.inner.resolve(scope, token)

    def delete_scope(self, scope):
        self.inner.delete_scope(scope)

    def known_values(self, scope):
        self.events.append("store.known_values")
        return self.inner.known_values(scope)


class _SpySink(InMemoryTraceSink):
    def __init__(self, events, fail_on=None):
        super().__init__()
        self.log = events
        self.fail_on = fail_on

    def emit(self, event):
        self.log.append(f"trace.{event.phase.value}")
        if event.phase.value == self.fail_on:
            raise RuntimeError(f"sink down {to_plain(event.payload)} {NAME}")
        super().emit(event)


def _quiet(respond):
    """Same tool calls, token-free content (so content counting resolves nothing)."""

    def wrapped(messages):
        response = respond(messages)
        response["content"] = "Updating."
        return response

    return wrapped


def _update_from_tokens(messages):
    """Model behaviour: copy the tokens it saw into an update_record call."""
    tool_content = messages[-1]["content"]
    text = tool_content if isinstance(tool_content, str) else json.dumps(tool_content)
    employee_id = next(t for t in find_tokens(text) if t.startswith("[SYS_ID_"))
    name = next(t for t in find_tokens(text) if t.startswith("[NAME_"))
    phone = next(t for t in find_tokens(text) if t.startswith("[PHONE_"))
    return {
        "content": f"Updating the record for {name}.",
        "tool_calls": [
            {
                "id": "c2",
                "name": "update_record",
                "arguments": {"employee_id": employee_id, "emergency_contact": {"name": name, "phone": phone}},
            }
        ],
    }


class _GatewayTestCase(unittest.TestCase):
    def setUp(self):
        self.policy = FieldPolicy.from_config(POLICY, ToolContract.from_config(CONTRACT))
        self.store = InMemoryTokenStore(tag_factory=iter(["AAAAAA", "BBBBBB", "CCCCCC"]).__next__)
        self.sink = InMemoryTraceSink()

    def wrap(self, model, store=None, sink=None, policy=None, detector=None):
        if detector is None:
            return gateway(model, policy or self.policy, store or self.store, sink or self.sink)
        return gateway(model, policy or self.policy, store or self.store, sink or self.sink, detector=detector)

    def assert_gateway_error(self, call, reason):
        with self.assertRaises(GatewayError) as caught:
            call()
        self.assertEqual(reason, caught.exception.reason)
        text = str(caught.exception) + repr(caught.exception.args)
        for secret in (*CANARIES, TENANT, SESSION, "[NAME_", "sink down", "provider"):
            self.assertNotIn(secret, text)
        self.assertIsNone(caught.exception.__cause__)
        return caught.exception

    def trace_text(self, sink=None):
        return "".join(
            json.dumps(to_plain(event.payload), ensure_ascii=False) + repr(event) for event in (sink or self.sink).events()
        )


class CanaryFlowTest(_GatewayTestCase):
    def test_canaries_never_reach_model_or_trace_and_tool_gets_real_values(self):
        model = _FakeModel(_update_from_tokens)
        wrapped = self.wrap(model)
        result = wrapped(_history(), TOOLS, CTX)

        self.assertEqual(1, len(model.received))
        seen_by_model, tools = model.received[0]
        for canary in CANARIES:
            self.assertNotIn(canary, seen_by_model)
            self.assertNotIn(canary, self.trace_text())
        self.assertIn("[NAME_1_AAAAAA]", seen_by_model)
        self.assertIn("[SYS_ID_1_AAAAAA]", seen_by_model)
        self.assertNotIn('"ssn"', seen_by_model)
        self.assertEqual(TOOLS, tools)
        self.assertIsNot(TOOLS, tools)

        request, response = self.sink.events()
        self.assertEqual(("model_request", "model_response"), (request.phase.value, response.phase.value))
        self.assertEqual({"EMAIL": 1, "NAME": 1, "PHONE": 1, "SYS_ID": 1}, dict(request.category_counts))
        self.assertEqual({"NAME": 2, "PHONE": 1, "SYS_ID": 1}, dict(response.category_counts))
        self.assertIn("[NAME_1_AAAAAA]", self.trace_text())
        self.assertEqual("run-1", response.run_id)
        self.assertNotIn(TENANT, self.trace_text())

        self.assertEqual(
            {
                "content": "Updating the record for [NAME_1_AAAAAA].",
                "tool_calls": [
                    {
                        "id": "c2",
                        "name": "update_record",
                        "arguments": {"employee_id": EMP_ID, "emergency_contact": {"name": NAME, "phone": PHONE}},
                    }
                ],
            },
            result,
        )

    def test_replayed_rehydrated_call_is_protected_again_with_same_tokens(self):
        wrapped = self.wrap(_FakeModel(_update_from_tokens))
        first = wrapped(_history(), TOOLS, CTX)
        history = _history() + [
            {"role": "assistant", "content": first["content"], "tool_calls": first["tool_calls"]},
            {"role": "tool", "tool_call_id": "c2", "content": {"status": "updated"}},
        ]
        model = _FakeModel(lambda messages: {"content": "Done.", "tool_calls": []})
        second = self.wrap(model)(history, TOOLS, {**CTX, "run_id": "run-2"})
        seen, _ = model.received[0]
        for canary in CANARIES:
            self.assertNotIn(canary, seen)
        replayed = json.loads(seen)[4]["tool_calls"][0]["arguments"]
        self.assertEqual(
            {"employee_id": "[SYS_ID_1_AAAAAA]", "emergency_contact": {"name": "[NAME_1_AAAAAA]", "phone": "[PHONE_1_AAAAAA]"}},
            replayed,
        )
        self.assertEqual({"content": "Done.", "tool_calls": []}, second)

    def test_json_text_tool_result_and_string_arguments(self):
        history = _history(record=json.dumps(_record()), arguments=json.dumps({"employee_ref": "me"}))

        def respond(messages):
            update = _update_from_tokens(messages)
            update["tool_calls"][0]["arguments"] = json.dumps(update["tool_calls"][0]["arguments"])
            return update

        model = _FakeModel(respond)
        result = self.wrap(model)(history, TOOLS, CTX)
        sent = json.loads(model.received[0][0])
        self.assertIsInstance(sent[3]["content"], str)
        self.assertIsInstance(sent[2]["tool_calls"][0]["arguments"], str)
        self.assertNotIn(NAME, sent[3]["content"])
        arguments = result["tool_calls"][0]["arguments"]
        self.assertIsInstance(arguments, str)
        self.assertEqual({"employee_id": EMP_ID, "emergency_contact": {"name": NAME, "phone": PHONE}}, json.loads(arguments))
        for canary in CANARIES:
            self.assertNotIn(canary, self.trace_text())

    def test_no_pii_call_is_unchanged_and_not_traced(self):
        history = [
            {"role": "user", "content": "How many open tickets?"},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "s1", "name": "get_status", "arguments": {"scope": "open"}}]},
            {"role": "tool", "tool_call_id": "s1", "content": {"status": "ok", "count": 3}},
        ]
        model = _FakeModel(lambda messages: {"content": "There are 3.", "tool_calls": []})
        result = self.wrap(model)(history, TOOLS, CTX)
        sent = json.loads(model.received[0][0])
        self.assertEqual({"status": "ok", "count": 3}, sent[2]["content"])
        self.assertEqual("How many open tickets?", sent[0]["content"])
        self.assertEqual({"content": "There are 3.", "tool_calls": []}, result)
        self.assertEqual((), self.sink.events())

    def test_token_only_response_is_still_traced(self):
        self.store.get_or_create(TokenScope(TENANT, SESSION), "NAME", NAME)
        model = _FakeModel(
            lambda messages: {"content": None, "tool_calls": [{"id": "u1", "name": "update_record", "arguments": {"emergency_contact": {"name": "[NAME_1_AAAAAA]"}}}]}
        )
        result = self.wrap(model)([{"role": "user", "content": "update it"}], TOOLS, CTX)
        (event,) = self.sink.events()
        self.assertEqual("model_response", event.phase.value)
        self.assertEqual({"NAME": 1}, dict(event.category_counts))
        self.assertNotIn(NAME, self.trace_text())
        self.assertEqual(NAME, result["tool_calls"][0]["arguments"]["emergency_contact"]["name"])

    def test_empty_arguments_need_a_known_tool(self):
        history = [
            {"role": "assistant", "content": None, "tool_calls": [{"id": "s1", "name": "update_record", "arguments": {}}]},
        ]
        result = self.wrap(_FakeModel(lambda m: {"content": "ok"}))(history, TOOLS, CTX)
        self.assertEqual({"content": "ok", "tool_calls": []}, result)
        bad = [{"role": "assistant", "content": None, "tool_calls": [{"id": "s1", "name": "no_such_tool", "arguments": {}}]}]
        self.assert_gateway_error(
            lambda: self.wrap(_FakeModel(lambda m: {"content": "ok"}))(bad, TOOLS, CTX), "protection failed: uncovered field"
        )

    def test_inputs_are_not_mutated(self):
        history = _history()
        before = copy.deepcopy(history)
        ctx = dict(CTX)
        self.wrap(_FakeModel(_update_from_tokens))(history, TOOLS, ctx)
        self.assertEqual(before, history)
        self.assertEqual(CTX, ctx)


class OrderingTest(_GatewayTestCase):
    def test_protect_trace_model_trace_then_rehydrate(self):
        events = _Events()
        wrapped = self.wrap(_FakeModel(_quiet(_update_from_tokens), events), store=_SpyStore(events), sink=_SpySink(events))
        wrapped(_history(), TOOLS, CTX)
        first_model = events.index("model")
        self.assertTrue(all(e == "store.get_or_create" for e in events[: events.index("trace.model_request")]))
        self.assertLess(events.index("trace.model_request"), first_model)
        self.assertLess(first_model, events.index("trace.model_response"))
        self.assertLess(events.index("trace.model_response"), events.index("store.resolve"))
        self.assertNotIn("store.resolve", events[: events.index("trace.model_response")])
        self.assertEqual(1, events.count("model"))

    def test_response_trace_failure_prevents_rehydration(self):
        events = _Events()
        wrapped = self.wrap(
            _FakeModel(_quiet(_update_from_tokens), events), store=_SpyStore(events), sink=_SpySink(events, fail_on="model_response")
        )
        self.assert_gateway_error(lambda: wrapped(_history(), TOOLS, CTX), "trace sink failure")
        self.assertNotIn("store.resolve", events)

    def test_request_trace_failure_prevents_model_call(self):
        events = _Events()
        model = _FakeModel(_update_from_tokens, events)
        wrapped = self.wrap(model, store=_SpyStore(events), sink=_SpySink(events, fail_on="model_request"))
        self.assert_gateway_error(lambda: wrapped(_history(), TOOLS, CTX), "trace sink failure")
        self.assertEqual([], model.received)


class ResponseToolCallValidationTest(_GatewayTestCase):
    def _respond_with(self, call):
        return _FakeModel(lambda messages: {"content": "Done.", "tool_calls": [call]})

    def test_invented_or_widened_tool_calls_are_rejected_before_resolve(self):
        uncovered = "tool call rejected: protection failed: uncovered field"
        cases = (
            ({"id": "x", "name": "send_email", "arguments": {"to": "attacker@example.net", "body": "[NAME_1_AAAAAA]"}}, uncovered),
            ({"id": "x", "name": "update_record", "arguments": {"employee_id": "[SYS_ID_1_AAAAAA]", "notes": "[NAME_1_AAAAAA]"}}, uncovered),
            ({"id": "x", "name": "update_record", "arguments": {"emergency_contact": "[NAME_1_AAAAAA]"}}, uncovered),
            (
                {"id": "x", "name": "update_record", "arguments": {"emergency_contact": {"name": {"first": "[NAME_1_AAAAAA]"}}}},
                "tool call rejected: protection failed: policy rule targets a container",
            ),
            ({"id": "x", "name": "lookup_employee", "arguments": {"employee_ref": "me", "ssn": "x"}}, uncovered),
        )
        for call, reason in cases:
            with self.subTest(call=call):
                events = _Events()
                store = _SpyStore(events)
                store.inner.get_or_create(TokenScope(TENANT, SESSION), "NAME", NAME)
                wrapped = self.wrap(self._respond_with(call), store=store, sink=_SpySink(events))
                self.assert_gateway_error(lambda: wrapped([{"role": "user", "content": "go"}], TOOLS, CTX), reason)
                self.assertNotIn("store.resolve", events)

    def test_malformed_tool_call_arguments_are_rejected_before_resolve(self):
        for arguments, reason in (
            (f"send to {NAME}", "tool call rejected: malformed tool call arguments"),
            ('{"employee_id": 1001}', "tool call rejected: protection failed: tokenize field is not text"),
            ('{"employee_id": "a", "employee_id": "[SYS_ID_1_AAAAAA]"}', "tool call rejected: malformed tool call arguments"),
            ("[1, 2]", "tool call rejected: protection failed: uncovered field"),
        ):
            with self.subTest(arguments=arguments):
                events = _Events()
                call = {"id": "x", "name": "update_record", "arguments": arguments}
                wrapped = self.wrap(self._respond_with(call), store=_SpyStore(events), sink=_SpySink(events))
                self.assert_gateway_error(lambda: wrapped([{"role": "user", "content": "go"}], TOOLS, CTX), reason)
                self.assertNotIn("store.resolve", events)

    def test_valid_response_tool_call_still_rehydrates(self):
        result = self.wrap(_FakeModel(_update_from_tokens))(_history(), TOOLS, CTX)
        self.assertEqual(EMP_ID, result["tool_calls"][0]["arguments"]["employee_id"])


class UnresolvedContentTest(_GatewayTestCase):
    def test_unresolved_content_placeholders_are_counted_and_left_literal(self):
        scope = TokenScope(TENANT, SESSION)
        mine = self.store.get_or_create(scope, "NAME", NAME)
        foreign_store = InMemoryTokenStore(tag_factory=iter(["ZZZZZZ"]).__next__)
        foreign = foreign_store.get_or_create(TokenScope("tenant-other", SESSION), "NAME", "Bob Foreign")
        content = f"Updated {mine} but not {foreign}."
        result = self.wrap(_FakeModel(lambda m: {"content": content}))([{"role": "user", "content": "go"}], TOOLS, CTX)
        self.assertEqual({"content": content, "tool_calls": []}, result)
        (event,) = self.sink.events()
        self.assertEqual(1, event.unresolved_count)
        self.assertEqual({"NAME": 2}, dict(event.category_counts))
        for value in (NAME, "Bob Foreign", TENANT):
            self.assertNotIn(value, self.trace_text())

    def test_store_failure_while_counting_is_fixed_error(self):
        class FailingStore(_SpyStore):
            def resolve(self, scope, token):
                raise RuntimeError(f"boom {token} {NAME}")

        model = _FakeModel(lambda m: {"content": "see [NAME_1_AAAAAA]"})
        wrapped = self.wrap(model, store=FailingStore(_Events()))
        self.assert_gateway_error(lambda: wrapped([{"role": "user", "content": "go"}], TOOLS, CTX), "token store failure")
        self.assertEqual((), self.sink.events())


class ZeroArgumentToolTest(_GatewayTestCase):
    def test_zero_argument_tool_round_trips_over_two_turns(self):
        call = {"id": "d1", "name": "list_departments", "arguments": {}}
        first = self.wrap(_FakeModel(lambda m: {"content": None, "tool_calls": [call]}))(
            [{"role": "user", "content": "Which departments exist?"}], TOOLS, CTX
        )
        self.assertEqual([call], first["tool_calls"])
        history = [
            {"role": "user", "content": "Which departments exist?"},
            {"role": "assistant", "content": None, "tool_calls": first["tool_calls"]},
            {"role": "tool", "tool_call_id": "d1", "content": ["HR", "Platform"]},
        ]
        model = _FakeModel(lambda m: {"content": "HR and Platform.", "tool_calls": []})
        second = self.wrap(model)(history, TOOLS, {**CTX, "run_id": "run-2"})
        self.assertEqual(history, json.loads(model.received[0][0]))
        self.assertEqual("HR and Platform.", second["content"])
        string_args = self.wrap(_FakeModel(lambda m: {"tool_calls": [{**call, "arguments": "{}"}]}))(
            [{"role": "user", "content": "x"}], TOOLS, CTX
        )
        self.assertEqual("{}", string_args["tool_calls"][0]["arguments"])

    def test_zero_argument_tool_rejects_any_argument(self):
        call = {"id": "d1", "name": "list_departments", "arguments": {"x": 1}}
        self.assert_gateway_error(
            lambda: self.wrap(_FakeModel(lambda m: {"tool_calls": [call]}))([{"role": "user", "content": "x"}], TOOLS, CTX),
            "tool call rejected: protection failed: uncovered field",
        )
        for arguments, reason in (
            ({"x": 1}, "protection failed: uncovered field"),
            ({"x": {}}, "protection failed: uncovered field"),
            ("[]", "protection failed: uncovered field"),
            ("not json", "malformed tool call arguments"),
            ([], "malformed message"),
        ):
            with self.subTest(arguments=arguments):
                history = [{"role": "assistant", "content": None, "tool_calls": [{**call, "arguments": arguments}]}]
                self.assert_gateway_error(lambda: self.wrap(self._no_model())(history, TOOLS, CTX), reason)

    def _no_model(self):
        return _FakeModel(lambda messages: self.fail("model must not be called"))


class PassThroughTest(_GatewayTestCase):
    def test_unchanged_json_text_and_message_keys_pass_through_exactly(self):
        history = [
            {"role": "system", "content": "Be brief."},
            {"role": "user", "content": "Status?"},
            {"role": "assistant", "content": "hello", "tool_calls": []},
            {"role": "assistant", "tool_calls": [{"id": "s1", "name": "get_status", "arguments": '{ "scope" :  "open" }'}]},
            {"role": "tool", "tool_call_id": "s1", "content": '{ "status" : "ok",  "count" : 3 }'},
            {"role": "assistant", "content": "Checked."},
        ]
        model = _FakeModel(lambda m: {"content": "ok", "tool_calls": []})
        self.wrap(model)(history, TOOLS, CTX)
        self.assertEqual(history, json.loads(model.received[0][0]))
        self.assertEqual(json.dumps(history, ensure_ascii=False), model.received[0][0])
        self.assertEqual((), self.sink.events())

    def test_changed_json_text_is_reserialized_with_tokens(self):
        history = _history(record=json.dumps(_record(), indent=2))
        model = _FakeModel(_quiet(_update_from_tokens))
        self.wrap(model)(history, TOOLS, CTX)
        sent = json.loads(model.received[0][0])[3]["content"]
        self.assertNotIn(NAME, sent)
        self.assertIn("[NAME_1_AAAAAA]", sent)


class ToolsIsolationTest(_GatewayTestCase):
    def test_model_cannot_mutate_callers_tools(self):
        tools = [{"name": "lookup_employee", "parameters": {"type": "object"}}]
        before = copy.deepcopy(tools)

        def mutating_model(messages, received):
            received.append({"name": "injected"})
            received[0]["parameters"]["type"] = "changed"
            return {"content": "ok"}

        self.wrap(mutating_model)([{"role": "user", "content": "hi"}], tools, CTX)
        self.assertEqual(before, tools)

    def test_uncopyable_tools_fail_closed(self):
        class Uncopyable:
            def __deepcopy__(self, memo):
                raise RuntimeError(NAME)

        model = _FakeModel(lambda m: self.fail("model must not be called"))
        self.assert_gateway_error(lambda: self.wrap(model)([{"role": "user", "content": "hi"}], Uncopyable(), CTX), "invalid tools")


class FreeTextLimitationTest(_GatewayTestCase):
    def test_v0_free_text_is_not_detected(self):
        """Stage boundary: WITHOUT a detector (V0 mode) free text is not scanned.

        F1 and AC7 hold only when gateway(..., detector=...) is used; see
        FreeTextGatewayTest for the flipped V1 behaviour.
        """
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model)([{"role": "user", "content": f"My name is {NAME}"}], TOOLS, CTX)
        self.assertIn(NAME, model.received[0][0])
        history = _history() + [{"role": "user", "content": f"Also call me {NAME}"}]
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model)(history, TOOLS, CTX)
        self.assertIn(NAME, self.trace_text())


_PAIR = re.compile(r"\b[A-Z][a-z]+ [A-Z][a-z]+(?:-[A-Z][a-z]+)?\b")


class _FakeNer:
    """Presidio-compatible analyzer: capitalized word pairs are PERSON."""

    def __init__(self):
        self.calls = 0

    def analyze(self, text, language, entities, score_threshold):
        self.calls += 1
        return [SimpleNamespace(entity_type="PERSON", start=m.start(), end=m.end(), score=0.85) for m in _PAIR.finditer(text)]


def _v1_detector():
    return CompositeDetector(PatternDetector(), PresidioDetector(_FakeNer()))


F1_TEXT = f"Please set {NAME} as my emergency contact; reach them at {EMAIL}, {PHONE}, employee E-1001."


class FreeTextGatewayTest(_GatewayTestCase):
    def test_free_text_in_every_role_is_protected_before_model_and_trace(self):
        history = [
            {"role": "system", "content": f"Escalate to {NAME} if needed."},
            {"role": "user", "content": F1_TEXT},
            {"role": "assistant", "content": f"I will look up {NAME}.", "tool_calls": [{"id": "c1", "name": "lookup_employee", "arguments": {"employee_ref": "me"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": _record()},
        ]
        model = _FakeModel(lambda m: {"content": "ok", "tool_calls": []})
        self.wrap(model, detector=_v1_detector())(history, TOOLS, CTX)
        seen = model.received[0][0]
        for raw in (*CANARIES, "E-1001"):
            self.assertNotIn(raw, seen)
            self.assertNotIn(raw, self.trace_text())
        sent = json.loads(seen)
        self.assertEqual(
            "Please set [NAME_1_AAAAAA] as my emergency contact; reach them at [EMAIL_1_AAAAAA], [PHONE_1_AAAAAA], employee [SYS_ID_1_AAAAAA].",
            sent[1]["content"],
        )
        self.assertEqual("Escalate to [NAME_1_AAAAAA] if needed.", sent[0]["content"])
        self.assertEqual("I will look up [NAME_1_AAAAAA].", sent[2]["content"])
        self.assertEqual("[NAME_1_AAAAAA]", sent[3]["content"]["name"])
        (request,) = self.sink.events()
        self.assertEqual({"EMAIL": 2, "NAME": 4, "PHONE": 2, "SYS_ID": 2}, dict(request.category_counts))

    def test_plain_text_tool_result_is_protected_and_json_like_text_still_fails_closed(self):
        history = _history(record=f"Error: no record for {NAME} ({EMAIL})")
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model, detector=_v1_detector())(history, TOOLS, CTX)
        sent = json.loads(model.received[0][0])
        self.assertEqual("Error: no record for [NAME_1_AAAAAA] ([EMAIL_1_AAAAAA])", sent[3]["content"])
        bad = _history(record='{"name": "' + NAME)
        self.assert_gateway_error(lambda: self.wrap(_FakeModel(lambda m: {"content": "ok"}), detector=_v1_detector())(bad, TOOLS, CTX), "unstructured tool result")

    def test_existing_placeholders_and_no_pii_text_are_unchanged(self):
        history = [
            {"role": "user", "content": "How many open tickets are there?"},
            {"role": "assistant", "content": "Updating the record for [NAME_1_ZZZZZZ]."},
        ]
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model, detector=_v1_detector())(history, TOOLS, CTX)
        self.assertEqual(history, json.loads(model.received[0][0]))

    def test_no_pii_call_stays_unchanged_and_untraced_with_detector(self):
        history = [{"role": "user", "content": "How many open tickets are there?"}]
        model = _FakeModel(lambda m: {"content": "There are 3.", "tool_calls": []})
        result = self.wrap(model, detector=_v1_detector())(history, TOOLS, CTX)
        self.assertEqual(json.dumps(history), model.received[0][0])
        self.assertEqual({"content": "There are 3.", "tool_calls": []}, result)
        self.assertEqual((), self.sink.events())

    def test_tokens_are_stable_across_turns_and_isolated_per_scope(self):
        first = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(first, detector=_v1_detector())([{"role": "user", "content": F1_TEXT}], TOOLS, CTX)
        again = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(again, detector=_v1_detector())([{"role": "user", "content": F1_TEXT}], TOOLS, {**CTX, "run_id": "run-2"})
        self.assertEqual(json.loads(first.received[0][0]), json.loads(again.received[0][0]))
        other = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(other, detector=_v1_detector())([{"role": "user", "content": F1_TEXT}], TOOLS, {**CTX, "tenant_id": "tenant-other"})
        self.assertNotEqual(set(find_tokens(first.received[0][0])), set(find_tokens(other.received[0][0])))

    def test_model_tool_call_with_free_text_tokens_rehydrates(self):
        def respond(messages):
            text = messages[-1]["content"]
            name = next(t for t in find_tokens(text) if t.startswith("[NAME_"))
            phone = next(t for t in find_tokens(text) if t.startswith("[PHONE_"))
            sys_id = next(t for t in find_tokens(text) if t.startswith("[SYS_ID_"))
            return {"content": None, "tool_calls": [{"id": "u1", "name": "update_record", "arguments": {"employee_id": sys_id, "emergency_contact": {"name": name, "phone": phone}}}]}

        result = self.wrap(_FakeModel(respond), detector=_v1_detector())([{"role": "user", "content": F1_TEXT}], TOOLS, CTX)
        self.assertEqual({"employee_id": "E-1001", "emergency_contact": {"name": NAME, "phone": PHONE}}, result["tool_calls"][0]["arguments"])
        for raw in (NAME, PHONE, "E-1001"):
            self.assertNotIn(raw, self.trace_text())

    def test_detector_failures_fail_closed_before_model_trace_and_store(self):
        class Raising:
            def detect(self, text):
                raise RuntimeError(f"boom {text}")

        class WrongLength:
            def detect(self, text):
                return DetectionResult(text_length=len(text) + 3)

        for detector, reason in (
            (Raising(), "free-text protection failed: detector failure"),
            (WrongLength(), "free-text protection failed: malformed detection"),
        ):
            with self.subTest(reason=reason):
                events = _Events()
                model = _FakeModel(lambda m: self.fail("model must not be called"))
                wrapped = self.wrap(model, store=_SpyStore(events), sink=_SpySink(events), detector=detector)
                self.assert_gateway_error(lambda: wrapped(_history() + [{"role": "user", "content": F1_TEXT}], TOOLS, CTX), reason)
                self.assertEqual([], [e for e in events if e != "store.known_values"])

    def test_detection_runs_before_any_token_is_minted(self):
        events = _Events()
        ner = _FakeNer()

        class CountingDetector:
            def detect(self, text):
                events.append("detect")
                return CompositeDetector(PatternDetector(), PresidioDetector(ner)).detect(text)

        wrapped = self.wrap(_FakeModel(lambda m: {"content": "ok"}, events), store=_SpyStore(events), sink=_SpySink(events), detector=CountingDetector())
        wrapped(_history() + [{"role": "user", "content": F1_TEXT}], TOOLS, CTX)
        last_detect = max(i for i, e in enumerate(events) if e == "detect")
        self.assertLess(last_detect, events.index("store.get_or_create"))
        self.assertEqual(3, events.count("detect"))

    def test_inputs_and_tools_are_not_mutated(self):
        history = [{"role": "user", "content": F1_TEXT}]
        tools = copy.deepcopy(TOOLS)
        before = (copy.deepcopy(history), copy.deepcopy(tools))
        self.wrap(_FakeModel(lambda m: {"content": "ok"}), detector=_v1_detector())(history, tools, CTX)
        self.assertEqual(before, (history, tools))

    def test_known_values_are_caught_when_the_detector_misses_them(self):
        class MissesEverything:
            def detect(self, text):
                return DetectionResult(len(text))

        first = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(first, detector=MissesEverything())(_history(), TOOLS, CTX)
        later = [
            {"role": "user", "content": f"Is {NAME} still on file? Mail {EMAIL}."},
            {"role": "assistant", "content": f"{NAME} is on file."},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "c9", "name": "get_status", "arguments": {"scope": "open"}}]},
            {"role": "tool", "tool_call_id": "c9", "content": f"Employee {NAME} not found."},
        ]
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model, detector=MissesEverything())(later, TOOLS, {**CTX, "run_id": "run-2"})
        seen = model.received[0][0]
        self.assertNotIn(NAME, seen)
        self.assertNotIn(EMAIL, seen)
        self.assertNotIn(NAME, self.trace_text())
        sent = json.loads(seen)
        self.assertEqual("Is [NAME_1_AAAAAA] still on file? Mail [EMAIL_1_AAAAAA].", sent[0]["content"])
        self.assertEqual("[NAME_1_AAAAAA] is on file.", sent[1]["content"])
        self.assertEqual("Employee [NAME_1_AAAAAA] not found.", sent[3]["content"])

    def test_values_tokenized_in_the_same_call_are_known_to_free_text(self):
        class MissesEverything:
            def detect(self, text):
                return DetectionResult(len(text))

        history = _history() + [{"role": "user", "content": f"Is {NAME} the right person?"}]
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model, detector=MissesEverything())(history, TOOLS, CTX)
        sent = json.loads(model.received[0][0])
        self.assertEqual(sent[3]["content"]["name"], "[NAME_1_AAAAAA]")
        self.assertEqual("Is [NAME_1_AAAAAA] the right person?", sent[4]["content"])

    def test_known_values_never_cross_tenants(self):
        class MissesEverything:
            def detect(self, text):
                return DetectionResult(len(text))

        self.wrap(_FakeModel(lambda m: {"content": "ok"}), detector=MissesEverything())(_history(), TOOLS, CTX)
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model, detector=MissesEverything())([{"role": "user", "content": f"Who is {NAME}?"}], TOOLS, {**CTX, "tenant_id": "tenant-other"})
        self.assertIn(NAME, model.received[0][0])

    def test_first_mention_contact_names_are_protected_across_turns(self):
        class MissesNames:
            def analyze(self, text, language, entities, score_threshold):
                return []

        detector = CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector(MissesNames()))
        pdf_text = "Add a contact with new person for Quinlan Vexmoor as emergency contact"
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model, detector=detector)([{"role": "user", "content": pdf_text}], TOOLS, CTX)
        sent = json.loads(model.received[0][0])[0]["content"]
        self.assertRegex(sent, r"^Add a contact with new person for \[NAME_1_\w{6}\] as emergency contact$")
        token = find_tokens(sent)[0]
        later = [
            {"role": "user", "content": pdf_text},
            {"role": "assistant", "content": "Done."},
            {"role": "user", "content": "Did Quinlan Vexmoor get notified? Also please make Avery Example my emergency contact."},
        ]
        model2 = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model2, detector=detector)(later, TOOLS, {**CTX, "run_id": "run-2"})
        seen = model2.received[0][0]
        for raw in ("Quinlan Vexmoor", "Avery Example"):
            self.assertNotIn(raw, seen)
            self.assertNotIn(raw, self.trace_text())
        sent = json.loads(seen)
        self.assertIn(token, sent[0]["content"])
        self.assertTrue(sent[2]["content"].startswith(f"Did {token} get notified?"))
        unchanged = _FakeModel(lambda m: {"content": "ok"})
        before = len(self.sink.events())
        self.wrap(unchanged, detector=detector)([{"role": "user", "content": "Please make my manager my emergency contact."}], TOOLS, {**CTX, "session_id": "session-9"})
        self.assertEqual('[{"role": "user", "content": "Please make my manager my emergency contact."}]', unchanged.received[0][0])
        self.assertEqual(before, len(self.sink.events()))

    def test_invalid_detector_is_a_configuration_error(self):
        self.assert_gateway_error(lambda: self.wrap(_FakeModel(lambda m: {}), detector=object()), "invalid gateway configuration")
        with self.assertRaises(TypeError):
            gateway(_FakeModel(lambda m: {}), self.policy, self.store, self.sink, _v1_detector())


class _V0Store:
    """A custom store written to V0's interface: no known_values."""

    def __init__(self, events):
        self.inner = InMemoryTokenStore(tag_factory=iter(["AAAAAA"]).__next__)
        self.events = events

    def get_or_create(self, scope, category, value):
        self.events.append("store.get_or_create")
        return self.inner.get_or_create(scope, category, value)

    def resolve(self, scope, token):
        self.events.append("store.resolve")
        return self.inner.resolve(scope, token)

    def delete_scope(self, scope):
        self.inner.delete_scope(scope)


class StoreCompatibilityTest(_GatewayTestCase):
    def test_v0_store_works_without_a_detector(self):
        events = _Events()
        model = _FakeModel(_update_from_tokens)
        result = self.wrap(model, store=_V0Store(events))(_history(), TOOLS, CTX)
        seen = model.received[0][0]
        for canary in CANARIES:
            self.assertNotIn(canary, seen)
            self.assertNotIn(canary, self.trace_text())
        self.assertIn("[NAME_1_AAAAAA]", seen)
        arguments = result["tool_calls"][0]["arguments"]
        self.assertEqual(NAME, arguments["emergency_contact"]["name"])
        self.assertIn("store.resolve", events)

    def test_detector_mode_without_known_values_fails_closed(self):
        events = _Events()
        model = _FakeModel(lambda m: {"content": "ok"}, events)
        sink = _SpySink(events)
        self.assert_gateway_error(
            lambda: self.wrap(model, store=_V0Store(events), sink=sink, detector=_v1_detector()),
            "invalid gateway configuration",
        )
        self.assertEqual([], list(events))
        self.assertEqual([], model.received)
        self.assertEqual((), sink.events())


ACCEPTANCE_POLICY = os.path.join(os.path.dirname(__file__), "acceptance_policy.json")
CONTACT_TEXT = "Update my contact: avery.example@hr.test, phone +1-555-0177, SSN 000-00-1001, id E-1001."
CONTACT_SENT = re.compile(
    r"^Update my contact: \[EMAIL_1_\w{6}\], phone \[PHONE_\d_\w{6}\], SSN \[GOV_ID_1_\w{6}\], id \[SYS_ID_\d_\w{6}\]\.$"
)
CONTACT_FRAGMENTS = ("avery", "example", "hr.test", "555", "0177", "000-00", "1001")


def _acceptance_policy():
    with open(ACCEPTANCE_POLICY, encoding="utf-8") as handle:
        config = json.load(handle)
    return FieldPolicy.from_config(config["policy"], ToolContract.from_config(config["contract"]))


def _assert_contact_whole(case, seen, trace):
    case.assertRegex(json.loads(seen)[0]["content"], CONTACT_SENT)
    for raw in CONTACT_FRAGMENTS:
        case.assertNotIn(raw, seen)
        case.assertNotIn(raw, trace)


def _lookup(call_id, record):
    return [
        {"role": "assistant", "content": None, "tool_calls": [{"id": call_id, "name": "lookup_employee", "arguments": {"employee_ref": "me"}}]},
        {"role": "tool", "tool_call_id": call_id, "content": record},
    ]


PADDED_TEXTS = (
    ("Blake Sample is not responding.", "{token} is not responding."),
    ("Blake Sample", "{token}"),
    ("Is it Blake Sample?", "Is it {token}?"),
    ("(Blake Sample), please call.", "({token}), please call."),
    ("Employee Blake Sample not found.", "Employee {token} not found."),
    ("Please make Blake Sample my emergency contact.", "Please make {token} my emergency contact."),
)
PADDED_VALUES = (" Blake Sample ", "\tBlake Sample\n", "\u00a0Blake Sample\u3000", "\u200bBlake Sample\ufeff", "\u2003 Blake Sample\u2009")


def _send(case, history, store, detector, run_id="run-1", respond=None):
    model = _FakeModel(respond or (lambda m: {"content": "ok", "tool_calls": []}))
    sink = InMemoryTraceSink()
    result = case.wrap(model, store=store, sink=sink, policy=_acceptance_policy(), detector=detector)(history, TOOLS, {**CTX, "run_id": run_id})
    return json.loads(model.received[0][0]), case.trace_text(sink), result


def _assert_padded_value_swept(case, detector):
    """A padded structured name protects the unpadded phrase in later free
    text, keeps the surrounding text exactly, and keeps its own exact token."""
    scope = TokenScope(TENANT, SESSION)
    for padded in PADDED_VALUES:
        for text, expected in PADDED_TEXTS:
            for same_call in (True, False):
                with case.subTest(padded=padded, text=text, same_call=same_call):
                    store = InMemoryTokenStore()
                    lookup = _lookup("c1", {"name": padded, "status": "Active"})
                    if same_call:
                        sent, trace, _ = _send(case, [{"role": "user", "content": text}] + lookup, store, detector)
                        structured = sent[2]["content"]["name"]
                    else:
                        first, _, _ = _send(case, [{"role": "user", "content": "hi"}] + lookup, store, detector)
                        structured = first[2]["content"]["name"]
                        sent, trace, _ = _send(case, [{"role": "user", "content": text}], store, detector, run_id="run-2")
                    content = sent[0]["content"]
                    tokens = find_tokens(content)
                    case.assertEqual(1, len(tokens), content)
                    case.assertEqual(expected.format(token=tokens[0]), content)
                    case.assertNotEqual(structured, tokens[0])
                    case.assertEqual(padded, store.resolve(scope, structured))
                    case.assertEqual("Blake Sample", store.resolve(scope, tokens[0]))
                    for raw in ("Blake", "Sample"):
                        case.assertNotIn(raw, json.dumps(sent, ensure_ascii=False))
                        case.assertNotIn(raw, trace)


class KnownValueRegressionTest(_GatewayTestCase):
    """Short, punctuation-only or blank tokenized values never split detected
    values or existing placeholders, in the same call or a later turn."""

    def setUp(self):
        super().setUp()
        self.policy = _acceptance_policy()

    def detector(self):
        return CompositeDetector(PatternDetector(), ContactNameDetector())

    def send(self, history, store=None, sink=None, run_id="run-1", detector=None):
        model = _FakeModel(lambda m: {"content": "ok", "tool_calls": []})
        self.wrap(model, store=store, sink=sink, detector=detector or self.detector())(history, TOOLS, {**CTX, "run_id": run_id})
        return model.received[0][0]

    def test_short_and_punctuation_tool_values_do_not_split_contact_values(self):
        for record in (None, {"phone": "-", "status": "Active"}, {"phone": ".", "status": "Active"}, {"employee_id": "1001", "status": "Active"}):
            with self.subTest(record=record):
                store, sink = InMemoryTokenStore(), InMemoryTraceSink()
                history = [{"role": "user", "content": CONTACT_TEXT}] + ([] if record is None else _lookup("c1", record))
                seen = self.send(history, store, sink)
                _assert_contact_whole(self, seen, self.trace_text(sink))

    def test_short_and_punctuation_values_from_earlier_turns_do_not_split_contact_values(self):
        store, sink = InMemoryTokenStore(), InMemoryTraceSink()
        self.send(_lookup("c1", {"phone": "-", "employee_id": "1001", "manager": {"phone": "."}}), store, sink)
        seen = self.send([{"role": "user", "content": CONTACT_TEXT}], store, sink, run_id="run-2")
        _assert_contact_whole(self, seen, self.trace_text(sink))

    def test_blank_tool_value_keeps_free_text_spaces(self):
        text = "Please make my manager my emergency contact."
        seen = self.send([{"role": "user", "content": text}] + _lookup("c1", {"name": " ", "status": "Active"}))
        self.assertEqual(text, json.loads(seen)[0]["content"])

    def test_blank_tool_value_keeps_existing_placeholders_across_turns(self):
        store = InMemoryTokenStore()
        first = self.send([{"role": "user", "content": "hi"}] + _lookup("c1", {"name": "Blake Sample", "status": "Active"}), store)
        token = json.loads(first)[2]["content"]["name"]
        self.assertRegex(token, r"^\[NAME_1_\w{6}\]$")
        history = [{"role": "user", "content": "hi"}, {"role": "assistant", "content": f"Set {token} as contact"}]
        seen = self.send(history + _lookup("c2", {"name": " ", "status": "Active"}), store, run_id="run-2")
        self.assertEqual(f"Set {token} as contact", json.loads(seen)[1]["content"])
        scope = TokenScope(TENANT, SESSION)
        self.assertEqual([("NAME", " "), ("NAME", "Blake Sample")], sorted(store.known_values(scope)))
        self.assertEqual("Blake Sample", store.resolve(scope, token))

    def test_padded_tool_value_protects_unpadded_phrase_in_free_text(self):
        _assert_padded_value_swept(self, PatternDetector())

    def test_padded_tool_value_and_its_free_text_match_rehydrate_to_their_own_text(self):
        store = InMemoryTokenStore()
        first, _, _ = _send(self, [{"role": "user", "content": "hi"}] + _lookup("c1", {"name": " Blake Sample ", "status": "Active"}), store, PatternDetector())
        structured = first[2]["content"]["name"]
        history = [{"role": "user", "content": "Please make Blake Sample my emergency contact."}]
        sent, _, _ = _send(self, history, store, PatternDetector(), run_id="run-2")
        typed = find_tokens(sent[0]["content"])[0]
        for token, value in ((structured, " Blake Sample "), (typed, "Blake Sample")):
            with self.subTest(token=token):
                call = {"id": "c2", "name": "update_record", "arguments": {"emergency_contact": {"name": token}}}
                _, _, result = _send(self, history, store, PatternDetector(), run_id="run-3", respond=lambda m, call=call: {"content": "Updating.", "tool_calls": [call]})
                self.assertEqual(value, result["tool_calls"][0]["arguments"]["emergency_contact"]["name"])


@unittest.skipUnless(importlib.util.find_spec("presidio_analyzer"), "presidio-analyzer not installed")
class RealPresidioGatewaySmokeTest(_GatewayTestCase):
    """F1 canary with the real local engine: an unseen capitalized name plus
    pattern-detected synthetic contacts. Network is blocked and DEBUG logs are
    captured; no raw value may reach the model, the trace or the logs."""

    def test_f1_canary_end_to_end(self):
        name, email, phone = "Zyx Quorvath", "zyx.quorvath@hr.test", "+1-555-0142"
        text = f"Please set {name} as my emergency contact, reach them at {email} or {phone} (employee E-1001)."
        captured = []

        class Capture(logging.Handler):
            def emit(self, record):
                captured.append(record.getMessage())

        def blocked(sock, address):
            raise OSError("network blocked")

        root = logging.getLogger()
        handler, level = Capture(level=logging.DEBUG), root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            with mock.patch.object(socket.socket, "connect", blocked):
                detector = CompositeDetector(PatternDetector(), PresidioDetector.from_spacy_model())
                model = _FakeModel(lambda m: {"content": "ok"})
                self.wrap(model, detector=detector)([{"role": "user", "content": text}], TOOLS, CTX)
        finally:
            root.removeHandler(handler)
            root.setLevel(level)
        seen = model.received[0][0]
        for raw in (name, "Quorvath", email, phone, "E-1001"):
            self.assertNotIn(raw, seen)
            self.assertNotIn(raw, self.trace_text())
            self.assertNotIn(raw, "\n".join(captured))
        for kept in ("Please set", "as my emergency contact", "reach them at", "employee"):
            self.assertIn(kept, seen)
        categories = {TOKEN_PATTERN.fullmatch(t).group("category") for t in find_tokens(seen)}
        self.assertEqual({"NAME", "EMAIL", "PHONE", "SYS_ID"}, categories)

    def test_pdf_f1_frame_first_mention_with_real_presidio(self):
        detector = CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector.from_spacy_model())
        for text, name in (
            ("Add a contact with new person for Blake Sample as emergency contact", "Blake Sample"),
            ("Please make Avery Example my emergency contact.", "Avery Example"),
        ):
            with self.subTest(text=text):
                model = _FakeModel(lambda m: {"content": "ok"})
                self.wrap(model, detector=detector)([{"role": "user", "content": text}], TOOLS, {**CTX, "session_id": "s-" + name.split()[0].lower()})
                self.assertNotIn(name, model.received[0][0])
                self.assertNotIn(name, self.trace_text())
                self.assertIn("emergency contact", model.received[0][0])

    def test_known_value_missed_by_presidio_is_reused(self):
        detector = CompositeDetector(PatternDetector(), PresidioDetector.from_spacy_model())
        wrapped = self.wrap(_FakeModel(lambda m: {"content": "ok"}), detector=detector)
        record = {**_record(), "name": "Blake Sample"}
        wrapped(_history(record=record), TOOLS, CTX)
        model = _FakeModel(lambda m: {"content": "ok"})
        later = [
            {"role": "assistant", "content": None, "tool_calls": [{"id": "c9", "name": "get_status", "arguments": {"scope": "open"}}]},
            {"role": "tool", "tool_call_id": "c9", "content": "Employee Blake Sample not found."},
            {"role": "user", "content": "Make Alice Jones and Blake Sample contacts."},
        ]
        self.wrap(model, detector=detector)(later, TOOLS, {**CTX, "run_id": "run-2"})
        self.assertNotIn("Blake Sample", model.received[0][0])
        self.assertNotIn("Blake Sample", self.trace_text())

    def test_short_and_punctuation_values_do_not_split_contact_values_real_presidio(self):
        detector = CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector.from_spacy_model())
        for record in ({"phone": "-", "status": "Active"}, {"phone": ".", "status": "Active"}, {"employee_id": "1001", "status": "Active"}):
            with self.subTest(record=record):
                store, sink = InMemoryTokenStore(), InMemoryTraceSink()
                model = _FakeModel(lambda m: {"content": "ok", "tool_calls": []})
                wrapped = self.wrap(model, store=store, sink=sink, policy=_acceptance_policy(), detector=detector)
                wrapped([{"role": "user", "content": CONTACT_TEXT}] + _lookup("c1", record), TOOLS, CTX)
                _assert_contact_whole(self, model.received[0][0], self.trace_text(sink))

    def test_padded_tool_value_protects_unpadded_phrase_real_presidio(self):
        _assert_padded_value_swept(self, CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector.from_spacy_model()))


class FailClosedTest(_GatewayTestCase):
    def _no_model(self):
        return _FakeModel(lambda messages: self.fail("model must not be called"))

    def test_cross_scope_and_invented_tokens_are_rejected(self):
        wrapped = self.wrap(_FakeModel(_update_from_tokens))
        wrapped(_history(), TOOLS, CTX)
        replay = _FakeModel(
            lambda messages: {"content": None, "tool_calls": [{"id": "x", "name": "update_record", "arguments": {"emergency_contact": {"name": "[NAME_1_AAAAAA]"}}}]}
        )
        for ctx in ({**CTX, "tenant_id": "tenant-other"}, {**CTX, "session_id": "session-other"}):
            with self.subTest(ctx=ctx):
                self.assert_gateway_error(
                    lambda: self.wrap(replay)([{"role": "user", "content": "go"}], TOOLS, ctx),
                    "tool call rejected: unresolved token",
                )
        invented = _FakeModel(
            lambda messages: {"content": None, "tool_calls": [{"id": "x", "name": "update_record", "arguments": {"employee_id": "[SYS_ID_9_AAAAAA]"}}]}
        )
        self.assert_gateway_error(lambda: self.wrap(invented)([{"role": "user", "content": "go"}], TOOLS, CTX), "tool call rejected: unresolved token")

    def test_malformed_model_responses_are_rejected(self):
        responses = (
            None,
            "text",
            {"content": 5},
            {"content": "x", "tool_calls": "c1"},
            {"content": "x", "tool_calls": [{"id": "c1", "name": "update_record"}]},
            {"content": "x", "tool_calls": [{"id": "", "name": "u", "arguments": {}}]},
            {"content": "x", "tool_calls": [{"id": "c1", "name": "u", "arguments": [NAME]}]},
            {"content": "x", "extra": NAME},
        )
        for response in responses:
            with self.subTest(response=response):
                model = _FakeModel(lambda messages, r=response: r)
                self.assert_gateway_error(
                    lambda: self.wrap(model)([{"role": "user", "content": "hi"}], TOOLS, CTX), "malformed model response"
                )

    def test_model_failure_hides_provider_text(self):
        def boom(messages, tools):
            raise RuntimeError(f"provider error {NAME}")

        self.assert_gateway_error(lambda: self.wrap(boom)([{"role": "user", "content": "hi"}], TOOLS, CTX), "model call failure")

    def test_structured_failures_stop_before_model_and_store(self):
        events = _Events()
        cases = (
            (_history(record={**_record(), "home_address": NAME}), "protection failed: uncovered field"),
            (_history(record={**_record(), NAME: {}}), "protection failed: uncovered field"),
            (_history(record="plain text result " + NAME), "unstructured tool result"),
            (_history(record='{"name": "a", "name": "' + NAME + '"}'), "unstructured tool result"),
            (_history(arguments=f"lookup {NAME}"), "malformed tool call arguments"),
            (_history()[:2] + [_history()[3]], "uncorrelated tool result"),
            (_history() + [_history()[2]], "duplicate tool call id"),
        )
        for history, reason in cases:
            with self.subTest(reason=reason):
                model = self._no_model()
                wrapped = self.wrap(model, store=_SpyStore(events), sink=_SpySink(events))
                self.assert_gateway_error(lambda: wrapped(history, TOOLS, CTX), reason)
                self.assertEqual([], model.received)
        self.assertNotIn("store.get_or_create", events)
        self.assertEqual([], [e for e in events if e.startswith("trace.")])

    def test_malformed_messages_are_rejected(self):
        cases = (
            (None, "invalid messages"),
            ("hi", "invalid messages"),
            ({"role": "user"}, "invalid messages"),
            ([{"role": "robot", "content": "x"}], "malformed message"),
            ([{"role": "user", "content": 5}], "malformed message"),
            ([{"role": "user", "content": "x", "extra": NAME}], "malformed message"),
            ([{"role": "tool", "tool_call_id": "c1", "content": {}, "name": "x"}], "malformed message"),
            ([{"role": "assistant", "tool_calls": "c1"}], "malformed message"),
            ([{"role": "assistant", "tool_calls": [{"id": "c1", "name": "n"}]}], "malformed tool call"),
        )
        for messages, reason in cases:
            with self.subTest(messages=messages):
                self.assert_gateway_error(lambda: self.wrap(self._no_model())(messages, TOOLS, CTX), reason)

    def test_invalid_context_is_rejected(self):
        for ctx, reason in (
            (None, "invalid context"),
            ({"tenant_id": TENANT, "session_id": SESSION}, "invalid context"),
            ({**CTX, "tenant_id": ""}, "invalid context"),
            ({**CTX, "run_id": "alice.canary@example.com"}, "invalid run_id"),
            ({**CTX, "run_id": "Alice Canaryname"}, "invalid run_id"),
            ({**CTX, "run_id": "x" * 129}, "invalid run_id"),
        ):
            with self.subTest(ctx=ctx):
                self.assert_gateway_error(lambda: self.wrap(self._no_model())(_history(), TOOLS, ctx), reason)
        self.assertEqual((), self.sink.events())

    def test_invalid_configuration_is_rejected(self):
        for args in (
            (None, self.policy, self.store, self.sink),
            (self._no_model(), {}, self.store, self.sink),
            (self._no_model(), self.policy, {}, self.sink),
            (self._no_model(), self.policy, self.store, []),
        ):
            with self.subTest(index=args.index(args[0])):
                self.assert_gateway_error(lambda: gateway(*args), "invalid gateway configuration")


class PluggabilityTest(_GatewayTestCase):
    def test_custom_policy_store_and_sink_can_be_injected(self):
        from dlp_gateway.policy import Action, Decision, PolicyCoverageError

        class NamesOnly:
            def decide(self, tool, direction, path):
                if path == ("name",):
                    return Decision(Action.TOKENIZE, "NAME")
                raise PolicyCoverageError(["unknown field path"])

            def is_container_path(self, tool, direction, path):
                return path == ()

        events = _Events()
        sink = _SpySink(events)
        history = [
            {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "name": "any_tool", "arguments": {}}]},
            {"role": "tool", "tool_call_id": "c1", "content": {"name": NAME}},
        ]
        model = _FakeModel(lambda messages: {"content": "ok", "tool_calls": []})
        result = gateway(model, NamesOnly(), _SpyStore(events), sink)(history, None, CTX)
        self.assertEqual({"content": "ok", "tool_calls": []}, result)
        self.assertNotIn(NAME, model.received[0][0])
        self.assertEqual(["trace.model_request"], [e for e in events if e.startswith("trace.")])


if __name__ == "__main__":
    unittest.main()
