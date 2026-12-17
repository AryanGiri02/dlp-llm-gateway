import copy
import json
import unittest

from dlp_gateway.contracts import to_plain
from dlp_gateway.gateway import GatewayError, gateway
from dlp_gateway.policy import FieldPolicy, ToolContract
from dlp_gateway.store import InMemoryTokenStore, TokenScope, find_tokens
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

    def wrap(self, model, store=None, sink=None, policy=None):
        return gateway(model, policy or self.policy, store or self.store, sink or self.sink)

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
        """Pins the V0 gap: free text is not scanned, so F1 and AC7 are not met.

        The V1 Detector (PROP-06, Presidio) must protect system, user and
        assistant text; that commit has to flip this test on purpose.
        """
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model)([{"role": "user", "content": f"My name is {NAME}"}], TOOLS, CTX)
        self.assertIn(NAME, model.received[0][0])
        history = _history() + [{"role": "user", "content": f"Also call me {NAME}"}]
        model = _FakeModel(lambda m: {"content": "ok"})
        self.wrap(model)(history, TOOLS, CTX)
        self.assertIn(NAME, self.trace_text())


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
