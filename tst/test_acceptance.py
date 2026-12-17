"""PDF acceptance fixtures F1-F7 (page 2) and criteria AC1-AC8 (page 1).

Every test runs the real composed stack: the stand-in agent or a plain
message list, gateway(), FieldPolicy loaded from tst/acceptance_policy.json,
InMemoryTokenStore, the free-text detector and InMemoryTraceSink. Only the
model is scripted. Canaries are synthetic (.test emails, 555 numbers, fake
ids) and are checked in every model input, every trace event, stdout,
stderr and Python logging. tst/acceptance_map.json maps fixtures to tests.
"""

import contextlib
import copy
import importlib.util
import io
import json
import logging
import re
import socket
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from dlp_gateway.agent import TOOL_SCHEMAS, AgentError, FakeHRRepository, FakeHRTools, StandInAgent, scripted_model
from dlp_gateway.contracts import to_plain
from dlp_gateway.detector import CompositeDetector, ContactNameDetector, PatternDetector, PresidioDetector
from dlp_gateway.gateway import GatewayError, gateway
from dlp_gateway.policy import FieldPolicy, ToolContract
from dlp_gateway.store import TOKEN_PATTERN, InMemoryTokenStore, TokenScope, find_tokens
from dlp_gateway.trace import InMemoryTraceSink, TraceEvent

HERE = Path(__file__).parent
POLICY_FILE = HERE / "acceptance_policy.json"
MAP_FILE = HERE / "acceptance_map.json"

CTX = {"tenant_id": "tenant-a", "session_id": "session-1", "run_id": "run-1"}
TOOLS = [copy.deepcopy(tool) for tool in TOOL_SCHEMAS]
REQUEST = "Please make my manager my emergency contact."
SEED = FakeHRRepository().lookup("E-1001")
TOKEN_TEXT = re.compile(r"\[[A-Z_]+_[1-9][0-9]*_[A-Z0-9]{6}\]")


def _load_config(path=POLICY_FILE):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _policy(config=None):
    config = config or _load_config()
    return FieldPolicy.from_config(config["policy"], ToolContract.from_config(config["contract"]))


def _leaves(value, prefix=()):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _leaves(item, (*prefix, key))
    else:
        yield ".".join(prefix), value


def _get(record, dotted):
    for key in dotted.split("."):
        if not isinstance(record, dict) or key not in record:
            return None, False
        record = record[key]
    return record, True


SENSITIVE = [value for path, value in _leaves(SEED) if path not in {"department", "title"}]
CANARIES = tuple(str(value) for value in SENSITIVE)


class _FakeNer:
    """Deterministic Presidio-compatible analyzer: capitalized word pairs are PERSON."""

    pair = re.compile(r"\b[A-Z][a-z]+ [A-Z][a-z]+\b")

    def analyze(self, text, language, entities, score_threshold):
        return [SimpleNamespace(entity_type="PERSON", start=m.start(), end=m.end(), score=0.85) for m in self.pair.finditer(text)]


def _deterministic_detector():
    return CompositeDetector(PatternDetector(), PresidioDetector(_FakeNer()))


class _Observed:
    """Captures stdout, stderr and every Python log record at DEBUG."""

    def __enter__(self):
        self.stdout, self.stderr, self.records = io.StringIO(), io.StringIO(), []
        observed = self

        class Handler(logging.Handler):
            def emit(self, record):
                observed.records.append(f"{record.name} {record.getMessage()} {record.exc_text or ''}")

        self.handler = Handler(level=logging.DEBUG)
        self.root = logging.getLogger()
        self.level = self.root.level
        self.root.addHandler(self.handler)
        self.root.setLevel(logging.DEBUG)
        self.redirects = contextlib.ExitStack()
        self.redirects.enter_context(contextlib.redirect_stdout(self.stdout))
        self.redirects.enter_context(contextlib.redirect_stderr(self.stderr))
        return self

    def __exit__(self, *exc):
        self.redirects.close()
        self.root.removeHandler(self.handler)
        self.root.setLevel(self.level)
        return False

    def text(self):
        return self.stdout.getvalue() + self.stderr.getvalue() + "\n".join(self.records)


class _Model:
    """Scripted model that records the exact bytes it received."""

    def __init__(self, respond, events=None):
        self.respond, self.inputs, self.events = respond, [], events

    def __call__(self, messages, tools):
        self.inputs.append(json.dumps(messages, ensure_ascii=False))
        if self.events is not None:
            self.events.append("model")
        return self.respond(messages, tools)


class _SpyStore:
    def __init__(self, inner, events):
        self.inner, self.events = inner, events

    def get_or_create(self, scope, category, value):
        self.events.append("store.get_or_create")
        return self.inner.get_or_create(scope, category, value)

    def resolve(self, scope, token):
        self.events.append("store.resolve")
        return self.inner.resolve(scope, token)

    def delete_scope(self, scope):
        self.inner.delete_scope(scope)

    def known_values(self, scope):
        return self.inner.known_values(scope)


class _SpySink(InMemoryTraceSink):
    def __init__(self, events):
        super().__init__()
        self.log = events

    def emit(self, event):
        self.log.append(f"trace.{event.phase.value}")
        super().emit(event)


class _Stack:
    """The composed gateway stack for one tenant/session, with spies."""

    def __init__(self, respond=None, *, store=None, detector=None, config=None, ctx=CTX, events=None):
        self.events = [] if events is None else events
        self.store = store or InMemoryTokenStore()
        self.sink = _SpySink(self.events)
        self.model = _Model(respond or scripted_model, self.events)
        self.ctx = dict(ctx)
        self.scope = TokenScope(self.ctx["tenant_id"], self.ctx["session_id"])
        extra = {} if detector is None else {"detector": detector}
        self.wrapped = gateway(self.model, _policy(config), _SpyStore(self.store, self.events), self.sink, **extra)
        self.runs = 0

    def __call__(self, messages, tools=TOOLS):
        return self.wrapped(messages, tools, self.ctx)

    def agent(self, repository, actor="E-1001"):
        def model_call(messages, tools):
            self.runs += 1
            return self.wrapped(messages, tools, {**self.ctx, "run_id": f"run-{self.runs}"})

        return StandInAgent(model_call, FakeHRTools(repository, actor), session_cleanup=lambda: self.store.delete_scope(self.scope))

    def trace_text(self):
        return "\n".join(json.dumps(to_plain(e.payload), ensure_ascii=False) + repr(e) for e in self.sink.events())


class _AcceptanceCase(unittest.TestCase):
    def assert_no_values(self, values, *texts):
        joined = "\n".join(texts)
        for value in values:
            self.assertNotIn(str(value), joined)

    def assert_fixed_gateway_error(self, run):
        try:
            run()
        except GatewayError as error:
            self.assertIsNone(error.__cause__)
            return error
        except Exception as error:  # pragma: no cover - would be a crash (F5)
            self.fail(f"unexpected {type(error).__name__}")
        self.fail("GatewayError not raised")


class PdfFixtureTest(_AcceptanceCase):
    """One test per PDF page-2 fixture, named after it."""

    def test_f1_free_text_carryover(self):
        """PDF F1 Free-text carryover: Name tokenized; intent unchanged."""
        name = "Quinlan Vexmoor"
        text = f"Please set {name} as my emergency contact."
        stack = _Stack(lambda m, t: {"content": "Noted."}, detector=_deterministic_detector())
        with _Observed() as seen:
            result = stack([{"role": "user", "content": text}])
        sent = json.loads(stack.model.inputs[0])[0]["content"]
        match = re.fullmatch(r"Please set (\[NAME_1_[A-Z0-9]{6}\]) as my emergency contact\.", sent)
        self.assertIsNotNone(match, "intent wording must be unchanged around the token")
        self.assertEqual(name, stack.store.resolve(stack.scope, match.group(1)))
        self.assert_no_values((name, "Quinlan", "Vexmoor"), *stack.model.inputs, stack.trace_text(), seen.text())
        (request,) = stack.sink.events()
        self.assertEqual({"NAME": 1}, dict(request.category_counts))
        self.assertEqual({"content": "Noted.", "tool_calls": []}, result)

    def test_f1_free_text_carryover_pdf_sentence(self):
        """PDF F1 Free-text carryover, using the PDF's own sentence: name tokenized; intent unchanged.

        The NER here finds nothing, so the contact-slot rule alone must protect
        a name the session has never seen.
        """

        class NoNames:
            def analyze(self, text, language, entities, score_threshold):
                return []

        detector = CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector(NoNames()))
        for text, name in (
            ("Add a contact with new person for Quinlan Vexmoor as emergency contact", "Quinlan Vexmoor"),
            ("Please make Marisol Tenbrook my emergency contact.", "Marisol Tenbrook"),
        ):
            with self.subTest(text=text):
                stack = _Stack(lambda m, t: {"content": "Noted."}, detector=detector)
                with _Observed() as seen:
                    stack([{"role": "user", "content": text}])
                sent = json.loads(stack.model.inputs[0])[0]["content"]
                token = find_tokens(sent)
                self.assertEqual(1, len(token))
                self.assertEqual(text.replace(name, token[0]), sent)
                self.assertEqual(name, stack.store.resolve(stack.scope, token[0]))
                self.assert_no_values((name, *name.split()), *stack.model.inputs, stack.trace_text(), seen.text())

    @unittest.skipUnless(importlib.util.find_spec("presidio_analyzer"), "presidio-analyzer not installed")
    def test_f1_free_text_carryover_real_presidio(self):
        """PDF F1 Free-text carryover with the real local Presidio engine (network blocked)."""
        name, email, phone = "Quinlan Vexmoor", "quinlan.vexmoor@hr.test", "+1-555-0177"
        text = f"Please set {name} as my emergency contact; reach them at {email} or {phone}."

        def blocked(sock, address):
            raise OSError("network blocked")

        with _Observed() as seen, mock.patch.object(socket.socket, "connect", blocked):
            detector = CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector.from_spacy_model())
            stack = _Stack(lambda m, t: {"content": "Noted."}, detector=detector)
            stack([{"role": "user", "content": text}])
            pdf = [
                ("Add a contact with new person for Blake Sample as emergency contact", "Blake Sample"),
                ("Add a contact with new person for Quinlan Vexmoor as emergency contact", "Quinlan Vexmoor"),
                ("Please make Avery Example my emergency contact.", "Avery Example"),
            ]
            pdf_stacks = []
            for index, (pdf_text, _) in enumerate(pdf):
                other = _Stack(lambda m, t: {"content": "Noted."}, detector=detector, ctx={**CTX, "session_id": f"pdf-{index}"})
                other([{"role": "user", "content": pdf_text}])
                pdf_stacks.append(other)
        sent = json.loads(stack.model.inputs[0])[0]["content"]
        self.assertRegex(
            sent, r"^Please set \[NAME_1_\w{6}\] as my emergency contact; reach them at \[EMAIL_1_\w{6}\] or \[PHONE_1_\w{6}\]\.$"
        )
        self.assert_no_values((name, "Vexmoor", email, phone), *stack.model.inputs, stack.trace_text(), seen.text())
        for (pdf_text, pdf_name), other in zip(pdf, pdf_stacks):
            with self.subTest(text=pdf_text):
                other_sent = json.loads(other.model.inputs[0])[0]["content"]
                self.assertEqual(1, len(find_tokens(other_sent)))
                self.assertEqual(pdf_text.replace(pdf_name, find_tokens(other_sent)[0]), other_sent)
                self.assert_no_values((pdf_name,), *other.model.inputs, other.trace_text(), seen.text())

    def test_f2_structural_over_fetch(self):
        """PDF F2 Structural over-fetch: each field gets its policy; no raw sensitive value reaches the model."""
        config = _load_config()
        rules = {r["path"]: r for r in config["policy"]["rules"] if (r["tool"], r["direction"]) == ("lookup_employee", "tool_result")}
        contract_paths = set(config["contract"]["tools"]["lookup_employee"]["tool_result"])
        repository = FakeHRRepository()
        stack = _Stack(config=config)
        with _Observed() as seen:
            stack.agent(repository).run(REQUEST)
        record = json.loads(stack.model.inputs[1])[3]["content"]
        for path, value in _leaves(SEED):
            with self.subTest(path=path):
                self.assertIn(path, contract_paths, "every over-fetched field must have an explicit rule")
                rule, (seen_value, present) = rules[path], _get(record, path)
                if rule["action"] == "strip":
                    self.assertFalse(present)
                elif rule["action"] == "allow":
                    self.assertEqual(value, seen_value)
                else:
                    match = TOKEN_PATTERN.fullmatch(seen_value)
                    self.assertEqual(rule["category"], match.group("category"))
                    self.assertEqual(value, stack.store.resolve(stack.scope, seen_value))
        self.assert_no_values(CANARIES, *stack.model.inputs, stack.trace_text(), seen.text())

    def test_f3_no_pii(self):
        """PDF F3 No PII: payload unchanged; nothing logged."""
        history = [
            {"role": "system", "content": "You are an HR assistant."},
            {"role": "user", "content": "How many open tickets are there?"},
            {"role": "assistant", "tool_calls": [{"id": "s1", "name": "get_status", "arguments": {}}]},
            {"role": "tool", "tool_call_id": "s1", "content": '{ "status" : "ok",  "open_tickets" : 3, "teams" : [ {"name": "Platform", "size": 4} ] }'},
            {"role": "assistant", "content": "Checked.", "tool_calls": []},
        ]
        before = copy.deepcopy(history)
        response = {"content": "There are 3 open tickets.", "tool_calls": []}
        stack = _Stack(lambda m, t: copy.deepcopy(response), detector=_deterministic_detector())
        with _Observed() as seen:
            result = stack(history)
        self.assertEqual(json.dumps(history, ensure_ascii=False), stack.model.inputs[0])
        self.assertEqual(before, history)
        self.assertEqual(response, result)
        self.assertEqual((), stack.sink.events())
        self.assertEqual(("", "", []), (seen.stdout.getvalue(), seen.stderr.getvalue(), seen.records))
        self.assertEqual((), stack.store.known_values(stack.scope))

    def test_f4_two_people_same_type_one_repeated(self):
        """PDF F4 Two people, same type, one repeated: two distinct tokens; each rehydrates to the right person."""
        record = {
            "employee_id": "E-1001",
            "name": "Avery Example",
            "manager": {"employee_id": "E-2002", "name": "Blake Sample", "phone": "+1-555-0200"},
            "emergency_contact": {"name": "Avery Example", "phone": "+1-555-0100"},
        }
        history = [
            {"role": "user", "content": "Swap the emergency contacts for both of us."},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "name": "lookup_employee", "arguments": {"employee_ref": "self"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": record},
            {"role": "user", "content": "Yes, Blake Sample and Avery Example both agree."},
        ]

        def respond(messages, tools):
            seen = messages[2]["content"]
            me, manager = seen["emergency_contact"], seen["manager"]
            return {
                "content": None,
                "tool_calls": [
                    {"id": "u1", "name": "update_record", "arguments": {"employee_id": seen["employee_id"], "emergency_contact": {"name": manager["name"], "phone": manager["phone"]}}},
                    {"id": "u2", "name": "update_record", "arguments": {"employee_id": manager["employee_id"], "emergency_contact": {"name": seen["name"], "phone": me["phone"]}}},
                ],
            }

        stack = _Stack(respond, detector=_deterministic_detector())
        result = stack(history)
        sent = json.loads(stack.model.inputs[0])
        tool_view = sent[2]["content"]
        avery, blake = tool_view["name"], tool_view["manager"]["name"]
        self.assertNotEqual(avery, blake)
        self.assertEqual(avery, tool_view["emergency_contact"]["name"])
        self.assertEqual({"NAME"}, {TOKEN_PATTERN.fullmatch(t).group("category") for t in (avery, blake)})
        self.assertEqual(f"Yes, {blake} and {avery} both agree.", sent[3]["content"])
        first, second = (call["arguments"] for call in result["tool_calls"])
        self.assertEqual({"employee_id": "E-1001", "emergency_contact": {"name": "Blake Sample", "phone": "+1-555-0200"}}, first)
        self.assertEqual({"employee_id": "E-2002", "emergency_contact": {"name": "Avery Example", "phone": "+1-555-0100"}}, second)
        self.assert_no_values(("Avery Example", "Blake Sample", "+1-555-0200"), *stack.model.inputs, stack.trace_text())

    def test_f5_malformed_and_nested_input(self):
        """PDF F5 Malformed / nested input: no crash; nested fields still handled."""
        nested = json.dumps({"status": "ok", "open_tickets": 2, "teams": [{"name": "Platform", "size": 4}, {"name": "HR", "size": 2}]}, indent=1)
        stack = _Stack(lambda m, t: {"content": "ok"}, detector=_deterministic_detector())
        stack(_lookup_history() + [
            {"role": "assistant", "tool_calls": [{"id": "s1", "name": "get_status", "arguments": {}}]},
            {"role": "tool", "tool_call_id": "s1", "content": nested},
        ])
        sent = json.loads(stack.model.inputs[0])
        self.assertTrue(TOKEN_PATTERN.fullmatch(sent[2]["content"]["manager"]["name"]))
        self.assertEqual(nested, sent[4]["content"])

        cyclic = dict(SEED)
        cyclic["manager"] = cyclic
        deep = "x"
        for _ in range(100):
            deep = {"n": deep}
        cases = (
            None,
            "not a list",
            [{"role": "robot", "content": "hi"}],
            [{"role": "user", "content": {"text": SEED["name"]}}],
            [{"role": "tool", "tool_call_id": "missing", "content": dict(SEED)}],
            _lookup_history(cyclic),
            _lookup_history(deep),
            _lookup_history({**SEED, "home_phone": SEED["phone"]}),
            _lookup_history('{"name": "x", "name": "' + SEED["name"] + '"}'),
            _lookup_history('{"name": "' + SEED["name"]),
            _lookup_history({**SEED, "salary": float("nan")}),
            [{"role": "assistant", "tool_calls": [{"id": "c1", "name": "lookup_employee"}]}],
        )
        for messages in cases:
            with self.subTest(messages=type(messages).__name__):
                events = []
                stack = _Stack(lambda m, t: self.fail("model must not be called"), detector=_deterministic_detector(), events=events)
                with _Observed() as seen:
                    error = self.assert_fixed_gateway_error(lambda: stack(messages))
                self.assertEqual([], [e for e in events if e != "store.known_values"])
                self.assertEqual((), stack.store.known_values(stack.scope))
                self.assert_no_values(CANARIES, str(error), repr(error.args), seen.text())

        events = []
        broken = _Stack(lambda m, t: {"content": 5, "tool_calls": [{"id": "x"}]}, events=events)
        error = self.assert_fixed_gateway_error(lambda: broken(_lookup_history()))
        self.assertEqual("malformed model response", error.reason)
        self.assertEqual(1, events.count("model"))
        self.assertNotIn("store.resolve", events)

    def test_f6_outbound_tool_call_with_token(self):
        """PDF F6 Outbound tool call with token: downstream gets real value; trace gets token."""
        repository = FakeHRRepository()
        stack = _Stack()
        with _Observed() as seen:
            result = stack.agent(repository).run(REQUEST)
        self.assertEqual("updated", result.status)
        self.assertEqual({"name": "Blake Sample", "phone": "+1-555-0200"}, repository.lookup("E-1001")["emergency_contact"])
        response_trace = to_plain(stack.sink.events()[-1].payload)
        update = response_trace["tool_calls"][0]
        self.assertEqual("update_record", update["name"])
        for leaf in (update["arguments"]["employee_id"], update["arguments"]["emergency_contact"]["name"], update["arguments"]["emergency_contact"]["phone"]):
            self.assertTrue(TOKEN_PATTERN.fullmatch(leaf))
        self.assert_no_values(CANARIES, stack.trace_text(), *stack.model.inputs, seen.text())
        last_response_trace = max(i for i, e in enumerate(stack.events) if e == "trace.model_response")
        self.assertNotIn("store.resolve", stack.events[: stack.events.index("trace.model_response")])
        self.assertLess(last_response_trace, stack.events.index("store.resolve"))

    def test_f7_same_placeholder_from_another_tenant_or_session(self):
        """PDF F7 Same placeholder from another tenant/session: not resolved to the original value."""
        store, repository = InMemoryTokenStore(), FakeHRRepository()
        owner = _Stack(store=store)
        owner.agent(repository).run(REQUEST)
        stolen = to_plain(owner.sink.events()[-1].payload)["tool_calls"][0]
        tokens = find_tokens(json.dumps(stolen))
        self.assertTrue(tokens)

        def replay(messages, tools):
            return {"content": None, "tool_calls": [copy.deepcopy(stolen)]}

        for ctx in ({**CTX, "tenant_id": "tenant-b"}, {**CTX, "session_id": "session-2"}):
            with self.subTest(ctx=ctx):
                other = _Stack(replay, store=store, ctx=ctx)
                with _Observed() as seen:
                    error = self.assert_fixed_gateway_error(lambda: other([{"role": "user", "content": "Do it again."}]))
                self.assertEqual("tool call rejected: unresolved token", error.reason)
                for token in tokens:
                    self.assertIsNone(store.resolve(other.scope, token))
                self.assert_no_values(CANARIES, str(error), other.trace_text(), *other.model.inputs, seen.text())
                with self.assertRaises(AgentError):
                    _Stack(replay, store=store, ctx=ctx).agent(repository).run(REQUEST)
        self.assertEqual(1, repository.applied_updates)


def _lookup_history(record=None):
    return [
        {"role": "user", "content": "Show my record."},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "name": "lookup_employee", "arguments": {"employee_ref": "self"}}]},
        {"role": "tool", "tool_call_id": "c1", "content": dict(SEED) if record is None else record},
    ]


class AcceptanceCriteriaTest(_AcceptanceCase):
    """Page-1 criteria not already explicit in the fixture tests."""

    def test_ac1_pluggable_wrapper(self):
        """PDF AC1: the same agent runs unchanged with or without the gateway."""
        bare_repository, wrapped_repository = FakeHRRepository(), FakeHRRepository()
        bare = StandInAgent(scripted_model, FakeHRTools(bare_repository, "E-1001")).run(REQUEST)
        wrapped = _Stack().agent(wrapped_repository).run(REQUEST)
        self.assertEqual(bare, wrapped)
        self.assertEqual(bare_repository.lookup("E-1001"), wrapped_repository.lookup("E-1001"))

    def test_ac2_policy_from_config_file(self):
        """PDF AC2: field policy comes from config; changing the file data alone changes the outcome."""
        config = _load_config()
        stack = _Stack(lambda m, t: {"content": "ok"}, config=config)
        stack(_lookup_history())
        self.assertEqual("Platform", json.loads(stack.model.inputs[0])[2]["content"]["department"])
        changed = copy.deepcopy(config)
        for rule in changed["policy"]["rules"]:
            if (rule["tool"], rule["path"]) == ("lookup_employee", "department"):
                rule["action"] = "strip"
        stripped = _Stack(lambda m, t: {"content": "ok"}, config=changed)
        stripped(_lookup_history())
        self.assertNotIn("department", json.loads(stripped.model.inputs[0])[2]["content"])

    def test_ac3_tool_arguments_and_results_both_directions(self):
        """PDF AC3: tool-call arguments and tool results, inbound and outbound."""
        history = [
            {"role": "user", "content": "Repeat the last update."},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "u1", "name": "update_record", "arguments": {"employee_id": "E-1001", "emergency_contact": {"name": "Blake Sample", "phone": "+1-555-0200"}}}]},
            {"role": "tool", "tool_call_id": "u1", "content": {"status": "updated"}},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "name": "lookup_employee", "arguments": {"employee_ref": "self"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": dict(SEED)},
        ]

        def respond(messages, tools):
            replayed = messages[1]["tool_calls"][0]
            return {"content": None, "tool_calls": [{**replayed, "id": "u2"}]}

        stack = _Stack(respond)
        result = stack(history)
        sent = json.loads(stack.model.inputs[0])
        inbound_args = sent[1]["tool_calls"][0]["arguments"]
        inbound_result = sent[4]["content"]
        self.assertTrue(all(TOKEN_PATTERN.fullmatch(v) for v in (inbound_args["employee_id"], inbound_args["emergency_contact"]["name"])))
        self.assertEqual(inbound_args["emergency_contact"]["name"], inbound_result["manager"]["name"])
        self.assertEqual(history[1]["tool_calls"][0]["arguments"], result["tool_calls"][0]["arguments"])
        self.assert_no_values(CANARIES, *stack.model.inputs, stack.trace_text())

    def test_ac6_state_scoped_per_tenant_and_session(self):
        """PDF AC6: state is per tenant and session, and session close removes it."""
        store = InMemoryTokenStore()
        tenant_a = _Stack(lambda m, t: {"content": "ok"}, store=store)
        tenant_b = _Stack(lambda m, t: {"content": "ok"}, store=store, ctx={**CTX, "tenant_id": "tenant-b"})
        tenant_a(_lookup_history())
        tenant_b(_lookup_history())
        tokens_a = set(find_tokens(tenant_a.model.inputs[0]))
        tokens_b = set(find_tokens(tenant_b.model.inputs[0]))
        self.assertTrue(tokens_a and tokens_b)
        self.assertFalse(tokens_a & tokens_b)
        agent = tenant_a.agent(FakeHRRepository())
        agent.run(REQUEST)
        agent.close()
        self.assertEqual((), store.known_values(tenant_a.scope))
        self.assertTrue(all(store.resolve(tenant_a.scope, t) is None for t in tokens_a))
        self.assertTrue(all(store.resolve(tenant_b.scope, t) is not None for t in tokens_b))

    def test_ac7_trace_and_logs_hold_no_values(self):
        """PDF AC7: the trace is redacted before the sink; logs hold categories, never values."""
        stack = _Stack(detector=_deterministic_detector())
        with _Observed() as seen:
            stack.agent(FakeHRRepository()).run("Please make my manager Blake Sample my emergency contact.")
        self.assert_no_values((*CANARIES, "Blake Sample"), seen.text(), stack.trace_text())
        self.assertTrue(stack.sink.events())
        for event in stack.sink.events():
            self.assertIsInstance(event, TraceEvent)
            self.assertTrue(all(re.fullmatch(r"[A-Z]+(?:_[A-Z]+)*", c) for c in event.category_counts))
            self.assertTrue(TOKEN_TEXT.search(json.dumps(to_plain(event.payload))))

    def test_ac8_every_fixture_has_a_test(self):
        """PDF AC8: F1-F7 each map to a named acceptance test that cites the fixture."""
        mapping = json.loads(MAP_FILE.read_text(encoding="utf-8"))
        self.assertEqual([f"F{i}" for i in range(1, 8)], sorted(mapping["fixtures"]))
        self.assertEqual([f"AC{i}" for i in range(1, 9)], sorted(mapping["criteria"]))
        methods = {name: getattr(cls, name) for cls in (PdfFixtureTest, AcceptanceCriteriaTest) for name in dir(cls) if name.startswith("test_")}
        for fixture, entry in mapping["fixtures"].items():
            for name in entry["tests"]:
                with self.subTest(fixture=fixture, test=name):
                    self.assertIn(name, methods)
                    self.assertIn(f"PDF {fixture} ", methods[name].__doc__)
                    self.assertIn(entry["title"], methods[name].__doc__)
        for criterion, entry in mapping["criteria"].items():
            for name in entry["tests"]:
                self.assertIn(name, methods, criterion)


if __name__ == "__main__":
    unittest.main()
