import ast
import json
import unittest
from pathlib import Path

from dlp_gateway import agent as agent_module
from dlp_gateway.agent import (
    TOOL_SCHEMAS,
    AgentError,
    FakeHRRepository,
    FakeHRTools,
    StandInAgent,
    scripted_model,
)
from dlp_gateway.contracts import to_plain
from dlp_gateway.gateway import gateway
from dlp_gateway.policy import FieldPolicy, ToolContract
from dlp_gateway.store import InMemoryTokenStore, TokenScope, find_tokens
from dlp_gateway.trace import InMemoryTraceSink

REQUEST = "Please make my manager my emergency contact."
SEEDED = FakeHRRepository().lookup("E-1001")
CANARIES = (
    SEEDED["name"],
    SEEDED["email"],
    SEEDED["phone"],
    SEEDED["ssn"],
    str(SEEDED["salary"]),
    SEEDED["bank_account"],
    SEEDED["home_address"]["street"],
    SEEDED["manager"]["name"],
    SEEDED["manager"]["phone"],
    SEEDED["emergency_contact"]["name"],
    "E-1001",
    "E-2002",
)


def _rule(tool, direction, path, action, category=None):
    rule = {"tool": tool, "direction": direction, "path": path, "action": action}
    if category:
        rule["category"] = category
    return rule


RESULT_RULES = (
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
CONTRACT = {
    "tools": {
        "lookup_employee": {"tool_input": ["employee_ref"], "tool_result": [p for p, _, _ in RESULT_RULES]},
        "update_record": {
            "tool_input": ["employee_id", "emergency_contact.name", "emergency_contact.phone"],
            "tool_result": ["status"],
        },
    }
}
POLICY = {
    "rules": [
        _rule("lookup_employee", "tool_input", "employee_ref", "allow"),
        *(_rule("lookup_employee", "tool_result", path, action, category) for path, action, category in RESULT_RULES),
        _rule("update_record", "tool_input", "employee_id", "tokenize", "SYS_ID"),
        _rule("update_record", "tool_input", "emergency_contact.name", "tokenize", "NAME"),
        _rule("update_record", "tool_input", "emergency_contact.phone", "tokenize", "PHONE"),
        _rule("update_record", "tool_result", "status", "allow"),
    ]
}


class _CountingModel:
    """Wraps a model callable and keeps what it received."""

    def __init__(self, model=scripted_model):
        self.model = model
        self.received = []

    def __call__(self, messages, tools):
        self.received.append(json.dumps(messages, ensure_ascii=False))
        return self.model(messages, tools)


class _Stack:
    """The real gateway around a counting scripted model, for one tenant/session."""

    def __init__(self, store, sink, repository, tenant="tenant-a", session="session-1", model=None, actor="E-1001", cleanup=None, detector=None):
        self.store = store
        self.sink = sink
        self.model = _CountingModel(model or scripted_model)
        self.scope = TokenScope(tenant_id=tenant, session_id=session)
        self.runs = 0
        policy = FieldPolicy.from_config(POLICY, ToolContract.from_config(CONTRACT))
        extra = {} if detector is None else {"detector": detector}
        wrapped = gateway(self.model, policy, store, sink, **extra)

        def agent_model_call(messages, tools):
            self.runs += 1
            ctx = {"tenant_id": tenant, "session_id": session, "run_id": f"run-{self.runs}"}
            return wrapped(messages, tools, ctx)

        self.agent = StandInAgent(
            agent_model_call,
            FakeHRTools(repository, actor),
            session_cleanup=cleanup or (lambda: store.delete_scope(self.scope)),
        )

    def trace_text(self):
        return "".join(json.dumps(to_plain(e.payload), ensure_ascii=False) for e in self.sink.events())


class GatewayIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryTokenStore(tag_factory=iter(["AAAAAA", "BBBBBB", "CCCCCC"]).__next__)
        self.sink = InMemoryTraceSink()
        self.repository = FakeHRRepository()
        self.stack = _Stack(self.store, self.sink, self.repository)

    def test_three_step_flow_protects_model_and_trace_and_updates_real_record(self):
        result = self.stack.agent.run(REQUEST)

        self.assertEqual(("updated", "Emergency contact updated."), (result.status, result.message))
        self.assertEqual(2, len(self.stack.model.received))
        for seen in self.stack.model.received:
            for canary in CANARIES:
                self.assertNotIn(canary, seen)
        for canary in CANARIES:
            self.assertNotIn(canary, self.stack.trace_text())
        second = json.loads(self.stack.model.received[1])
        record = second[-1]["content"]
        for stripped in ("ssn", "salary", "bank_account"):
            self.assertNotIn(stripped, record)
        self.assertEqual({}, record["home_address"])
        self.assertEqual("Platform", record["department"])
        self.assertTrue(record["manager"]["name"].startswith("[NAME_"))

        updated = self.repository.lookup("E-1001")["emergency_contact"]
        self.assertEqual({"name": "Blake Sample", "phone": "+1-555-0200"}, updated)
        self.assertEqual(1, self.repository.applied_updates)

        # Call 1 (classify -> lookup) has no PII, so F3 emits nothing for it.
        phases = [e.phase.value for e in self.sink.events()]
        self.assertEqual(["model_request", "model_response"], phases)
        update_trace = to_plain(self.sink.events()[-1].payload)["tool_calls"][0]["arguments"]
        self.assertEqual(record["manager"]["name"], update_trace["emergency_contact"]["name"])
        self.assertEqual(record["employee_id"], update_trace["employee_id"])

    def test_agent_history_holds_real_values_and_replay_reuses_tokens(self):
        self.stack.agent.run(REQUEST)
        history = self.stack.agent.history()
        update_args = history[-2]["tool_calls"][0]["arguments"]
        self.assertEqual("Blake Sample", update_args["emergency_contact"]["name"])

        self.stack.agent.run(REQUEST)
        self.assertEqual(4, len(self.stack.model.received))
        first_tokens = find_tokens(self.stack.model.received[1])
        replay_tokens = find_tokens(self.stack.model.received[2])
        self.assertTrue(set(first_tokens) <= set(replay_tokens))
        self.assertTrue(all(token.endswith("_AAAAAA]") for token in replay_tokens))
        self.assertEqual(2, self.repository.applied_updates)
        for seen in self.stack.model.received:
            for canary in CANARIES:
                self.assertNotIn(canary, seen)

    def test_tenants_and_sessions_are_isolated(self):
        self.stack.agent.run(REQUEST)
        stolen = to_plain(self.sink.events()[-1].payload)["tool_calls"][0]["arguments"]

        def replaying_model(messages, tools):
            return {"content": None, "tool_calls": [{"id": "x1", "name": "update_record", "arguments": stolen}]}

        for tenant, session in (("tenant-b", "session-1"), ("tenant-a", "session-2")):
            with self.subTest(tenant=tenant, session=session):
                other = _Stack(self.store, self.sink, self.repository, tenant=tenant, session=session, model=replaying_model)
                with self.assertRaises(AgentError) as caught:
                    other.agent.run(REQUEST)
                self.assertEqual("model call failed", caught.exception.reason)
        self.assertEqual(1, self.repository.applied_updates)

        second = _Stack(self.store, self.sink, FakeHRRepository(), tenant="tenant-b", actor="E-3003")
        second.agent.run(REQUEST)
        tokens_a = set(find_tokens(self.stack.model.received[1]))
        tokens_b = set(find_tokens(second.model.received[1]))
        self.assertFalse(tokens_a & tokens_b)

    def test_session_close_cleans_up_through_injected_hook(self):
        self.stack.agent.run(REQUEST)
        token = find_tokens(self.stack.model.received[1])[0]
        self.assertIsNotNone(self.store.resolve(self.stack.scope, token))
        self.stack.agent.close()
        self.stack.agent.close()
        self.assertIsNone(self.store.resolve(self.stack.scope, token))
        self.assertEqual([], self.stack.agent.history())
        with self.assertRaises(AgentError) as caught:
            self.stack.agent.run(REQUEST)
        self.assertEqual("session closed", caught.exception.reason)

    def test_gateway_rejects_invented_tool_before_agent_runs_it(self):
        def rogue(messages, tools):
            return {"content": None, "tool_calls": [{"id": "r1", "name": "delete_employee", "arguments": {"employee_id": "E-1001"}}]}

        stack = _Stack(self.store, self.sink, self.repository, model=rogue)
        with self.assertRaises(AgentError) as caught:
            stack.agent.run(REQUEST)
        self.assertEqual("model call failed", caught.exception.reason)
        self.assertEqual(0, self.repository.applied_updates)

    def test_v0_free_text_remains_unprotected(self):
        """Stage boundary: WITHOUT a detector (V0 mode) user text is not scanned.

        The raw name reaches the model and the trace (call 2 has structured
        findings, so its request trace carries the user text). With
        detector=... (V1) both are protected; see the test below.
        """
        self.stack.agent.run("Please make my manager Blake Sample my emergency contact.")
        self.assertIn("Blake Sample", self.stack.model.received[0])
        self.assertIn("Blake Sample", self.stack.trace_text())

    def test_v1_detector_protects_free_text_in_model_and_trace(self):
        from types import SimpleNamespace

        from dlp_gateway.detector import CompositeDetector, PatternDetector, PresidioDetector

        class FakeNer:
            def analyze(self, text, language, entities, score_threshold):
                start = text.find("Blake Sample")
                return [] if start < 0 else [SimpleNamespace(entity_type="PERSON", start=start, end=start + 12, score=0.9)]

        detector = CompositeDetector(PatternDetector(), PresidioDetector(FakeNer()))
        stack = _Stack(self.store, self.sink, self.repository, detector=detector)
        result = stack.agent.run("Please make my manager Blake Sample my emergency contact.")
        self.assertEqual("updated", result.status)
        for seen in stack.model.received:
            self.assertNotIn("Blake Sample", seen)
        self.assertNotIn("Blake Sample", stack.trace_text())
        user_text = json.loads(stack.model.received[0])[1]["content"]
        manager_token = json.loads(stack.model.received[1])[3]["content"]["manager"]["name"]
        self.assertEqual(f"Please make my manager {manager_token} my emergency contact.", user_text)
        self.assertEqual("Blake Sample", self.repository.lookup("E-1001")["emergency_contact"]["name"])

    def test_reused_tool_call_id_is_rejected_and_session_recovers(self):
        def reusing(messages, tools):
            response = scripted_model(messages, tools)
            for call in response["tool_calls"]:
                call["id"] = f"fixed-{call['name']}"
            return response

        state = {"reuse": True}

        def sometimes_reusing(messages, tools):
            return reusing(messages, tools) if state["reuse"] else scripted_model(messages, tools)

        stack = _Stack(self.store, self.sink, self.repository, model=sometimes_reusing)
        self.assertEqual("updated", stack.agent.run(REQUEST).status)
        length = len(stack.agent.history())
        with self.assertRaises(AgentError) as caught:
            stack.agent.run(REQUEST)
        self.assertEqual("repeated tool call id", caught.exception.reason)
        self.assertEqual(length + 1, len(stack.agent.history()))
        self.assertEqual(1, self.repository.applied_updates)
        state["reuse"] = False
        self.assertEqual("updated", stack.agent.run(REQUEST).status)
        self.assertEqual(2, self.repository.applied_updates)

    def test_failed_cleanup_can_be_retried(self):
        attempts = []
        scope = TokenScope(tenant_id="tenant-a", session_id="session-1")

        def flaky_cleanup():
            attempts.append(1)
            if len(attempts) == 1:
                raise RuntimeError("store unavailable")
            self.store.delete_scope(scope)

        stack = _Stack(self.store, self.sink, self.repository, cleanup=flaky_cleanup)
        stack.agent.run(REQUEST)
        token = find_tokens(stack.model.received[1])[0]
        with self.assertRaises(AgentError) as caught:
            stack.agent.close()
        self.assertEqual("session cleanup failed", caught.exception.reason)
        self.assertIsNotNone(self.store.resolve(scope, token))
        self.assertNotEqual([], stack.agent.history())
        stack.agent.close()
        self.assertIsNone(self.store.resolve(scope, token))
        stack.agent.close()
        self.assertEqual(2, len(attempts))
        self.assertEqual([], stack.agent.history())


class AgentBehaviourTest(unittest.TestCase):
    def setUp(self):
        self.repository = FakeHRRepository()
        self.tools = FakeHRTools(self.repository, "E-1001")

    def agent(self, model, **kwargs):
        return StandInAgent(model, self.tools, **kwargs)

    def assert_agent_error(self, run, reason):
        with self.assertRaises(AgentError) as caught:
            run()
        self.assertEqual(reason, caught.exception.reason)
        for canary in CANARIES:
            self.assertNotIn(canary, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_works_with_unwrapped_model(self):
        model = _CountingModel()
        result = self.agent(model).run(REQUEST)
        self.assertEqual("updated", result.status)
        self.assertEqual(2, len(model.received))
        self.assertEqual("Blake Sample", self.repository.lookup("E-1001")["emergency_contact"]["name"])

    def test_unrelated_request_takes_no_action(self):
        result = self.agent(scripted_model).run("What is the weather?")
        self.assertEqual(("no_action", "No action taken."), (result.status, result.message))
        self.assertEqual(0, self.repository.applied_updates)

    def test_status_comes_from_tool_result(self):
        def wrong_id_model(messages, tools):
            response = scripted_model(messages, tools)
            for call in response["tool_calls"]:
                if call["name"] == "update_record":
                    call["arguments"]["employee_id"] = "E-9999"
            response["content"] = "All done, updated!"
            return response

        result = self.agent(wrong_id_model).run(REQUEST)
        self.assertEqual(("not_found", "Employee record not found."), (result.status, result.message))

    def test_reused_tool_call_id_never_reports_false_success(self):
        contacts = iter([("First Person", "+1-555-0701"), ("Second Person", "+1-555-0702")])

        def reusing(messages, tools):
            response = scripted_model(messages, tools)
            for call in response["tool_calls"]:
                call["id"] = f"fixed-{call['name']}"
                if call["name"] == "update_record":
                    name, phone = next(contacts)
                    call["arguments"]["emergency_contact"] = {"name": name, "phone": phone}
            return response

        agent = self.agent(reusing)
        self.assertEqual("updated", agent.run(REQUEST).status)
        self.assert_agent_error(lambda: agent.run(REQUEST), "repeated tool call id")
        self.assertEqual("First Person", self.repository.lookup("E-1001")["emergency_contact"]["name"])
        self.assertEqual(1, self.repository.applied_updates)

    def test_duplicate_ids_in_one_response_are_rejected(self):
        call = {"id": "dup", "name": "lookup_employee", "arguments": {"employee_ref": "self"}}
        agent = self.agent(lambda m, t: {"content": None, "tool_calls": [call, call]})
        self.assert_agent_error(lambda: agent.run(REQUEST), "repeated tool call id")
        self.assertEqual(["system", "user"], [m["role"] for m in agent.history()])

    def test_conflicting_retry_status_is_failure(self):
        class ConflictRepository(FakeHRRepository):
            def update_emergency_contact(self, operation_id, employee_id, contact):
                return {"status": "conflict"}

        result = StandInAgent(scripted_model, FakeHRTools(ConflictRepository(), "E-1001")).run(REQUEST)
        self.assertEqual(("failed", "Update failed."), (result.status, result.message))

    def test_unexpected_tool_status_is_reported_as_failure(self):
        class OddRepository(FakeHRRepository):
            def update_emergency_contact(self, operation_id, employee_id, contact):
                return {"status": "pending"}

        agent = StandInAgent(scripted_model, FakeHRTools(OddRepository(), "E-1001"))
        result = agent.run(REQUEST)
        self.assertEqual(("failed", "Update failed."), (result.status, result.message))

    def test_unknown_tool_and_bad_arguments_are_rejected_before_execution(self):
        good = {"employee_id": "E-1001", "emergency_contact": {"name": "X", "phone": "1"}}
        cases = (
            ({"id": "c", "name": "delete_employee", "arguments": {}}, "unknown tool"),
            ({"id": "c", "name": "update_record", "arguments": {**good, "notes": "x"}}, "invalid tool arguments"),
            ({"id": "c", "name": "update_record", "arguments": {"employee_id": "E-1001"}}, "invalid tool arguments"),
            ({"id": "c", "name": "update_record", "arguments": {**good, "employee_id": 1001}}, "invalid tool arguments"),
            ({"id": "c", "name": "update_record", "arguments": {**good, "emergency_contact": {"name": "X"}}}, "invalid tool arguments"),
            ({"id": "c", "name": "update_record", "arguments": "not json"}, "invalid tool arguments"),
            ({"id": "c", "name": "lookup_employee", "arguments": {"employee_ref": "E-3003"}}, "invalid tool arguments"),
            ({"id": "", "name": "lookup_employee", "arguments": {"employee_ref": "self"}}, "malformed tool call"),
            ({"name": "lookup_employee", "arguments": {}}, "malformed tool call"),
        )
        for call, reason in cases:
            with self.subTest(call=call):
                model = lambda messages, tools, c=call: {"content": None, "tool_calls": [c]}
                self.assert_agent_error(lambda: self.agent(model).run(REQUEST), reason)
        self.assertEqual(0, self.repository.applied_updates)

    def test_string_arguments_are_accepted(self):
        def string_args(messages, tools):
            response = scripted_model(messages, tools)
            for call in response["tool_calls"]:
                call["arguments"] = json.dumps(call["arguments"])
            return response

        self.assertEqual("updated", self.agent(string_args).run(REQUEST).status)

    def test_repeated_call_and_step_limit_stop_the_loop(self):
        def looping(messages, tools):
            return {"content": None, "tool_calls": [{"id": f"c{len(messages)}", "name": "lookup_employee", "arguments": {"employee_ref": "self"}}]}

        model = _CountingModel(looping)
        self.assert_agent_error(lambda: self.agent(model).run(REQUEST), "repeated tool call")
        self.assertEqual(2, len(model.received))
        short = _CountingModel()
        self.assert_agent_error(lambda: self.agent(short, max_model_calls=1).run(REQUEST), "step limit reached")
        self.assertEqual(1, len(short.received))
        self.assertEqual(0, self.repository.applied_updates)

    def test_model_and_tool_failures_are_fixed_errors(self):
        def boom(messages, tools):
            raise RuntimeError(f"provider said {CANARIES[0]}")

        self.assert_agent_error(lambda: self.agent(boom).run(REQUEST), "model call failed")
        for response in (None, "text", {"content": 5}, {"tool_calls": "x"}, {"content": "x", "extra": 1}):
            with self.subTest(response=response):
                self.assert_agent_error(lambda r=response: self.agent(lambda m, t: r).run(REQUEST), "malformed model response")

        class BrokenRepository(FakeHRRepository):
            def lookup(self, employee_id):
                raise RuntimeError(f"db down {CANARIES[0]}")

        agent = StandInAgent(scripted_model, FakeHRTools(BrokenRepository(), "E-1001"))
        self.assert_agent_error(lambda: agent.run(REQUEST), "tool execution failed")

    def test_invalid_configuration_and_request(self):
        for args, kwargs in (((None, self.tools), {}), ((scripted_model, object()), {}), ((scripted_model, self.tools), {"max_model_calls": 0})):
            with self.subTest(args=args, kwargs=kwargs):
                self.assert_agent_error(lambda: StandInAgent(*args, **kwargs), "invalid agent configuration")
        self.assert_agent_error(lambda: self.agent(scripted_model).run("  "), "invalid request")

    def test_history_is_ordered_and_copied(self):
        agent = self.agent(scripted_model)
        agent.run(REQUEST)
        roles = [m["role"] for m in agent.history()]
        self.assertEqual(["system", "user", "assistant", "tool", "assistant", "tool"], roles)
        agent.history().clear()
        self.assertEqual(6, len(agent.history()))

    def test_cleanup_failure_is_fixed_error(self):
        def failing_cleanup():
            raise RuntimeError(CANARIES[0])

        agent = self.agent(scripted_model, session_cleanup=failing_cleanup)
        self.assert_agent_error(agent.close, "session cleanup failed")


class RepositoryTest(unittest.TestCase):
    def test_update_is_idempotent_per_operation(self):
        repository = FakeHRRepository()
        tools = FakeHRTools(repository, "E-1001")
        arguments = {"employee_id": "E-1001", "emergency_contact": {"name": "New Person", "phone": "+1-555-0999"}}
        first = tools.execute("op-1", "update_record", arguments)
        retry = tools.execute("op-1", "update_record", json.loads(json.dumps(arguments)))
        self.assertEqual({"status": "updated"}, first)
        self.assertEqual(first, retry)
        self.assertEqual(1, repository.applied_updates)

    def test_reused_operation_id_with_other_arguments_is_a_conflict(self):
        repository = FakeHRRepository()
        tools = FakeHRTools(repository, "E-1001")
        arguments = {"employee_id": "E-1001", "emergency_contact": {"name": "New Person", "phone": "+1-555-0999"}}
        tools.execute("op-1", "update_record", arguments)
        for other in (
            {**arguments, "emergency_contact": {"name": "Other", "phone": "1"}},
            {**arguments, "employee_id": "E-3003"},
        ):
            with self.subTest(other=other):
                self.assertEqual({"status": "conflict"}, tools.execute("op-1", "update_record", other))
        self.assertEqual(1, repository.applied_updates)
        self.assertEqual("New Person", repository.lookup("E-1001")["emergency_contact"]["name"])
        self.assertEqual("Finley Stand", repository.lookup("E-3003")["emergency_contact"]["name"])
        tools.execute("op-2", "update_record", arguments)
        self.assertEqual(2, repository.applied_updates)

    def test_lookup_is_read_only_and_synthetic(self):
        repository = FakeHRRepository()
        record = repository.lookup("E-1001")
        record["name"] = "changed"
        record["manager"]["name"] = "changed"
        again = repository.lookup("E-1001")
        self.assertEqual("Avery Example", again["name"])
        self.assertEqual("Blake Sample", again["manager"]["name"])
        self.assertTrue(again["email"].endswith(".test"))
        self.assertIsNone(repository.lookup("E-0000"))
        self.assertEqual(0, repository.applied_updates)

    def test_repositories_share_no_state(self):
        first, second = FakeHRRepository(), FakeHRRepository()
        FakeHRTools(first, "E-1001").execute("op", "update_record", {"employee_id": "E-1001", "emergency_contact": {"name": "N", "phone": "P"}})
        self.assertEqual("Casey Placeholder", second.lookup("E-1001")["emergency_contact"]["name"])


class DecouplingTest(unittest.TestCase):
    def test_agent_module_imports_nothing_from_the_gateway(self):
        tree = ast.parse(Path(agent_module.__file__).read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertFalse({name for name in imported if name.startswith("dlp_gateway")})
        self.assertEqual({"lookup_employee", "update_record"}, {tool["name"] for tool in TOOL_SCHEMAS})
        json.dumps(TOOL_SCHEMAS)


if __name__ == "__main__":
    unittest.main()
