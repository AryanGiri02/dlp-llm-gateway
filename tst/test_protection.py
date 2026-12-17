import copy
import dataclasses
import json
import unittest

from dlp_gateway.contracts import GatewayContext, to_plain
from dlp_gateway.policy import (
    Action,
    Decision,
    Direction,
    FieldPolicy,
    PolicyCoverageError,
    ToolContract,
)
from dlp_gateway.protection import (
    FieldDecider,
    MessageProtector,
    ProtectionError,
    ProtectionResult,
)
from dlp_gateway.store import InMemoryTokenStore, TokenScope

SECRET_NAME = "Alice Secretname"
SECRET_EMAIL = "alice.secret@example.com"
SECRET_SSN = "123-45-6789"
SECRET_SALARY = 987654
TENANT = "tenant-acme"
SESSION = "session-42"
SECRETS = (SECRET_NAME, SECRET_EMAIL, SECRET_SSN, str(SECRET_SALARY), TENANT, SESSION)

RESULT = Direction.TOOL_RESULT
INPUT = Direction.TOOL_INPUT

CONTRACT = {
    "tools": {
        "lookup_employee": {
            "tool_input": ["employee_id"],
            "tool_result": [
                "name",
                "email",
                "ssn",
                "salary",
                "department",
                "title",
                "active",
                "level",
                "rating",
                "notes",
                "employee_id",
                "manager.name",
                "contacts.[].phone",
                "contacts.[].type",
            ],
        },
        "update_record": {
            "tool_input": ["employee_id", "emergency_contact.name", "emergency_contact.phone"],
            "tool_result": ["status"],
        },
        "list_employees": {"tool_result": ["[].name", "[].department"]},
        "list_titles": {"tool_result": ["[]"]},
        "list_secrets": {"tool_result": ["[]"]},
        "get_manager": {"tool_result": ["manager"]},
    }
}


def _r(tool, direction, path, action, category=None):
    rule = {"tool": tool, "direction": direction, "path": path, "action": action}
    if category:
        rule["category"] = category
    return rule


POLICY = {
    "rules": [
        _r("lookup_employee", "tool_input", "employee_id", "tokenize", "SYS_ID"),
        _r("lookup_employee", "tool_result", "name", "tokenize", "NAME"),
        _r("lookup_employee", "tool_result", "email", "tokenize", "EMAIL"),
        _r("lookup_employee", "tool_result", "ssn", "strip"),
        _r("lookup_employee", "tool_result", "salary", "strip"),
        _r("lookup_employee", "tool_result", "department", "allow"),
        _r("lookup_employee", "tool_result", "title", "allow"),
        _r("lookup_employee", "tool_result", "active", "allow"),
        _r("lookup_employee", "tool_result", "level", "allow"),
        _r("lookup_employee", "tool_result", "rating", "allow"),
        _r("lookup_employee", "tool_result", "notes", "allow"),
        _r("lookup_employee", "tool_result", "employee_id", "tokenize", "SYS_ID"),
        _r("lookup_employee", "tool_result", "manager.name", "tokenize", "NAME"),
        _r("lookup_employee", "tool_result", "contacts.[].phone", "tokenize", "PHONE"),
        _r("lookup_employee", "tool_result", "contacts.[].type", "allow"),
        _r("update_record", "tool_input", "employee_id", "tokenize", "SYS_ID"),
        _r("update_record", "tool_input", "emergency_contact.name", "tokenize", "NAME"),
        _r("update_record", "tool_input", "emergency_contact.phone", "tokenize", "PHONE"),
        _r("update_record", "tool_result", "status", "allow"),
        _r("list_employees", "tool_result", "[].name", "tokenize", "NAME"),
        _r("list_employees", "tool_result", "[].department", "allow"),
        _r("list_titles", "tool_result", "[]", "allow"),
        _r("list_secrets", "tool_result", "[]", "strip"),
        _r("get_manager", "tool_result", "manager", "allow"),
    ]
}


def _record():
    return {
        "name": SECRET_NAME,
        "email": SECRET_EMAIL,
        "ssn": SECRET_SSN,
        "salary": SECRET_SALARY,
        "department": "Engineering",
        "title": "Staff Engineer",
        "manager": {"name": "Bob Manager"},
        "contacts": [
            {"type": "mobile", "phone": "+1-555-0100"},
            {"type": "home", "phone": "+1-555-0101"},
        ],
    }


class _SpyStore:
    """TokenStore double that records calls and returns fixed tokens."""

    def __init__(self):
        self.calls = []

    def get_or_create(self, scope, category, value):
        self.calls.append((category, value))
        return f"[{category}_{len(self.calls)}_SPY000]"

    def resolve(self, scope, token):
        return None

    def delete_scope(self, scope):
        pass

    def known_values(self, scope):
        return ()


class _AnyContainer:
    """Wraps a policy so every path may hold a container (depth/cycle tests)."""

    def __init__(self, policy):
        self._policy = policy

    def decide(self, tool, direction, path):
        return self._policy.decide(tool, direction, path)

    def is_container_path(self, tool, direction, path):
        return not path or path[-1] != "[]"


class _ProtectionTestCase(unittest.TestCase):
    def setUp(self):
        self.policy = FieldPolicy.from_config(POLICY, ToolContract.from_config(CONTRACT))
        self.store = InMemoryTokenStore(tag_factory=iter(["AAAAAA", "BBBBBB"]).__next__)
        self.protector = MessageProtector(self.policy, self.store)
        self.scope = TokenScope(tenant_id=TENANT, session_id=SESSION)

    def protect(self, payload, tool="lookup_employee", direction=RESULT, scope=None, protector=None):
        return (protector or self.protector).protect(
            payload, tool=tool, direction=direction, scope=scope or self.scope
        )

    def assert_safe_failure(self, payload, reason, **kwargs):
        with self.assertRaises(ProtectionError) as caught:
            self.protect(payload, **kwargs)
        self.assertEqual(reason, caught.exception.reason)
        text = str(caught.exception)
        for secret in SECRETS:
            self.assertNotIn(secret, text)
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__ or caught.exception.__context__ is None)
        return caught.exception


class ActionsTest(_ProtectionTestCase):
    def test_structural_over_fetch_is_stripped_and_tokenized(self):
        result = self.protect(_record())
        plain = to_plain(result.payload)
        self.assertEqual(
            {
                "name": "[NAME_1_AAAAAA]",
                "email": "[EMAIL_1_AAAAAA]",
                "department": "Engineering",
                "title": "Staff Engineer",
                "manager": {"name": "[NAME_2_AAAAAA]"},
                "contacts": [
                    {"type": "mobile", "phone": "[PHONE_1_AAAAAA]"},
                    {"type": "home", "phone": "[PHONE_2_AAAAAA]"},
                ],
            },
            plain,
        )
        dumped = json.dumps(plain)
        for secret in (SECRET_NAME, SECRET_EMAIL, SECRET_SSN, str(SECRET_SALARY), "Bob Manager", "555"):
            self.assertNotIn(secret, dumped)
        self.assertEqual({"EMAIL": 1, "NAME": 2, "PHONE": 2}, dict(result.category_counts))
        self.assertEqual(SECRET_NAME, self.store.resolve(self.scope, "[NAME_1_AAAAAA]"))

    def test_allow_preserves_json_types(self):
        payload = {"active": True, "level": 3, "rating": 4.5, "notes": None, "title": ""}
        result = self.protect(payload)
        self.assertEqual(payload, to_plain(result.payload))
        self.assertIs(True, result.payload["active"])
        self.assertIs(int, type(result.payload["level"]))
        self.assertIs(float, type(result.payload["rating"]))
        self.assertIsNone(result.payload["notes"])

    def test_no_pii_allow_payload_is_unchanged_with_empty_counts(self):
        payload = {"status": "ok"}
        result = self.protect(payload, tool="update_record")
        self.assertEqual(payload, to_plain(result.payload))
        self.assertEqual({}, dict(result.category_counts))
        payload = {"department": "Finance", "title": "Analyst"}
        result = self.protect(payload)
        self.assertEqual(payload, to_plain(result.payload))
        self.assertEqual({}, dict(result.category_counts))

    def test_strip_deletes_key_and_list_elements(self):
        result = self.protect({"ssn": SECRET_SSN, "salary": SECRET_SALARY, "title": "x"})
        self.assertEqual({"title": "x"}, to_plain(result.payload))
        self.assertNotIn("ssn", result.payload)
        listed = self.protect([SECRET_SSN, SECRET_EMAIL], tool="list_secrets")
        self.assertEqual((), listed.payload)

    def test_root_arrays_and_nested_lists(self):
        result = self.protect(
            [{"name": SECRET_NAME, "department": "HR"}, {"name": "Carol", "department": "IT"}],
            tool="list_employees",
        )
        self.assertEqual(
            [{"name": "[NAME_1_AAAAAA]", "department": "HR"}, {"name": "[NAME_2_AAAAAA]", "department": "IT"}],
            to_plain(result.payload),
        )
        titles = self.protect(["Engineer", "Manager"], tool="list_titles")
        self.assertEqual(("Engineer", "Manager"), titles.payload)
        self.assertEqual((), self.protect([], tool="list_titles").payload)

    def test_tool_input_direction_uses_its_own_rules(self):
        args = {"employee_id": "E-1001", "emergency_contact": {"name": SECRET_NAME, "phone": "+1-555-0199"}}
        result = self.protect(args, tool="update_record", direction=INPUT)
        self.assertEqual(
            {"employee_id": "[SYS_ID_1_AAAAAA]", "emergency_contact": {"name": "[NAME_1_AAAAAA]", "phone": "[PHONE_1_AAAAAA]"}},
            to_plain(result.payload),
        )
        self.assert_safe_failure(args, "uncovered field", tool="update_record", direction=RESULT)

    def test_repeated_value_gets_stable_token(self):
        record = {"name": SECRET_NAME, "manager": {"name": SECRET_NAME}}
        first = self.protect(record)
        self.assertEqual(first.payload["name"], first.payload["manager"]["name"])
        self.assertEqual({"NAME": 2}, dict(first.category_counts))
        later_run = TokenScope.from_context(GatewayContext(TENANT, SESSION, "run-2"))
        second = self.protect({"name": SECRET_NAME}, scope=later_run)
        self.assertEqual(first.payload["name"], second.payload["name"])
        other = self.protect({"name": SECRET_NAME}, scope=TokenScope("tenant-other", SESSION))
        self.assertNotEqual(first.payload["name"], other.payload["name"])

    def test_empty_string_tokenize_leaf_is_unchanged_and_not_counted(self):
        result = self.protect({"name": "", "email": SECRET_EMAIL})
        self.assertEqual({"name": "", "email": "[EMAIL_1_AAAAAA]"}, to_plain(result.payload))
        self.assertEqual({"EMAIL": 1}, dict(result.category_counts))


class EmptyObjectDirectionTest(unittest.TestCase):
    def setUp(self):
        contract = ToolContract.from_config({"tools": {"ping": {"tool_input": [], "tool_result": ["ok"]}}})
        policy = FieldPolicy.from_config({"rules": [_r("ping", "tool_result", "ok", "allow")]}, contract)
        self.spy = _SpyStore()
        self.protector = MessageProtector(policy, self.spy)
        self.scope = TokenScope(tenant_id=TENANT, session_id=SESSION)

    def test_only_an_empty_object_passes(self):
        result = self.protector.protect({}, tool="ping", direction=INPUT, scope=self.scope)
        self.assertEqual({}, to_plain(result.payload))
        for payload in ({"x": 1}, {"x": {}}, {SECRET_NAME: []}, [], [{}]):
            with self.subTest(payload=payload):
                with self.assertRaises(ProtectionError) as caught:
                    self.protector.protect(payload, tool="ping", direction=INPUT, scope=self.scope)
                self.assertEqual("uncovered field", caught.exception.reason)
                self.assertNotIn(SECRET_NAME, str(caught.exception))
        self.assertEqual([], self.spy.calls)


class FailClosedTest(_ProtectionTestCase):
    def test_new_or_unknown_field_fails_before_any_token_is_minted(self):
        spy = _SpyStore()
        protector = MessageProtector(self.policy, spy)
        record = {**_record(), "home_address": SECRET_EMAIL}
        with self.assertRaises(ProtectionError) as caught:
            protector.protect(record, tool="lookup_employee", direction=RESULT, scope=self.scope)
        self.assertEqual("uncovered field", caught.exception.reason)
        self.assertIsNone(caught.exception.field_path)
        self.assertEqual([], spy.calls)
        self.assert_safe_failure({SECRET_EMAIL: "x"}, "uncovered field")
        self.assert_safe_failure({"name": SECRET_NAME}, "uncovered field", tool="unknown_tool")

    def test_uncovered_containers_fail_before_any_store_call(self):
        cases = (
            ({SECRET_NAME: [], "title": "x"}, "lookup_employee"),
            ({SECRET_NAME: {}}, "lookup_employee"),
            ({"manager": {SECRET_NAME: []}}, "lookup_employee"),
            ({"home_address": {}}, "lookup_employee"),
            ({"home_address": []}, "lookup_employee"),
            ({"title": "x", "home_address": {"street": {}}}, "lookup_employee"),
            ({"contacts": [{SECRET_EMAIL: {}}]}, "lookup_employee"),
            ({"contacts": [[]]}, "lookup_employee"),
            ([[]], "list_employees"),
            ({}, "no_such_tool"),
            ([], "no_such_tool"),
            ({}, "list_titles"),
            ([], "lookup_employee"),
        )
        spy = _SpyStore()
        protector = MessageProtector(self.policy, spy)
        error = self.assert_safe_failure([{}], "policy rule targets a container", tool="list_titles", protector=protector)
        self.assertEqual([], spy.calls)
        for payload, tool in cases:
            with self.subTest(payload=payload, tool=tool):
                spy = _SpyStore()
                protector = MessageProtector(self.policy, spy)
                error = self.assert_safe_failure(payload, "uncovered field", tool=tool, protector=protector)
                self.assertIsNone(error.field_path)
                self.assertEqual([], spy.calls)
                self.assertNotIn(SECRET_NAME, repr(error.args))
                self.assertNotIn(SECRET_EMAIL, repr(error.args))

    def test_uncovered_empty_container_leaves_real_store_unchanged(self):
        with self.assertRaises(ProtectionError):
            self.protect({"name": SECRET_NAME, SECRET_NAME: []})
        result = self.protect({"name": "Carol"})
        self.assertEqual({"name": "[NAME_1_AAAAAA]"}, to_plain(result.payload))

    def test_known_empty_containers_still_pass(self):
        for payload in ({}, {"contacts": []}, {"manager": {}}, {"contacts": [{}]}):
            with self.subTest(payload=payload):
                result = self.protect(payload)
                self.assertEqual(payload, to_plain(result.payload))
                self.assertEqual({}, dict(result.category_counts))
        self.assertEqual((), self.protect([], tool="list_employees").payload)
        empty_args = self.protect({"emergency_contact": {}}, tool="update_record", direction=INPUT)
        self.assertEqual({"emergency_contact": {}}, to_plain(empty_args.payload))

    def test_path_configured_as_object_and_array_fails_closed(self):
        contract = ToolContract.from_config({"tools": {"t": {"tool_result": ["a.[].x", "a.y"]}}})
        policy = FieldPolicy.from_config(
            {"rules": [_r("t", "tool_result", "a.[].x", "allow"), _r("t", "tool_result", "a.y", "allow")]},
            contract,
        )
        protector = MessageProtector(policy, _SpyStore())
        self.assertEqual({"a": [{"x": 1}]}, to_plain(self.protect({"a": [{"x": 1}]}, tool="t", protector=protector).payload))
        self.assert_safe_failure({"a": {"y": 1}}, "uncovered field", tool="t", protector=protector)

    def test_container_rule_cannot_pass_a_subtree(self):
        for manager in ({"name": SECRET_NAME, "ssn": SECRET_SSN}, {}, [SECRET_NAME], []):
            with self.subTest(manager=manager):
                error = self.assert_safe_failure(
                    {"manager": manager}, "policy rule targets a container", tool="get_manager"
                )
                self.assertEqual("manager", error.field_path)
        self.assertEqual({"manager": "Bob"}, to_plain(self.protect({"manager": "Bob"}, tool="get_manager").payload))

    def test_shape_drift_fails_closed(self):
        self.assert_safe_failure({"manager": SECRET_NAME}, "uncovered field")
        self.assert_safe_failure({"contacts": {"phone": "+1-555"}}, "uncovered field")
        error = self.assert_safe_failure({"name": {"first": SECRET_NAME}}, "policy rule targets a container")
        self.assertEqual("name", error.field_path)
        self.assert_safe_failure([SECRET_NAME], "uncovered field")

    def test_non_string_tokenize_leaf_fails_closed(self):
        for value in (1001, 10.5, True, None):
            with self.subTest(value=value):
                error = self.assert_safe_failure(
                    {"employee_id": value}, "tokenize field is not text"
                )
                self.assertEqual("employee_id", error.field_path)

    def test_missing_or_invalid_scope_fails_before_traversal(self):
        spy = _SpyStore()
        protector = MessageProtector(self.policy, spy)
        for scope in (None, (TENANT, SESSION), GatewayContext(TENANT, SESSION, "run-1")):
            with self.subTest(scope=type(scope).__name__):
                with self.assertRaises(ProtectionError) as caught:
                    protector.protect({"name": SECRET_NAME}, tool="lookup_employee", direction=RESULT, scope=scope)
                self.assertEqual("missing token scope", caught.exception.reason)
        self.assertEqual([], spy.calls)

    def test_invalid_call_arguments_fail_safely(self):
        self.assert_safe_failure({"name": SECRET_NAME}, "invalid tool name", tool="")
        self.assert_safe_failure({"name": SECRET_NAME}, "unknown direction", direction="tool_result")
        for payload in (SECRET_NAME, 5, None, {SECRET_NAME}):
            with self.subTest(payload=type(payload).__name__):
                self.assert_safe_failure(payload, "structured payload must be a JSON object or array")

    def test_non_json_values_and_keys_fail_safely(self):
        for value in (float("nan"), float("inf"), b"Alice", {SECRET_NAME}, object()):
            with self.subTest(value=type(value).__name__):
                self.assert_safe_failure({"title": value}, "not a JSON value")
        self.assert_safe_failure({1: SECRET_NAME}, "invalid object key")
        self.assert_safe_failure({"[]": SECRET_NAME}, "invalid object key")

    def test_deep_and_cyclic_input_fail_safely(self):
        deep = SECRET_NAME
        for _ in range(5000):
            deep = {"nested": deep}
        self.assert_safe_failure(deep, "uncovered field")
        permissive = MessageProtector(_AnyContainer(self.policy), _SpyStore())
        self.assert_safe_failure(deep, "nesting too deep", protector=permissive)
        cyclic = {"title": SECRET_NAME}
        cyclic["manager"] = cyclic
        self.assert_safe_failure(cyclic, "cyclic value")
        looped = [SECRET_NAME]
        looped.append(looped)
        self.assert_safe_failure(looped, "cyclic value", tool="list_titles")

    def test_store_failure_is_wrapped_without_values(self):
        class FailingStore(_SpyStore):
            def get_or_create(self, scope, category, value):
                raise RuntimeError(f"boom {value} {scope.tenant_id}")

        class BadTokenStore(_SpyStore):
            def get_or_create(self, scope, category, value):
                return None

        for store in (FailingStore(), BadTokenStore()):
            with self.subTest(store=type(store).__name__):
                protector = MessageProtector(self.policy, store)
                self.assert_safe_failure({"name": SECRET_NAME}, "token store failure", protector=protector)

    def test_policy_failure_is_wrapped_without_values(self):
        class BrokenPolicy:
            def decide(self, tool, direction, path):
                raise RuntimeError(f"boom {path}")

            def is_container_path(self, tool, direction, path):
                return path == ()

        class BadDecisionPolicy(BrokenPolicy):
            def decide(self, tool, direction, path):
                if path == ("name",):
                    return "allow"
                raise PolicyCoverageError(["unknown field path"])

        class BrokenContainerPolicy(BrokenPolicy):
            def is_container_path(self, tool, direction, path):
                raise RuntimeError(f"boom {path}")

        class TruthyContainerPolicy(BrokenPolicy):
            def is_container_path(self, tool, direction, path):
                return "yes"

        cases = (
            (BrokenPolicy(), "policy failure"),
            (BadDecisionPolicy(), "invalid policy decision"),
            (BrokenContainerPolicy(), "policy failure"),
            (TruthyContainerPolicy(), "uncovered field"),
        )
        for policy, reason in cases:
            with self.subTest(policy=type(policy).__name__):
                protector = MessageProtector(policy, _SpyStore())
                self.assert_safe_failure({"name": SECRET_NAME}, reason, protector=protector)

    def test_constructor_rejects_wrong_collaborators(self):
        with self.assertRaises(ProtectionError):
            MessageProtector({"name": "allow"}, self.store)
        with self.assertRaises(ProtectionError):
            MessageProtector(self.policy, {})


class IsolationTest(_ProtectionTestCase):
    def test_input_is_not_mutated(self):
        record = _record()
        before = copy.deepcopy(record)
        self.protect(record)
        self.assertEqual(before, record)

    def test_result_is_immutable_and_independent(self):
        record = _record()
        result = self.protect(record)
        record["contacts"][0]["type"] = "changed"
        self.assertEqual("mobile", result.payload["contacts"][0]["type"])
        with self.assertRaises(TypeError):
            result.payload["name"] = SECRET_NAME
        with self.assertRaises(TypeError):
            result.category_counts["NAME"] = 0
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.payload = {}
        self.assertIsInstance(result, ProtectionResult)

    def test_counts_do_not_leak_between_calls(self):
        first = self.protect({"name": SECRET_NAME})
        second = self.protect({"title": "x"})
        self.assertEqual({"NAME": 1}, dict(first.category_counts))
        self.assertEqual({}, dict(second.category_counts))

    def test_frozen_contract_payload_is_accepted(self):
        from dlp_gateway.contracts import ToolMessage

        message = ToolMessage(tool_call_id="c1", content={"name": SECRET_NAME, "title": "x"})
        result = self.protect(message.content)
        self.assertEqual({"name": "[NAME_1_AAAAAA]", "title": "x"}, to_plain(result.payload))


class SubstitutionTest(_ProtectionTestCase):
    def test_policy_and_store_doubles_can_be_injected(self):
        class AllowNames:
            def decide(self, tool, direction, path):
                if path == ("name",):
                    return Decision(Action.TOKENIZE, "NAME")
                raise PolicyCoverageError(["unknown field path"])

            def is_container_path(self, tool, direction, path):
                return path == ()

        self.assertIsInstance(self.policy, FieldDecider)
        self.assertIsInstance(AllowNames(), FieldDecider)

        class DecideOnly:
            def decide(self, tool, direction, path):
                return Decision(Action.ALLOW)

        spy = _SpyStore()
        self.assertNotIsInstance(DecideOnly(), FieldDecider)
        with self.assertRaises(ProtectionError):
            MessageProtector(DecideOnly(), spy)
        protector = MessageProtector(AllowNames(), spy)
        result = protector.protect({"name": SECRET_NAME}, tool="any_tool", direction=INPUT, scope=self.scope)
        self.assertEqual({"name": "[NAME_1_SPY000]"}, to_plain(result.payload))
        self.assertEqual([("NAME", SECRET_NAME)], spy.calls)


if __name__ == "__main__":
    unittest.main()
