import dataclasses
import json
import unittest

from dlp_gateway.policy import (
    Action,
    Decision,
    Direction,
    FieldPolicy,
    PolicyConfigError,
    PolicyCoverageError,
    PolicyError,
    ToolContract,
    parse_field_path,
)

SECRET = "alice@example.com"

CONTRACT_CONFIG = {
    "tools": {
        "lookup_employee": {
            "tool_input": ["employee_id"],
            "tool_result": [
                "name",
                "email",
                "department",
                "title",
                "salary",
                "manager.name",
                "contacts.[].phone",
            ],
        },
        "update_record": {
            "tool_input": ["employee_id", "emergency_contact.name"],
            "tool_result": ["status"],
        },
    }
}


def _rule(tool, direction, path, action, category=None):
    rule = {"tool": tool, "direction": direction, "path": path, "action": action}
    if category is not None:
        rule["category"] = category
    return rule


def _policy_config():
    return {
        "rules": [
            _rule("lookup_employee", "tool_input", "employee_id", "tokenize", "SYS_ID"),
            _rule("lookup_employee", "tool_result", "name", "tokenize", "NAME"),
            _rule("lookup_employee", "tool_result", "email", "tokenize", "EMAIL"),
            _rule("lookup_employee", "tool_result", "department", "allow"),
            _rule("lookup_employee", "tool_result", "title", "allow"),
            _rule("lookup_employee", "tool_result", "salary", "strip"),
            _rule("lookup_employee", "tool_result", "manager.name", "tokenize", "NAME"),
            _rule("lookup_employee", "tool_result", "contacts.[].phone", "tokenize", "PHONE"),
            _rule("update_record", "tool_input", "employee_id", "tokenize", "SYS_ID"),
            _rule("update_record", "tool_input", "emergency_contact.name", "tokenize", "NAME"),
            _rule("update_record", "tool_result", "status", "allow"),
        ]
    }


def _contract():
    return ToolContract.from_config(CONTRACT_CONFIG)


def _policy(config=None):
    return FieldPolicy.from_config(config or _policy_config(), _contract())


def _without(config, tool, direction, path):
    rules = [
        rule
        for rule in config["rules"]
        if (rule["tool"], rule["direction"], rule["path"]) != (tool, direction, path)
    ]
    return {"rules": rules}


class FieldPathTest(unittest.TestCase):
    def test_parses_nested_and_array_paths(self):
        self.assertEqual(("name",), parse_field_path("name"))
        self.assertEqual(("manager", "name"), parse_field_path("manager.name"))
        self.assertEqual(("contacts", "[]", "phone"), parse_field_path("contacts.[].phone"))

    def test_parses_root_array_paths(self):
        self.assertEqual(("[]", "name"), parse_field_path("[].name"))
        self.assertEqual(("[]",), parse_field_path("[]"))
        self.assertEqual(("[]", "[]", "id"), parse_field_path("[].[].id"))

    def test_rejects_invalid_paths(self):
        for text in (
            "", "a..b", ".a", "a.", ".[].a", "[]a", "[ ]", "[0].a", "a b", "a.[0]", None, 3,
        ):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_field_path(text)


class DecideTest(unittest.TestCase):
    def setUp(self):
        self.policy = _policy()

    def test_exact_lookup_returns_each_action(self):
        result = Direction.TOOL_RESULT
        self.assertEqual(
            Decision(Action.TOKENIZE, "NAME"),
            self.policy.decide("lookup_employee", result, ("name",)),
        )
        self.assertEqual(
            Decision(Action.STRIP), self.policy.decide("lookup_employee", result, ("salary",))
        )
        self.assertEqual(
            Decision(Action.ALLOW), self.policy.decide("update_record", result, ("status",))
        )

    def test_nested_and_array_paths_are_exact(self):
        result = Direction.TOOL_RESULT
        self.assertEqual(
            Decision(Action.TOKENIZE, "NAME"),
            self.policy.decide("lookup_employee", result, ("manager", "name")),
        )
        self.assertEqual(
            Decision(Action.TOKENIZE, "PHONE"),
            self.policy.decide("lookup_employee", result, ("contacts", "[]", "phone")),
        )
        with self.assertRaises(PolicyCoverageError):
            self.policy.decide("lookup_employee", result, ("manager",))

    def test_root_array_tool_result_can_be_covered(self):
        contract = ToolContract.from_config(
            {"tools": {"list_employees": {"tool_result": ["[].name", "[].department"]}}}
        )
        policy = FieldPolicy.from_config(
            {
                "rules": [
                    _rule("list_employees", "tool_result", "[].name", "tokenize", "NAME"),
                    _rule("list_employees", "tool_result", "[].department", "allow"),
                ]
            },
            contract,
        )
        self.assertEqual(
            Decision(Action.TOKENIZE, "NAME"),
            policy.decide("list_employees", Direction.TOOL_RESULT, ("[]", "name")),
        )
        with self.assertRaises(PolicyCoverageError):
            policy.decide("list_employees", Direction.TOOL_RESULT, ("name",))

    def test_tools_and_directions_are_separate(self):
        self.assertEqual(
            Decision(Action.TOKENIZE, "SYS_ID"),
            self.policy.decide("update_record", Direction.TOOL_INPUT, ("employee_id",)),
        )
        with self.assertRaises(PolicyCoverageError):
            self.policy.decide("update_record", Direction.TOOL_RESULT, ("employee_id",))
        with self.assertRaises(PolicyCoverageError):
            self.policy.decide("update_record", Direction.TOOL_INPUT, ("name",))

    def test_department_and_title_pass_only_through_explicit_config(self):
        result = Direction.TOOL_RESULT
        for path in (("department",), ("title",)):
            self.assertEqual(Decision(Action.ALLOW), self.policy.decide("lookup_employee", result, path))
        config = _policy_config()
        for rule in config["rules"]:
            if rule["path"] == "department":
                rule["action"] = "strip"
        changed = _policy(config)
        self.assertEqual(
            Decision(Action.STRIP), changed.decide("lookup_employee", result, ("department",))
        )
        with self.assertRaises(PolicyCoverageError) as caught:
            _policy(_without(_policy_config(), "lookup_employee", "tool_result", "title"))
        self.assertIn(
            "uncovered contract path lookup_employee/tool_result/title", caught.exception.issues
        )

    def test_unknown_runtime_path_fails_without_echoing_it(self):
        with self.assertRaises(PolicyCoverageError) as caught:
            self.policy.decide("lookup_employee", Direction.TOOL_RESULT, (SECRET,))
        self.assertEqual(("unknown field path for lookup_employee/tool_result",), caught.exception.issues)
        self.assertNotIn(SECRET, str(caught.exception))

    def test_unknown_tool_or_bad_input_fails_without_echoing_it(self):
        for tool, direction, path in (
            (SECRET, Direction.TOOL_RESULT, ("name",)),
            ("lookup_employee", "tool_result", ("name",)),
            ("lookup_employee", Direction.TOOL_RESULT, "name"),
            ("lookup_employee", Direction.TOOL_RESULT, (SECRET, 1)),
        ):
            with self.subTest(tool=tool, direction=direction, path=path):
                with self.assertRaises(PolicyCoverageError) as caught:
                    self.policy.decide(tool, direction, path)
                self.assertNotIn(SECRET, str(caught.exception))


class ContainerPathTest(unittest.TestCase):
    def setUp(self):
        self.policy = _policy()

    def test_strict_rule_prefixes_are_container_paths(self):
        result = Direction.TOOL_RESULT
        for path in ((), ("manager",), ("contacts",), ("contacts", "[]")):
            with self.subTest(path=path):
                self.assertTrue(self.policy.is_container_path("lookup_employee", result, path))
        self.assertTrue(
            self.policy.is_container_path("update_record", Direction.TOOL_INPUT, ("emergency_contact",))
        )

    def test_leaves_unknown_paths_and_tools_are_not_container_paths(self):
        result = Direction.TOOL_RESULT
        cases = (
            ("lookup_employee", result, ("name",)),
            ("lookup_employee", result, ("manager", "name")),
            ("lookup_employee", result, ("home_address",)),
            ("lookup_employee", result, (SECRET,)),
            ("lookup_employee", result, ("[]",)),
            ("update_record", result, ("emergency_contact",)),
            ("no_such_tool", result, ()),
            ("lookup_employee", "tool_result", ()),
            ("lookup_employee", result, "manager"),
            ("lookup_employee", result, (1,)),
            (None, result, ()),
        )
        for tool, direction, path in cases:
            with self.subTest(tool=tool, direction=direction, path=path):
                self.assertFalse(self.policy.is_container_path(tool, direction, path))

    def test_root_array_prefix_is_container_path(self):
        contract = ToolContract.from_config({"tools": {"t": {"tool_result": ["[].name"]}}})
        policy = FieldPolicy.from_config(
            {"rules": [_rule("t", "tool_result", "[].name", "allow")]}, contract
        )
        self.assertTrue(policy.is_container_path("t", Direction.TOOL_RESULT, ()))
        self.assertTrue(policy.is_container_path("t", Direction.TOOL_RESULT, ("[]",)))
        self.assertFalse(policy.is_container_path("t", Direction.TOOL_RESULT, ("name",)))

    def test_container_paths_do_not_affect_equality_or_repr(self):
        self.assertEqual(_policy(), _policy())
        self.assertNotIn("_container_paths", repr(self.policy))


class EmptyObjectTest(unittest.TestCase):
    def setUp(self):
        self.contract = ToolContract.from_config(
            {"tools": {"list_departments": {"tool_input": [], "tool_result": ["[]"]}}}
        )
        self.policy = FieldPolicy.from_config(
            {"rules": [_rule("list_departments", "tool_result", "[]", "allow")]}, self.contract
        )

    def test_empty_contract_direction_makes_root_a_container_only(self):
        self.assertEqual(frozenset(), self.contract.paths[("list_departments", Direction.TOOL_INPUT)])
        self.assertEqual(frozenset({("list_departments", Direction.TOOL_INPUT)}), self.policy.empty_objects)
        self.assertTrue(self.policy.is_container_path("list_departments", Direction.TOOL_INPUT, ()))
        self.assertFalse(self.policy.is_container_path("list_departments", Direction.TOOL_INPUT, ("x",)))
        with self.assertRaises(PolicyCoverageError):
            self.policy.decide("list_departments", Direction.TOOL_INPUT, ("x",))

    def test_rule_on_empty_direction_is_rejected(self):
        with self.assertRaises(PolicyCoverageError) as caught:
            FieldPolicy.from_config(
                {
                    "rules": [
                        _rule("list_departments", "tool_result", "[]", "allow"),
                        _rule("list_departments", "tool_input", "x", "allow"),
                    ]
                },
                self.contract,
            )
        self.assertIn("rule has no contract path list_departments/tool_input/x", caught.exception.issues)

    def test_direct_construction_validates_empty_objects(self):
        rule_key = ("t", Direction.TOOL_RESULT, ("a",))
        rules = {rule_key: Decision(Action.ALLOW)}
        for empty, issue in (
            ([("t", Direction.TOOL_INPUT)], "policy.empty_objects: expected a set"),
            ({("t", "tool_input")}, "policy.empty_objects: invalid entry"),
            ({(SECRET, Direction.TOOL_INPUT)}, "policy.empty_objects: invalid entry"),
            ({("t", Direction.TOOL_RESULT)}, "policy.empty_objects: direction has rules"),
        ):
            with self.subTest(empty=empty):
                with self.assertRaises(PolicyConfigError) as caught:
                    FieldPolicy(rules=rules, empty_objects=empty)
                self.assertEqual((issue,), caught.exception.issues)
                self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual(frozenset(), FieldPolicy(rules=rules).empty_objects)


class CoverageTest(unittest.TestCase):
    def test_complete_policy_covers_every_contract_path(self):
        policy = _policy()
        contract = _contract()
        expected = {
            (tool, direction, path)
            for (tool, direction), paths in contract.paths.items()
            for path in paths
        }
        self.assertEqual(expected, set(policy.rules))

    def test_new_hr_field_drift_reports_every_uncovered_path(self):
        drifted = json.loads(json.dumps(CONTRACT_CONFIG))
        drifted["tools"]["lookup_employee"]["tool_result"] += ["home_address", "bank.iban"]
        drifted["tools"]["update_record"]["tool_input"].append("emergency_contact.phone")
        with self.assertRaises(PolicyCoverageError) as caught:
            FieldPolicy.from_config(_policy_config(), ToolContract.from_config(drifted))
        self.assertEqual(
            (
                "uncovered contract path lookup_employee/tool_result/bank.iban",
                "uncovered contract path lookup_employee/tool_result/home_address",
                "uncovered contract path update_record/tool_input/emergency_contact.phone",
            ),
            caught.exception.issues,
        )

    def test_rule_without_contract_path_is_rejected(self):
        config = _policy_config()
        config["rules"].append(_rule("lookup_employee", "tool_result", "nickname", "allow"))
        config["rules"].append(_rule("delete_record", "tool_input", "employee_id", "strip"))
        with self.assertRaises(PolicyCoverageError) as caught:
            _policy(config)
        self.assertEqual(
            (
                "rule has no contract path delete_record/tool_input/employee_id",
                "rule has no contract path lookup_employee/tool_result/nickname",
            ),
            caught.exception.issues,
        )

    def test_coverage_error_is_a_policy_error(self):
        self.assertTrue(issubclass(PolicyCoverageError, PolicyError))
        self.assertTrue(issubclass(PolicyConfigError, PolicyError))


class PolicyConfigValidationTest(unittest.TestCase):
    def _assert_config_error(self, config, expected_issue):
        with self.assertRaises(PolicyConfigError) as caught:
            _policy(config)
        self.assertIn(expected_issue, caught.exception.issues)
        self.assertNotIn(SECRET, str(caught.exception))

    def test_invalid_rules_are_rejected_with_safe_issues(self):
        base = _rule("lookup_employee", "tool_result", "name", "tokenize", "NAME")
        cases = {
            "unknown_action": ({**base, "action": SECRET}, "unknown action"),
            "tokenize_without_category": (
                {k: v for k, v in base.items() if k != "category"},
                "tokenize needs a supported category",
            ),
            "empty_category": ({**base, "category": ""}, "tokenize needs a supported category"),
            "unsupported_category": (
                {**base, "category": SECRET},
                "tokenize needs a supported category",
            ),
            "category_on_allow": (
                {**base, "action": "allow", "category": "NAME"},
                "category is only valid for tokenize",
            ),
            "unknown_direction": ({**base, "direction": SECRET}, "unknown direction"),
            "invalid_path": ({**base, "path": SECRET}, "invalid field path"),
            "invalid_tool": ({**base, "tool": SECRET}, "invalid tool name"),
            "extra_key": ({**base, "value": SECRET}, "unknown rule key"),
        }
        for label, (bad_rule, reason) in cases.items():
            with self.subTest(case=label):
                config = _without(_policy_config(), "lookup_employee", "tool_result", "name")
                config["rules"].insert(0, bad_rule)
                self._assert_config_error(config, f"policy.rules[0]: {reason}")

    def test_duplicate_rule_is_rejected(self):
        config = _policy_config()
        config["rules"].append(_rule("lookup_employee", "tool_result", "salary", "allow"))
        index = len(config["rules"]) - 1
        self._assert_config_error(
            config,
            f"policy.rules[{index}]: duplicate rule for lookup_employee/tool_result/salary",
        )

    def test_malformed_policy_shapes_are_rejected(self):
        for label, config in {
            "not_object": [SECRET],
            "rules_not_list": {"rules": SECRET},
            "extra_top_key": {"rules": [], "default": "allow"},
            "rule_not_object": {"rules": [SECRET]},
        }.items():
            with self.subTest(case=label):
                with self.assertRaises(PolicyConfigError) as caught:
                    FieldPolicy.from_config(config, _contract())
                self.assertNotIn(SECRET, str(caught.exception))

    def test_all_issues_are_reported_together(self):
        config = {
            "rules": [
                _rule("lookup_employee", "tool_result", "name", "tokenize"),
                _rule("lookup_employee", "tool_result", "email", "hide"),
            ]
        }
        with self.assertRaises(PolicyConfigError) as caught:
            _policy(config)
        self.assertEqual(
            (
                "policy.rules[0]: tokenize needs a supported category",
                "policy.rules[1]: unknown action",
            ),
            caught.exception.issues,
        )

    def test_custom_category_set_is_supported(self):
        contract = ToolContract.from_config({"tools": {"t": {"tool_result": ["badge"]}}})
        config = {"rules": [_rule("t", "tool_result", "badge", "tokenize", "BADGE")]}
        with self.assertRaises(PolicyConfigError):
            FieldPolicy.from_config(config, contract)
        policy = FieldPolicy.from_config(config, contract, categories=frozenset({"BADGE"}))
        self.assertEqual(
            Decision(Action.TOKENIZE, "BADGE"),
            policy.decide("t", Direction.TOOL_RESULT, ("badge",)),
        )


class ContractConfigValidationTest(unittest.TestCase):
    def test_invalid_contracts_are_rejected_with_safe_issues(self):
        cases = {
            "not_object": ([SECRET], "contract.tools: expected a non-empty object"),
            "empty_tools": ({"tools": {}}, "contract.tools: expected a non-empty object"),
            "extra_key": (
                {"tools": {"t": {"tool_result": ["a"]}}, "x": SECRET},
                "contract: expected exactly the key 'tools'",
            ),
            "bad_tool": ({"tools": {SECRET: {"tool_result": ["a"]}}}, "contract.tools: invalid tool name"),
            "bad_direction": ({"tools": {"t": {SECRET: ["a"]}}}, "contract.t: unknown direction"),
            "paths_not_list": ({"tools": {"t": {"tool_result": SECRET}}}, "contract.t.tool_result: expected a list of paths"),
            "no_directions": ({"tools": {"t": {}}}, "contract.t: expected a non-empty object"),
            "bad_path": ({"tools": {"t": {"tool_result": [SECRET]}}}, "contract.t.tool_result[0]: invalid field path"),
            "duplicate_path": ({"tools": {"t": {"tool_result": ["a", "a"]}}}, "contract.t.tool_result[1]: duplicate path"),
            "overlapping_path": ({"tools": {"t": {"tool_result": ["a", "a.b"]}}}, "contract.t.tool_result: a path overlaps a longer path"),
            "container_and_leaf_path": (
                {"tools": {"t": {"tool_result": ["manager", "manager.ssn"]}}},
                "contract.t.tool_result: a path overlaps a longer path",
            ),
            "root_array_and_item_path": (
                {"tools": {"t": {"tool_result": ["[]", "[].name"]}}},
                "contract.t.tool_result: a path overlaps a longer path",
            ),
        }
        for label, (config, issue) in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(PolicyConfigError) as caught:
                    ToolContract.from_config(config)
                self.assertIn(issue, caught.exception.issues)
                self.assertNotIn(SECRET, str(caught.exception))


class ImmutabilityTest(unittest.TestCase):
    def test_policy_is_isolated_from_config_and_read_only(self):
        config = _policy_config()
        policy = _policy(config)
        config["rules"][0]["action"] = "allow"
        config["rules"].clear()
        self.assertEqual(
            Decision(Action.TOKENIZE, "SYS_ID"),
            policy.decide("lookup_employee", Direction.TOOL_INPUT, ("employee_id",)),
        )
        with self.assertRaises(TypeError):
            policy.rules[("x", Direction.TOOL_INPUT, ("y",))] = Decision(Action.ALLOW)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.rules = {}

    def test_contract_is_isolated_from_config_and_read_only(self):
        config = json.loads(json.dumps(CONTRACT_CONFIG))
        contract = ToolContract.from_config(config)
        config["tools"]["update_record"]["tool_result"].append("extra")
        self.assertEqual(
            frozenset({("status",)}),
            contract.paths[("update_record", Direction.TOOL_RESULT)],
        )
        with self.assertRaises(TypeError):
            contract.paths[("x", Direction.TOOL_INPUT)] = frozenset()

    def test_direct_construction_copies_inputs(self):
        rules = {("t", Direction.TOOL_RESULT, ("a",)): Decision(Action.ALLOW)}
        policy = FieldPolicy(rules=rules)
        rules.clear()
        self.assertEqual(Decision(Action.ALLOW), policy.decide("t", Direction.TOOL_RESULT, ("a",)))

    def test_direct_construction_rejects_malformed_rules(self):
        good_key = ("t", Direction.TOOL_RESULT, ("a",))
        cases = {
            "not_mapping": ([(good_key, Decision(Action.ALLOW))], "policy.rules: expected a mapping"),
            "string_key": ({SECRET: Decision(Action.ALLOW)}, "policy.rules: invalid rule key"),
            "short_key": ({("t", Direction.TOOL_RESULT): Decision(Action.ALLOW)}, "policy.rules: invalid rule key"),
            "bad_tool": ({(SECRET, Direction.TOOL_RESULT, ("a",)): Decision(Action.ALLOW)}, "policy.rules: invalid rule key"),
            "string_direction": ({("t", "tool_result", ("a",)): Decision(Action.ALLOW)}, "policy.rules: invalid rule key"),
            "string_path": ({("t", Direction.TOOL_RESULT, "a"): Decision(Action.ALLOW)}, "policy.rules: invalid rule key"),
            "empty_path": ({("t", Direction.TOOL_RESULT, ()): Decision(Action.ALLOW)}, "policy.rules: invalid rule key"),
            "bad_segment": ({("t", Direction.TOOL_RESULT, (SECRET,)): Decision(Action.ALLOW)}, "policy.rules: invalid rule key"),
            "string_decision": ({good_key: "allow"}, "policy.rules: invalid decision"),
            "object_decision": ({good_key: object()}, "policy.rules: invalid decision"),
            "secret_decision": ({good_key: SECRET}, "policy.rules: invalid decision"),
        }
        for label, (rules, issue) in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(PolicyConfigError) as caught:
                    FieldPolicy(rules=rules)
                self.assertEqual((issue,), caught.exception.issues)
                self.assertNotIn(SECRET, str(caught.exception))

    def test_decision_validates_action_and_category_pairing(self):
        self.assertEqual("NAME", Decision(Action.TOKENIZE, "NAME").category)
        self.assertIsNone(Decision(Action.ALLOW).category)
        cases = {
            "tokenize_without_category": ((Action.TOKENIZE,), "decision: tokenize needs a category"),
            "tokenize_none": ((Action.TOKENIZE, None), "decision: tokenize needs a category"),
            "tokenize_empty": ((Action.TOKENIZE, "  "), "decision: tokenize needs a category"),
            "tokenize_non_string": ((Action.TOKENIZE, ["NAME"]), "decision: tokenize needs a category"),
            "strip_with_category": ((Action.STRIP, SECRET), "decision: category is only valid for tokenize"),
            "allow_with_category": ((Action.ALLOW, "NAME"), "decision: category is only valid for tokenize"),
            "allow_with_empty_category": ((Action.ALLOW, ""), "decision: category is only valid for tokenize"),
            "string_action": (("allow",), "decision: unknown action"),
            "secret_action": ((SECRET,), "decision: unknown action"),
        }
        for label, (args, issue) in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(PolicyConfigError) as caught:
                    Decision(*args)
                self.assertEqual((issue,), caught.exception.issues)
                self.assertNotIn(SECRET, str(caught.exception))

    def test_decision_is_immutable_and_defaults_to_no_category(self):
        decision = Decision(Action.STRIP)
        self.assertIsNone(decision.category)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            decision.action = Action.ALLOW

    def test_policies_do_not_share_state(self):
        first = _policy()
        config = _policy_config()
        for rule in config["rules"]:
            if rule["path"] == "salary":
                rule["action"] = "allow"
        second = _policy(config)
        path = ("salary",)
        self.assertEqual(Action.STRIP, first.decide("lookup_employee", Direction.TOOL_RESULT, path).action)
        self.assertEqual(Action.ALLOW, second.decide("lookup_employee", Direction.TOOL_RESULT, path).action)


if __name__ == "__main__":
    unittest.main()
