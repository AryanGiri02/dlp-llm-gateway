import dataclasses
import json
import unittest

from dlp_gateway.contracts import (
    MAX_JSON_DEPTH,
    AssistantMessage,
    ContractError,
    GatewayContext,
    ModelResponse,
    SystemMessage,
    ToolCall,
    ToolMessage,
    UserMessage,
    freeze_json,
    to_plain,
)


def _nested_lists(depth):
    value = "leaf"
    for _ in range(depth):
        value = [value]
    return value

SECRET = "alice@example.com"


class GatewayContextTest(unittest.TestCase):
    def test_valid_context_keeps_identifiers(self):
        ctx = GatewayContext(tenant_id="t1", session_id="s1", run_id="r1")
        self.assertEqual(("t1", "s1", "r1"), (ctx.tenant_id, ctx.session_id, ctx.run_id))

    def test_missing_or_empty_identifier_raises_contract_error(self):
        valid = {"tenant_id": "t1", "session_id": "s1", "run_id": "r1"}
        for name in valid:
            for bad in (None, "", "   ", 7):
                with self.subTest(field=name, value=bad):
                    with self.assertRaises(ContractError) as caught:
                        GatewayContext(**{**valid, name: bad})
                    self.assertEqual(f"context.{name}", caught.exception.field_name)

    def test_context_is_immutable(self):
        ctx = GatewayContext(tenant_id="t1", session_id="s1", run_id="r1")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            ctx.tenant_id = "t2"


class ToolCallTest(unittest.TestCase):
    def test_valid_tool_call_with_nested_json_values(self):
        args = {
            "employee": {"name": "Alice", "tags": ["a", "b"], "manager": None},
            "limit": 5,
            "ratio": 0.5,
            "active": True,
        }
        call = ToolCall(id="call_1", name="get_employee", arguments=args)
        self.assertEqual("call_1", call.id)
        self.assertEqual("get_employee", call.name)
        self.assertEqual("Alice", call.arguments["employee"]["name"])
        self.assertEqual(("a", "b"), call.arguments["employee"]["tags"])
        self.assertIsNone(call.arguments["employee"]["manager"])
        self.assertEqual(5, call.arguments["limit"])
        self.assertIs(True, call.arguments["active"])

    def test_empty_arguments_object_is_valid(self):
        self.assertEqual({}, dict(ToolCall(id="c", name="n", arguments={}).arguments))

    def test_missing_id_or_name_raises_contract_error(self):
        for kwargs, field_name in (
            ({"id": "", "name": "n"}, "tool_call.id"),
            ({"id": "c", "name": None}, "tool_call.name"),
        ):
            with self.subTest(field=field_name):
                with self.assertRaises(ContractError) as caught:
                    ToolCall(arguments={}, **kwargs)
                self.assertEqual(field_name, caught.exception.field_name)

    def test_string_arguments_are_kept_verbatim(self):
        for label, arguments in (
            ("valid_json", f'{{"email": "{SECRET}"}}'),
            ("invalid_json", '{not json'),
            ("empty", ""),
        ):
            with self.subTest(case=label):
                call = ToolCall(id="c", name="n", arguments=arguments)
                self.assertIs(arguments, call.arguments)

    def test_invalid_arguments_raise_contract_error_without_value(self):
        cases = {
            "list": [SECRET],
            "number": 3,
            "bytes": SECRET.encode(),
            "none": None,
            "non_string_key": {1: SECRET},
            "unsupported_leaf": {"email": {SECRET}},
            "bytes_leaf": {"email": SECRET.encode()},
            "non_finite_number": {"score": float("nan")},
        }
        for label, arguments in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ContractError) as caught:
                    ToolCall(id="c", name="n", arguments=arguments)
                self.assertEqual("tool_call.arguments", caught.exception.field_name)
                self.assertNotIn(SECRET, str(caught.exception))

    def test_arguments_are_isolated_from_caller_and_read_only(self):
        args = {"employee": {"tags": ["a"]}}
        call = ToolCall(id="c", name="n", arguments=args)
        args["employee"]["tags"].append("b")
        args["extra"] = 1
        self.assertEqual(("a",), call.arguments["employee"]["tags"])
        self.assertNotIn("extra", call.arguments)
        with self.assertRaises(TypeError):
            call.arguments["extra"] = 1
        with self.assertRaises(TypeError):
            call.arguments["employee"]["tags"] = ()


class MessageTest(unittest.TestCase):
    def test_user_message_requires_text(self):
        self.assertEqual("hi", UserMessage(content="hi").content)
        with self.assertRaises(ContractError):
            UserMessage(content=None)

    def test_assistant_message_holds_content_and_tool_calls(self):
        call = ToolCall(id="c1", name="lookup", arguments={"q": "x"})
        message = AssistantMessage(content=None, tool_calls=[call])
        self.assertIsNone(message.content)
        self.assertEqual((call,), message.tool_calls)

    def test_tool_message_links_result_by_tool_call_id(self):
        result = ToolMessage(tool_call_id="c1", content={"rows": [{"id": 1}]})
        self.assertEqual("c1", result.tool_call_id)
        self.assertEqual(1, result.content["rows"][0]["id"])

    def test_tool_message_accepts_text_content(self):
        self.assertEqual("ok", ToolMessage(tool_call_id="c1", content="ok").content)

    def test_tool_message_requires_tool_call_id(self):
        with self.assertRaises(ContractError) as caught:
            ToolMessage(tool_call_id="", content="ok")
        self.assertEqual("tool_message.tool_call_id", caught.exception.field_name)

    def test_tool_message_rejects_non_json_content_without_value(self):
        with self.assertRaises(ContractError) as caught:
            ToolMessage(tool_call_id="c1", content={"email": {SECRET}})
        self.assertEqual("tool_message.content", caught.exception.field_name)
        self.assertNotIn(SECRET, str(caught.exception))

    def test_system_message_requires_text(self):
        self.assertEqual("be brief", SystemMessage(content="be brief").content)
        with self.assertRaises(ContractError) as caught:
            SystemMessage(content=["be brief"])
        self.assertEqual("system_message.content", caught.exception.field_name)

    def test_tool_message_content_is_isolated_from_caller(self):
        content = {"rows": [1]}
        result = ToolMessage(tool_call_id="c1", content=content)
        content["rows"].append(2)
        self.assertEqual((1,), result.content["rows"])


class ModelResponseTest(unittest.TestCase):
    def test_model_response_with_text_only(self):
        response = ModelResponse(content="done")
        self.assertEqual("done", response.content)
        self.assertEqual((), response.tool_calls)

    def test_model_response_with_tool_calls(self):
        call = ToolCall(id="c1", name="lookup", arguments={})
        response = ModelResponse(tool_calls=(call,))
        self.assertIsNone(response.content)
        self.assertEqual((call,), response.tool_calls)

    def test_invalid_content_or_tool_calls_raise_contract_error(self):
        cases = (
            ({"content": 5}, "model_response.content"),
            ({"tool_calls": [{"id": "c1"}]}, "model_response.tool_calls"),
            ({"tool_calls": "c1"}, "model_response.tool_calls"),
            ({"tool_calls": None}, "model_response.tool_calls"),
        )
        for kwargs, field_name in cases:
            with self.subTest(case=kwargs):
                with self.assertRaises(ContractError) as caught:
                    ModelResponse(**kwargs)
                self.assertEqual(field_name, caught.exception.field_name)

    def test_tool_call_list_is_isolated_and_defaults_are_not_shared(self):
        call = ToolCall(id="c1", name="lookup", arguments={})
        calls = [call]
        response = ModelResponse(tool_calls=calls)
        calls.append(call)
        self.assertEqual((call,), response.tool_calls)
        self.assertIsInstance(AssistantMessage().tool_calls, tuple)
        self.assertEqual((), AssistantMessage().tool_calls)
        self.assertEqual((), ModelResponse().tool_calls)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            response.content = "changed"


class NestingLimitTest(unittest.TestCase):
    def test_nesting_at_limit_is_accepted(self):
        result = ToolMessage(tool_call_id="c1", content=_nested_lists(MAX_JSON_DEPTH))
        self.assertIsInstance(result.content, tuple)

    def test_nesting_past_limit_raises_contract_error(self):
        for depth in (MAX_JSON_DEPTH + 1, 5000):
            with self.subTest(depth=depth):
                with self.assertRaises(ContractError) as caught:
                    ToolMessage(tool_call_id="c1", content=_nested_lists(depth))
                self.assertEqual("nesting too deep", caught.exception.reason)

    def test_deep_arguments_object_raises_contract_error(self):
        arguments = {}
        inner = arguments
        for _ in range(5000):
            inner["k"] = {}
            inner = inner["k"]
        with self.assertRaises(ContractError) as caught:
            ToolCall(id="c", name="n", arguments=arguments)
        self.assertEqual("tool_call.arguments", caught.exception.field_name)

    def test_cyclic_values_raise_contract_error_without_value(self):
        cyclic_dict = {"email": SECRET}
        cyclic_dict["self"] = cyclic_dict
        cyclic_list = [SECRET]
        cyclic_list.append(cyclic_list)
        for label, build in (
            ("dict", lambda: ToolCall(id="c", name="n", arguments=cyclic_dict)),
            ("list", lambda: ToolMessage(tool_call_id="c1", content=cyclic_list)),
        ):
            with self.subTest(case=label):
                with self.assertRaises(ContractError) as caught:
                    build()
                self.assertEqual("cyclic value", caught.exception.reason)
                self.assertNotIn(SECRET, str(caught.exception))

    def test_shared_non_cyclic_reference_is_accepted(self):
        shared = {"id": 1}
        result = ToolMessage(tool_call_id="c1", content=[shared, shared])
        self.assertEqual(({"id": 1}, {"id": 1}), tuple(map(dict, result.content)))


class FreezeJsonTest(unittest.TestCase):
    def test_freezes_a_copy_and_rejects_invalid_values(self):
        value = {"rows": [{"id": 1}]}
        frozen = freeze_json(value)
        value["rows"].append(2)
        self.assertEqual(({"id": 1},), tuple(map(dict, frozen["rows"])))
        with self.assertRaises(TypeError):
            frozen["x"] = 1
        for bad in ({SECRET}, float("nan"), _nested_lists(MAX_JSON_DEPTH + 1)):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ContractError) as caught:
                    freeze_json(bad)
                self.assertNotIn(SECRET, str(caught.exception))


class ToPlainTest(unittest.TestCase):
    def test_frozen_values_convert_to_plain_json_and_round_trip(self):
        original = {
            "employee": {"name": "Alice", "tags": ["a", "b"], "manager": None},
            "rows": [{"id": 1, "ratio": 0.5, "active": True}],
        }
        call = ToolCall(id="c", name="n", arguments=original)
        plain = to_plain(call.arguments)
        self.assertEqual(original, plain)
        self.assertIs(dict, type(plain))
        self.assertIs(list, type(plain["employee"]["tags"]))
        self.assertEqual(original, json.loads(json.dumps(plain)))
        rebuilt = ToolCall(id="c", name="n", arguments=json.loads(json.dumps(plain)))
        self.assertEqual(plain, to_plain(rebuilt.arguments))

    def test_primitives_and_string_arguments_are_unchanged(self):
        for value in (None, True, 3, 0.5, "text", '{not json'):
            with self.subTest(value=value):
                self.assertEqual(value, to_plain(value))

    def test_plain_copy_is_independent_of_contract(self):
        result = ToolMessage(tool_call_id="c1", content={"rows": [1]})
        plain = to_plain(result.content)
        plain["rows"].append(2)
        self.assertEqual((1,), result.content["rows"])

    def test_non_json_value_raises_contract_error(self):
        with self.assertRaises(ContractError) as caught:
            to_plain({SECRET})
        self.assertNotIn(SECRET, str(caught.exception))

    def test_cyclic_or_deep_input_raises_contract_error(self):
        cyclic = {"email": SECRET}
        cyclic["self"] = cyclic
        for label, value in (("cyclic", cyclic), ("deep", _nested_lists(5000))):
            with self.subTest(case=label):
                with self.assertRaises(ContractError):
                    to_plain(value)


if __name__ == "__main__":
    unittest.main()
