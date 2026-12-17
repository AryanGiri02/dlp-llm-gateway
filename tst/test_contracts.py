import dataclasses
import unittest

from dlp_gateway.contracts import (
    AssistantMessage,
    ContractError,
    GatewayContext,
    ModelResponse,
    ToolCall,
    ToolMessage,
    UserMessage,
)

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

    def test_invalid_arguments_raise_contract_error_without_value(self):
        cases = {
            "json_string": f'{{"email": "{SECRET}"}}',
            "list": [SECRET],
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
            ToolMessage(tool_call_id="c1", content={"email": object()})
        self.assertEqual("tool_message.content", caught.exception.field_name)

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


if __name__ == "__main__":
    unittest.main()
