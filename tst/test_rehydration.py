import copy
import dataclasses
import json
import unittest

from dlp_gateway.contracts import MAX_JSON_DEPTH, GatewayContext, ToolCall, to_plain
from dlp_gateway.rehydration import RehydrationError, ToolCallRehydrator
from dlp_gateway.store import InMemoryTokenStore, TokenScope

TENANT = "tenant-acme"
SESSION = "session-42"
NAME = "Alice Secretname"
EMAIL = "alice.secret@example.com"
TRICKY = 'O\'Brien "Al" \\ back\\slash \u00e9\u4e2d\U0001F600\n'
SECRETS = (NAME, EMAIL, TRICKY, TENANT, SESSION)


class _RehydrationTestCase(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryTokenStore(tag_factory=iter(["AAAAAA", "BBBBBB", "CCCCCC"]).__next__)
        self.scope = TokenScope(tenant_id=TENANT, session_id=SESSION)
        self.rehydrator = ToolCallRehydrator(self.store)
        self.name = self.store.get_or_create(self.scope, "NAME", NAME)
        self.email = self.store.get_or_create(self.scope, "EMAIL", EMAIL)
        self.tricky = self.store.get_or_create(self.scope, "NAME", TRICKY)

    def call(self, arguments, name="update_record"):
        return ToolCall(id="call_1", name=name, arguments=arguments)

    def rehydrate(self, arguments, scope=None, rehydrator=None):
        return (rehydrator or self.rehydrator).rehydrate(self.call(arguments), scope or self.scope)

    def assert_aborts(self, arguments, reason, scope=None, rehydrator=None):
        with self.assertRaises(RehydrationError) as caught:
            self.rehydrate(arguments, scope=scope, rehydrator=rehydrator)
        self.assertEqual(reason, caught.exception.reason)
        text = str(caught.exception) + repr(caught.exception.args)
        for secret in (*SECRETS, self.name, self.email, "AAAAAA"):
            self.assertNotIn(secret, text)
        self.assertIsNone(caught.exception.__cause__)
        return caught.exception


class MappingArgumentsTest(_RehydrationTestCase):
    def test_downstream_tool_gets_real_values(self):
        args = {"employee_id": "E-1001", "emergency_contact": {"name": self.name, "email": self.email}}
        result = self.rehydrate(args)
        self.assertEqual(
            {"employee_id": "E-1001", "emergency_contact": {"name": NAME, "email": EMAIL}},
            to_plain(result.arguments),
        )
        self.assertEqual(("call_1", "update_record"), (result.id, result.name))

    def test_nested_lists_and_primitives_are_preserved(self):
        args = {
            "contacts": [{"name": self.name, "primary": True}, [self.email, 3, None, 0.5]],
            "count": 2,
        }
        result = to_plain(self.rehydrate(args).arguments)
        self.assertEqual(
            {"contacts": [{"name": NAME, "primary": True}, [EMAIL, 3, None, 0.5]], "count": 2}, result
        )
        self.assertIs(True, result["contacts"][0]["primary"])
        self.assertIs(int, type(result["count"]))
        self.assertIs(float, type(result["contacts"][1][3]))

    def test_embedded_multiple_and_repeated_tokens(self):
        args = {
            "note": f"Call {self.name}, ({self.email})! Again: {self.name}.",
            "pair": f"{self.name}{self.email}",
            "list": [self.name, self.name],
        }
        result = to_plain(self.rehydrate(args).arguments)
        self.assertEqual(f"Call {NAME}, ({EMAIL})! Again: {NAME}.", result["note"])
        self.assertEqual(f"{NAME}{EMAIL}", result["pair"])
        self.assertEqual([NAME, NAME], result["list"])

    def test_tokens_in_keys_are_rehydrated_and_collisions_abort(self):
        result = self.rehydrate({self.name: "x"})
        self.assertEqual({NAME: "x"}, to_plain(result.arguments))
        self.assert_aborts({self.name: 1, NAME: 2}, "duplicate key after rehydration")

    def test_no_tokens_returns_equal_arguments(self):
        args = {"status": "ok", "n": 1, "flag": False, "x": None, "nested": {"list": [1.5]}}
        result = self.rehydrate(args)
        self.assertEqual(args, to_plain(result.arguments))
        self.assertIs(bool, type(result.arguments["flag"]))

    def test_resolved_value_looking_like_token_is_not_resolved_again(self):
        literal = self.store.get_or_create(self.scope, "NOTE", self.name)
        result = self.rehydrate({"text": literal})
        self.assertEqual(self.name, result.arguments["text"])

    def test_tricky_characters_round_trip(self):
        result = self.rehydrate({"name": self.tricky})
        self.assertEqual(TRICKY, result.arguments["name"])

    def test_same_scope_from_later_run_context_resolves(self):
        result = self.rehydrate({"name": self.name}, scope=GatewayContext(TENANT, SESSION, "run-7"))
        self.assertEqual(NAME, result.arguments["name"])
        again = self.rehydrate({"name": self.name})
        self.assertEqual(NAME, again.arguments["name"])


class StringArgumentsTest(_RehydrationTestCase):
    def test_valid_json_string_stays_a_string(self):
        raw = json.dumps({"name": self.name, "ids": [1, self.email], "ok": True})
        result = self.rehydrate(raw)
        self.assertIsInstance(result.arguments, str)
        self.assertEqual({"name": NAME, "ids": [1, EMAIL], "ok": True}, json.loads(result.arguments))

    def test_json_string_escapes_quotes_backslashes_and_unicode(self):
        raw = json.dumps({"name": self.tricky, "note": f"x {self.tricky} y"})
        decoded = json.loads(self.rehydrate(raw).arguments)
        self.assertEqual({"name": TRICKY, "note": f"x {TRICKY} y"}, decoded)

    def test_json_root_array_and_scalar_strings(self):
        array = json.loads(self.rehydrate(json.dumps([self.name, [self.email]])).arguments)
        self.assertEqual([NAME, [EMAIL]], array)
        scalar = self.rehydrate(json.dumps(self.name)).arguments
        self.assertEqual(NAME, json.loads(scalar))

    def test_json_unicode_escaped_token_is_found(self):
        raw = '{"name": "\\u005b' + self.name[1:] + '"}'
        self.assertEqual({"name": NAME}, json.loads(self.rehydrate(raw).arguments))

    def test_invalid_json_string_is_plain_text(self):
        for raw in (f"{{name: {self.name}", f"Ping {self.name} now", f"[{self.name}", "NaN " + self.email):
            with self.subTest(raw=raw):
                result = self.rehydrate(raw)
                expected = raw.replace(self.name, NAME).replace(self.email, EMAIL)
                self.assertEqual(expected, result.arguments)

    def test_no_token_strings_are_returned_verbatim(self):
        for raw in ('{ "status" :  "ok" }', "[1, 2]", "not json", "", "NaN", "123"):
            with self.subTest(raw=raw):
                result = self.rehydrate(raw)
                self.assertIs(str, type(result.arguments))
                self.assertEqual(raw, result.arguments)


class StrictFailureTest(_RehydrationTestCase):
    def test_foreign_tenant_and_session_tokens_abort(self):
        for scope in (
            TokenScope(tenant_id="tenant-other", session_id=SESSION),
            TokenScope(tenant_id=TENANT, session_id="session-other"),
            GatewayContext("tenant-other", SESSION, "run-1"),
        ):
            with self.subTest(scope=type(scope).__name__):
                self.assert_aborts({"name": self.name}, "unresolved token", scope=scope)

    def test_foreign_scope_token_with_same_counter_aborts(self):
        other = TokenScope(tenant_id="tenant-other", session_id=SESSION)
        theirs = self.store.get_or_create(other, "NAME", "Bob")
        self.assertTrue(theirs.startswith("[NAME_1_"))
        self.assert_aborts({"name": theirs}, "unresolved token")

    def test_deleted_scope_tokens_abort(self):
        self.store.delete_scope(self.scope)
        self.assert_aborts({"name": self.name}, "unresolved token")
        self.store.get_or_create(self.scope, "NAME", "Bob")
        self.assert_aborts({"name": self.name}, "unresolved token")

    def test_invented_tokens_abort(self):
        for token in ("[NAME_9_AAAAAA]", "[EMAIL_2_AAAAAA]", "[SYS_ID_1_AAAAAA]", "[NAME_1_ZZZZZZ]"):
            with self.subTest(token=token):
                self.assert_aborts({"name": f"x {token} y"}, "unresolved token")

    def test_malformed_token_looking_text_aborts(self):
        for text in ("[NAME_1]", "[NAME_01_AAAAAA]", "[name_1_AAAAAA]", "[NAME_1_AAAAA]", "[NAME_1_AAAAAAA]", "[NAME_1_aaaaaa]"):
            with self.subTest(text=text):
                self.assert_aborts({"name": f"see {text}"}, "malformed token")
                self.assert_aborts(f"see {text}", "malformed token")

    def test_ordinary_brackets_are_not_tokens(self):
        args = {"note": "[x] [1] [] [ NAME_1_AAAAAA ] [NAME] a[b]c"}
        self.assertEqual(args, to_plain(self.rehydrate(args).arguments))

    def test_mixed_resolved_and_unresolved_is_all_or_nothing(self):
        spy = _SpyStore({self.name: NAME})
        rehydrator = ToolCallRehydrator(spy)
        args = {"a": self.name, "b": [self.email], "c": "[NAME_7_AAAAAA]"}
        self.assert_aborts(args, "unresolved token", rehydrator=rehydrator)
        self.assert_aborts(json.dumps(args), "unresolved token", rehydrator=rehydrator)
        self.assert_aborts(f"{self.name} [NAME_7_AAAAAA]", "unresolved token", rehydrator=rehydrator)

    def test_missing_scope_and_invalid_call_abort(self):
        for scope in ((TENANT, SESSION), {"tenant_id": TENANT}, "scope"):
            with self.subTest(scope=scope):
                with self.assertRaises(RehydrationError) as caught:
                    self.rehydrator.rehydrate(self.call({"name": self.name}), scope)
                self.assertEqual("missing token scope", caught.exception.reason)
        with self.assertRaises(RehydrationError) as caught:
            self.rehydrator.rehydrate({"id": "c", "name": "n", "arguments": {}}, self.scope)
        self.assertEqual("invalid tool call", caught.exception.reason)
        with self.assertRaises(RehydrationError):
            ToolCallRehydrator({})

    def test_store_failures_abort_safely(self):
        class FailingStore(_SpyStore):
            def resolve(self, scope, token):
                raise RuntimeError(f"boom {token} {scope.tenant_id}")

        class NonStringStore(_SpyStore):
            def resolve(self, scope, token):
                return 42

        self.assert_aborts({"name": self.name}, "token store failure", rehydrator=ToolCallRehydrator(FailingStore({})))
        self.assert_aborts({"name": self.name}, "unresolved token", rehydrator=ToolCallRehydrator(NonStringStore({})))

    def test_deep_json_string_aborts_safely(self):
        deep = "[" * (MAX_JSON_DEPTH + 1) + json.dumps(self.name) + "]" * (MAX_JSON_DEPTH + 1)
        self.assert_aborts(deep, "nesting too deep")
        very_deep = "[" * 100000 + "]" * 100000
        self.assert_aborts(very_deep, "nesting too deep")
        at_limit = "[" * (MAX_JSON_DEPTH - 1) + json.dumps(self.name) + "]" * (MAX_JSON_DEPTH - 1)
        self.assertIn(NAME, self.rehydrate(at_limit).arguments)


class IsolationTest(_RehydrationTestCase):
    def test_input_tool_call_is_unchanged_and_result_is_new_and_frozen(self):
        call = self.call({"name": self.name, "list": [self.email]})
        before = copy.deepcopy(to_plain(call.arguments))
        result = self.rehydrator.rehydrate(call, self.scope)
        self.assertEqual(before, to_plain(call.arguments))
        self.assertIsNot(call, result)
        with self.assertRaises(TypeError):
            result.arguments["name"] = "x"
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.arguments = {}
        self.assertEqual(self.name, self.store.get_or_create(self.scope, "NAME", NAME))

    def test_store_substitution(self):
        spy = _SpyStore({"[NAME_1_FAKE00]": "Real Person"})
        result = self.rehydrate({"name": "[NAME_1_FAKE00]", "again": "[NAME_1_FAKE00]"}, rehydrator=ToolCallRehydrator(spy))
        self.assertEqual({"name": "Real Person", "again": "Real Person"}, to_plain(result.arguments))
        self.assertEqual(["[NAME_1_FAKE00]"], spy.calls)


class _SpyStore:
    """TokenStore double resolving from a fixed map and recording lookups."""

    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def get_or_create(self, scope, category, value):
        raise AssertionError("rehydration must not mint tokens")

    def resolve(self, scope, token):
        self.calls.append(token)
        return self.mapping.get(token)

    def delete_scope(self, scope):
        pass


if __name__ == "__main__":
    unittest.main()
