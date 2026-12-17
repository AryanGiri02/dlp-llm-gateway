import re
import threading
import unittest

from dlp_gateway.contracts import GatewayContext
from dlp_gateway.store import (
    TOKEN_PATTERN,
    InMemoryTokenStore,
    KnownValueTokenStore,
    TokenScope,
    TokenStore,
    TokenStoreError,
    find_tokens,
)

TENANT = "tenant-acme"
SESSION = "session-42"
SECRET = "alice@example.com"
TOKEN_SHAPE = re.compile(r"\[[A-Z_]+_[1-9][0-9]*_[A-Z0-9]{6}\]")


def _tags(*tags):
    return iter(tags).__next__


def _scope(tenant=TENANT, session=SESSION):
    return TokenScope(tenant_id=tenant, session_id=session)


class TokenScopeTest(unittest.TestCase):
    def test_from_context_ignores_run_id(self):
        first = TokenScope.from_context(GatewayContext(TENANT, SESSION, "run-1"))
        second = TokenScope.from_context(GatewayContext(TENANT, SESSION, "run-2"))
        self.assertEqual(first, second)

    def test_invalid_scope_raises_without_ids(self):
        for tenant, session in ((TENANT, ""), ("", SESSION), (None, SESSION), (TENANT, "  "), (7, SESSION)):
            with self.subTest(tenant=tenant, session=session):
                with self.assertRaises(TokenStoreError) as caught:
                    TokenScope(tenant_id=tenant, session_id=session)
                self.assertNotIn(TENANT, str(caught.exception))
                self.assertNotIn(SESSION, str(caught.exception))
        with self.assertRaises(TokenStoreError):
            TokenScope.from_context({"tenant_id": TENANT, "session_id": SESSION})

    def test_repr_hides_ids(self):
        text = repr(_scope())
        self.assertNotIn(TENANT, text)
        self.assertNotIn(SESSION, text)


class GetOrCreateTest(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryTokenStore(tag_factory=_tags("K7P4D2", "QW3RT9", "ZX8CV7"))
        self.scope = _scope()

    def test_token_format_uses_category_counter_and_tag(self):
        self.assertEqual("[NAME_1_K7P4D2]", self.store.get_or_create(self.scope, "NAME", "Alice"))
        self.assertEqual("[GOV_ID_1_K7P4D2]", self.store.get_or_create(self.scope, "GOV_ID", "123-45"))

    def test_same_value_reuses_token_across_runs(self):
        first = self.store.get_or_create(self.scope, "NAME", "Alice")
        later_run = TokenScope.from_context(GatewayContext(TENANT, SESSION, "run-9"))
        self.assertEqual(first, self.store.get_or_create(later_run, "NAME", "Alice"))
        self.assertEqual(first, self.store.get_or_create(self.scope, "NAME", "Alice"))

    def test_distinct_values_and_categories_get_distinct_tokens(self):
        tokens = {
            self.store.get_or_create(self.scope, "NAME", "Alice"),
            self.store.get_or_create(self.scope, "NAME", "Bob"),
            self.store.get_or_create(self.scope, "EMAIL", "Alice"),
            self.store.get_or_create(self.scope, "NAME", "alice"),
            self.store.get_or_create(self.scope, "NAME", "Alice "),
        }
        self.assertEqual(5, len(tokens))

    def test_counters_are_independent_per_category(self):
        self.assertEqual("[NAME_1_K7P4D2]", self.store.get_or_create(self.scope, "NAME", "Alice"))
        self.assertEqual("[EMAIL_1_K7P4D2]", self.store.get_or_create(self.scope, "EMAIL", SECRET))
        self.assertEqual("[NAME_2_K7P4D2]", self.store.get_or_create(self.scope, "NAME", "Bob"))
        self.assertEqual("[PHONE_1_K7P4D2]", self.store.get_or_create(self.scope, "PHONE", "555"))

    def test_malformed_inputs_raise_safe_errors(self):
        cases = (
            ("NAME", ""),
            ("NAME", None),
            ("NAME", 42),
            ("NAME", b"Alice"),
            ("", SECRET),
            ("name", SECRET),
            ("NAME_1", SECRET),
            ("NAME-X", SECRET),
            (None, SECRET),
        )
        for category, value in cases:
            with self.subTest(category=category, value=value):
                with self.assertRaises(TokenStoreError) as caught:
                    self.store.get_or_create(self.scope, category, value)
                for private in (SECRET, TENANT, SESSION, "K7P4D2"):
                    self.assertNotIn(private, str(caught.exception))
        with self.assertRaises(TokenStoreError):
            self.store.get_or_create((TENANT, SESSION), "NAME", "Alice")
        self.assertIsNone(self.store.resolve(self.scope, "[NAME_1_K7P4D2]"))


class ResolveTest(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryTokenStore(tag_factory=_tags("AAAAAA", "BBBBBB", "CCCCCC"))
        self.scope = _scope()

    def test_resolves_many_times_in_same_scope(self):
        token = self.store.get_or_create(self.scope, "EMAIL", SECRET)
        later_run = TokenScope.from_context(GatewayContext(TENANT, SESSION, "run-2"))
        for _ in range(3):
            self.assertEqual(SECRET, self.store.resolve(self.scope, token))
        self.assertEqual(SECRET, self.store.resolve(later_run, token))

    def test_other_tenant_or_session_cannot_resolve(self):
        token = self.store.get_or_create(self.scope, "NAME", "Alice")
        for other in (_scope(tenant="tenant-other"), _scope(session="session-other")):
            with self.subTest(other=other):
                self.assertIsNone(self.store.resolve(other, token))

    def test_foreign_token_with_same_counter_does_not_collide(self):
        other = _scope(tenant="tenant-other")
        mine = self.store.get_or_create(self.scope, "NAME", "Alice")
        theirs = self.store.get_or_create(other, "NAME", "Bob")
        self.assertEqual("[NAME_1_AAAAAA]", mine)
        self.assertEqual("[NAME_1_BBBBBB]", theirs)
        self.assertIsNone(self.store.resolve(self.scope, theirs))
        self.assertIsNone(self.store.resolve(other, mine))
        self.assertEqual("Bob", self.store.resolve(other, theirs))

    def test_invented_or_malformed_tokens_are_unresolved(self):
        self.store.get_or_create(self.scope, "NAME", "Alice")
        for token in (
            "[NAME_2_AAAAAA]",
            "[EMAIL_1_AAAAAA]",
            "[NAME_1]",
            "NAME_1_AAAAAA",
            "[NAME_1_AAAAAA] ",
            "[NAME_01_AAAAAA]",
            "[name_1_AAAAAA]",
            "",
            None,
            42,
            ["[NAME_1_AAAAAA]"],
        ):
            with self.subTest(token=token):
                self.assertIsNone(self.store.resolve(self.scope, token))

    def test_unknown_scope_is_unresolved_and_not_created(self):
        self.assertIsNone(self.store.resolve(self.scope, "[NAME_1_AAAAAA]"))
        self.assertEqual("[NAME_1_AAAAAA]", self.store.get_or_create(self.scope, "NAME", "Alice"))


class DeleteScopeTest(unittest.TestCase):
    def test_delete_removes_mappings_and_is_idempotent(self):
        store = InMemoryTokenStore(tag_factory=_tags("AAAAAA", "BBBBBB", "CCCCCC"))
        scope = _scope()
        other = _scope(session="session-other")
        old = store.get_or_create(scope, "NAME", "Alice")
        kept = store.get_or_create(other, "NAME", "Alice")
        store.delete_scope(scope)
        store.delete_scope(scope)
        store.delete_scope(_scope(tenant="never-used"))
        self.assertIsNone(store.resolve(scope, old))
        self.assertEqual("Alice", store.resolve(other, kept))

    def test_recreated_scope_restarts_counters_with_a_new_tag(self):
        store = InMemoryTokenStore(tag_factory=_tags("AAAAAA", "BBBBBB"))
        scope = _scope()
        old = store.get_or_create(scope, "NAME", "Alice")
        store.delete_scope(scope)
        new = store.get_or_create(scope, "NAME", "Bob")
        self.assertEqual("[NAME_1_AAAAAA]", old)
        self.assertEqual("[NAME_1_BBBBBB]", new)
        self.assertIsNone(store.resolve(scope, old))
        self.assertEqual("Bob", store.resolve(scope, new))

    def test_deleted_scope_tag_is_never_reused(self):
        store = InMemoryTokenStore(tag_factory=_tags("AAAAAA", "AAAAAA", "BBBBBB"))
        scope = _scope()
        old = store.get_or_create(scope, "NAME", "Alice")
        store.delete_scope(scope)
        store.get_or_create(scope, "NAME", "Bob")
        self.assertIsNone(store.resolve(scope, old))


class TagTest(unittest.TestCase):
    def test_tag_never_contains_scope_ids(self):
        store = InMemoryTokenStore(tag_factory=_tags("ACME42", "QQQQQQ"))
        token = store.get_or_create(TokenScope(tenant_id="ACME42", session_id="S"), "NAME", "Alice")
        self.assertEqual("[NAME_1_QQQQQQ]", token)

    def test_tag_never_contains_scope_ids_in_any_case(self):
        cases = (
            ("acme42", "S", "ACME42"),
            ("AcMe42", "S", "ACME42"),
            ("tenant", "k7p4d2", "K7P4D2"),
            ("tenant", "Ab3", "XAB3YZ"),
        )
        for tenant, session, leaking_tag in cases:
            with self.subTest(tenant=tenant, session=session):
                store = InMemoryTokenStore(tag_factory=_tags(leaking_tag, "QQQQQQ"))
                token = store.get_or_create(TokenScope(tenant_id=tenant, session_id=session), "NAME", "Alice")
                self.assertEqual("[NAME_1_QQQQQQ]", token)

    def test_always_leaking_tag_raises_safe_error(self):
        store = InMemoryTokenStore(tag_factory=lambda: "ACME42")
        with self.assertRaises(TokenStoreError) as caught:
            store.get_or_create(TokenScope(tenant_id="acme42", session_id="S"), "NAME", "Alice")
        for private in ("acme42", "ACME42", "Alice"):
            self.assertNotIn(private, str(caught.exception))

    def test_default_tags_are_random_and_hide_ids(self):
        store = InMemoryTokenStore()
        tokens = [
            store.get_or_create(_scope(session=f"session-{i}"), "NAME", "Alice") for i in range(20)
        ]
        tags = {token[-7:-1] for token in tokens}
        self.assertEqual(20, len(tags))
        for token in tokens:
            self.assertRegex(token, TOKEN_SHAPE)
            self.assertNotIn(TENANT, token)
            self.assertNotIn("session", token)

    def test_invalid_or_duplicate_tag_output_is_retried_then_rejected(self):
        store = InMemoryTokenStore(tag_factory=_tags("short", "lower1", 123456, "GOOD22"))
        self.assertEqual("[NAME_1_GOOD22]", store.get_or_create(_scope(), "NAME", "Alice"))
        stuck = InMemoryTokenStore(tag_factory=lambda: "SAME11")
        stuck.get_or_create(_scope(), "NAME", "Alice")
        with self.assertRaises(TokenStoreError) as caught:
            stuck.get_or_create(_scope(tenant="tenant-other"), "NAME", "Alice")
        self.assertNotIn("SAME11", str(caught.exception))
        self.assertNotIn("tenant-other", str(caught.exception))


class KnownValuesTest(unittest.TestCase):
    def test_snapshot_is_scoped_sorted_and_value_only(self):
        store = InMemoryTokenStore()
        scope, other = _scope(), _scope(session="session-other")
        token = store.get_or_create(scope, "NAME", "Zed")
        store.get_or_create(scope, "EMAIL", "a@hr.test")
        store.get_or_create(scope, "NAME", "Alice")
        store.get_or_create(scope, "NAME", "Zed")
        store.get_or_create(other, "NAME", "Bob")
        snapshot = store.known_values(scope)
        self.assertEqual((("EMAIL", "a@hr.test"), ("NAME", "Alice"), ("NAME", "Zed")), snapshot)
        self.assertIsInstance(snapshot, tuple)
        self.assertNotIn(token, repr(snapshot))
        self.assertEqual((("NAME", "Bob"),), store.known_values(other))
        self.assertEqual((), store.known_values(_scope(tenant="tenant-unused")))

    def test_snapshot_is_not_live_and_empties_after_delete(self):
        store = InMemoryTokenStore()
        scope = _scope()
        store.get_or_create(scope, "NAME", "Alice")
        snapshot = store.known_values(scope)
        store.get_or_create(scope, "NAME", "Bob")
        self.assertEqual((("NAME", "Alice"),), snapshot)
        store.delete_scope(scope)
        self.assertEqual((), store.known_values(scope))
        with self.assertRaises(TokenStoreError):
            store.known_values((TENANT, SESSION))

    def test_known_values_is_safe_under_concurrent_writes(self):
        store = InMemoryTokenStore()
        scope = _scope()
        barrier = threading.Barrier(4)
        snapshots = []

        def writer(offset):
            barrier.wait()
            for index in range(100):
                store.get_or_create(scope, "NAME", f"person-{offset}-{index}")

        def reader():
            barrier.wait()
            for _ in range(100):
                snapshots.append(len(store.known_values(scope)))

        threads = [threading.Thread(target=writer, args=(w,)) for w in range(3)] + [threading.Thread(target=reader)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(300, len(store.known_values(scope)))
        self.assertEqual(sorted(snapshots), snapshots)


class FindTokensTest(unittest.TestCase):
    def test_finds_embedded_tokens_in_order_with_repeats(self):
        text = "Hi [NAME_1_K7P4D2], mail ([EMAIL_2_QW3RT9])![NAME_1_K7P4D2].[GOV_ID_12_ZX8CV7]"
        self.assertEqual(
            ("[NAME_1_K7P4D2]", "[EMAIL_2_QW3RT9]", "[NAME_1_K7P4D2]", "[GOV_ID_12_ZX8CV7]"),
            find_tokens(text),
        )

    def test_ignores_near_misses_and_plain_text(self):
        for text in ("", "plain", "[NAME_1]", "[NAME_01_K7P4D2]", "[name_1_K7P4D2]", "[NAME_1_K7P4D]", "[NAME_1_K7P4D2X]", "[NAME_1_k7p4d2]"):
            with self.subTest(text=text):
                self.assertEqual((), find_tokens(text))
        self.assertEqual(("[NAME_1_K7P4D2]",), find_tokens("[[NAME_1_K7P4D2]]"))

    def test_store_tokens_match_the_public_pattern(self):
        store = InMemoryTokenStore()
        token = store.get_or_create(_scope(), "GOV_ID", "123")
        self.assertIsNotNone(TOKEN_PATTERN.fullmatch(token))
        self.assertEqual((token,), find_tokens(f"id={token};"))

    def test_rejects_non_string_text_safely(self):
        with self.assertRaises(TokenStoreError):
            find_tokens(None)


class ConcurrencyTest(unittest.TestCase):
    def test_concurrent_get_or_create_is_atomic(self):
        calls = []
        lock = threading.Lock()

        def counting_tags():
            with lock:
                calls.append(1)
                return f"T{len(calls):05d}"

        store = InMemoryTokenStore(tag_factory=counting_tags)
        scope = _scope()
        workers = 16
        barrier = threading.Barrier(workers)
        shared, own = [], []

        def work(index):
            barrier.wait()
            for _ in range(50):
                shared.append(store.get_or_create(scope, "NAME", "Alice"))
            own.append(store.get_or_create(scope, "NAME", f"person-{index}"))

        threads = [threading.Thread(target=work, args=(i,)) for i in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(1, len(calls))
        self.assertEqual({shared[0]}, set(shared))
        self.assertEqual(workers, len(set(own)))
        counters = sorted(int(token.split("_")[1]) for token in {*shared, *own})
        self.assertEqual(list(range(1, workers + 2)), counters)
        for index in range(workers):
            token = store.get_or_create(scope, "NAME", f"person-{index}")
            self.assertEqual(f"person-{index}", store.resolve(scope, token))


class _ConstantStore:
    """Minimal alternative TokenStore used to prove callers need only the protocol."""

    def __init__(self):
        self.deleted = []

    def get_or_create(self, scope, category, value):
        return f"[{category}_1_FAKE00]"

    def resolve(self, scope, token):
        return "value" if token == "[NAME_1_FAKE00]" else None

    def delete_scope(self, scope):
        self.deleted.append(scope)

    def known_values(self, scope):
        return ()


def _round_trip(store: TokenStore, scope, value):
    return store.resolve(scope, store.get_or_create(scope, "NAME", value))


class InterfaceTest(unittest.TestCase):
    def test_implementations_satisfy_protocol(self):
        self.assertIsInstance(InMemoryTokenStore(), TokenStore)
        self.assertIsInstance(_ConstantStore(), TokenStore)
        self.assertNotIsInstance({}, TokenStore)
        self.assertIsInstance(InMemoryTokenStore(), KnownValueTokenStore)
        self.assertIsInstance(_ConstantStore(), KnownValueTokenStore)

    def test_v0_interface_store_is_a_token_store_only(self):
        class V0Store:
            def get_or_create(self, scope, category, value):
                return f"[{category}_1_FAKE00]"

            def resolve(self, scope, token):
                return None

            def delete_scope(self, scope):
                return None

        self.assertIsInstance(V0Store(), TokenStore)
        self.assertNotIsInstance(V0Store(), KnownValueTokenStore)

    def test_callers_can_substitute_store(self):
        scope = _scope()
        self.assertEqual("Alice", _round_trip(InMemoryTokenStore(), scope, "Alice"))
        fake = _ConstantStore()
        self.assertEqual("value", _round_trip(fake, scope, "Alice"))
        fake.delete_scope(scope)
        self.assertEqual([scope], fake.deleted)

    def test_store_instances_share_no_state(self):
        first = InMemoryTokenStore(tag_factory=_tags("AAAAAA"))
        second = InMemoryTokenStore(tag_factory=_tags("AAAAAA"))
        token = first.get_or_create(_scope(), "NAME", "Alice")
        self.assertIsNone(second.resolve(_scope(), token))
        self.assertEqual("[NAME_1_AAAAAA]", second.get_or_create(_scope(), "NAME", "Bob"))
        self.assertEqual("Bob", second.resolve(_scope(), token))
        self.assertEqual("Alice", first.resolve(_scope(), token))


if __name__ == "__main__":
    unittest.main()
