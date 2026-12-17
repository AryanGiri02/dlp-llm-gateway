import unittest

from dlp_gateway.contracts import GatewayContext
from dlp_gateway.store import (
    InMemoryTokenStore,
    KnownValueTokenStore,
    TokenScope,
    TokenStore,
    TokenStoreError,
)
from tst.store_contract import (
    SESSION,
    TENANT,
    ConcurrencyContract,
    DeleteScopeContract,
    FindTokensContract,
    GetOrCreateContract,
    KnownValuesContract,
    ResolveContract,
    TagContract,
    scope,
    tags,
)


class _InMemoryStore:
    """Runs the shared TokenStore contract against InMemoryTokenStore."""

    def make_store(self, tag_factory=None):
        return InMemoryTokenStore() if tag_factory is None else InMemoryTokenStore(tag_factory=tag_factory)


class GetOrCreateTest(_InMemoryStore, GetOrCreateContract, unittest.TestCase):
    pass


class ResolveTest(_InMemoryStore, ResolveContract, unittest.TestCase):
    pass


class DeleteScopeTest(_InMemoryStore, DeleteScopeContract, unittest.TestCase):
    pass


class TagTest(_InMemoryStore, TagContract, unittest.TestCase):
    pass


class KnownValuesTest(_InMemoryStore, KnownValuesContract, unittest.TestCase):
    pass


class FindTokensTest(_InMemoryStore, FindTokensContract, unittest.TestCase):
    pass


class ConcurrencyTest(_InMemoryStore, ConcurrencyContract, unittest.TestCase):
    pass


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
        text = repr(scope())
        self.assertNotIn(TENANT, text)
        self.assertNotIn(SESSION, text)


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
        mine = scope()
        self.assertEqual("Alice", _round_trip(InMemoryTokenStore(), mine, "Alice"))
        fake = _ConstantStore()
        self.assertEqual("value", _round_trip(fake, mine, "Alice"))
        fake.delete_scope(mine)
        self.assertEqual([mine], fake.deleted)

    def test_store_instances_share_no_state(self):
        first = InMemoryTokenStore(tag_factory=tags("AAAAAA"))
        second = InMemoryTokenStore(tag_factory=tags("AAAAAA"))
        token = first.get_or_create(scope(), "NAME", "Alice")
        self.assertIsNone(second.resolve(scope(), token))
        self.assertEqual("[NAME_1_AAAAAA]", second.get_or_create(scope(), "NAME", "Bob"))
        self.assertEqual("Bob", second.resolve(scope(), token))
        self.assertEqual("Alice", first.resolve(scope(), token))


if __name__ == "__main__":
    unittest.main()
