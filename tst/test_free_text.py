import dataclasses
import re
import unittest
from types import SimpleNamespace

from dlp_gateway.detector import CompositeDetector, Detection, DetectionResult, PatternDetector, PresidioDetector
from dlp_gateway.free_text import FreeTextError, FreeTextProtector, FreeTextResult
from dlp_gateway.store import InMemoryTokenStore, TokenScope

NAME = "Zyx Quorvath"
EMAIL = "zyx.quorvath@hr.test"
PHONE = "+1-555-0142"
TENANT = "tenant-acme"
SESSION = "session-42"
_CAPITALIZED_PAIR = re.compile(r"\b[A-ZŁ][\w'-]+ [A-ZŻ][\w'-]+")


class _FakeNer:
    """Presidio-compatible analyzer: capitalized word pairs are PERSON."""

    def analyze(self, text, language, entities, score_threshold):
        return [SimpleNamespace(entity_type="PERSON", start=m.start(), end=m.end(), score=0.85) for m in _CAPITALIZED_PAIR.finditer(text)]


def _detector():
    return CompositeDetector(PatternDetector(), PresidioDetector(_FakeNer()))


class _SpyStore:
    def __init__(self, inner=None):
        self.inner = inner or InMemoryTokenStore(tag_factory=iter(["AAAAAA", "BBBBBB"]).__next__)
        self.calls = []

    def get_or_create(self, scope, category, value):
        self.calls.append(category)
        return self.inner.get_or_create(scope, category, value)

    def resolve(self, scope, token):
        return self.inner.resolve(scope, token)

    def delete_scope(self, scope):
        self.inner.delete_scope(scope)


class _FixedDetector:
    def __init__(self, result):
        self.result = result

    def detect(self, text):
        return self.result(text) if callable(self.result) else self.result


class FreeTextProtectorTest(unittest.TestCase):
    def setUp(self):
        self.store = _SpyStore()
        self.protector = FreeTextProtector(_detector(), self.store)
        self.scope = TokenScope(tenant_id=TENANT, session_id=SESSION)

    def test_sensitive_spans_become_tokens_and_intent_is_kept(self):
        text = f"Please set {NAME} as my emergency contact: {EMAIL}, {PHONE}, id E-1001, SSN 000-12-3456."
        result = self.protector.protect(text, self.scope)
        self.assertEqual(
            "Please set [NAME_1_AAAAAA] as my emergency contact: [EMAIL_1_AAAAAA], [PHONE_1_AAAAAA], "
            "id [SYS_ID_1_AAAAAA], SSN [GOV_ID_1_AAAAAA].",
            result.text,
        )
        self.assertEqual({"EMAIL": 1, "GOV_ID": 1, "NAME": 1, "PHONE": 1, "SYS_ID": 1}, dict(result.category_counts))
        for raw in (NAME, EMAIL, PHONE, "E-1001", "000-12-3456"):
            self.assertNotIn(raw, result.text + repr(result))
        self.assertEqual(NAME, self.store.resolve(self.scope, "[NAME_1_AAAAAA]"))

    def test_repeated_value_reuses_token_across_calls_and_structured_data(self):
        structured = self.store.inner.get_or_create(self.scope, "NAME", NAME)
        first = self.protector.protect(f"{NAME} and {NAME}", self.scope)
        second = self.protector.protect(f"ask {NAME}.", self.scope)
        self.assertEqual(f"{structured} and {structured}", first.text)
        self.assertEqual({"NAME": 2}, dict(first.category_counts))
        self.assertEqual(f"ask {structured}.", second.text)

    def test_other_scope_gets_other_tokens(self):
        mine = self.protector.protect(NAME, self.scope).text
        theirs = self.protector.protect(NAME, TokenScope("tenant-other", SESSION)).text
        self.assertNotEqual(mine, theirs)

    def test_existing_placeholders_stay_opaque(self):
        greedy = _FixedDetector(lambda text: DetectionResult(len(text), (Detection(0, len(text), "NAME"),)))
        protector = FreeTextProtector(greedy, self.store)
        result = protector.protect("John [NAME_7_ZZZZZZ] Smith", self.scope)
        self.assertRegex(result.text, r"^\[NAME_1_AAAAAA\] \[NAME_7_ZZZZZZ\] \[NAME_2_AAAAAA\]$")
        self.assertEqual({"NAME": 2}, dict(result.category_counts))
        untouched = self.protector.protect("See [NAME_1_ZZZZZZ] and [EMAIL_2_ZZZZZZ].", self.scope)
        self.assertEqual("See [NAME_1_ZZZZZZ] and [EMAIL_2_ZZZZZZ].", untouched.text)

    def test_detector_sees_placeholders_blanked(self):
        seen = []

        def record(text):
            seen.append(text)
            return DetectionResult(len(text))

        FreeTextProtector(_FixedDetector(record), self.store).protect("a [NAME_1_ZZZZZZ] b", self.scope)
        self.assertEqual(["a " + " " * 15 + " b"], seen)

    def test_unicode_spans_and_right_to_left_replacement(self):
        text = "Łukasz Żółć ✨ then Zyx Quorvath"
        result = self.protector.protect(text, self.scope)
        self.assertEqual("[NAME_1_AAAAAA] ✨ then [NAME_2_AAAAAA]", result.text)
        self.assertEqual("Łukasz Żółć", self.store.resolve(self.scope, "[NAME_1_AAAAAA]"))

    def test_empty_and_no_findings_text_is_unchanged(self):
        for text in ("", "How many open tickets are there?", "[x] [1] department Platform"):
            with self.subTest(text=text):
                result = self.protector.protect(text, self.scope)
                self.assertEqual(text, result.text)
                self.assertEqual({}, dict(result.category_counts))
        self.assertEqual([], self.store.calls)

    def test_plan_mints_nothing(self):
        spans = self.protector.plan(f"Ask {NAME} at {EMAIL}")
        self.assertEqual(["NAME", "EMAIL"], [s.category for s in spans])
        self.assertEqual([], self.store.calls)

    def test_failures_are_fixed_and_value_free(self):
        class Raising:
            def detect(self, text):
                raise RuntimeError(f"boom {text}")

        class FailingStore(_SpyStore):
            def get_or_create(self, scope, category, value):
                raise RuntimeError(f"down {value}")

        class JunkStore(_SpyStore):
            def get_or_create(self, scope, category, value):
                return value

        cases = (
            (FreeTextProtector(Raising(), self.store), "detector failure"),
            (FreeTextProtector(_FixedDetector("not a result"), self.store), "malformed detection"),
            (FreeTextProtector(_FixedDetector(DetectionResult(3)), self.store), "malformed detection"),
            (FreeTextProtector(_detector(), FailingStore()), "token store failure"),
            (FreeTextProtector(_detector(), JunkStore()), "token store failure"),
        )
        for protector, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaises(FreeTextError) as caught:
                    protector.protect(f"Ask {NAME} at {EMAIL}", self.scope)
                self.assertEqual(reason, caught.exception.reason)
                self.assertNotIn(NAME, str(caught.exception))
                self.assertNotIn(EMAIL, str(caught.exception))
                self.assertIsNone(caught.exception.__cause__)

    def test_invalid_inputs_and_configuration(self):
        for run, reason in (
            (lambda: self.protector.plan(None), "text: expected a string"),
            (lambda: self.protector.apply("abc", (), None), "missing token scope"),
            (lambda: self.protector.apply("abc", (Detection(0, 2, "NAME"), Detection(1, 3, "NAME")), self.scope), "malformed detection"),
            (lambda: self.protector.apply("abc", (Detection(0, 9, "NAME"),), self.scope), "malformed detection"),
            (lambda: FreeTextProtector(object(), self.store), "invalid free-text configuration"),
            (lambda: FreeTextProtector(_detector(), {}), "invalid free-text configuration"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaises(FreeTextError) as caught:
                    run()
                self.assertEqual(reason, caught.exception.reason)

    def test_result_is_immutable(self):
        result = self.protector.protect(NAME, self.scope)
        self.assertIsInstance(result, FreeTextResult)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.text = NAME
        with self.assertRaises(TypeError):
            result.category_counts["NAME"] = 0


if __name__ == "__main__":
    unittest.main()
