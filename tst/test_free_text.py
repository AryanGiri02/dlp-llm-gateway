import dataclasses
import re
import unicodedata
import unittest
from types import SimpleNamespace

from dlp_gateway.detector import CompositeDetector, Detection, DetectionResult, PatternDetector, PresidioDetector
from dlp_gateway.free_text import FreeTextError, FreeTextProtector, FreeTextResult
from dlp_gateway.store import InMemoryTokenStore, TokenScope, find_tokens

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

    def known_values(self, scope):
        return self.inner.known_values(scope)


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
        spans = self.protector.plan(f"Ask {NAME} at {EMAIL}", self.scope)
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
            (lambda: self.protector.plan(None, self.scope), "text: expected a string"),
            (lambda: self.protector.plan("abc", None), "missing token scope"),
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

    def test_known_value_failures_are_fixed_and_value_free(self):
        class FailingKnown(_SpyStore):
            def known_values(self, scope):
                raise RuntimeError(f"down {NAME}")

        class JunkKnown(_SpyStore):
            def known_values(self, scope):
                return [NAME]

        for store in (FailingKnown(), JunkKnown()):
            with self.subTest(store=type(store).__name__):
                with self.assertRaises(FreeTextError) as caught:
                    FreeTextProtector(_detector(), store).protect(f"Ask {NAME}", self.scope)
                self.assertEqual("token store failure", caught.exception.reason)
                self.assertNotIn(NAME, str(caught.exception))
                self.assertIsNone(caught.exception.__cause__)
        with self.assertRaises(FreeTextError):
            self.protector.plan("abc", self.scope, extra_known=[("NAME",)])

    def test_result_is_immutable(self):
        result = self.protector.protect(NAME, self.scope)
        self.assertIsInstance(result, FreeTextResult)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.text = NAME
        with self.assertRaises(TypeError):
            result.category_counts["NAME"] = 0


class _NoDetections:
    def __init__(self):
        self.seen = []

    def detect(self, text):
        self.seen.append(text)
        return DetectionResult(len(text))


class KnownValueSweepTest(unittest.TestCase):
    """Values the scope already tokenized are found even if detectors miss them."""

    def setUp(self):
        self.store = _SpyStore()
        self.detector = _NoDetections()
        self.protector = FreeTextProtector(self.detector, self.store)
        self.scope = TokenScope(tenant_id=TENANT, session_id=SESSION)
        self.name_token = self.store.inner.get_or_create(self.scope, "NAME", "Blake Sample")

    def protect(self, text, scope=None):
        return self.protector.protect(text, scope or self.scope)

    def test_missed_name_reuses_existing_token_everywhere(self):
        for text, expected in (
            ("Employee Blake Sample not found.", f"Employee {self.name_token} not found."),
            ("Blake Sample is not in the directory.", f"{self.name_token} is not in the directory."),
            ("Set [NAME_9_ZZZZZZ]'s contact to Blake Sample.", f"Set [NAME_9_ZZZZZZ]'s contact to {self.name_token}."),
            ("Blake Sample's phone", f"{self.name_token}'s phone"),
        ):
            with self.subTest(text=text):
                result = self.protect(text)
                self.assertEqual(expected, result.text)
                self.assertEqual({"NAME": 1}, dict(result.category_counts))
        # The local detector sees known values as they are, so they cannot
        # split a longer value it would detect; only placeholders are blanked.
        self.assertEqual("Employee Blake Sample not found.", self.detector.seen[0])

    def test_multiple_values_longest_first_and_word_boundaries(self):
        blake = self.store.inner.get_or_create(self.scope, "NAME", "Blake")
        email = self.store.inner.get_or_create(self.scope, "EMAIL", "blake.sample@hr.test")
        phone = self.store.inner.get_or_create(self.scope, "PHONE", "+1-555-0200")
        text = "Blake Sample, Blake, Blakes, Blake Samples, blake sample, mail blake.sample@hr.test or (+1-555-0200)."
        result = self.protect(text)
        self.assertEqual(
            f"{self.name_token}, {blake}, Blakes, {blake} Samples, blake sample, mail {email} or ({phone}).",
            result.text,
        )
        self.assertEqual({"EMAIL": 1, "NAME": 3, "PHONE": 1}, dict(result.category_counts))

    def test_unicode_values_and_category_stability(self):
        unicode_token = self.store.inner.get_or_create(self.scope, "NAME", "Łukasz Żółć")
        sys_token = self.store.inner.get_or_create(self.scope, "SYS_ID", "E-2002")
        result = self.protect("Ask Łukasz Żółć about E-2002, not Łukasz Żółćx or XE-2002.")
        self.assertEqual(f"Ask {unicode_token} about {sys_token}, not Łukasz Żółćx or XE-2002.", result.text)

    def test_known_category_wins_over_detector_span(self):
        class WideName:
            def detect(self, text):
                start = text.find("Make")
                return DetectionResult(len(text), (Detection(start, start + 4, "NAME"),) if start >= 0 else ())

        email = self.store.inner.get_or_create(self.scope, "EMAIL", "zyx@hr.test")
        protector = FreeTextProtector(CompositeDetector(PatternDetector(), PresidioDetector(_FakeNer())), self.store)
        result = protector.protect("Mail zyx@hr.test now", self.scope)
        self.assertEqual(f"Mail {email} now", result.text)
        self.assertEqual({"EMAIL": 1}, dict(result.category_counts))
        wide = FreeTextProtector(WideName(), self.store).protect("Make Blake Sample a contact", self.scope)
        self.assertTrue(wide.text.endswith(f" {self.name_token} a contact"))

    def test_other_scopes_and_deleted_scopes_are_not_consulted(self):
        for scope in (TokenScope("tenant-other", SESSION), TokenScope(TENANT, "session-other")):
            with self.subTest(scope=scope):
                self.assertEqual("Blake Sample here", self.protect("Blake Sample here", scope).text)
        self.store.inner.delete_scope(self.scope)
        self.assertEqual((), self.store.inner.known_values(self.scope))
        self.assertEqual("Blake Sample here", self.protect("Blake Sample here").text)

    def test_extra_known_values_are_matched_without_minting_first(self):
        spans = self.protector.plan("Ask Casey Placeholder", self.scope, [("NAME", "Casey Placeholder")])
        self.assertEqual((Detection(4, 21, "NAME"),), spans)
        self.assertEqual([], self.store.calls)

    def test_placeholders_containing_value_text_stay_opaque(self):
        weird = self.store.inner.get_or_create(self.scope, "SYS_ID", "AAAAAA")
        self.assertEqual("See [NAME_1_AAAAAA] and " + weird, self.protect("See [NAME_1_AAAAAA] and AAAAAA").text)

    def test_values_without_letters_or_digits_are_not_swept(self):
        for value in ("-", ".", " ", "  ", "\t", "--", "()"):
            self.store.inner.get_or_create(self.scope, "PHONE", value)
        text = "Set [NAME_1_ZZZZZZ] as contact - call (soon). Done.\tOK"
        self.assertEqual(text, self.protect(text).text)
        self.assertEqual((), self.protector.plan(text, self.scope, [("NAME", " "), ("NAME", ".")]))

    def test_sweep_matches_exact_literals_only(self):
        """Documented best-effort limit: no case, inner-space or Unicode folding."""
        for text in (
            "Ask BLAKE SAMPLE today.",
            "Ask blake sample today.",
            "Ask Blake\u00a0Sample today.",
            "Ask Blake\nSample today.",
            "Ask Blake\u2009Sample today.",
            "Ask Blake\u200bSample today.",
            "Ask Bl\u200bake Sample today.",
        ):
            with self.subTest(text=repr(text)):
                self.assertEqual(text, self.protect(text).text)
        nfc = unicodedata.normalize("NFC", "Jos\u00e9 N\u00fa\u00f1ez")
        nfd = unicodedata.normalize("NFD", nfc)
        nfc_token = self.store.inner.get_or_create(self.scope, "NAME", nfc)
        self.assertEqual(f"Ask {nfc_token} today.", self.protect(f"Ask {nfc} today.").text)
        self.assertEqual(f"Ask {nfd} today.", self.protect(f"Ask {nfd} today.").text)
        self.assertEqual(f"Ask {self.name_token} today.", self.protect("Ask Blake Sample today.").text)

    def test_known_value_matches_never_overlap_placeholders(self):
        # "a", the blanked placeholder plus its two spaces, then "b".
        self.store.inner.get_or_create(self.scope, "NAME", "a" + " " * 17 + "b")
        text = "a [NAME_1_ZZZZZZ] b"
        self.assertEqual(text, self.protect(text).text)


class _SyntheticPatterns:
    """Local pattern detector only, as the offline demo's regex layer."""

    def __init__(self):
        self.inner = PatternDetector()
        self.seen = []

    def detect(self, text):
        self.seen.append(text)
        return self.inner.detect(text)


class KnownValueOverlapTest(unittest.TestCase):
    """A known value inside a longer detected value never splits it."""

    TEXT = "Update my contact: avery.example@hr.test, phone +1-555-0177, SSN 000-00-1001, id E-1001."

    def setUp(self):
        self.store = _SpyStore()
        self.detector = _SyntheticPatterns()
        self.protector = FreeTextProtector(self.detector, self.store)
        self.scope = TokenScope(tenant_id=TENANT, session_id=SESSION)

    def protect(self, text=None):
        return self.protector.protect(text or self.TEXT, self.scope).text

    def assert_whole_values(self, result):
        self.assertRegex(
            result,
            r"^Update my contact: \[EMAIL_\d+_\w{6}\], phone \[PHONE_\d+_\w{6}\], "
            r"SSN \[GOV_ID_\d+_\w{6}\], id \[SYS_ID_\d+_\w{6}\]\.$",
        )
        for raw in ("avery", "example", "hr.test", "555", "0177", "000-00", "1001"):
            self.assertNotIn(raw, result)

    def test_punctuation_known_values_do_not_split_detected_values(self):
        for filler in ("-", "."):
            with self.subTest(filler=filler):
                self.store.inner.get_or_create(self.scope, "PHONE", filler)
                self.assert_whole_values(self.protect())
                self.assertEqual(self.TEXT, self.detector.seen[-1])

    def test_short_number_inside_ssn_and_id_takes_the_longer_category(self):
        short = self.store.inner.get_or_create(self.scope, "SYS_ID", "1001")
        result = self.protect()
        self.assert_whole_values(result)
        self.assertNotIn(short, result)
        gov_id = find_tokens(result)[2]
        self.assertEqual("000-00-1001", self.store.resolve(self.scope, gov_id))
        # Standing alone, the short known value still reuses its token.
        self.assertEqual(f"ticket {short} is open", self.protect("ticket 1001 is open"))

    def test_longer_known_value_wins_over_shorter_detection(self):
        known = self.store.inner.get_or_create(self.scope, "NAME", "Avery Example E-1001")
        self.assertEqual(f"call {known} today", self.protect("call Avery Example E-1001 today"))

    def test_equal_spans_keep_the_known_category(self):
        known = self.store.inner.get_or_create(self.scope, "NAME", "E-1001")
        self.assertEqual(f"id {known}.", self.protect("id E-1001."))


if __name__ == "__main__":
    unittest.main()
