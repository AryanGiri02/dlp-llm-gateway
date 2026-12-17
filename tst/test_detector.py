import dataclasses
import importlib.util
import unittest
from types import SimpleNamespace

from dlp_gateway.detector import (
    DEFAULT_ENTITY_CATEGORIES,
    Detection,
    DetectionResult,
    Detector,
    DetectorError,
    PresidioDetector,
)

NAME = "Zyx Quorvath-Ölmsted"
EMAIL = "zyx.quorvath@hr.test"


def _hit(entity, start, end, score=0.9):
    return SimpleNamespace(entity_type=entity, start=start, end=end, score=score)


class _FakeAnalyzer:
    """Stands in for Presidio's AnalyzerEngine; returns scripted results."""

    def __init__(self, results=(), error=None):
        self.results = results
        self.error = error
        self.calls = []

    def analyze(self, text, language, entities, score_threshold):
        self.calls.append({"language": language, "entities": entities, "score_threshold": score_threshold})
        if self.error is not None:
            raise self.error
        return self.results(text) if callable(self.results) else list(self.results)


def _find(text, needle):
    start = text.index(needle)
    return start, start + len(needle)


class DetectTest(unittest.TestCase):
    def test_name_not_in_any_directory_is_detected(self):
        text = f"Please make {NAME} my emergency contact."
        analyzer = _FakeAnalyzer(lambda t: [_hit("PERSON", *_find(t, NAME), 0.85)])
        result = PresidioDetector(analyzer).detect(text)
        self.assertEqual((Detection(*_find(text, NAME), "NAME"),), result.detections)
        self.assertEqual(NAME, text[result.detections[0].start : result.detections[0].end])

    def test_email_phone_and_ids_map_to_gateway_categories(self):
        text = f"Mail {EMAIL} or call +1-555-0142, SSN 000-12-3456, IBAN GB82WEST12345698765432."
        analyzer = _FakeAnalyzer(
            lambda t: [
                _hit("IBAN_CODE", *_find(t, "GB82WEST12345698765432")),
                _hit("EMAIL_ADDRESS", *_find(t, EMAIL), 1.0),
                _hit("PHONE_NUMBER", *_find(t, "+1-555-0142"), 0.75),
                _hit("US_SSN", *_find(t, "000-12-3456"), 0.6),
            ]
        )
        result = PresidioDetector(analyzer).detect(text)
        self.assertEqual(["EMAIL", "PHONE", "GOV_ID", "BANK"], [d.category for d in result.detections])
        self.assertEqual(sorted(DEFAULT_ENTITY_CATEGORIES), analyzer.calls[0]["entities"])
        self.assertEqual("en", analyzer.calls[0]["language"])

    def test_threshold_and_unmapped_entities_are_filtered(self):
        text = "Avery met Blake in Paris on Monday."
        analyzer = _FakeAnalyzer(
            [
                _hit("PERSON", 0, 5, 0.49),
                _hit("PERSON", 10, 15, 0.5),
                _hit("LOCATION", 19, 24, 0.99),
                _hit("DATE_TIME", 28, 34, 0.99),
            ]
        )
        detector = PresidioDetector(analyzer, score_threshold=0.5)
        self.assertEqual((Detection(10, 15, "NAME"),), detector.detect(text).detections)
        self.assertEqual(0.5, analyzer.calls[0]["score_threshold"])
        strict = PresidioDetector(_FakeAnalyzer(analyzer.results), score_threshold=0.95)
        self.assertEqual((), strict.detect(text).detections)

    def test_overlaps_merge_into_one_covering_span(self):
        text = "Contact avery.example@hr.test today"
        analyzer = _FakeAnalyzer(
            [
                _hit("PERSON", 8, 20, 0.6),
                _hit("EMAIL_ADDRESS", 8, 29, 1.0),
                _hit("PHONE_NUMBER", 25, 33, 0.4),
            ]
        )
        detector = PresidioDetector(analyzer, score_threshold=0.3)
        self.assertEqual((Detection(8, 33, "EMAIL"),), detector.detect(text).detections)

    def test_order_does_not_depend_on_analyzer_order(self):
        hits = [_hit("PERSON", 0, 5, 0.8), _hit("PHONE_NUMBER", 3, 9, 0.8), _hit("EMAIL_ADDRESS", 20, 30)]
        text = "x" * 40
        forward = PresidioDetector(_FakeAnalyzer(hits)).detect(text)
        backward = PresidioDetector(_FakeAnalyzer(list(reversed(hits)))).detect(text)
        self.assertEqual(forward, backward)
        self.assertEqual((Detection(0, 9, "PHONE"), Detection(20, 30, "EMAIL")), forward.detections)

    def test_adjacent_spans_stay_separate(self):
        result = PresidioDetector(_FakeAnalyzer([_hit("PERSON", 0, 4), _hit("PERSON", 4, 8)])).detect("AnnaBert")
        self.assertEqual((Detection(0, 4, "NAME"), Detection(4, 8, "NAME")), result.detections)

    def test_unicode_and_unusual_names_use_python_offsets(self):
        for name in ("Łukasz Żółć", "李小龍", "O'Neil-ДжонсОн", "Ana María de la Cruz", "🌟 Star"):
            with self.subTest(name=name):
                text = f"Ask {name}."
                analyzer = _FakeAnalyzer(lambda t, n=name: [_hit("PERSON", *_find(t, n))])
                (detection,) = PresidioDetector(analyzer).detect(text).detections
                self.assertEqual(name, text[detection.start : detection.end])

    def test_empty_text_skips_analyzer(self):
        analyzer = _FakeAnalyzer(error=AssertionError("must not be called"))
        result = PresidioDetector(analyzer).detect("")
        self.assertEqual(DetectionResult(text_length=0), result)
        self.assertEqual([], analyzer.calls)

    def test_custom_language_and_entity_mapping(self):
        analyzer = _FakeAnalyzer([_hit("EMPLOYEE_ID", 0, 6), _hit("PERSON", 7, 11)])
        detector = PresidioDetector(analyzer, language="es", entity_categories={"EMPLOYEE_ID": "SYS_ID"})
        self.assertEqual((Detection(0, 6, "SYS_ID"),), detector.detect("E-1001 Juan").detections)
        self.assertEqual(("es", ["EMPLOYEE_ID"]), (analyzer.calls[0]["language"], analyzer.calls[0]["entities"]))


class SafeFailureTest(unittest.TestCase):
    def assert_detector_error(self, run, reason):
        with self.assertRaises(DetectorError) as caught:
            run()
        self.assertEqual(reason, caught.exception.reason)
        for secret in (NAME, EMAIL, "provider", "boom"):
            self.assertNotIn(secret, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_malformed_analyzer_results_are_rejected(self):
        text = "x" * 20
        for raw in (
            None,
            "PERSON",
            {"entity_type": "PERSON"},
            [object()],
            [_hit(None, 0, 4)],
            [_hit("PERSON", -1, 4)],
            [_hit("PERSON", 4, 4)],
            [_hit("PERSON", 5, 2)],
            [_hit("PERSON", 0, 21)],
            [_hit("PERSON", 0.0, 4)],
            [_hit("PERSON", True, 4)],
            [_hit("PERSON", 0, 4, float("nan"))],
            [_hit("PERSON", 0, 4, 1.5)],
            [_hit("PERSON", 0, 4, "high")],
        ):
            with self.subTest(raw=raw):
                analyzer = _FakeAnalyzer(lambda t, r=raw: r)
                self.assert_detector_error(lambda: PresidioDetector(analyzer).detect(text), "malformed analyzer result")

    def test_analyzer_exception_text_is_suppressed(self):
        analyzer = _FakeAnalyzer(error=RuntimeError(f"boom while reading {NAME} {EMAIL}"))
        self.assert_detector_error(lambda: PresidioDetector(analyzer).detect(f"Hi {NAME}"), "analyzer failure")

    def test_invalid_input_and_configuration(self):
        self.assert_detector_error(lambda: PresidioDetector(_FakeAnalyzer()).detect(None), "text: expected a string")
        self.assert_detector_error(lambda: PresidioDetector(_FakeAnalyzer()).detect(b"bytes"), "text: expected a string")
        for kwargs in (
            {"analyzer": object()},
            {"language": ""},
            {"entity_categories": {}},
            {"entity_categories": {"PERSON": "PERSON"}},
            {"entity_categories": {"": "NAME"}},
            {"score_threshold": 1.5},
            {"score_threshold": True},
            {"score_threshold": float("nan")},
        ):
            with self.subTest(kwargs=kwargs):
                arguments = {"analyzer": _FakeAnalyzer(), **kwargs}
                self.assert_detector_error(lambda: PresidioDetector(**arguments), "invalid detector configuration")

    def test_value_types_validate_spans(self):
        for args in ((0, 0, "NAME"), (-1, 2, "NAME"), (0, 2, "PERSON"), (0.0, 2, "NAME"), (True, 2, "NAME")):
            with self.subTest(args=args):
                self.assert_detector_error(lambda: Detection(*args), "detection: " + ("unknown category" if args[2] == "PERSON" else "invalid span"))
        self.assert_detector_error(
            lambda: DetectionResult(5, (Detection(0, 3, "NAME"), Detection(2, 4, "NAME"))), "result: spans overlap or exceed the text"
        )
        self.assert_detector_error(lambda: DetectionResult(2, (Detection(0, 3, "NAME"),)), "result: spans overlap or exceed the text")
        self.assert_detector_error(lambda: DetectionResult(-1), "result: invalid text length")
        self.assert_detector_error(lambda: DetectionResult(5, ("x",)), "result: invalid detection")

    def test_missing_optional_packages_give_fixed_install_hint(self):
        if importlib.util.find_spec("presidio_analyzer") is not None:
            self.skipTest("presidio-analyzer is installed")
        with self.assertRaises(DetectorError) as caught:
            PresidioDetector.from_spacy_model()
        self.assertEqual(
            "detector unavailable: install presidio-analyzer and the spaCy model en_core_web_sm", caught.exception.reason
        )
        self.assertIsNone(caught.exception.__cause__)


class ValueSafetyTest(unittest.TestCase):
    def test_results_and_repr_hold_offsets_not_text(self):
        text = f"Ask {NAME} at {EMAIL}"
        analyzer = _FakeAnalyzer(lambda t: [_hit("PERSON", *_find(t, NAME)), _hit("EMAIL_ADDRESS", *_find(t, EMAIL))])
        detector = PresidioDetector(analyzer)
        result = detector.detect(text)
        for shown in (repr(result), repr(detector), repr(result.detections)):
            self.assertNotIn(NAME, shown)
            self.assertNotIn(EMAIL, shown)
        self.assertEqual({"start", "end", "category"}, {f.name for f in dataclasses.fields(Detection)})
        self.assertEqual({"text_length", "detections"}, {f.name for f in dataclasses.fields(DetectionResult)})

    def test_results_are_immutable_and_independent(self):
        detector = PresidioDetector(_FakeAnalyzer([_hit("PERSON", 0, 4)]))
        result = detector.detect("Anna")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.detections = ()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.detections[0].start = 1
        self.assertEqual(result, detector.detect("Anna"))
        mapping = {"PERSON": "NAME"}
        custom = PresidioDetector(_FakeAnalyzer([_hit("PERSON", 0, 4)]), entity_categories=mapping)
        mapping["PERSON"] = "EMAIL"
        self.assertEqual("NAME", custom.detect("Anna").detections[0].category)

    def test_detector_interface_can_be_substituted(self):
        class NoFindings:
            def detect(self, text):
                return DetectionResult(text_length=len(text))

        self.assertIsInstance(PresidioDetector(_FakeAnalyzer()), Detector)
        self.assertIsInstance(NoFindings(), Detector)
        self.assertNotIsInstance(object(), Detector)

        def run(detector: Detector, text):
            return detector.detect(text).detections

        self.assertEqual((), run(NoFindings(), "anything"))


@unittest.skipUnless(importlib.util.find_spec("presidio_analyzer"), "presidio-analyzer not installed")
class PresidioSmokeTest(unittest.TestCase):
    """Runs only where presidio-analyzer and en_core_web_sm are installed.

    Uses synthetic values only (555 numbers, reserved example/.test domains).
    """

    @classmethod
    def setUpClass(cls):
        cls.detector = PresidioDetector.from_spacy_model()

    def found(self, text):
        return {(d.category, text[d.start : d.end]) for d in self.detector.detect(text).detections}

    def test_real_presidio_detects_names_emails_and_phones(self):
        text = "Please ask Zyx Quorvath to email avery.example@example.com or call 212-555-0142."
        found = self.found(text)
        self.assertIn(("NAME", "Zyx Quorvath"), found)
        self.assertIn(("EMAIL", "avery.example@example.com"), found)
        self.assertIn(("PHONE", "212-555-0142"), found)

    def test_reserved_test_domain_email_is_not_detected(self):
        """Pins a real Presidio gap: .test emails are not recognised as EMAIL.

        The gateway integration must cover it (for example with a pattern
        recognizer) before claiming free-text email coverage for .test data.
        """
        self.assertNotIn("EMAIL", {category for category, _ in self.found("email avery.example@hr.test now")})


if __name__ == "__main__":
    unittest.main()
