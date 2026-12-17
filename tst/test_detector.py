import dataclasses
import importlib.util
import logging
import os
import socket
import unittest
from types import SimpleNamespace
from unittest import mock

from dlp_gateway.detector import (
    DEFAULT_ENTITY_CATEGORIES,
    CompositeDetector,
    ContactNameDetector,
    PatternDetector,
    Detection,
    DetectionResult,
    Detector,
    DetectorError,
    KNOWN_GAPS,
    PresidioDetector,
)

PSL_ENV = "TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS"
PRESIDIO_INSTALLED = importlib.util.find_spec("presidio_analyzer") is not None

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


class PatternDetectorTest(unittest.TestCase):
    def found(self, text, detector=None):
        return [(d.category, text[d.start : d.end]) for d in (detector or PatternDetector()).detect(text).detections]

    def test_synthetic_formats_presidio_misses_are_found(self):
        text = "Mail avery.example@hr.test or +1-555-0142; SSN 000-12-3456; employee E-1001."
        self.assertEqual(
            [("EMAIL", "avery.example@hr.test"), ("PHONE", "+1-555-0142"), ("GOV_ID", "000-12-3456"), ("SYS_ID", "E-1001")],
            self.found(text),
        )

    def test_near_misses_are_not_found(self):
        for text in ("E-10011", "XE-1001", "1000-12-3456", "000-12-34567", "+1-555-01234", "1+1-555-0142", "foo@bar", "@hr.test", "e-1001"):
            with self.subTest(text=text):
                self.assertEqual([], self.found(text))

    def test_sentence_punctuation_is_not_captured(self):
        self.assertEqual([("EMAIL", "a.b@hr.test")], self.found("Write to a.b@hr.test."))
        self.assertEqual([("SYS_ID", "E-1001")], self.found("(E-1001)"))

    def test_custom_and_invalid_patterns(self):
        detector = PatternDetector((("SYS_ID", r"EMP\d{3}"),))
        self.assertEqual([("SYS_ID", "EMP123")], self.found("id EMP123", detector))
        for patterns in ((), (("PERSON", "x"),), (("NAME", "("),), (("NAME", ""),), ("bad",)):
            with self.subTest(patterns=patterns):
                with self.assertRaises(DetectorError) as caught:
                    PatternDetector(patterns)
                self.assertEqual("invalid detector configuration", caught.exception.reason)
        with self.assertRaises(DetectorError):
            PatternDetector().detect(None)


PDF_FRAME = "Add a contact with new person for {} as emergency contact"
MAKE_FRAME = "Please make {} my emergency contact."


class ContactNameDetectorTest(unittest.TestCase):
    def names(self, text):
        return [text[d.start : d.end] for d in ContactNameDetector().detect(text).detections]

    def test_names_in_contact_slots_are_found(self):
        for name in ("Blake Sample", "Quinlan Vexmoor", "Avery Example", "Mary-Jane O'Neil", "Ana María Cruz", "Łukasz Żółć", "Zyx Quorvath Ölmsted"):
            for frame in (PDF_FRAME, MAKE_FRAME, "Please set {} as my emergency contact.", "Set my emergency contact to {}.", "Emergency contact: {}", "Use {} as the new contact"):
                text = frame.format(name)
                with self.subTest(text=text):
                    self.assertEqual([name], self.names(text))

    def test_text_outside_a_contact_slot_or_not_name_shaped_is_ignored(self):
        for text in (
            "Please make my manager my emergency contact.",
            PDF_FRAME.format("my manager"),
            PDF_FRAME.format("HR Ops"),
            PDF_FRAME.format("Blake"),
            PDF_FRAME.format("Blake Sample Junior Senior Extra"),
            PDF_FRAME.format("blake sample"),
            PDF_FRAME.format("[NAME_1_AAAAAA]"),
            MAKE_FRAME.format("The Team"),
            "Blake Sample joined the Platform Team today.",
            "Set the Platform Team budget for Q4.",
            "Make Blake Sample and Avery Example contacts.",
            "Add Blake Sample to the payroll list.",
            "Contact Blake Sample about the invoice.",
            "How many open tickets are there?",
            "",
        ):
            with self.subTest(text=text):
                self.assertEqual([], self.names(text))

    def test_offsets_and_safety(self):
        text = "Hi! " + PDF_FRAME.format("Blake Sample") + ". Then " + MAKE_FRAME.format("Avery Example")
        result = ContactNameDetector().detect(text)
        self.assertEqual(["Blake Sample", "Avery Example"], [text[d.start : d.end] for d in result.detections])
        self.assertEqual({"NAME"}, {d.category for d in result.detections})
        self.assertNotIn("Blake", repr(result) + repr(ContactNameDetector()))
        self.assertIsInstance(ContactNameDetector(), Detector)
        with self.assertRaises(DetectorError):
            ContactNameDetector().detect(None)

    def test_composes_with_presidio_spans(self):
        text = MAKE_FRAME.format("Blake Sample")
        wide = PresidioDetector(_FakeAnalyzer([_hit("PERSON", *_find(text, "make Blake Sample"))]))
        result = CompositeDetector(PatternDetector(), ContactNameDetector(), wide).detect(text)
        self.assertEqual((Detection(*_find(text, "make Blake Sample"), "NAME"),), result.detections)


class CompositeDetectorTest(unittest.TestCase):
    def test_merges_patterns_and_presidio_without_overlap(self):
        text = "Ask Avery Example at avery.example@hr.test"
        name = _find(text, "Avery Example")
        presidio = PresidioDetector(_FakeAnalyzer([_hit("PERSON", *name), _hit("PERSON", *_find(text, "avery.example"))]))
        result = CompositeDetector(PatternDetector(), presidio).detect(text)
        self.assertEqual((Detection(*name, "NAME"), Detection(*_find(text, "avery.example@hr.test"), "EMAIL")), result.detections)

    def test_tie_goes_to_the_earlier_detector_and_order_is_stable(self):
        first = PresidioDetector(_FakeAnalyzer([_hit("PERSON", 0, 6)]))
        second = PresidioDetector(_FakeAnalyzer([_hit("EMAIL_ADDRESS", 0, 6)]))
        self.assertEqual("NAME", CompositeDetector(first, second).detect("abcdef").detections[0].category)
        self.assertEqual("EMAIL", CompositeDetector(second, first).detect("abcdef").detections[0].category)

    def test_failures_are_safe_and_configuration_checked(self):
        class Raising:
            def detect(self, text):
                raise RuntimeError(f"boom {text}")

        class WrongLength:
            def detect(self, text):
                return DetectionResult(text_length=len(text) + 1)

        for detector, reason in ((Raising(), "analyzer failure"), (WrongLength(), "malformed analyzer result")):
            with self.subTest(reason=reason):
                with self.assertRaises(DetectorError) as caught:
                    CompositeDetector(PatternDetector(), detector).detect(f"hi {NAME}")
                self.assertEqual(reason, caught.exception.reason)
                self.assertNotIn(NAME, str(caught.exception))
        for args in ((), (object(),)):
            with self.subTest(args=args):
                with self.assertRaises(DetectorError):
                    CompositeDetector(*args)


class PrivacyDefaultsTest(unittest.TestCase):
    def setUp(self):
        self.logger = logging.getLogger("presidio-analyzer")
        self.saved_level = self.logger.level
        self.root_level = logging.getLogger().level
        self.addCleanup(self.logger.setLevel, self.saved_level)

    def build(self):
        try:
            PresidioDetector.from_spacy_model()
        except DetectorError as error:
            if PRESIDIO_INSTALLED:
                raise
            self.assertTrue(error.reason.startswith("detector unavailable"))

    def test_offline_suffix_list_is_the_default(self):
        with mock.patch.dict(os.environ):
            os.environ.pop(PSL_ENV, None)
            self.build()
            self.assertEqual("", os.environ[PSL_ENV])

    def test_caller_suffix_list_setting_is_kept(self):
        with mock.patch.dict(os.environ, {PSL_ENV: "file:///opt/psl/list.dat"}):
            self.build()
            self.assertEqual("file:///opt/psl/list.dat", os.environ[PSL_ENV])

    def test_presidio_logger_is_raised_to_warning_and_root_untouched(self):
        self.logger.setLevel(logging.NOTSET)
        with mock.patch.dict(os.environ, {PSL_ENV: ""}):
            self.build()
        self.assertEqual(logging.WARNING, self.logger.level)
        self.assertEqual(self.root_level, logging.getLogger().level)

    def test_stricter_presidio_logger_level_is_kept(self):
        self.logger.setLevel(logging.ERROR)
        with mock.patch.dict(os.environ, {PSL_ENV: ""}):
            self.build()
        self.assertEqual(logging.ERROR, self.logger.level)

    def test_known_gaps_are_documented_without_values(self):
        joined = " ".join(KNOWN_GAPS)
        for gap in (".test", "555-01xx", "000", "lower-case", "non-Latin", "SYS_ID", "no-break space", "zero-width", "exact text only", "another case", "normalization"):
            self.assertIn(gap, joined)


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


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages = []

    def emit(self, record):
        self.messages.append(f"{record.name} {record.getMessage()} {record.exc_text or ''}")


@unittest.skipUnless(PRESIDIO_INSTALLED, "presidio-analyzer not installed")
class PresidioSmokeTest(unittest.TestCase):
    """Runs only where presidio-analyzer and en_core_web_sm are installed.

    Uses synthetic values only (555 numbers, reserved example/.test domains).
    Network connects are blocked while the engine is built and first used.
    """

    @classmethod
    def setUpClass(cls):
        cls.connects = []

        def blocked_connect(sock, address):
            cls.connects.append(address)
            raise OSError("network blocked in smoke test")

        with mock.patch.object(socket.socket, "connect", blocked_connect):
            cls.detector = PresidioDetector.from_spacy_model()
            cls.first = cls.detector.detect("email avery.example@example.com now")

    def found(self, text):
        return {(d.category, text[d.start : d.end]) for d in self.detector.detect(text).detections}

    def test_engine_runs_offline(self):
        from tldextract import tldextract

        self.assertEqual([], self.connects)
        if os.environ.get(PSL_ENV) == "":
            self.assertEqual((), tldextract.TLD_EXTRACTOR.suffix_list_urls)
        self.assertEqual(("EMAIL",), tuple(d.category for d in self.first.detections))

    def test_real_presidio_detects_names_emails_and_phones(self):
        text = "Please ask Zyx Quorvath to email avery.example@example.com or call 212-555-0142."
        found = self.found(text)
        self.assertIn(("NAME", "Zyx Quorvath"), found)
        self.assertIn(("EMAIL", "avery.example@example.com"), found)
        self.assertIn(("PHONE", "212-555-0142"), found)

    def test_debug_logging_never_records_analyzed_values(self):
        canaries = ("Zyx", "Quorvath", "zyx@example.com", "212-555-0142", "212")
        text = "Please make Zyx Quorvath my contact, mail zyx@example.com, call 212-555-0142."
        root = logging.getLogger()
        capture = _Capture()
        saved = root.level
        root.addHandler(capture)
        root.setLevel(logging.DEBUG)
        try:
            self.detector.detect(text)
            logging.getLogger("presidio-analyzer").debug("probe %s", "ignored")
        finally:
            root.removeHandler(capture)
            root.setLevel(saved)
        logged = "\n".join(capture.messages)
        for canary in canaries:
            self.assertNotIn(canary, logged)

    def test_reserved_test_domain_email_is_not_detected(self):
        """Pins a real Presidio gap: .test emails are not recognised as EMAIL.

        The gateway integration must cover it (for example with a pattern
        recognizer) before claiming free-text email coverage for .test data.
        """
        self.assertNotIn("EMAIL", {category for category, _ in self.found("email avery.example@hr.test now")})

    def test_contact_slot_names_missed_by_presidio_are_covered(self):
        """Pins the measured Presidio miss and that ContactNameDetector closes it."""
        combined = CompositeDetector(PatternDetector(), ContactNameDetector(), self.detector)
        measured_misses = [PDF_FRAME.format(n) for n in ("Blake Sample", "Avery Example", "Quinlan Vexmoor")]
        measured_misses += [MAKE_FRAME.format(n) for n in ("Blake Sample", "Avery Example")]
        for text in measured_misses:
            name = next(n for n in ("Blake Sample", "Avery Example", "Quinlan Vexmoor") if n in text)
            with self.subTest(text=text):
                self.assertNotIn(("NAME", name), self.found(text))
                found = {(d.category, text[d.start : d.end]) for d in combined.detect(text).detections}
                self.assertIn(("NAME", name), found)
        control = "Please make my manager my emergency contact."
        self.assertEqual((), combined.detect(control).detections)

    def test_measured_gaps_still_hold(self):
        """Pins KNOWN_GAPS so a Presidio upgrade that changes them is noticed."""
        self.assertEqual(set(), self.found("call +1-555-0100 today"))
        self.assertNotIn("GOV_ID", {c for c, _ in self.found("My SSN is 000-12-3456.")})
        self.assertEqual(set(), self.found("set emergency contact to priya sharma"))


if __name__ == "__main__":
    unittest.main()
