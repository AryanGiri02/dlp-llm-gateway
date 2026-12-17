import contextlib
import importlib.util
import io
import os
import re
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from dlp_gateway import demo
from dlp_gateway.agent import FakeHRRepository, scripted_model
from dlp_gateway.detector import CompositeDetector, ContactNameDetector, DetectorError, PatternDetector, PresidioDetector
from dlp_gateway.gateway import gateway as production_gateway
from dlp_gateway.store import InMemoryTokenStore, TokenScope, find_tokens

REQUEST = "Please make my manager my emergency contact."
SEED = FakeHRRepository().lookup("E-1001")
HIDDEN = (
    SEED["ssn"],
    str(SEED["salary"]),
    SEED["bank_account"],
    SEED["home_address"]["street"],
    SEED["home_address"]["city"],
    SEED["email"],
    SEED["phone"],
    SEED["name"],
    SEED["emergency_contact"]["name"],
)
SRC = Path(__file__).resolve().parents[1] / "src"
AUDIT_24_REPRO = [
    "Please make Blake Sample my emergency contact.",
    "Update my contact to Avery Example at avery.example@hr.test, SSN 000-00-1001",
    "exit",
]


class _FakeNer:
    pair = re.compile(r"\b[A-Z][a-z]+ [A-Z][a-z]+\b")

    def analyze(self, text, language, entities, score_threshold):
        return [SimpleNamespace(entity_type="PERSON", start=m.start(), end=m.end(), score=0.85) for m in self.pair.finditer(text)]


def _detector():
    return CompositeDetector(PatternDetector(), PresidioDetector(_FakeNer()))


def _run(lines, **options):
    out, err = io.StringIO(), io.StringIO()
    options.setdefault("detector", _detector())
    options.setdefault("tenant_id", "demo-tenant-test")
    options.setdefault("session_id", "demo-session-test")
    with contextlib.redirect_stderr(err):
        code = demo.run_demo(lines, out=out, **options)
    return code, out.getvalue(), err.getvalue()


def _section(output, number):
    """Return the lines of stage `number` for each workflow, including indented details."""
    sections, current = [], None
    for line in output.splitlines():
        if re.match(rf"^{number}\. ", line):
            current = [line]
            sections.append(current)
        elif current is not None and line.startswith("   "):
            current.append(line)
        else:
            current = None
    return ["\n".join(lines) for lines in sections]


class DemoSessionTest(unittest.TestCase):
    def test_multi_prompt_session_prints_every_stage_and_passes(self):
        repository = FakeHRRepository()
        store = InMemoryTokenStore()
        code, output, errors = _run([REQUEST, REQUEST, "exit", "never read"], repository=repository, store=store)
        self.assertEqual(0, code)
        self.assertEqual("", errors)
        for number in range(1, 8):
            self.assertEqual(2, len(_section(output, number)), f"stage {number}")
        self.assertEqual(2, output.count("PASS"))
        self.assertNotIn("FAIL", output)
        self.assertNotIn("never read", output)
        self.assertIn("Session closed: its token mappings were deleted. Demo complete.", output)
        self.assertEqual({"name": "Blake Sample", "phone": "+1-555-0200"}, repository.lookup("E-1001")["emergency_contact"])
        self.assertEqual((), store.known_values(TokenScope("demo-tenant-test", "demo-session-test")))

    def test_tokens_are_reused_across_prompts_in_the_session(self):
        _, output, _ = _run([REQUEST, REQUEST, "exit"])
        first, second = (set(find_tokens(section)) for section in _section(output, 3))
        self.assertTrue(first)
        self.assertEqual(first, second)

    def test_model_input_and_trace_are_protected_and_tool_gets_real_values(self):
        _, output, _ = _run([REQUEST, "exit"])
        model_input, = _section(output, 2)
        tool_call, = _section(output, 3)
        received, = _section(output, 4)
        trace, = _section(output, 5)
        for value in ("Blake Sample", "+1-555-0200", "E-1001"):
            self.assertNotIn(value, model_input + tool_call + trace)
            self.assertIn(value, received)
        self.assertIn("[NAME_", tool_call)
        self.assertIn("placeholders ['[", trace)
        self.assertIn("Platform", model_input)
        self.assertIn("6. Status from the tool result: updated (Emergency contact updated.)", output)

    def test_hidden_over_fetch_fields_and_mappings_are_never_printed(self):
        _, output, errors = _run([REQUEST, "Please make my manager Blake Sample my emergency contact.", "exit"])
        for value in HIDDEN:
            self.assertNotIn(value, output + errors)
        for line in output.splitlines():
            self.assertFalse(re.search(r"\[[A-Z_]+_\d+_\w{6}\][^\n]*(->|=>|maps to)", line))

    def test_free_text_name_in_prompt_is_protected_before_the_model(self):
        prompt = "Please make my manager Blake Sample my emergency contact."
        _, output, _ = _run([prompt, "exit"])
        typed = next(line for line in output.splitlines() if line.startswith("1. "))
        self.assertIn("Blake Sample", typed)
        model_input, = _section(output, 2)
        self.assertNotIn("Blake Sample", model_input)
        self.assertRegex(model_input, r"Please make my manager \[NAME_\d+_\w{6}\] my emergency contact\.")
        self.assertIn("PASS", output)

    def test_first_mention_contact_name_is_protected_even_if_ner_misses_it(self):
        class NoNames:
            def analyze(self, text, language, entities, score_threshold):
                return []

        detector = CompositeDetector(PatternDetector(), ContactNameDetector(), PresidioDetector(NoNames()))
        code, output, _ = _run(AUDIT_24_REPRO, detector=detector)
        self.assertEqual(0, code, output)
        self.assertEqual(2, output.count(": PASS"))
        model_input = "\n".join(_section(output, 2))
        self.assertNotIn("Blake Sample", model_input)
        self.assertNotIn("Avery Example", model_input)
        self.assertRegex(model_input, r"Please make \[NAME_\d+_\w{6}\] my emergency contact\.")

    def test_default_detector_includes_the_contact_name_rule(self):
        with mock.patch.object(demo.PresidioDetector, "from_spacy_model", return_value=PresidioDetector(_FakeNer())):
            detector = demo.default_detector()
        text = "Add a contact with new person for Hollis Wrenford as emergency contact"
        names = [text[d.start : d.end] for d in detector.detect(text).detections]
        self.assertEqual(["Hollis Wrenford"], names)

    def test_request_without_action_or_findings(self):
        code, output, _ = _run(["What is the weather today?", "exit"])
        self.assertEqual(0, code)
        self.assertIn("6. Status from the tool result: no_action (No action taken.)", output)
        self.assertIn("(no tool ran)", output)
        self.assertIn("(nothing to trace: no sensitive data found)", output)
        self.assertIn("PASS", output)

    def test_failures_print_fixed_text_and_the_session_continues(self):
        calls = {"n": 0}

        def flaky(messages, tools):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError(f"provider error {SEED['ssn']} {SEED['name']}")
            return scripted_model(messages, tools)

        code, output, errors = _run([REQUEST, REQUEST, "exit"], model=flaky)
        self.assertEqual(1, code)
        self.assertIn("Workflow stopped: model call failed.", output)
        self.assertIn("PASS", output)
        for value in HIDDEN:
            self.assertNotIn(value, output + errors)
        self.assertNotIn("provider error", output)

    def test_invented_tool_call_is_blocked_with_fixed_text(self):
        def rogue(messages, tools):
            return {"content": None, "tool_calls": [{"id": "r1", "name": "delete_employee", "arguments": {}}]}

        repository = FakeHRRepository()
        code, output, _ = _run([REQUEST, "exit"], model=rogue, repository=repository)
        self.assertEqual(1, code)
        self.assertIn("Workflow stopped: model call failed.", output)
        self.assertEqual(0, repository.applied_updates)

    def test_leak_check_reports_fail_when_a_secret_reaches_the_model(self):
        session = demo.DemoSession(_detector(), out=io.StringIO())
        tool_calls = [("lookup_employee", {"employee_ref": "self"}, SEED)]
        self.assertTrue(session._leak_check([(f'["{SEED["ssn"]}"]', {})], tool_calls, ()))
        self.assertFalse(session._leak_check([('["[GOV_ID_1_AAAAAA]"]', {})], tool_calls, ()))
        with mock.patch.object(demo.DemoSession, "_leak_check", return_value=True):
            code, output, _ = _run([REQUEST, "exit"])
        self.assertEqual(1, code)
        self.assertIn(": FAIL", output)

    def test_cleanup_is_retried_once(self):
        class FlakyStore(InMemoryTokenStore):
            failures = 1

            def delete_scope(self, scope):
                if FlakyStore.failures:
                    FlakyStore.failures -= 1
                    raise RuntimeError("store down")
                super().delete_scope(scope)

        store = FlakyStore()
        code, output, _ = _run([REQUEST, "exit"], store=store)
        self.assertEqual(0, code)
        self.assertIn("Session cleanup failed; retrying.", output)
        self.assertIn("Demo complete.", output)
        self.assertEqual((), store.known_values(TokenScope("demo-tenant-test", "demo-session-test")))

        class BrokenStore(InMemoryTokenStore):
            def delete_scope(self, scope):
                raise RuntimeError("store down")

        code, output, _ = _run([REQUEST, "exit"], store=BrokenStore())
        self.assertEqual(1, code)
        self.assertTrue(output.rstrip().endswith("Session cleanup failed."))

    def test_end_of_input_also_closes_the_session(self):
        code, output, _ = _run(iter([REQUEST]))
        self.assertEqual(0, code)
        self.assertIn("Demo complete.", output)

    def test_generated_ids_are_opaque(self):
        session = demo.DemoSession(_detector(), out=io.StringIO())
        self.assertRegex(session.tenant_id, r"^demo-tenant-[0-9a-f]{6}$")
        self.assertRegex(session.session_id, r"^demo-session-[0-9a-f]{6}$")
        other = demo.DemoSession(_detector(), out=io.StringIO())
        self.assertNotEqual(session.session_id, other.session_id)


class DemoWiringTest(unittest.TestCase):
    def test_missing_presidio_prints_fixed_message_without_echoing_input(self):
        def unavailable():
            raise DetectorError("detector unavailable: install presidio-analyzer and the spaCy model en_core_web_sm")

        out = io.StringIO()
        code = demo.run_demo([f"my ssn is {SEED['ssn']}", "exit"], out=out, detector_factory=unavailable)
        self.assertEqual(2, code)
        self.assertEqual(demo._UNAVAILABLE + "\n", out.getvalue())

    def test_uses_the_production_gateway_with_the_detector(self):
        detector = _detector()
        with mock.patch.object(demo, "gateway", wraps=production_gateway) as spy:
            _run([REQUEST, "exit"], detector=detector)
        spy.assert_called_once()
        self.assertIs(detector, spy.call_args.kwargs["detector"])
        self.assertEqual(4, len(spy.call_args.args))

    def test_runs_without_network(self):
        attempts = []

        def blocked(sock, address):
            attempts.append(address)
            raise OSError("network blocked")

        with mock.patch.object(socket.socket, "connect", blocked):
            code, output, _ = _run([REQUEST, "exit"])
        self.assertEqual(0, code)
        self.assertEqual([], attempts)
        self.assertIn("PASS", output)

    def test_main_prompts_until_end_of_input(self):
        answers = iter([REQUEST, "exit"])

        def fake_input(prompt):
            self.assertEqual("you> ", prompt)
            try:
                return next(answers)
            except StopIteration:
                raise EOFError

        out = io.StringIO()
        with mock.patch("builtins.input", fake_input), mock.patch.object(demo, "default_detector", _detector), contextlib.redirect_stdout(out):
            self.assertEqual(0, demo.main([]))
        self.assertIn("Demo complete.", out.getvalue())

    def test_import_does_not_load_presidio_or_spacy(self):
        code = "import sys, dlp_gateway.demo; print(sorted({m.split('.')[0] for m in sys.modules} & {'presidio_analyzer', 'spacy'}))"
        env = {**os.environ, "PYTHONPATH": str(SRC)}
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=60, check=True)
        self.assertEqual("[]", result.stdout.strip())


@unittest.skipUnless(importlib.util.find_spec("presidio_analyzer"), "presidio-analyzer not installed")
class RealPresidioDemoSmokeTest(unittest.TestCase):
    def test_scripted_session_with_real_engine_and_blocked_network(self):
        def blocked(sock, address):
            raise OSError("network blocked")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(socket.socket, "connect", blocked), contextlib.redirect_stderr(err):
            code = demo.run_demo(
                [REQUEST, "Please make my manager Blake Sample my emergency contact.", "exit"],
                out=out,
                tenant_id="demo-tenant-smoke",
                session_id="demo-session-smoke",
            )
        output = out.getvalue()
        self.assertEqual(0, code, output)
        self.assertEqual(2, output.count("PASS"))
        for value in HIDDEN:
            self.assertNotIn(value, output + err.getvalue())

    def test_audit_24_first_mention_repro_passes(self):
        def blocked(sock, address):
            raise OSError("network blocked")

        out = io.StringIO()
        with mock.patch.object(socket.socket, "connect", blocked):
            code = demo.run_demo(AUDIT_24_REPRO, out=out, tenant_id="demo-tenant-a24", session_id="demo-session-a24")
        output = out.getvalue()
        self.assertEqual(0, code, output)
        self.assertEqual(2, output.count(": PASS"))
        self.assertNotIn("FAIL", output)
        model_input = "\n".join(_section(output, 2))
        for raw in ("Blake Sample", "Avery Example", "avery.example@hr.test", "000-00-1001"):
            self.assertNotIn(raw, model_input)


if __name__ == "__main__":
    unittest.main()
