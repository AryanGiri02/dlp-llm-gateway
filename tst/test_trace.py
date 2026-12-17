import dataclasses
import json
import threading
import unittest

from dlp_gateway.contracts import MAX_JSON_DEPTH, to_plain
from dlp_gateway.policy import Direction, FieldPolicy, ToolContract
from dlp_gateway.protection import MessageProtector
from dlp_gateway.store import InMemoryTokenStore, TokenScope
from dlp_gateway.trace import (
    InMemoryTraceSink,
    TraceDeliveryError,
    TraceError,
    TraceEvent,
    TraceOutcome,
    TracePhase,
    TraceRecorder,
    TraceSink,
)

TENANT = "tenant-acme"
SESSION = "session-42"
NAME = "Alice Secretname"
EMAIL = "alice.secret@example.com"
REQUEST = TracePhase.MODEL_REQUEST


def _protected_record():
    """Protect a real over-fetched record so the trace test uses true output."""
    contract = ToolContract.from_config(
        {"tools": {"lookup_employee": {"tool_result": ["name", "email", "salary", "title"]}}}
    )
    policy = FieldPolicy.from_config(
        {
            "rules": [
                {"tool": "lookup_employee", "direction": "tool_result", "path": "name", "action": "tokenize", "category": "NAME"},
                {"tool": "lookup_employee", "direction": "tool_result", "path": "email", "action": "tokenize", "category": "EMAIL"},
                {"tool": "lookup_employee", "direction": "tool_result", "path": "salary", "action": "strip"},
                {"tool": "lookup_employee", "direction": "tool_result", "path": "title", "action": "allow"},
            ]
        },
        contract,
    )
    store = InMemoryTokenStore(tag_factory=iter(["AAAAAA"]).__next__)
    protector = MessageProtector(policy, store)
    return protector.protect(
        {"name": NAME, "email": EMAIL, "salary": 123456, "title": "Engineer"},
        tool="lookup_employee",
        direction=Direction.TOOL_RESULT,
        scope=TokenScope(tenant_id=TENANT, session_id=SESSION),
    )


class _FailingSink:
    def emit(self, event):
        raise RuntimeError(f"boom {to_plain(event.payload)} {TENANT} {NAME}")


class RecordTest(unittest.TestCase):
    def setUp(self):
        self.sink = InMemoryTraceSink()
        self.recorder = TraceRecorder(self.sink)

    def record(self, payload, counts=None, unresolved=0, run_id="run-1", phase=REQUEST):
        return self.recorder.record(
            run_id=run_id,
            phase=phase,
            payload=payload,
            category_counts={} if counts is None else counts,
            unresolved_count=unresolved,
        )

    def test_no_findings_emits_nothing(self):
        outcome = self.record({"status": "ok", "department": "Finance"})
        self.assertIs(TraceOutcome.NOT_EMITTED, outcome)
        self.assertEqual((), self.sink.events())

    def test_no_findings_with_failing_sink_still_emits_nothing(self):
        recorder = TraceRecorder(_FailingSink())
        outcome = recorder.record(run_id="run-1", phase=REQUEST, payload={"status": "ok"}, category_counts={})
        self.assertIs(TraceOutcome.NOT_EMITTED, outcome)

    def test_tokenized_payload_reaches_sink_without_raw_values(self):
        protected = _protected_record()
        outcome = self.record(protected.payload, protected.category_counts)
        self.assertIs(TraceOutcome.EMITTED, outcome)
        (event,) = self.sink.events()
        self.assertEqual(
            {"name": "[NAME_1_AAAAAA]", "email": "[EMAIL_1_AAAAAA]", "title": "Engineer"},
            to_plain(event.payload),
        )
        self.assertEqual({"EMAIL": 1, "NAME": 1}, dict(event.category_counts))
        self.assertEqual(("run-1", REQUEST, 0), (event.run_id, event.phase, event.unresolved_count))
        dumped = json.dumps(to_plain(event.payload)) + repr(event)
        for secret in (NAME, EMAIL, "123456", TENANT, SESSION):
            self.assertNotIn(secret, dumped)

    def test_unresolved_count_alone_emits(self):
        outcome = self.record({"text": "see [NAME_9_AAAAAA]"}, unresolved=1, phase=TracePhase.MODEL_RESPONSE)
        self.assertIs(TraceOutcome.EMITTED, outcome)
        (event,) = self.sink.events()
        self.assertEqual((1, {}), (event.unresolved_count, dict(event.category_counts)))
        self.assertIs(TracePhase.MODEL_RESPONSE, event.phase)

    def test_nested_json_values_are_kept(self):
        payload = {"rows": [{"id": 1, "ok": True, "x": None, "r": 0.5, "n": "[NAME_1_AAAAAA]"}], "list": [[1], []]}
        self.record(payload, {"NAME": 1})
        (event,) = self.sink.events()
        self.assertEqual(payload, to_plain(event.payload))
        self.assertIs(True, event.payload["rows"][0]["ok"])

    def test_event_is_isolated_from_input_and_immutable(self):
        payload = {"rows": [{"n": "[NAME_1_AAAAAA]"}]}
        counts = {"NAME": 1}
        self.record(payload, counts)
        payload["rows"].append({"n": NAME})
        payload["extra"] = NAME
        counts["NAME"] = 99
        (event,) = self.sink.events()
        self.assertEqual({"rows": [{"n": "[NAME_1_AAAAAA]"}]}, to_plain(event.payload))
        self.assertEqual({"NAME": 1}, dict(event.category_counts))
        with self.assertRaises(TypeError):
            event.payload["extra"] = NAME
        with self.assertRaises(TypeError):
            event.category_counts["NAME"] = 2
        with self.assertRaises(dataclasses.FrozenInstanceError):
            event.run_id = "other"

    def test_event_has_only_value_free_fields(self):
        names = {field.name for field in dataclasses.fields(TraceEvent)}
        self.assertEqual({"run_id", "phase", "payload", "category_counts", "unresolved_count"}, names)

    def test_multiple_records_keep_order(self):
        for index in range(5):
            self.record({"n": f"[NAME_{index + 1}_AAAAAA]"}, {"NAME": 1}, run_id=f"run-{index}")
        self.assertEqual([f"run-{i}" for i in range(5)], [e.run_id for e in self.sink.events()])

    def test_snapshot_is_read_only_and_sinks_share_nothing(self):
        self.record({"n": "[NAME_1_AAAAAA]"}, {"NAME": 1})
        snapshot = self.sink.events()
        self.assertIsInstance(snapshot, tuple)
        self.record({"n": "[NAME_2_AAAAAA]"}, {"NAME": 1})
        self.assertEqual(1, len(snapshot))
        self.assertEqual(2, len(self.sink.events()))
        self.assertEqual((), InMemoryTraceSink().events())


class InvalidInputTest(unittest.TestCase):
    def setUp(self):
        self.sink = InMemoryTraceSink()
        self.recorder = TraceRecorder(self.sink)

    def assert_invalid(self, **overrides):
        kwargs = {
            "run_id": "run-1",
            "phase": REQUEST,
            "payload": {"n": "[NAME_1_AAAAAA]"},
            "category_counts": {"NAME": 1},
            "unresolved_count": 0,
        }
        kwargs.update(overrides)
        with self.assertRaises(TraceError) as caught:
            self.recorder.record(**kwargs)
        text = str(caught.exception)
        for secret in (NAME, EMAIL, TENANT, "[NAME_1_AAAAAA]"):
            self.assertNotIn(secret, text)
        self.assertIsNone(caught.exception.__cause__)
        self.assertEqual((), self.sink.events())

    def test_invalid_run_id(self):
        for run_id in ("", "   ", None, 7):
            with self.subTest(run_id=run_id):
                self.assert_invalid(run_id=run_id)

    def test_invalid_phase(self):
        for phase in ("model_request", None, "tool_result", Direction.TOOL_RESULT):
            with self.subTest(phase=phase):
                self.assert_invalid(phase=phase)

    def test_invalid_counts(self):
        for counts in (None, [("NAME", 1)], {NAME: 1}, {"name": 1}, {"NAME": 0}, {"NAME": -1}, {"NAME": True}, {"NAME": "1"}, {1: 1}):
            with self.subTest(counts=counts):
                self.assert_invalid(category_counts=counts)
        for unresolved in (-1, True, 1.0, None, "1"):
            with self.subTest(unresolved=unresolved):
                self.assert_invalid(unresolved_count=unresolved)

    def test_invalid_payload(self):
        cyclic = {"n": NAME}
        cyclic["self"] = cyclic
        deep = NAME
        for _ in range(MAX_JSON_DEPTH + 1):
            deep = [deep]
        for payload in ({NAME}, {"n": float("nan")}, {1: NAME}, cyclic, deep, object(), b"x"):
            with self.subTest(payload=type(payload).__name__):
                self.assert_invalid(payload=payload)

    def test_invalid_input_is_rejected_even_without_findings(self):
        self.assert_invalid(payload={NAME}, category_counts={})
        self.assert_invalid(run_id="", category_counts={})

    def test_recorder_requires_a_sink(self):
        with self.assertRaises(TraceError):
            TraceRecorder([])
        with self.assertRaises(TraceError):
            self.sink.emit({"run_id": "run-1"})


class SinkTest(unittest.TestCase):
    def test_sink_failure_fails_closed_without_leaking(self):
        recorder = TraceRecorder(_FailingSink())
        with self.assertRaises(TraceDeliveryError) as caught:
            recorder.record(run_id="run-1", phase=REQUEST, payload={"n": "[NAME_1_AAAAAA]"}, category_counts={"NAME": 1})
        self.assertEqual("trace sink failure", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_sink_can_be_substituted(self):
        class ListSink:
            def __init__(self):
                self.received = []

            def emit(self, event):
                self.received.append(event)

        sink = ListSink()
        self.assertIsInstance(sink, TraceSink)
        self.assertIsInstance(InMemoryTraceSink(), TraceSink)
        outcome = TraceRecorder(sink).record(
            run_id="run-1", phase=REQUEST, payload=["[EMAIL_1_AAAAAA]"], category_counts={"EMAIL": 1}
        )
        self.assertIs(TraceOutcome.EMITTED, outcome)
        self.assertEqual([("[EMAIL_1_AAAAAA]",)], [event.payload for event in sink.received])

    def test_in_memory_sink_is_thread_safe(self):
        sink = InMemoryTraceSink()
        recorder = TraceRecorder(sink)
        workers, per_worker = 8, 50
        barrier = threading.Barrier(workers)

        def work(worker):
            barrier.wait()
            for index in range(per_worker):
                recorder.record(
                    run_id=f"run-{worker}-{index}", phase=REQUEST, payload={"n": "[NAME_1_AAAAAA]"}, category_counts={"NAME": 1}
                )

        threads = [threading.Thread(target=work, args=(w,)) for w in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        run_ids = [event.run_id for event in sink.events()]
        self.assertEqual(workers * per_worker, len(run_ids))
        self.assertEqual(workers * per_worker, len(set(run_ids)))
        for worker in range(workers):
            mine = [r for r in run_ids if r.startswith(f"run-{worker}-")]
            self.assertEqual([f"run-{worker}-{i}" for i in range(per_worker)], mine)


if __name__ == "__main__":
    unittest.main()
