import json
import unittest

from tests.support.builders import call, config
from voiceaudit.ingest import Accepted, Rejected, parse_line, parse_obj, transcript_text_to_record

LIM = config().limits


def reason(obj) -> str:
    r = parse_obj(obj, LIM)
    assert isinstance(r, Rejected), f"expected rejection, got {r}"
    return r.reason


class TestValidation(unittest.TestCase):
    def test_valid_call_is_accepted_and_sorted(self):
        c = call([("agent", "a"), ("customer", "b")])
        c["events"].reverse()
        r = parse_obj(c, LIM)
        self.assertIsInstance(r, Accepted)
        self.assertEqual([e.seq for e in r.record.events], [0, 1, 2])

    def test_reject_reasons_are_specific(self):
        base = call([("agent", "hi")])
        cases = {
            "UNSUPPORTED_SCHEMA_VERSION": {**base, "schema_version": 2},
            "MISSING_FIELD:call_id": {k: v for k, v in base.items() if k != "call_id"},
            "INVALID_ID:call_id": {**base, "call_id": "bad id with spaces"},
            "INVALID_TIMESTAMP:started_at": {**base, "started_at": "tomorrow"},
            "MISSING_TZ_OFFSET:started_at": {**base, "started_at": "2026-11-02T10:00:00"},
            "EMPTY_CALL": {**base, "events": []},
            "INVALID_TYPE:events": {**base, "events": "nope"},
        }
        for expected, obj in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(reason(obj), expected)

    def test_event_level_rejections(self):
        def with_event(**ev):
            return call([{"type": "utterance", "speaker": "agent", "text": "x", **ev}])

        self.assertEqual(reason(with_event(type="laugh")), "INVALID_ENUM:event.type")
        self.assertEqual(reason(with_event(speaker="robot")), "INVALID_ENUM:event.speaker")
        self.assertEqual(reason(with_event(seq=True)), "INVALID_TYPE:event.seq")  # bool is not an int here
        self.assertEqual(reason(with_event(asr_confidence=1.5)), "INVALID_VALUE:event.asr_confidence")
        self.assertEqual(reason(with_event(asr_confidence=float("nan"))), "INVALID_VALUE:event.asr_confidence")
        self.assertEqual(reason(with_event(attributes={"a": {"nested": 1}})), "INVALID_VALUE:event.attributes")
        self.assertEqual(reason(with_event(text="x" * (LIM.max_text_chars + 1))), "TEXT_TOO_LONG")
        self.assertEqual(reason(call([{"type": "tool_call"}])), "MISSING_FIELD:event.name")
        self.assertEqual(reason(call([{"type": "utterance", "text": "no speaker"}])), "MISSING_FIELD:event.speaker")

    def test_identical_duplicate_events_are_dropped_and_hash_is_stable(self):
        c = call([("agent", "a"), ("customer", "b")])
        dup = json.loads(json.dumps(c))
        dup["events"].append(dict(dup["events"][0]))
        a, b = parse_obj(c, LIM), parse_obj(dup, LIM)
        self.assertEqual(b.record.duplicate_events_dropped, 1)
        self.assertEqual(a.record.content_hash, b.record.content_hash)

    def test_conflicting_duplicate_event_rejected(self):
        c = call([("agent", "a")])
        c["events"].append({**c["events"][0], "text": "different"})
        self.assertEqual(reason(c), "DUPLICATE_EVENT_CONFLICT")

    def test_duplicate_seq_rejected(self):
        c = call([("agent", "a"), ("agent", "b")])
        c["events"][1]["seq"] = 0
        self.assertEqual(reason(c), "DUPLICATE_SEQ")

    def test_unknown_fields_ignored_and_not_hashed(self):
        c = call([("agent", "a")])
        r1 = parse_obj(c, LIM)
        r2 = parse_obj({**c, "vendor_extra": {"x": 1}}, LIM)
        self.assertEqual(r1.record.content_hash, r2.record.content_hash)

    def test_line_level_failures(self):
        self.assertEqual(parse_line(b"\xff\xfe", LIM).reason, "INVALID_UTF8")
        self.assertEqual(parse_line(b"{oops", LIM).reason, "PARSE_ERROR")
        self.assertEqual(parse_line(b"[1]", LIM).reason, "NOT_OBJECT")
        self.assertIn(parse_line(b"[" * 100000 + b"]" * 100000, LIM).reason, ("NESTING_TOO_DEEP", "LINE_TOO_LARGE", "NOT_OBJECT"))
        big = b'{"x":"' + b"a" * (LIM.max_line_bytes + 10) + b'"}'
        self.assertEqual(parse_line(big, LIM).reason, "LINE_TOO_LARGE")

    def test_rejection_keeps_valid_call_id_for_traceability(self):
        c = call([("agent", "hi")], started_at="nope")
        r = parse_obj(c, LIM)
        self.assertEqual(r.call_id, "c-1")


class TestTranscriptAdapter(unittest.TestCase):
    def test_plain_transcript_converts_to_valid_record(self):
        text = """call_id: t-1
agent_id: bot-1
started_at: 2026-11-02T11:00:00+05:30
---
AGENT: Hello, I'm a virtual assistant.
CUSTOMER: Can I talk to a human?
[TRANSFER]
[TOOL_CALL take_payment {"amount": 10}]
[END]
"""
        rec = transcript_text_to_record(text)
        r = parse_obj(rec, LIM)
        self.assertIsInstance(r, Accepted)
        self.assertEqual([e.type.value for e in r.record.events],
                         ["utterance", "utterance", "transfer", "tool_call", "call_end"])
        self.assertEqual(r.record.events[3].attr("amount"), 10)


if __name__ == "__main__":
    unittest.main()
