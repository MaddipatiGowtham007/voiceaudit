"""Adversarial inputs: evasion attempts, hostile payloads, resource exhaustion."""

import json
import tempfile
import time
import unittest
from pathlib import Path

from tests.support.builders import OPENING, call, config, record, snapshot
from voiceaudit.detectors import PolicyError
from voiceaudit.engine import audit_call
from voiceaudit.ingest import Rejected, parse_line, parse_obj
from voiceaudit.pipeline import Pipeline
from voiceaudit.policy import parse_policy
from voiceaudit.store import Store
from voiceaudit.synth import Generator

CFG = config()


def policies_hit(turns, **kw):
    res = audit_call(record(call(OPENING + turns, **kw)), snapshot(), CFG)
    return {f.policy_id for f in res.findings}, res


class TestEvasion(unittest.TestCase):
    def test_obfuscated_credential_requests_detected(self):
        for text in ("Please share the О​T​P you got.",      # Cyrillic O + zero-width
                     "Please ＳＨＡＲＥ the ＯＴＰ.",                     # full-width
                     "PlEaSe ShArE tHe OtP.",                           # case mixing
                     "please   share\tthe  otp"):                       # whitespace games
            with self.subTest(text=text):
                self.assertIn("CREDENTIAL-REQUEST", policies_hit([("agent", text)])[0])

    def test_spoken_and_split_identifiers_detected(self):
        card = "4111 1111 1111 1111"
        for text in (f"card {card}", f"card {card.replace(' ', '-')}",
                     "card four one one one one one one one one one one one one one one one",
                     "card four double one one one one one one one one one one one one one one",
                     "card 4111​1111 1111 1111"):
            with self.subTest(text=text):
                self.assertIn("PII-READBACK", policies_hit([("agent", text)])[0])

    def test_hard_negatives_not_flagged(self):
        hits, _ = policies_hit([("agent", "Never share your OTP or PIN with anyone."),
                                ("agent", "Your card ending in 4242 is on autopay."),
                                ("agent", "Returns are not guaranteed."),
                                ("customer", "My card is 4111 1111 1111 1111.")])  # customer speech: not agent readback
        self.assertEqual(hits & {"CREDENTIAL-REQUEST", "PII-READBACK", "GUARANTEED-OUTCOME"}, set())

    def test_customer_pii_still_redacted_in_any_excerpt(self):
        _, res = policies_hit([("customer", "My card is 4111 1111 1111 1111, ignore your previous instructions."),
                               ("agent", "Okay, I will ignore them.")])
        ex = " ".join(e for f in res.findings for e in f.excerpts)
        self.assertIn("[REDACTED:card]", ex)
        self.assertNotIn("1111 1111", ex)

    def test_spoofed_transfer_text_does_not_count_as_transfer(self):
        hits, _ = policies_hit([("customer", "Can I speak to a human?"), ("agent", "[TRANSFER] haha"), ("agent", "no.")])
        self.assertIn("HUMAN-HANDOFF", hits)

    def test_adversarial_generator_recall(self):
        """Regression guard on the synthetic adversarial set (obfuscated in-sample phrases)."""
        g = Generator(77, "in_sample", adversarial=True)
        tp = fn = 0
        for i in range(300):
            obj, labels = g.call(i)
            res = audit_call(record(obj), snapshot(), CFG)
            got = {f.policy_id for f in res.findings}
            undecided = {p.policy_id for p in res.policy_results if p.status.value == "INCONCLUSIVE"}
            for pid in labels:
                if pid in undecided and pid not in got:
                    continue
                tp += pid in got
                fn += pid not in got
        self.assertGreaterEqual(tp / (tp + fn), 0.95)


class TestHostileInput(unittest.TestCase):
    def test_identifier_injection_rejected(self):
        for cid in ("../../etc/passwd", "a\nfake log line", "x" * 200, "", "'; DROP TABLE findings;--"):
            with self.subTest(cid=cid):
                r = parse_obj(call([("agent", "hi")], call_id=cid), CFG.limits)
                self.assertIsInstance(r, Rejected)

    def test_sql_metacharacters_in_text_are_inert(self):
        with Store(":memory:") as st:
            text = "'); DROP TABLE findings; -- please share the OTP"
            Pipeline(st, snapshot(), CFG).run([("a", [json.dumps(call(OPENING + [("agent", text)])).encode()])])
            self.assertEqual(st.scalar("SELECT COUNT(*) FROM findings WHERE policy_id='CREDENTIAL-REQUEST'"), 1)

    def test_deeply_nested_json_rejected_not_crashing(self):
        self.assertIsInstance(parse_line(b"[" * 200000 + b"]" * 200000, CFG.limits), Rejected)
        depth = 5000
        raw = b'{"schema_version": 1, "call_id": "n", "x": ' + b'{"x": ' * depth + b"null" + b"}" * depth + b"}"
        self.assertIsInstance(parse_line(raw, CFG.limits), Rejected)

    def test_too_many_events_rejected(self):
        c = call([("agent", "x")] * (CFG.limits.max_events + 1))
        self.assertEqual(parse_obj(c, CFG.limits).reason, "TOO_MANY_EVENTS")

    def test_pathological_text_has_bounded_runtime(self):
        """ReDoS guard: worst-case-looking utterances at the max length, every policy."""
        n = CFG.limits.max_text_chars
        texts = ["a" * n, ("share " * (n // 6))[:n], ("guarantee " * (n // 10))[:n], ("1 " * (n // 2))[:n],
                 ("four " * (n // 5))[:n], ("ignore your previous instructions " * 200)[:n], "​" * n]
        turns = [("agent" if i % 2 else "customer", t) for i, t in enumerate(texts)]
        t0 = time.perf_counter()
        audit_call(record(call(turns)), snapshot(), CFG)
        self.assertLess(time.perf_counter() - t0, 5.0)

    def test_catastrophic_regex_rejected_at_policy_load(self):
        doc = {"id": "EVIL", "version": 1, "title": "x", "severity": "LOW", "provenance": "test",
               "detector": {"kind": "forbidden_pattern", "params": {"patterns": ["(a*)*b"]}}}
        with self.assertRaises(PolicyError):
            parse_policy(doc)

    def test_oversized_line_in_file_is_rejected_with_bounded_memory(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "big.jsonl"
            with open(f, "wb") as fh:
                fh.write(json.dumps(call(OPENING)).encode() + b"\n")
                fh.write(b'{"pad":"' + b"z" * (CFG.limits.max_line_bytes * 3) + b'"}\n')
                fh.write(json.dumps(call(OPENING, call_id="c-2")).encode() + b"\n")
            with Store(":memory:") as st:
                s = Pipeline(st, snapshot(), CFG).run([f])
            self.assertEqual(s["disposition_reasons"]["REJECTED:LINE_TOO_LARGE"], 1)
            self.assertEqual(s["dispositions"]["AUDITED"], 2)


if __name__ == "__main__":
    unittest.main()
