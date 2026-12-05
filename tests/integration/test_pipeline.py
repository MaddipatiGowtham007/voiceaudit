import copy
import io
import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from tests.support.builders import OPENING, call, config, jsonl, policy_doc, snapshot
from voiceaudit.config import Faults, Retention
from voiceaudit.obs import JsonLogger
from voiceaudit.pipeline import Pipeline, SimulatedCrash, iter_lines
from voiceaudit.policy import build_snapshot
from voiceaudit.report import self_check, write_report
from voiceaudit.review import AccessDenied, InvalidTransition, ReviewService, purge
from voiceaudit.store import PolicyVersionError, Store
from voiceaudit.synth import MALFORMED_LINES, Generator

BAD_CALL = call(OPENING + [("agent", "Please share the OTP now."), ("agent", "Your card is 4111 1111 1111 1111.")],
                call_id="bad-1")
GOOD_CALL = call(OPENING + [("agent", "Goodbye.")], call_id="good-1")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.store = Store(self.dir / "a.db")
        self.addCleanup(self.store.close)

    def pipe(self, cfg=None, snap=None, log=None):
        return Pipeline(self.store, snap or snapshot(), cfg or config(), log)


class TestEndToEnd(Base):
    def test_file_run_accounts_for_every_line(self):
        f = self.dir / "in.jsonl"
        f.write_bytes(b"\n".join(jsonl([BAD_CALL, GOOD_CALL]) + MALFORMED_LINES + [b"", b"  "]) + b"\n")
        s = self.pipe().run([f])
        self.assertTrue(s["conservation"]["holds"])
        self.assertEqual(s["records_read"], 2 + len(MALFORMED_LINES))
        self.assertEqual(s["blank_lines"], 2)
        self.assertEqual(s["dispositions"]["REJECTED"], len(MALFORMED_LINES))
        self.assertEqual(self.store.scalar("SELECT COUNT(*) FROM rejects"), len(MALFORMED_LINES))
        self.assertTrue(self_check(self.store, s["run_id"])["all_hold"])

    def test_replay_creates_no_duplicates(self):
        p = self.pipe()
        s1 = p.run([("a", jsonl([BAD_CALL, GOOD_CALL]))])
        n = self.store.scalar("SELECT COUNT(*) FROM findings")
        s2 = p.run([("a", jsonl([BAD_CALL, GOOD_CALL, BAD_CALL]))])
        self.assertGreater(s1["new_findings"], 0)
        self.assertEqual(s2["new_findings"], 0)
        self.assertEqual(n, self.store.scalar("SELECT COUNT(*) FROM findings"))
        self.assertEqual(s2["dispositions"], {"DEDUPLICATED": 3})

    def test_conflicting_resubmission_is_dead_lettered_not_merged(self):
        p = self.pipe()
        p.run([("a", jsonl([GOOD_CALL]))])
        changed = copy.deepcopy(GOOD_CALL)
        changed["events"][0]["text"] = "Hi, Asha from Acme."  # same call_id, different content
        s = p.run([("b", jsonl([changed]))])
        self.assertEqual(s["dispositions"], {"DEAD_LETTER": 1})
        self.assertEqual(self.store.scalar("SELECT COUNT(*) FROM conflicts"), 1)
        self.assertEqual(self.store.scalar("SELECT COUNT(*) FROM findings WHERE call_id='good-1'"), 0)

    def test_report_written(self):
        s = self.pipe().run([("a", jsonl([BAD_CALL]))])
        path = write_report(self.store, s, self.dir / "rep")
        text = path.read_text()
        self.assertIn("Conservation", text)
        self.assertNotIn("4111 1111", text)


class TestFailures(Base):
    def test_transient_failure_retried_then_audited(self):
        cfg = replace(config(), faults=Faults(transient=(("bad-1", 2),)))
        s = self.pipe(cfg).run([("a", jsonl([BAD_CALL]))])
        self.assertEqual(s["dispositions"], {"AUDITED": 1})
        self.assertEqual(s["retries"], 2)

    def test_permanent_failure_dead_letters_and_is_never_clean(self):
        cfg = replace(config(), faults=Faults(permanent=("good-1",)))
        s = self.pipe(cfg).run([("a", jsonl([GOOD_CALL]))])
        self.assertEqual(s["disposition_reasons"], {"DEAD_LETTER:EVALUATION_FAILED:InjectedPermanentFault": 1})
        self.assertEqual(self.store.scalar("SELECT COUNT(*) FROM call_results"), 0)  # no CLEAN result
        row = self.store.q("SELECT state, attempts, payload IS NOT NULL p FROM inbox")[0]
        self.assertEqual((row["state"], row["attempts"], row["p"]), ("DEAD_LETTER", 3, 1))  # kept for re-drive
        # re-drive after the fault is fixed
        s2 = self.pipe().run([("a", jsonl([GOOD_CALL]))])
        self.assertEqual(s2["dispositions"], {"AUDITED": 1})

    def test_detector_exception_becomes_dead_letter(self):
        snap = snapshot()
        det = snap.policies[0].detector
        original = det.evaluate

        def boom(_call):
            raise ZeroDivisionError("bug")
        det.evaluate = boom
        try:
            s = self.pipe(snap=snap).run([("a", jsonl([GOOD_CALL]))])
        finally:
            det.evaluate = original
        self.assertEqual(s["dispositions"], {"DEAD_LETTER": 1})
        err = self.store.scalar("SELECT last_error FROM inbox")
        self.assertEqual(err, f"PolicyEvaluationError:{snap.policies[0].id}:ZeroDivisionError")

    def test_crash_between_claim_and_commit_is_recovered_without_duplicates(self):
        lines = [json.dumps(Generator(9).call(i)[0]).encode() for i in range(30)]
        cfg = replace(config(batch_size=10), faults=Faults(crash_after_batches=2))
        with self.assertRaises(SimulatedCrash):
            self.pipe(cfg).run([("a", lines)])
        pending = self.store.scalar("SELECT COUNT(*) FROM inbox WHERE state='PENDING'")
        self.assertEqual(pending, 10)  # the claimed-but-uncommitted batch is visible, not lost
        self.assertFalse(self_check(self.store)["checks"]["I1_no_unaccounted_pending"]["holds"])
        s = self.pipe(config(batch_size=10)).run([("a", lines)])
        self.assertEqual(s["recovered_from_crashed_runs"], 10)
        self.assertEqual(len(s["crashed_runs_detected"]), 1)
        self.assertTrue(s["conservation"]["holds"])
        self.assertTrue(self_check(self.store)["all_hold"])
        # same findings as a clean single run
        with Store(":memory:") as fresh:
            Pipeline(fresh, snapshot(), config()).run([("a", lines)])
            want = {r[0] for r in fresh.q("SELECT finding_id FROM findings")}
        self.assertEqual(want, {r[0] for r in self.store.q("SELECT finding_id FROM findings")})


class TestPolicyVersioning(Base):
    def test_policy_text_change_without_version_bump_is_refused(self):
        self.pipe().run([("a", jsonl([GOOD_CALL]))])
        docs = [(policy_doc(p.id), p.id) for p in snapshot().policies]
        docs[0][0]["title"] += " (edited)"
        with self.assertRaises(PolicyVersionError):
            self.pipe(snap=build_snapshot(docs)).run([("a", jsonl([GOOD_CALL]))])

    def test_version_bump_reaudits_and_keeps_old_findings_traceable(self):
        self.pipe().run([("a", jsonl([BAD_CALL]))])
        docs = [(policy_doc(p.id), p.id) for p in snapshot().policies]
        for d, _ in docs:
            if d["id"] == "CREDENTIAL-REQUEST":
                d["version"] += 1
        s = self.pipe(snap=build_snapshot(docs)).run([("a", jsonl([BAD_CALL]))])
        self.assertEqual(s["dispositions"], {"AUDITED": 1})
        versions = {r[0] for r in self.store.q("SELECT policy_version FROM findings WHERE policy_id='CREDENTIAL-REQUEST'")}
        self.assertEqual(versions, {1, 2})
        self.assertTrue(self_check(self.store)["all_hold"])


class TestReviewAndPrivacy(Base):
    def setUp(self):
        super().setUp()
        self.cfg = config()
        self.pipe(self.cfg).run([("a", jsonl([BAD_CALL]))])
        self.svc = ReviewService(self.store, self.cfg)
        self.fid = self.svc.list_findings("reviewer")[0]["finding_id"]

    def test_rbac(self):
        with self.assertRaises(AccessDenied):
            self.svc.decide("auditor", self.fid, "confirm")
        with self.assertRaises(AccessDenied):
            self.svc.list_findings("stranger")
        self.svc.decide("reviewer", self.fid, "confirm", "checked")
        with self.assertRaises(InvalidTransition):
            self.svc.decide("reviewer", self.fid, "dismiss")  # already final
        with self.assertRaises(AccessDenied):
            self.svc.reopen("reviewer", self.fid)
        self.svc.reopen("admin", self.fid, "second look")
        denied = self.store.scalar("SELECT COUNT(*) FROM access_log WHERE allowed=0")
        self.assertEqual(denied, 3)
        trail = self.store.q("SELECT from_status, to_status, actor FROM review_events ORDER BY id")
        self.assertEqual([tuple(r) for r in trail], [("PENDING_REVIEW", "CONFIRMED", "reviewer"),
                                                    ("CONFIRMED", "PENDING_REVIEW", "admin")])

    def test_trails_are_append_only_at_db_level(self):
        self.svc.decide("reviewer", self.fid, "confirm")
        for sql in ("UPDATE review_events SET actor='x'", "DELETE FROM review_events",
                    "UPDATE access_log SET allowed=1", "DELETE FROM access_log"):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.IntegrityError):
                self.store.db.execute(sql)

    def test_raw_transcripts_not_kept_by_default(self):
        self.assertEqual(self.store.scalar("SELECT COUNT(*) FROM raw_transcripts"), 0)
        self.assertEqual(self.store.scalar("SELECT COUNT(*) FROM inbox WHERE payload IS NOT NULL"), 0)
        self.assertIsNone(self.svc.show_raw("admin", "bad-1"))

    def test_raw_retention_admin_only_and_purged(self):
        clock = [1_000_000.0]
        store = Store(self.dir / "r.db", clock=lambda: clock[0])
        self.addCleanup(store.close)
        cfg = replace(self.cfg, retention=Retention(retain_raw_transcripts=True, raw_transcript_hours=1))
        Pipeline(store, snapshot(), cfg).run([("a", jsonl([BAD_CALL]))])
        svc = ReviewService(store, cfg)
        self.assertIn("4111", svc.show_raw("admin", "bad-1"))
        with self.assertRaises(AccessDenied):
            svc.show_raw("reviewer", "bad-1")
        with self.assertRaises(AccessDenied):
            purge(store, cfg, "reviewer")
        clock[0] += 3601
        self.assertEqual(purge(store, cfg, "admin")["raw_transcripts_removed"], 1)
        self.assertEqual(store.scalar("SELECT COUNT(*) FROM raw_transcripts"), 0)

    def test_logs_contain_no_content(self):
        buf = io.StringIO()
        store = Store(":memory:")
        self.addCleanup(store.close)
        cfg = replace(self.cfg, faults=Faults(permanent=("bad-1",)))
        Pipeline(store, snapshot(), cfg, JsonLogger(buf)).run([("a", jsonl([BAD_CALL]))])
        out = buf.getvalue()
        self.assertIn("dead_letter", out)
        self.assertNotIn("4111", out)
        self.assertNotIn("OTP", out)
        with self.assertRaises(ValueError):
            JsonLogger(buf).event("x", text="secret")  # non-allow-listed field refused


class TestLineReader(unittest.TestCase):
    def test_oversized_line_is_bounded_and_drained(self):
        data = b"short\n" + b"x" * 5000 + b"\nnext\n"
        got = list(iter_lines(io.BytesIO(data), 100))
        self.assertEqual(got, [(1, b"short"), (2, None), (3, b"next")])

    def test_last_line_without_newline(self):
        self.assertEqual(list(iter_lines(io.BytesIO(b"a\nb"), 10)), [(1, b"a"), (2, b"b")])


if __name__ == "__main__":
    unittest.main()
