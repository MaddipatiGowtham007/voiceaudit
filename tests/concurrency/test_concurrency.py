import json
import time
import tempfile
import threading
import unittest
from pathlib import Path

from tests.support.builders import config, snapshot
from voiceaudit.pipeline import Pipeline, PipelineBusy
from voiceaudit.report import self_check
from voiceaudit.review import InvalidTransition, ReviewService
from voiceaudit.store import Store
from voiceaudit.synth import Generator


def lines(n, seed=11, adversarial=False):
    g = Generator(seed, "in_sample", adversarial)
    return [json.dumps(g.call(i)[0]).encode() for i in range(n)]


class TestWorkerEquivalence(unittest.TestCase):
    """I2/I9: the process pool changes speed, never results."""

    def test_one_vs_two_worker_processes_identical(self):
        data = lines(400, adversarial=True)
        out = {}
        for w in (1, 2):
            with Store(":memory:") as st:
                s = Pipeline(st, snapshot(), config(workers=w, batch_size=64)).run([("d", data)])
                self.assertTrue(s["conservation"]["holds"])
                out[w] = (
                    sorted(tuple(r) for r in st.q("SELECT finding_id, review_status, routing_reason FROM findings")),
                    sorted(tuple(r) for r in st.q("SELECT call_id, outcome, policy_results_json FROM call_results")),
                )
        self.assertEqual(out[1], out[2])
        self.assertGreater(len(out[1][0]), 100)


class TestSingleWriter(unittest.TestCase):
    def test_second_concurrent_pipeline_is_refused_not_interleaved(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "a.db")
            data = lines(1500)
            started, proceed, results, errors = threading.Event(), threading.Event(), [], []

            def slow_source():  # holds the first run open until the second one has tried
                for i, l in enumerate(data):
                    if i == 10:
                        started.set()
                        proceed.wait(30)
                    yield l

            def first():
                with Store(db) as st:
                    results.append(Pipeline(st, snapshot(), config(batch_size=50)).run([("a", slow_source())]))

            t = threading.Thread(target=first)
            t.start()
            started.wait(10)
            with Store(db) as st2:
                try:
                    Pipeline(st2, snapshot(), config()).run([("b", data)])
                except PipelineBusy as exc:
                    errors.append(exc)
            proceed.set()
            t.join(60)
            self.assertEqual(len(errors), 1)
            self.assertTrue(results[0]["conservation"]["holds"])
            with Store(db) as st:
                self.assertTrue(self_check(st)["all_hold"])
                # the refused run never registered: no run was falsely marked CRASHED
                self.assertEqual(st.scalar("SELECT COUNT(*) FROM runs WHERE status='CRASHED'"), 0)

    def test_sequential_runs_after_lock_release(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "a.db")
            data = lines(50)
            for _ in range(2):
                with Store(db) as st:
                    Pipeline(st, snapshot(), config()).run([("a", data)])
            with Store(db) as st:
                self.assertEqual(st.scalar("SELECT COUNT(*) FROM runs WHERE status='COMPLETED'"), 2)


class TestReviewCompareAndSet(unittest.TestCase):
    def test_concurrent_decisions_exactly_one_wins(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "a.db")
            with Store(db) as st:
                Pipeline(st, snapshot(), config()).run([("a", lines(60))])
                fids = [r[0] for r in st.q("SELECT finding_id FROM findings WHERE review_status='PENDING_REVIEW' LIMIT 8")]
            self.assertTrue(fids)
            for fid in fids:
                barrier = threading.Barrier(4)
                ok, failed = [], []

                def decide(decision):
                    with Store(db) as st:
                        svc = ReviewService(st, config())
                        svc._after_read = lambda: time.sleep(0.05)  # widen the race window
                        barrier.wait()
                        try:
                            ok.append(svc.decide("reviewer", fid, decision))
                        except InvalidTransition as exc:
                            failed.append(exc)

                ts = [threading.Thread(target=decide, args=(d,)) for d in ("confirm", "dismiss", "confirm", "dismiss")]
                for t in ts:
                    t.start()
                for t in ts:
                    t.join()
                self.assertEqual((len(ok), len(failed)), (1, 3), fid)
                with Store(db) as st:
                    n = st.scalar("SELECT COUNT(*) FROM review_events WHERE target_id=?", (fid,))
                    final = st.scalar("SELECT review_status FROM findings WHERE finding_id=?", (fid,))
                self.assertEqual(n, 1)
                self.assertEqual(final, ok[0]["to"])


if __name__ == "__main__":
    unittest.main()
