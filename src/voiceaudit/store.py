
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Callable, Iterable

from .model import CallAuditResult, Finding

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS runs(
  run_id TEXT PRIMARY KEY, started_at REAL NOT NULL, finished_at REAL,
  status TEXT NOT NULL CHECK(status IN ('RUNNING','COMPLETED','CRASHED','FAILED')),
  snapshot_hash TEXT NOT NULL, config_hash TEXT NOT NULL, summary_json TEXT);
CREATE TABLE IF NOT EXISTS policy_docs(
  policy_key TEXT PRIMARY KEY, policy_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS snapshot_members(
  snapshot_hash TEXT NOT NULL, policy_key TEXT NOT NULL REFERENCES policy_docs(policy_key),
  PRIMARY KEY(snapshot_hash, policy_key));
CREATE TABLE IF NOT EXISTS call_contents(
  call_id TEXT PRIMARY KEY, content_hash TEXT NOT NULL, first_run TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS inbox(
  call_id TEXT NOT NULL, snapshot_hash TEXT NOT NULL, content_hash TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('PENDING','AUDITED','DEAD_LETTER')),
  attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT, payload TEXT,
  run_id TEXT NOT NULL, updated_at REAL NOT NULL,
  PRIMARY KEY(call_id, snapshot_hash));
CREATE INDEX IF NOT EXISTS inbox_state ON inbox(state);
CREATE TABLE IF NOT EXISTS conflicts(
  call_id TEXT NOT NULL, existing_hash TEXT NOT NULL, new_hash TEXT NOT NULL,
  run_id TEXT NOT NULL, at REAL NOT NULL, PRIMARY KEY(call_id, new_hash));
CREATE TABLE IF NOT EXISTS call_results(
  call_id TEXT NOT NULL, snapshot_hash TEXT NOT NULL, content_hash TEXT NOT NULL,
  agent_id TEXT NOT NULL, outcome TEXT NOT NULL, policy_results_json TEXT NOT NULL,
  suppressed INTEGER NOT NULL, sampled INTEGER NOT NULL, run_id TEXT NOT NULL, audited_at REAL NOT NULL,
  PRIMARY KEY(call_id, snapshot_hash));
CREATE TABLE IF NOT EXISTS findings(
  finding_id TEXT PRIMARY KEY, call_id TEXT NOT NULL, snapshot_hash TEXT NOT NULL,
  agent_id TEXT NOT NULL, agent_version TEXT NOT NULL,
  policy_id TEXT NOT NULL, policy_version INTEGER NOT NULL, policy_hash TEXT NOT NULL,
  severity TEXT NOT NULL, method TEXT NOT NULL, detector TEXT NOT NULL, confidence REAL,
  evidence_json TEXT NOT NULL, excerpts_json TEXT NOT NULL, detail TEXT NOT NULL,
  review_status TEXT NOT NULL, routing_reason TEXT NOT NULL, run_id TEXT NOT NULL, created_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS findings_status ON findings(review_status);
CREATE INDEX IF NOT EXISTS findings_call ON findings(call_id);
CREATE TABLE IF NOT EXISTS review_calls(
  call_id TEXT NOT NULL, snapshot_hash TEXT NOT NULL, reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING_REVIEW', run_id TEXT NOT NULL,
  PRIMARY KEY(call_id, snapshot_hash, reason));
CREATE TABLE IF NOT EXISTS rejects(
  run_id TEXT NOT NULL, ordinal INTEGER NOT NULL, source TEXT NOT NULL, line_no INTEGER NOT NULL,
  line_fp TEXT, reason TEXT NOT NULL, call_id TEXT, PRIMARY KEY(run_id, ordinal));
CREATE TABLE IF NOT EXISTS run_inputs(
  run_id TEXT NOT NULL, ordinal INTEGER NOT NULL, source TEXT NOT NULL, line_no INTEGER NOT NULL,
  call_id TEXT, disposition TEXT NOT NULL, reason TEXT NOT NULL,
  PRIMARY KEY(run_id, ordinal));
CREATE TABLE IF NOT EXISTS raw_transcripts(
  call_id TEXT PRIMARY KEY, content_hash TEXT NOT NULL, payload TEXT NOT NULL, expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS review_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_kind TEXT NOT NULL, target_id TEXT NOT NULL,
  actor TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL,
  from_status TEXT, to_status TEXT, note TEXT, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS access_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, role TEXT, action TEXT NOT NULL,
  target TEXT, allowed INTEGER NOT NULL, at REAL NOT NULL);
CREATE TRIGGER IF NOT EXISTS review_events_no_update BEFORE UPDATE ON review_events
  BEGIN SELECT RAISE(ABORT, 'review_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS review_events_no_delete BEFORE DELETE ON review_events
  BEGIN SELECT RAISE(ABORT, 'review_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS access_log_no_update BEFORE UPDATE ON access_log
  BEGIN SELECT RAISE(ABORT, 'access_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS access_log_no_delete BEFORE DELETE ON access_log
  BEGIN SELECT RAISE(ABORT, 'access_log is append-only'); END;
"""


class PolicyVersionError(RuntimeError):
    pass


def _evidence_json(f: Finding) -> str:
    # explicit field list instead of dataclasses.asdict (asdict's deep copy was ~10% of
    # pipeline time in profiling; see docs/benchmarks.md)
    return json.dumps([{"kind": e.kind, "event_id": e.event_id, "seq": e.seq, "start": e.start, "end": e.end,
                        "first_event_id": e.first_event_id} for e in f.evidence], sort_keys=True)


class Store:
    def __init__(self, path: str | Path, clock: Callable[[], float] = time.time):
        self.path = str(path)
        self.clock = clock
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=30000")  # concurrent writers wait instead of failing
        if self.path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -------------------------------------------------------------- transactions
    def tx(self):
        return _Tx(self.db)

    # -------------------------------------------------------------- policies/runs
    def save_snapshot(self, snapshot_hash: str, documents: Iterable[tuple[str, str]]) -> None:
        with self.tx():
            for key, doc in documents:
                row = self.db.execute("SELECT policy_json FROM policy_docs WHERE policy_key=?", (key,)).fetchone()
                if row is None:
                    self.db.execute("INSERT INTO policy_docs VALUES(?,?)", (key, doc))
                elif row["policy_json"] != doc:
                    raise PolicyVersionError(
                        f"policy {key} content changed without a version bump; increment 'version'")
                self.db.execute("INSERT OR IGNORE INTO snapshot_members VALUES(?,?)", (snapshot_hash, key))

    def begin_run(self, run_id: str, snapshot_hash: str, config_hash: str) -> list[str]:
        """Start a run; any run still RUNNING is a crashed run and is marked so."""
        with self.tx():
            crashed = [r["run_id"] for r in self.db.execute("SELECT run_id FROM runs WHERE status='RUNNING'")]
            self.db.execute("UPDATE runs SET status='CRASHED' WHERE status='RUNNING'")
            self.db.execute("INSERT INTO runs(run_id, started_at, status, snapshot_hash, config_hash) VALUES(?,?,?,?,?)",
                            (run_id, self.clock(), "RUNNING", snapshot_hash, config_hash))
        return crashed

    def finish_run(self, run_id: str, status: str, summary: dict) -> None:
        with self.tx():
            self.db.execute("UPDATE runs SET status=?, finished_at=?, summary_json=? WHERE run_id=?",
                            (status, self.clock(), json.dumps(summary, sort_keys=True), run_id))

    # -------------------------------------------------------------- ingestion
    def content_hash_of(self, call_id: str) -> str | None:
        r = self.db.execute("SELECT content_hash FROM call_contents WHERE call_id=?", (call_id,)).fetchone()
        return r["content_hash"] if r else None

    def remember_content(self, call_id: str, content_hash: str, run_id: str) -> None:
        self.db.execute("INSERT INTO call_contents VALUES(?,?,?)", (call_id, content_hash, run_id))

    def record_conflict(self, call_id: str, existing: str, new: str, run_id: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO conflicts VALUES(?,?,?,?,?)", (call_id, existing, new, run_id, self.clock()))

    def inbox_state(self, call_id: str, snapshot_hash: str) -> str | None:
        r = self.db.execute("SELECT state FROM inbox WHERE call_id=? AND snapshot_hash=?", (call_id, snapshot_hash)).fetchone()
        return r["state"] if r else None

    def mark_pending(self, call_id: str, snapshot_hash: str, content_hash: str, payload: str, run_id: str) -> None:
        self.db.execute(
            """INSERT INTO inbox(call_id, snapshot_hash, content_hash, state, attempts, payload, run_id, updated_at)
               VALUES(?,?,?,'PENDING',0,?,?,?)
               ON CONFLICT(call_id, snapshot_hash) DO UPDATE SET state='PENDING', payload=excluded.payload,
               run_id=excluded.run_id, updated_at=excluded.updated_at""",
            (call_id, snapshot_hash, content_hash, payload, run_id, self.clock()))

    def pending_items(self, snapshot_hash: str) -> list[sqlite3.Row]:
        return list(self.db.execute(
            "SELECT call_id, content_hash, payload FROM inbox WHERE state='PENDING' AND snapshot_hash=? ORDER BY call_id",
            (snapshot_hash,)))

    def record_reject(self, run_id: str, ordinal: int, source: str, line_no: int, line_fp: str | None,
                      reason: str, call_id: str | None) -> None:
        self.db.execute("INSERT INTO rejects VALUES(?,?,?,?,?,?,?)", (run_id, ordinal, source, line_no, line_fp, reason, call_id))

    def record_input(self, run_id: str, ordinal: int, source: str, line_no: int, call_id: str | None,
                     disposition: str, reason: str) -> None:
        self.db.execute("INSERT INTO run_inputs VALUES(?,?,?,?,?,?,?)",
                        (run_id, ordinal, source, line_no, call_id, disposition, reason))

    # -------------------------------------------------------------- results
    def save_result(self, res: CallAuditResult, snapshot_hash: str, agent_id: str, run_id: str,
                    attempts: int, raw_payload: str | None, raw_expires_at: float | None) -> int:
        """Persist one audited call. Caller wraps the batch in a transaction.
        Returns the number of NEW findings (0 on replay)."""
        now = self.clock()
        new = 0
        for f in res.findings:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f.finding_id, f.call_id, snapshot_hash, f.agent_id, f.agent_version, f.policy_id,
                 f.policy_version, f.policy_hash, f.severity.name, f.method.value,
                 f"{f.detector_kind}@{f.detector_version}", f.confidence, _evidence_json(f),
                 json.dumps(list(f.excerpts), ensure_ascii=False), f.detail, f.review_status.value,
                 f.routing_reason, run_id, now))
            new += cur.rowcount
        self.db.execute(
            "INSERT OR REPLACE INTO call_results VALUES(?,?,?,?,?,?,?,?,?,?)",
            (res.call_id, snapshot_hash, res.content_hash, agent_id, res.outcome.value,
             json.dumps([{"policy_id": p.policy_id, "policy_version": p.policy_version, "status": p.status.value,
                         "reason": p.reason, "hits": p.hits} for p in res.policy_results], sort_keys=True),
             res.suppressed_low_confidence, int(res.sampled_for_review), run_id, now))
        for reason in res.review_reasons:
            self.db.execute("INSERT OR IGNORE INTO review_calls(call_id, snapshot_hash, reason, run_id) VALUES(?,?,?,?)",
                            (res.call_id, snapshot_hash, reason, run_id))
        self.db.execute(
            "UPDATE inbox SET state='AUDITED', attempts=attempts+?, payload=NULL, last_error=NULL, run_id=?, updated_at=? "
            "WHERE call_id=? AND snapshot_hash=?", (attempts, run_id, now, res.call_id, snapshot_hash))
        if raw_payload is not None and raw_expires_at is not None:
            self.db.execute("INSERT OR REPLACE INTO raw_transcripts VALUES(?,?,?,?)",
                            (res.call_id, res.content_hash, raw_payload, raw_expires_at))
        return new

    def save_failure(self, call_id: str, snapshot_hash: str, error: str, attempts: int, run_id: str) -> None:
        self.db.execute(
            "UPDATE inbox SET state='DEAD_LETTER', attempts=attempts+?, last_error=?, run_id=?, updated_at=? "
            "WHERE call_id=? AND snapshot_hash=?", (attempts, error, run_id, self.clock(), call_id, snapshot_hash))

    # -------------------------------------------------------------- queries
    def q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        return list(self.db.execute(sql, args))

    def scalar(self, sql: str, args: tuple = ()):
        r = self.db.execute(sql, args).fetchone()
        return r[0] if r else None


class _Tx:
    def __init__(self, db: sqlite3.Connection):
        self.db = db

    def __enter__(self):
        self.db.execute("BEGIN IMMEDIATE")
        return self.db

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.db.execute("COMMIT")
        else:
            self.db.execute("ROLLBACK")
        return False
