"""Batch/stream pipeline: read -> validate -> claim (tx1) -> evaluate -> commit (tx2).

Guarantees (see docs/invariants.md):
  I1  every non-blank input line ends in exactly one disposition, recorded in
      run_inputs; the run summary re-derives and checks the conservation equation.
  I2  findings are keyed by deterministic ids and inserted with INSERT OR IGNORE;
      identical content is DEDUPLICATED, conflicting content is DEAD_LETTERed.
  I4  only a successful engine result can mark a call AUDITED; any exception after
      bounded retries leaves it DEAD_LETTER with an error code.
Crash safety: tx1 persists the record as PENDING (with payload) before evaluation;
if the process dies before tx2, the next run finds the PENDING row, marks the old
run CRASHED, and re-audits it. Deterministic finding ids make that replay safe.
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from multiprocessing import get_context
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

from .config import AuditConfig
from .ingest import Accepted, Rejected, line_fingerprint, parse_line, validate_record
from .model import Disposition
from .obs import JsonLogger, percentile
from .policy import PolicySnapshot
from .store import Store
from .worker import EvalOutcome, eval_chunk, evaluate_with_retry, init_worker

RECOVERY_SOURCE = "<recovery>"


class PipelineBusy(RuntimeError):
    """Another pipeline process holds this database's writer lock."""


class _WriterLock:
    """Exclusive, non-blocking OS file lock: one writer pipeline per database.

    This is what makes "any run still RUNNING at start-up has crashed" a sound
    inference, and keeps the single-writer design honest under concurrent launches.
    Uses fcntl.flock on Linux/macOS and msvcrt.locking on Windows; either way the
    OS releases the lock if the process dies."""

    def __init__(self, db_path: str):
        self.path = None if db_path == ":memory:" else db_path + ".lock"
        self.fh = None

    def __enter__(self):
        if self.path is None:
            return self
        self.fh = open(self.path, "a+b")
        try:
            if sys.platform == "win32":
                import msvcrt

                self.fh.seek(0)
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:  # BlockingIOError on POSIX, PermissionError/OSError on Windows
            self.fh.close()
            self.fh = None
            raise PipelineBusy(f"another pipeline is writing to {self.path[:-5]}") from None
        return self

    def __exit__(self, *exc):
        if self.fh is not None:
            if sys.platform == "win32":
                import msvcrt

                self.fh.seek(0)
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
            self.fh.close()
            self.fh = None
        return False


class SimulatedCrash(RuntimeError):
    """Raised by fault injection to emulate a process dying between tx1 and tx2."""


def iter_lines(fh: BinaryIO, max_bytes: int) -> Iterator[tuple[int, bytes | None]]:
    """Yield (line_no, bytes) without ever buffering more than max_bytes+1 of a line;
    oversized lines yield None (and are drained) so memory stays bounded."""
    line_no = 0
    while True:
        chunk = fh.readline(max_bytes + 1)
        if not chunk:
            return
        line_no += 1
        if len(chunk) > max_bytes and not chunk.endswith(b"\n"):
            while chunk and not chunk.endswith(b"\n"):
                chunk = fh.readline(1 << 16)
            yield line_no, None
            continue
        yield line_no, chunk.rstrip(b"\r\n")


@dataclass
class RunStats:
    records_read: int = 0
    blank_lines: int = 0
    recovered: int = 0
    recovery_dispositions: Counter = field(default_factory=Counter)
    dispositions: Counter = field(default_factory=Counter)
    reasons: Counter = field(default_factory=Counter)
    outcomes: Counter = field(default_factory=Counter)
    new_findings: int = 0
    suppressed: int = 0
    retries: int = 0
    latencies: list[float] = field(default_factory=list)


@dataclass
class _Item:
    ordinal: int
    source: str
    line_no: int
    parsed: Accepted | Rejected
    line_fp: str | None


class Pipeline:
    def __init__(self, store: Store, snapshot: PolicySnapshot, cfg: AuditConfig,
                 logger: JsonLogger | None = None, *, fast_normalize: bool = True):
        self.store = store
        self.snapshot = snapshot
        self.cfg = cfg
        self.log = logger or JsonLogger(level="QUIET")
        self.fast = fast_normalize
        self._pool: ProcessPoolExecutor | None = None

    # ------------------------------------------------------------------ public
    def run(self, sources: Iterable[str | Path | tuple[str, Iterable[bytes]]], run_id: str | None = None) -> dict:
        with _WriterLock(self.store.path):
            return self._run(sources, run_id)

    def _run(self, sources, run_id: str | None) -> dict:
        run_id = run_id or uuid.uuid4().hex[:16]
        cfg = self.cfg
        self.store.save_snapshot(self.snapshot.snapshot_hash, self.snapshot.documents)
        crashed = self.store.begin_run(run_id, self.snapshot.snapshot_hash, cfg.config_hash())
        self.log.event("run_started", run_id=run_id, snapshot_hash=self.snapshot.snapshot_hash,
                       config_hash=cfg.config_hash(), workers=cfg.pipeline.workers, crashed_runs=len(crashed))
        stats = RunStats()
        t0 = time.perf_counter()
        self._batches_done = 0
        self._seen_in_run: set[str] = set()
        self._ordinal = 0
        self._inflight = None
        try:
            if cfg.pipeline.workers > 1:
                self._pool = ProcessPoolExecutor(
                    max_workers=cfg.pipeline.workers, mp_context=get_context("spawn"),
                    initializer=init_worker,
                    initargs=(self.snapshot.documents, self.snapshot.snapshot_hash, cfg, self.fast))
            self._recover(run_id, stats)
            batch: list[_Item] = []
            for item in self._read(sources, stats):
                batch.append(item)
                if len(batch) >= cfg.pipeline.batch_size:
                    self._process_batch(batch, run_id, stats)
                    batch = []
            if batch:
                self._process_batch(batch, run_id, stats)
            self._flush(run_id, stats)
        except SimulatedCrash:
            # leave the run RUNNING on purpose: that is what a real crash looks like
            self.log.event("simulated_crash", run_id=run_id)
            raise
        except BaseException:
            self.store.finish_run(run_id, "FAILED", {"records_read": stats.records_read})
            raise
        finally:
            if self._pool is not None:
                self._pool.shutdown(wait=True, cancel_futures=True)
                self._pool = None
        summary = self._summary(run_id, stats, time.perf_counter() - t0, crashed)
        self.store.finish_run(run_id, "COMPLETED", summary)
        self.log.event("run_finished", run_id=run_id, records=stats.records_read,
                       findings=stats.new_findings, seconds=summary["wall_seconds"])
        return summary

    # ------------------------------------------------------------------ reading
    def _read(self, sources, stats: RunStats) -> Iterator[_Item]:
        limits = self.cfg.limits
        for src in sources:
            if isinstance(src, tuple):
                name, lines = src
                it = ((n, (raw if len(raw) <= limits.max_line_bytes else None)) for n, raw in enumerate(lines, 1))
                yield from self._items(name, it, stats)
            else:
                path = Path(src)
                with open(path, "rb") as fh:
                    yield from self._items(path.name, iter_lines(fh, limits.max_line_bytes), stats)

    def _items(self, name: str, it, stats: RunStats) -> Iterator[_Item]:
        for line_no, raw in it:
            if raw is not None and not raw.strip():
                stats.blank_lines += 1
                continue
            stats.records_read += 1
            self._ordinal += 1
            if raw is None:
                parsed: Accepted | Rejected = Rejected("LINE_TOO_LARGE")
                fp = None
            else:
                parsed = parse_line(raw, self.cfg.limits)
                fp = line_fingerprint(raw)
            yield _Item(self._ordinal, name, line_no, parsed, fp)

    # ------------------------------------------------------------------ recovery
    def _recover(self, run_id: str, stats: RunStats) -> None:
        rows = self.store.pending_items(self.snapshot.snapshot_hash)
        if not rows:
            return
        items = []
        for r in rows:
            parsed = validate_record(json.loads(r["payload"]), self.cfg.limits)
            self._ordinal += 1
            items.append(_Item(self._ordinal, RECOVERY_SOURCE, 0, parsed, None))
        stats.recovered = len(items)
        self.log.event("recovery", run_id=run_id, recovered=len(items))
        for k in range(0, len(items), self.cfg.pipeline.batch_size):
            self._process_batch(items[k:k + self.cfg.pipeline.batch_size], run_id, stats, recovery=True)
        self._flush(run_id, stats)

    # ------------------------------------------------------------------ batches
    # With a process pool the pipeline is software-pipelined: while workers evaluate
    # batch k, the main process parses and claims batch k+1 and commits batch k-1.
    # Semantics are unchanged: every scheduled record stays PENDING until its own
    # commit transaction, so a crash at any point is recovered exactly as before.
    def _process_batch(self, batch: list[_Item], run_id: str, stats: RunStats, recovery: bool = False) -> None:
        scheduled, dispositions = self._claim(batch, run_id)
        self._batches_done += 1
        crash_at = self.cfg.faults.crash_after_batches
        if crash_at is not None and self._batches_done >= crash_at:
            raise SimulatedCrash()
        handle = self._submit([it.parsed.record for it in scheduled])  # type: ignore[union-attr]
        if self._pool is None:
            self._commit(batch, scheduled, dispositions, handle, run_id, stats)
            return
        self._flush(run_id, stats)
        self._inflight = (batch, scheduled, dispositions, handle)

    def _flush(self, run_id: str, stats: RunStats) -> None:
        if self._inflight is not None:
            inflight, self._inflight = self._inflight, None
            self._commit(*inflight, run_id, stats)

    def _claim(self, batch: list[_Item], run_id: str) -> tuple[list[_Item], dict[int, tuple[str, str]]]:
        store, snap_h = self.store, self.snapshot.snapshot_hash
        scheduled: list[_Item] = []
        dispositions: dict[int, tuple[str, str]] = {}
        with store.tx():  # ---- tx1: claim
            for it in batch:
                p = it.parsed
                if isinstance(p, Rejected):
                    store.record_reject(run_id, it.ordinal, it.source, it.line_no, it.line_fp, p.reason, p.call_id)
                    dispositions[it.ordinal] = (Disposition.REJECTED.value, p.reason)
                    continue
                rec = p.record
                known = store.content_hash_of(rec.call_id)
                if known is None:
                    store.remember_content(rec.call_id, rec.content_hash, run_id)
                elif known != rec.content_hash:
                    store.record_conflict(rec.call_id, known, rec.content_hash, run_id)
                    dispositions[it.ordinal] = (Disposition.DEAD_LETTER.value, "CONFLICTING_RESUBMISSION")
                    continue
                if rec.call_id in self._seen_in_run:
                    dispositions[it.ordinal] = (Disposition.DEDUPLICATED.value, "DUPLICATE_IN_RUN")
                    continue
                self._seen_in_run.add(rec.call_id)
                state = store.inbox_state(rec.call_id, snap_h)
                if state == "AUDITED":
                    dispositions[it.ordinal] = (Disposition.DEDUPLICATED.value, "ALREADY_AUDITED")
                    continue
                store.mark_pending(rec.call_id, snap_h, rec.content_hash, p.canonical_json, run_id)
                scheduled.append(it)
            # items decided without evaluation are recorded in the same tx as the decision
            self._write_inputs(run_id, [it for it in batch if it.ordinal in dispositions], dispositions)
        return scheduled, dispositions

    def _commit(self, batch, scheduled, dispositions, handle, run_id: str, stats: RunStats) -> None:
        store, snap_h = self.store, self.snapshot.snapshot_hash
        outcomes = self._collect(handle)
        retain = self.cfg.retention.retain_raw_transcripts
        expires = store.clock() + self.cfg.retention.raw_transcript_hours * 3600 if retain else None
        with store.tx():  # ---- tx2: commit results atomically with terminal state
            for it, out in zip(scheduled, outcomes):
                rec = it.parsed.record
                stats.retries += out.attempts - 1
                if out.result is not None:
                    stats.new_findings += store.save_result(
                        out.result, snap_h, rec.agent_id, run_id, out.attempts,
                        it.parsed.canonical_json if retain else None, expires)
                    stats.outcomes[out.result.outcome.value] += 1
                    stats.suppressed += out.result.suppressed_low_confidence
                    stats.latencies.append(out.seconds)
                    dispositions[it.ordinal] = (Disposition.AUDITED.value, out.result.outcome.value)
                else:
                    store.save_failure(rec.call_id, snap_h, out.error or "unknown", out.attempts, run_id)
                    dispositions[it.ordinal] = (Disposition.DEAD_LETTER.value, f"EVALUATION_FAILED:{out.error}")
                    self.log.event("dead_letter", run_id=run_id, call_id=rec.call_id, error=out.error,
                                   attempts=out.attempts)
            self._write_inputs(run_id, scheduled, dispositions)
        for it in batch:
            d, reason = dispositions[it.ordinal]
            if it.source == RECOVERY_SOURCE:
                stats.recovery_dispositions[f"{d}:{reason}"] += 1
            else:
                stats.dispositions[d] += 1
                stats.reasons[f"{d}:{reason}"] += 1

    def _write_inputs(self, run_id: str, items: list[_Item], dispositions: dict) -> None:
        for it in items:
            p = it.parsed
            call_id = p.record.call_id if isinstance(p, Accepted) else p.call_id
            d, reason = dispositions[it.ordinal]
            self.store.record_input(run_id, it.ordinal, it.source, it.line_no, call_id, d, reason)

    def _submit(self, records):
        """Inline: evaluate now. Pool: submit all chunks now, return an ordered iterator."""
        if not records:
            return []
        if self._pool is None:
            return [evaluate_with_retry(r, self.snapshot, self.cfg, self.fast) for r in records]
        w = self.cfg.pipeline.workers
        size = max(1, -(-len(records) // (w * 2)))
        chunks = [records[i:i + size] for i in range(0, len(records), size)]
        return self._pool.map(eval_chunk, chunks)  # submits eagerly; yields in input order

    def _collect(self, handle) -> list[EvalOutcome]:
        if isinstance(handle, list):
            return handle
        out: list[EvalOutcome] = []
        for part in handle:
            out.extend(part)
        return out

    # ------------------------------------------------------------------ summary
    def _summary(self, run_id: str, stats: RunStats, wall: float, crashed: list[str]) -> dict:
        lat = sorted(stats.latencies)
        accounted = sum(stats.dispositions.values())
        rows = self.store.scalar(
            "SELECT COUNT(*) FROM run_inputs WHERE run_id=? AND source != ?", (run_id, RECOVERY_SOURCE))
        audited = stats.dispositions.get("AUDITED", 0)
        return {
            "run_id": run_id,
            "snapshot_hash": self.snapshot.snapshot_hash,
            "config_hash": self.cfg.config_hash(),
            "workers": self.cfg.pipeline.workers,
            "records_read": stats.records_read,
            "blank_lines": stats.blank_lines,
            "recovered_from_crashed_runs": stats.recovered,
            "recovery_dispositions": dict(sorted(stats.recovery_dispositions.items())),
            "crashed_runs_detected": crashed,
            "dispositions": dict(sorted(stats.dispositions.items())),
            "disposition_reasons": dict(sorted(stats.reasons.items())),
            "call_outcomes": dict(sorted(stats.outcomes.items())),
            "new_findings": stats.new_findings,
            "suppressed_low_confidence_hits": stats.suppressed,
            "retries": stats.retries,
            "conservation": {
                "records_read": stats.records_read,
                "dispositions_total": accounted,
                "run_inputs_rows": rows,
                "holds": stats.records_read == accounted == rows,
            },
            "engine_latency_ms": {
                "p50": _ms(percentile(lat, 50)), "p95": _ms(percentile(lat, 95)),
                "p99": _ms(percentile(lat, 99)), "max": _ms(lat[-1] if lat else None),
            },
            "wall_seconds": round(wall, 3),
            "throughput_calls_per_s": round(audited / wall, 1) if wall > 0 else None,
        }


def _ms(v: float | None) -> float | None:
    return None if v is None else round(v * 1000, 3)
