"""Evaluation with bounded retries, shared by the inline and process-pool executors.

Module-level functions so they can be pickled into worker processes."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from .config import AuditConfig
from .engine import PolicyEvaluationError, audit_call
from .model import CallAuditResult, CallRecord
from .policy import PolicySnapshot, build_snapshot


class InjectedTransientFault(RuntimeError):
    pass


class InjectedPermanentFault(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class EvalOutcome:
    call_id: str
    result: CallAuditResult | None
    error: str | None
    attempts: int
    seconds: float  # wall time of the successful attempt (engine only)


def _error_code(exc: BaseException) -> str:
    # Only class names and policy ids: exception messages could carry content.
    if isinstance(exc, PolicyEvaluationError):
        return f"PolicyEvaluationError:{exc.policy_id}:{exc.cause_type}"
    return type(exc).__name__


def evaluate_with_retry(record: CallRecord, snapshot: PolicySnapshot, cfg: AuditConfig,
                        fast_normalize: bool = True) -> EvalOutcome:
    transient = dict(cfg.faults.transient)
    max_attempts = cfg.pipeline.max_attempts
    last_error = "unknown"
    for attempt in range(1, max_attempts + 1):
        try:
            if record.call_id in cfg.faults.permanent:
                raise InjectedPermanentFault()
            if attempt <= transient.get(record.call_id, 0):
                raise InjectedTransientFault()
            t0 = time.perf_counter()
            res = audit_call(record, snapshot, cfg, fast_normalize=fast_normalize)
            return EvalOutcome(record.call_id, res, None, attempt, time.perf_counter() - t0)
        except Exception as exc:  # noqa: BLE001 - every failure is recorded, never swallowed
            last_error = _error_code(exc)
            if attempt < max_attempts and cfg.pipeline.retry_backoff_ms:
                time.sleep(cfg.pipeline.retry_backoff_ms * (2 ** (attempt - 1)) / 1000.0)
    return EvalOutcome(record.call_id, None, last_error, max_attempts, 0.0)


# ------------------------------------------------------------- process workers
_W: dict = {}


def init_worker(documents: tuple[tuple[str, str], ...], expected_hash: str, cfg: AuditConfig, fast: bool) -> None:
    snap = build_snapshot([(json.loads(doc), key) for key, doc in documents])
    if snap.snapshot_hash != expected_hash:  # workers must audit against the identical policy set
        raise RuntimeError("worker policy snapshot mismatch")
    _W.update(snapshot=snap, cfg=cfg, fast=fast)


def eval_chunk(records: list[CallRecord]) -> list[EvalOutcome]:
    return [evaluate_with_retry(r, _W["snapshot"], _W["cfg"], _W["fast"]) for r in records]
