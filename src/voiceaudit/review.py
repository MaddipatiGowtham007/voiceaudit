
from __future__ import annotations

import json

from .config import AuditConfig
from .model import ReviewStatus
from .store import Store

PERMISSIONS = {
    "list": {"AUDITOR", "REVIEWER", "ADMIN"},
    "show": {"AUDITOR", "REVIEWER", "ADMIN"},
    "decide": {"REVIEWER", "ADMIN"},
    "reopen": {"ADMIN"},
    "show_raw": {"ADMIN"},
    "purge": {"ADMIN"},
}

_TRANSITIONS = {
    ("decide", ReviewStatus.PENDING_REVIEW.value): {ReviewStatus.CONFIRMED.value, ReviewStatus.DISMISSED.value},
    ("decide", ReviewStatus.OPEN.value): {ReviewStatus.CONFIRMED.value, ReviewStatus.DISMISSED.value},
    ("reopen", ReviewStatus.CONFIRMED.value): {ReviewStatus.PENDING_REVIEW.value},
    ("reopen", ReviewStatus.DISMISSED.value): {ReviewStatus.PENDING_REVIEW.value},
}


class AccessDenied(PermissionError):
    pass


class InvalidTransition(ValueError):
    pass


class ReviewService:
    def __init__(self, store: Store, cfg: AuditConfig):
        self.store = store
        self.cfg = cfg
        # test seam: called between reading and writing a status, so concurrency tests
        # can force the worst-case interleaving deterministically
        self._after_read = lambda: None

    def _authorize(self, actor: str, action: str, target: str | None = None) -> str:
        role = self.cfg.role_of(actor)
        allowed = role is not None and role in PERMISSIONS[action]
        with self.store.tx():
            self.store.db.execute(
                "INSERT INTO access_log(actor, role, action, target, allowed, at) VALUES(?,?,?,?,?,?)",
                (actor, role, action, target, int(allowed), self.store.clock()))
        if not allowed:
            raise AccessDenied(f"{actor!r} (role {role}) may not {action}")
        return role  # type: ignore[return-value]

    def list_findings(self, actor: str, status: str | None = "PENDING_REVIEW", limit: int = 50) -> list[dict]:
        self._authorize(actor, "list")
        sql = ("SELECT finding_id, call_id, policy_id, policy_version, severity, method, confidence, "
               "review_status, routing_reason, excerpts_json FROM findings")
        args: tuple = ()
        if status:
            sql += " WHERE review_status=?"
            args = (status,)
        sql += " ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, finding_id LIMIT ?"
        rows = self.store.q(sql, args + (limit,))
        return [{**dict(r), "excerpts": json.loads(r["excerpts_json"])} for r in rows]

    def list_calls(self, actor: str, limit: int = 50) -> list[dict]:
        self._authorize(actor, "list")
        return [dict(r) for r in self.store.q(
            "SELECT call_id, reason, status FROM review_calls WHERE status='PENDING_REVIEW' ORDER BY call_id, reason LIMIT ?",
            (limit,))]

    def _transition(self, actor: str, action: str, finding_id: str, to_status: str, note: str) -> dict:
        role = self._authorize(actor, action, finding_id)
        with self.store.tx() as db:
            row = db.execute("SELECT review_status FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            if row is None:
                raise KeyError(f"no finding {finding_id}")
            cur = row["review_status"]
            self._after_read()
            if to_status not in _TRANSITIONS.get((action, cur), set()):
                raise InvalidTransition(f"{action}: {cur} -> {to_status} not allowed")
            # compare-and-set: only succeeds if nobody changed it concurrently
            upd = db.execute("UPDATE findings SET review_status=? WHERE finding_id=? AND review_status=?",
                             (to_status, finding_id, cur))
            if upd.rowcount != 1:
                raise InvalidTransition("concurrent modification")
            db.execute(
                "INSERT INTO review_events(target_kind, target_id, actor, role, action, from_status, to_status, note, at) "
                "VALUES('FINDING',?,?,?,?,?,?,?,?)",
                (finding_id, actor, role, action, cur, to_status, note[:500], self.store.clock()))
        return {"finding_id": finding_id, "from": cur, "to": to_status}

    def decide(self, actor: str, finding_id: str, decision: str, note: str = "") -> dict:
        to = {"confirm": ReviewStatus.CONFIRMED.value, "dismiss": ReviewStatus.DISMISSED.value}.get(decision)
        if to is None:
            raise InvalidTransition("decision must be confirm or dismiss")
        return self._transition(actor, "decide", finding_id, to, note)

    def reopen(self, actor: str, finding_id: str, note: str = "") -> dict:
        return self._transition(actor, "reopen", finding_id, ReviewStatus.PENDING_REVIEW.value, note)

    def show_raw(self, actor: str, call_id: str) -> str | None:
        """Unredacted transcript; ADMIN only and only if raw retention is enabled."""
        self._authorize(actor, "show_raw", call_id)
        row = self.store.q("SELECT payload FROM raw_transcripts WHERE call_id=? AND expires_at > ?",
                           (call_id, self.store.clock()))
        return row[0]["payload"] if row else None


def purge(store: Store, cfg: AuditConfig, actor: str, now: float | None = None) -> dict:
    """Apply retention. Invariant I10: after purge no raw text older than its window
    remains (raw_transcripts, dead-letter payloads) and old findings are removed."""
    ReviewService(store, cfg)._authorize(actor, "purge")
    now = store.clock() if now is None else now
    r = cfg.retention
    with store.tx() as db:
        raw = db.execute("DELETE FROM raw_transcripts WHERE expires_at <= ?", (now,)).rowcount
        dlq = db.execute("UPDATE inbox SET payload=NULL WHERE state='DEAD_LETTER' AND payload IS NOT NULL AND updated_at <= ?",
                         (now - r.dead_letter_days * 86400,)).rowcount
        old = db.execute("DELETE FROM findings WHERE created_at <= ? AND review_status IN ('CONFIRMED','DISMISSED','OPEN')",
                         (now - r.findings_days * 86400,)).rowcount
    return {"raw_transcripts_removed": raw, "dead_letter_payloads_cleared": dlq, "findings_removed": old}
