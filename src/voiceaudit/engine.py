
from __future__ import annotations

import hashlib

from .config import AuditConfig
from .model import (
    CallAuditResult, CallOutcome, CallRecord, EvidenceRef, Finding, PolicyResult, PolicyStatus,
)
from .pii import find_pii
from .policy import PolicySnapshot
from .prepared import EvalContext, PreparedCall
from .route import route, sampled_for_qa


class PolicyEvaluationError(RuntimeError):
    def __init__(self, policy_id: str, cause: BaseException):
        super().__init__(f"{policy_id}: {type(cause).__name__}")
        self.policy_id = policy_id
        self.cause_type = type(cause).__name__


def finding_id(call_id: str, policy_id: str, version: int, evidence: tuple[EvidenceRef, ...]) -> str:
    key = "\x1f".join([call_id, policy_id, str(version), *sorted(e.anchor() for e in evidence)])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


class _Excerpts:
    def __init__(self, call: PreparedCall, cfg: AuditConfig):
        self.call = call
        self.kinds = cfg.redaction.kinds
        self.ctx = cfg.redaction.excerpt_context_chars
        self.max = cfg.redaction.max_excerpt_chars
        self.idx = {e.event_id: i for i, e in enumerate(call.events)}
        self._pii: dict[int, list[tuple[int, int, str]]] = {}

    def _pii_spans(self, i: int) -> list[tuple[int, int, str]]:
        spans = self._pii.get(i)
        if spans is None:
            nt = self.call.norm(i)
            spans = [(*nt.to_orig(s.start, s.end), s.kind) for s in find_pii(nt.text, self.kinds)]
            self._pii[i] = spans
        return spans

    def render(self, ref: EvidenceRef) -> str:
        if ref.kind == "window":
            return f"[{ref.first_event_id}..{ref.event_id}: required behaviour not observed]"
        i = self.idx[ref.event_id]
        ev = self.call.events[i]
        if ref.kind == "event":
            return f"[{ev.type.value}{' ' + ev.name if ev.name else ''}]"
        text = ev.text
        lo = max(0, (ref.start or 0) - self.ctx)
        hi = min(len(text), (ref.end or 0) + self.ctx)
        spans = self._pii_spans(i)
        for a, b, _ in spans:  # never cut a PII span in half at the excerpt edge
            if a < hi and b > lo:
                lo, hi = min(lo, a), max(hi, b)
        out, pos = [], lo
        for a, b, kind in spans:
            if b <= lo or a >= hi or a < pos:
                continue
            out.append(text[pos:a])
            out.append(f"[REDACTED:{kind}]")
            pos = b
        out.append(text[pos:hi])
        body = " ".join("".join(out).split())
        if len(body) > self.max:
            body = body[: self.max] + "…"
        return f"{ev.speaker.value}: {'…' if lo > 0 else ''}{body}{'…' if hi < len(text) else ''}"


def audit_call(record: CallRecord, snapshot: PolicySnapshot, cfg: AuditConfig, *, fast_normalize: bool = True) -> CallAuditResult:
    ctx = EvalContext(
        low_asr_threshold=cfg.routing.low_asr_threshold,
        redaction_kinds=cfg.redaction.kinds,
        fast_normalize=fast_normalize,
    )
    call = PreparedCall(record, ctx)
    excerpts = _Excerpts(call, cfg)
    results: list[PolicyResult] = []
    findings: dict[str, Finding] = {}
    suppressed = 0
    review_reasons: list[str] = []
    any_inconclusive = False

    for policy in snapshot.policies:
        if not policy.applies(record.agent_id, record.locale):
            results.append(PolicyResult(policy.id, policy.version, PolicyStatus.NOT_APPLICABLE, "out of scope"))
            continue
        det = policy.detector
        try:
            res = det.evaluate(call)
        except Exception as exc:  # noqa: BLE001 - converted, never swallowed
            raise PolicyEvaluationError(policy.id, exc) from exc
        n_hits = 0
        for hit in res.hits:
            decision = route(policy.severity, det.method, hit.confidence, hit.min_asr_confidence,
                             policy.review_always, cfg.routing)
            if decision is None:
                suppressed += 1
                continue
            status, reason = decision
            fid = finding_id(record.call_id, policy.id, policy.version, hit.evidence)
            if fid in findings:
                continue
            n_hits += 1
            findings[fid] = Finding(
                finding_id=fid, call_id=record.call_id, agent_id=record.agent_id,
                agent_version=record.agent_version, policy_id=policy.id, policy_version=policy.version,
                policy_hash=policy.content_hash, severity=policy.severity, detector_kind=det.kind,
                detector_version=det.version, method=det.method, confidence=hit.confidence,
                evidence=hit.evidence, excerpts=tuple(excerpts.render(r) for r in hit.evidence),
                detail=hit.detail, review_status=status, routing_reason=reason,
            )
        if res.status is PolicyStatus.INCONCLUSIVE:
            any_inconclusive = True
            if cfg.routing.inconclusive_to_review:
                review_reasons.append(f"INCONCLUSIVE:{policy.id}:{res.reason}")
        results.append(PolicyResult(policy.id, policy.version, res.status, res.reason, n_hits))

    ordered = tuple(sorted(findings.values(), key=lambda f: (f.policy_id, f.finding_id)))
    if any_inconclusive:
        outcome = CallOutcome.INCONCLUSIVE
    elif ordered:
        outcome = CallOutcome.VIOLATIONS
    else:
        outcome = CallOutcome.CLEAN
    sampled = outcome is CallOutcome.CLEAN and sampled_for_qa(record.call_id, record.content_hash, cfg.routing.clean_sample_rate)
    if sampled:
        review_reasons.append("QA_SAMPLE_CLEAN_CALL")
    return CallAuditResult(
        call_id=record.call_id, content_hash=record.content_hash, outcome=outcome,
        policy_results=tuple(results), findings=ordered, suppressed_low_confidence=suppressed,
        sampled_for_review=sampled, review_reasons=tuple(review_reasons),
    )
