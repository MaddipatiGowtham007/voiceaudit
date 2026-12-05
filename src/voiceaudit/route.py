
from __future__ import annotations

import hashlib

from .config import Routing
from .model import Method, ReviewStatus, Severity

SUPPRESSED = None


def route(
    severity: Severity,
    method: Method,
    confidence: float | None,
    min_asr: float | None,
    policy_review_always: bool,
    cfg: Routing,
) -> tuple[ReviewStatus, str] | None:
    """Return (status, reason), or None when a model hit is below the floor.

    Order matters and is documented: suppression applies only to model output; any
    surviving CRITICAL finding is always reviewed."""
    if method is not Method.RULE:
        if confidence is None:
            # a model that gives no confidence cannot be auto-trusted
            return ReviewStatus.PENDING_REVIEW, "MODEL_NO_CONFIDENCE"
        if confidence < cfg.model_confidence_floor:
            return SUPPRESSED
    if policy_review_always:
        return ReviewStatus.PENDING_REVIEW, "POLICY_ALWAYS_REVIEW"
    if severity.name in cfg.always_review_severities:
        return ReviewStatus.PENDING_REVIEW, f"SEVERITY_{severity.name}"
    if method is not Method.RULE and confidence < cfg.model_review_upper:
        return ReviewStatus.PENDING_REVIEW, "MODEL_CONFIDENCE_BAND"
    if cfg.low_asr_to_review and min_asr is not None and min_asr < cfg.low_asr_threshold:
        return ReviewStatus.PENDING_REVIEW, "LOW_ASR_EVIDENCE"
    if method is not Method.RULE:
        return ReviewStatus.OPEN, "MODEL_HIGH_CONFIDENCE"
    return ReviewStatus.OPEN, "DETERMINISTIC_RULE"


def sampled_for_qa(call_id: str, content_hash: str, rate: float) -> bool:
    """Deterministic QA sample of clean calls, to estimate false negatives."""
    if rate <= 0:
        return False
    h = int(hashlib.sha256(f"{call_id}|{content_hash}".encode()).hexdigest()[:8], 16)
    return h / 0xFFFFFFFF < rate
