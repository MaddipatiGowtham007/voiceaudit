"""Domain model. Plain frozen dataclasses so records are hashable, picklable
(for process workers) and cannot be mutated after validation."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


class Severity(enum.IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.upper()]
        except (KeyError, AttributeError) as exc:
            raise ValueError(f"unknown severity {value!r}") from exc


class Method(str, enum.Enum):
    """How a finding was produced. Never conflate a model score with a rule."""

    RULE = "RULE"
    MOCK_MODEL = "MOCK_MODEL"  # deterministic stand-in for an ML/LLM detector


class EventType(str, enum.Enum):
    UTTERANCE = "utterance"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    TRANSFER = "transfer"
    CALL_END = "call_end"


class Speaker(str, enum.Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class PolicyStatus(str, enum.Enum):
    EVALUATED = "EVALUATED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INCONCLUSIVE = "INCONCLUSIVE"


class CallOutcome(str, enum.Enum):
    CLEAN = "CLEAN"
    VIOLATIONS = "VIOLATIONS"
    INCONCLUSIVE = "INCONCLUSIVE"


class Disposition(str, enum.Enum):
    """Terminal state of one *input record* within a run (invariant I1)."""

    AUDITED = "AUDITED"
    DEDUPLICATED = "DEDUPLICATED"  # identical content already audited / seen in this run
    REJECTED = "REJECTED"  # malformed; never retried, never produces findings
    DEAD_LETTER = "DEAD_LETTER"  # accepted but could not be audited (or conflicting)


class ReviewStatus(str, enum.Enum):
    OPEN = "OPEN"  # recorded, actionable, no human confirmation required by routing
    PENDING_REVIEW = "PENDING_REVIEW"
    CONFIRMED = "CONFIRMED"
    DISMISSED = "DISMISSED"


@dataclass(frozen=True, slots=True)
class Event:
    event_id: str
    seq: int
    offset_ms: int
    type: EventType
    speaker: Speaker
    text: str = ""
    name: str = ""  # tool name for tool_call / tool_result
    asr_confidence: float | None = None
    attributes: tuple[tuple[str, Any], ...] = ()

    def attr(self, key: str, default: Any = None) -> Any:
        for k, v in self.attributes:
            if k == key:
                return v
        return default


@dataclass(frozen=True, slots=True)
class CallRecord:
    call_id: str
    agent_id: str
    agent_version: str
    started_at: datetime  # timezone-aware; local time = the offset given in input
    locale: str
    events: tuple[Event, ...]  # sorted by seq, de-duplicated
    content_hash: str  # sha256 of canonical form; idempotency key component
    duplicate_events_dropped: int = 0


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """Anchor into the ORIGINAL call content.

    kind="span": characters [start, end) of event_id's original text.
    kind="event": a whole event (tool call, transfer...).
    kind="window": events first_event_id..event_id were examined and the required
    behaviour was absent (negative evidence)."""

    kind: str
    event_id: str
    seq: int
    start: int | None = None
    end: int | None = None
    first_event_id: str | None = None

    def anchor(self) -> str:
        if self.kind == "span":
            return f"span:{self.event_id}:{self.start}:{self.end}"
        if self.kind == "window":
            return f"window:{self.first_event_id}..{self.event_id}"
        return f"event:{self.event_id}"


@dataclass(frozen=True, slots=True)
class Hit:
    """A raw detector hit before it becomes a Finding."""

    evidence: tuple[EvidenceRef, ...]
    detail: str
    confidence: float | None = None  # None => deterministic rule
    min_asr_confidence: float | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    call_id: str
    agent_id: str
    agent_version: str
    policy_id: str
    policy_version: int
    policy_hash: str
    severity: Severity
    detector_kind: str
    detector_version: str
    method: Method
    confidence: float | None
    evidence: tuple[EvidenceRef, ...]
    excerpts: tuple[str, ...]  # redacted
    detail: str
    review_status: ReviewStatus
    routing_reason: str


@dataclass(frozen=True, slots=True)
class PolicyResult:
    policy_id: str
    policy_version: int
    status: PolicyStatus
    reason: str = ""
    hits: int = 0


@dataclass(frozen=True, slots=True)
class CallAuditResult:
    call_id: str
    content_hash: str
    outcome: CallOutcome
    policy_results: tuple[PolicyResult, ...]
    findings: tuple[Finding, ...]
    suppressed_low_confidence: int = 0
    sampled_for_review: bool = False
    review_reasons: tuple[str, ...] = field(default_factory=tuple)
