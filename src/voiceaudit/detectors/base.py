"""Detector SPI. A detector is configured from a policy's `params` (validated at
policy-load time, so a bad policy fails before any call is audited) and evaluated
as a pure function of a PreparedCall."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, ClassVar

from ..model import EvidenceRef, Hit, Method, PolicyStatus, Speaker
from ..normalize import sentence_bounds
from ..prepared import PreparedCall


class PolicyError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DetectorResult:
    status: PolicyStatus
    hits: tuple[Hit, ...] = ()
    reason: str = ""


REGISTRY: dict[str, type["Detector"]] = {}


def register(cls: type["Detector"]) -> type["Detector"]:
    if cls.kind in REGISTRY:
        raise RuntimeError(f"duplicate detector kind {cls.kind}")
    REGISTRY[cls.kind] = cls
    return cls


def build_detector(kind: str, params: Any) -> "Detector":
    cls = REGISTRY.get(kind)
    if cls is None:
        raise PolicyError(f"unknown detector kind {kind!r}; known: {sorted(REGISTRY)}")
    if not isinstance(params, dict):
        raise PolicyError("detector.params must be an object")
    return cls(params)


class Detector(ABC):
    kind: ClassVar[str]
    version: ClassVar[str]
    method: ClassVar[Method] = Method.RULE
    allowed_params: ClassVar[frozenset[str]] = frozenset()

    def __init__(self, params: dict[str, Any]):
        unknown = set(params) - self.allowed_params
        if unknown:
            raise PolicyError(f"{self.kind}: unknown params {sorted(unknown)}")
        self.params = params

    @abstractmethod
    def evaluate(self, call: PreparedCall) -> DetectorResult: ...


# ----------------------------------------------------------------- param helpers
# Python's `re` has no match timeout. We bound regex cost by (a) rejecting obviously
# catastrophic shapes such as nested quantifiers at load time and (b) capping text
# length per event at ingest (limits.max_text_chars).
_NESTED_QUANT = re.compile(r"\((?:[^()\\]|\\.)*[+*}]\)\s*[+*{]")
MAX_PATTERN_LEN = 400


def compile_patterns(value: Any, field: str, *, required: bool = True) -> tuple[re.Pattern, ...]:
    if value is None and not required:
        return ()
    if not isinstance(value, list) or (required and not value):
        raise PolicyError(f"{field} must be a non-empty list of regex strings")
    out = []
    for p in value:
        if not isinstance(p, str) or not p or len(p) > MAX_PATTERN_LEN:
            raise PolicyError(f"{field}: pattern must be a string of 1..{MAX_PATTERN_LEN} chars")
        if _NESTED_QUANT.search(p):
            raise PolicyError(f"{field}: nested quantifier rejected (catastrophic backtracking risk): {p!r}")
        try:
            out.append(re.compile(p, re.IGNORECASE))
        except re.error as exc:
            raise PolicyError(f"{field}: invalid regex {p!r}: {exc}") from exc
    return tuple(out)


def parse_speakers(value: Any, field: str, default: tuple[str, ...]) -> frozenset[Speaker]:
    raw = default if value is None else value
    if not isinstance(raw, (list, tuple)) or not raw:
        raise PolicyError(f"{field} must be a non-empty list")
    try:
        return frozenset(Speaker(s) for s in raw)
    except ValueError as exc:
        raise PolicyError(f"{field}: {exc}") from exc


def positive_int(value: Any, field: str, default: int | None = None) -> int:
    if value is None and default is not None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PolicyError(f"{field} must be a positive integer")
    return value


def span_ref(call: PreparedCall, i: int, start: int, end: int) -> EvidenceRef:
    a, b = call.norm(i).to_orig(start, end)
    e = call.events[i]
    return EvidenceRef(kind="span", event_id=e.event_id, seq=e.seq, start=a, end=b)


def event_ref(call: PreparedCall, i: int) -> EvidenceRef:
    e = call.events[i]
    return EvidenceRef(kind="event", event_id=e.event_id, seq=e.seq)


def window_ref(call: PreparedCall, lo: int, hi: int) -> EvidenceRef:
    a, b = call.events[lo], call.events[hi]
    return EvidenceRef(kind="window", event_id=b.event_id, seq=b.seq, first_event_id=a.event_id)


def find_matches(call: PreparedCall, i: int, patterns, excludes) -> list[tuple[int, int]]:
    """Non-overlapping (start, end) matches in event i's normalized text, skipping
    matches whose sentence also matches an exclusion pattern (e.g. negation)."""
    text = call.norm(i).text
    spans: list[tuple[int, int]] = []
    for pat in patterns:
        for m in pat.finditer(text):
            if m.end() == m.start():
                continue
            if excludes:
                s, e = sentence_bounds(text, m.start(), m.end())
                if any(x.search(text, s, e) for x in excludes):
                    continue
            spans.append((m.start(), m.end()))
    spans.sort()
    out: list[tuple[int, int]] = []
    for sp in spans:
        if out and sp[0] < out[-1][1]:
            continue
        out.append(sp)
    return out
