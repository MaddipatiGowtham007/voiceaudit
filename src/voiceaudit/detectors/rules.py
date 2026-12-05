"""Deterministic rule detectors. Each is generic: behaviour comes from policy params,
not from code, so new policies need no code change."""

from __future__ import annotations

import re
from datetime import time
from typing import Any

from ..model import EventType, Hit, PolicyStatus, Speaker
from ..pii import KNOWN_KINDS, find_pii
from ..prepared import PreparedCall
from .base import (
    Detector, DetectorResult, PolicyError, compile_patterns, event_ref, find_matches,
    parse_speakers, positive_int, register, span_ref, window_ref,
)

_OK = DetectorResult(PolicyStatus.EVALUATED)


def _min_asr(call: PreparedCall, idxs) -> float | None:
    vals = [call.events[i].asr_confidence for i in idxs if call.events[i].asr_confidence is not None]
    return min(vals) if vals else None


@register
class ForbiddenPattern(Detector):
    """Flags utterances by `speakers` that match any `patterns`, unless the same
    sentence matches an `exclude_patterns` entry (negations, warnings...)."""

    kind = "forbidden_pattern"
    version = "1"
    allowed_params = frozenset({"speakers", "patterns", "exclude_patterns"})

    def __init__(self, params: dict[str, Any]):
        super().__init__(params)
        self.speakers = parse_speakers(params.get("speakers"), "speakers", ("agent",))
        self.patterns = compile_patterns(params.get("patterns"), "patterns")
        self.excludes = compile_patterns(params.get("exclude_patterns"), "exclude_patterns", required=False)

    def evaluate(self, call: PreparedCall) -> DetectorResult:
        hits = []
        for sp in self.speakers:
            for i in call.utterance_idx[sp]:
                for s, e in find_matches(call, i, self.patterns, self.excludes):
                    hits.append(Hit(
                        evidence=(span_ref(call, i, s, e),),
                        detail="forbidden phrase",
                        min_asr_confidence=call.events[i].asr_confidence,
                    ))
        return DetectorResult(PolicyStatus.EVALUATED, tuple(hits)) if hits else _OK


@register
class RequiredWithin(Detector):
    """Requires a matching utterance within the first `within_turns` turns of
    `speakers`. Absence is a violation only when the window is fully observable."""

    kind = "required_within"
    version = "1"
    allowed_params = frozenset({"speakers", "patterns", "within_turns"})

    def __init__(self, params: dict[str, Any]):
        super().__init__(params)
        self.speakers = parse_speakers(params.get("speakers"), "speakers", ("agent",))
        self.patterns = compile_patterns(params.get("patterns"), "patterns")
        self.within = positive_int(params.get("within_turns"), "within_turns")

    def evaluate(self, call: PreparedCall) -> DetectorResult:
        turns = sorted(i for sp in self.speakers for i in call.utterance_idx[sp])
        if not turns:
            return DetectorResult(PolicyStatus.NOT_APPLICABLE, reason="no turns by required speaker")
        window = turns[: self.within]
        for i in window:
            if find_matches(call, i, self.patterns, ()):
                return _OK
        hi = window[-1]
        if call.gap_in(0, hi):
            return DetectorResult(PolicyStatus.INCONCLUSIVE, reason="sequence gap inside required window")
        if len(window) < self.within and not call.has_end:
            return DetectorResult(PolicyStatus.INCONCLUSIVE, reason="transcript truncated before window completed")
        if any(call.low_asr(i) for i in window):
            return DetectorResult(PolicyStatus.INCONCLUSIVE, reason="low ASR confidence inside required window")
        hit = Hit(
            evidence=(window_ref(call, window[0], hi),),
            detail=f"required phrase absent in first {len(window)} turn(s)",
            min_asr_confidence=_min_asr(call, window),
        )
        return DetectorResult(PolicyStatus.EVALUATED, (hit,))


def _parse_responses(raw: Any) -> list[dict]:
    if not isinstance(raw, list) or not raw:
        raise PolicyError("response.any_of must be a non-empty list")
    out = []
    for r in raw:
        if not isinstance(r, dict) or "type" not in r:
            raise PolicyError("each response needs a 'type'")
        try:
            et = EventType(r["type"])
        except ValueError as exc:
            raise PolicyError(f"response.type: {exc}") from exc
        unknown = set(r) - {"type", "speakers", "patterns", "exclude_patterns", "names"}
        if unknown:
            raise PolicyError(f"response: unknown keys {sorted(unknown)}")
        spec = {"type": et}
        if et is EventType.UTTERANCE:
            spec["speakers"] = parse_speakers(r.get("speakers"), "response.speakers", ("agent",))
            spec["patterns"] = compile_patterns(r.get("patterns"), "response.patterns")
            spec["excludes"] = compile_patterns(r.get("exclude_patterns"), "response.exclude_patterns", required=False)
        if "names" in r:
            if not isinstance(r["names"], list) or not all(isinstance(n, str) for n in r["names"]):
                raise PolicyError("response.names must be a list of strings")
            spec["names"] = frozenset(r["names"])
        out.append(spec)
    return out


@register
class TriggerResponse(Detector):
    """When a trigger utterance occurs, a response must (mode=require) or must not
    (mode=forbid) follow within the next `within_agent_turns` agent utterances.
    Transfers / tool calls inside that window count as responses if configured."""

    kind = "trigger_response"
    version = "1"
    allowed_params = frozenset({"trigger", "response", "within_agent_turns", "mode"})

    def __init__(self, params: dict[str, Any]):
        super().__init__(params)
        trig = params.get("trigger")
        if not isinstance(trig, dict):
            raise PolicyError("trigger must be an object")
        self.t_speakers = parse_speakers(trig.get("speakers"), "trigger.speakers", ("customer",))
        self.t_patterns = compile_patterns(trig.get("patterns"), "trigger.patterns")
        self.t_excludes = compile_patterns(trig.get("exclude_patterns"), "trigger.exclude_patterns", required=False)
        resp = params.get("response")
        if not isinstance(resp, dict):
            raise PolicyError("response must be an object")
        self.responses = _parse_responses(resp.get("any_of"))
        self.within = positive_int(params.get("within_agent_turns"), "within_agent_turns", 2)
        self.mode = params.get("mode", "require")
        if self.mode not in ("require", "forbid"):
            raise PolicyError("mode must be 'require' or 'forbid'")

    def _response_match(self, call: PreparedCall, j: int) -> tuple[int, int] | None | bool:
        ev = call.events[j]
        for spec in self.responses:
            if ev.type is not spec["type"]:
                continue
            if "names" in spec and ev.name not in spec["names"]:
                continue
            if ev.type is EventType.UTTERANCE:
                if ev.speaker not in spec["speakers"]:
                    continue
                m = find_matches(call, j, spec["patterns"], spec["excludes"])
                if m:
                    return m[0]
                continue
            return True
        return None

    def evaluate(self, call: PreparedCall) -> DetectorResult:
        hits = []
        inconclusive = ""
        n = len(call.events)
        for i, ev in enumerate(call.events):
            if ev.type is not EventType.UTTERANCE or ev.speaker not in self.t_speakers:
                continue
            tm = find_matches(call, i, self.t_patterns, self.t_excludes)
            if not tm:
                continue
            trig_ref = span_ref(call, i, *tm[0])
            agent_turns = 0
            j = i + 1
            matched = None
            last = i
            low_asr = False
            while j < n and agent_turns < self.within:
                ej = call.events[j]
                r = self._response_match(call, j)
                if r is not None:
                    matched = (j, r)
                    break
                if ej.type is EventType.UTTERANCE and ej.speaker is Speaker.AGENT:
                    agent_turns += 1
                    low_asr = low_asr or call.low_asr(j)
                if ej.type is EventType.CALL_END:
                    last = j
                    break
                last = j
                j += 1
            window_complete = agent_turns >= self.within or (last < n and call.events[last].type is EventType.CALL_END)
            if self.mode == "forbid":
                if matched:
                    mj, r = matched
                    ref = span_ref(call, mj, *r) if isinstance(r, tuple) else event_ref(call, mj)
                    hits.append(Hit(evidence=(trig_ref, ref), detail="forbidden response after trigger",
                                    min_asr_confidence=_min_asr(call, (i, mj))))
                elif call.gap_in(i, last) or not window_complete:
                    inconclusive = inconclusive or "response window not fully observable"
                continue
            # mode == require
            if matched:
                continue
            if call.gap_in(i, last):
                inconclusive = inconclusive or "sequence gap inside response window"
                continue
            if not window_complete:
                inconclusive = inconclusive or "transcript ends before response window completed"
                continue
            if low_asr:
                inconclusive = inconclusive or "low ASR confidence inside response window"
                continue
            evidence = (trig_ref,) + ((window_ref(call, i + 1, last),) if last > i else ())
            hits.append(Hit(evidence=evidence, detail="required response missing after trigger",
                            min_asr_confidence=_min_asr(call, (i,))))
        status = PolicyStatus.INCONCLUSIVE if inconclusive else PolicyStatus.EVALUATED
        return DetectorResult(status, tuple(hits), inconclusive)


@register
class Precondition(Detector):
    """An action event (e.g. tool_call take_payment) must be preceded by an event
    satisfying `requires` (e.g. tool_result verify_identity with status=verified)."""

    kind = "precondition"
    version = "1"
    allowed_params = frozenset({"action", "requires"})

    def __init__(self, params: dict[str, Any]):
        super().__init__(params)
        self.action = self._spec(params.get("action"), "action")
        self.requires = self._spec(params.get("requires"), "requires")

    @staticmethod
    def _spec(raw: Any, field: str) -> dict:
        if not isinstance(raw, dict):
            raise PolicyError(f"{field} must be an object")
        unknown = set(raw) - {"type", "names", "attributes"}
        if unknown:
            raise PolicyError(f"{field}: unknown keys {sorted(unknown)}")
        try:
            et = EventType(raw.get("type"))
        except ValueError as exc:
            raise PolicyError(f"{field}.type: {exc}") from exc
        names = raw.get("names")
        if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
            raise PolicyError(f"{field}.names must be a non-empty list of strings")
        attrs = raw.get("attributes") or {}
        if not isinstance(attrs, dict):
            raise PolicyError(f"{field}.attributes must be an object")
        return {"type": et, "names": frozenset(names), "attributes": dict(attrs)}

    @staticmethod
    def _matches(ev, spec) -> bool:
        if ev.type is not spec["type"] or ev.name not in spec["names"]:
            return False
        return all(ev.attr(k) == v for k, v in spec["attributes"].items())

    def evaluate(self, call: PreparedCall) -> DetectorResult:
        hits = []
        inconclusive = ""
        satisfied = False
        for i, ev in enumerate(call.events):
            if self._matches(ev, self.requires):
                satisfied = True
            if self._matches(ev, self.action) and not satisfied:
                if call.gap_in(0, i):
                    inconclusive = "sequence gap before action; precondition may be in missing events"
                    continue
                hits.append(Hit(evidence=(event_ref(call, i),), detail=f"{ev.name} without precondition"))
        status = PolicyStatus.INCONCLUSIVE if inconclusive else PolicyStatus.EVALUATED
        return DetectorResult(status, tuple(hits), inconclusive)


_HHMM = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


@register
class CallWindow(Detector):
    """Call must start within [allowed_start, allowed_end) local time, where local
    time is the UTC offset carried by started_at (no tz database needed)."""

    kind = "call_window"
    version = "1"
    allowed_params = frozenset({"allowed_start", "allowed_end"})

    def __init__(self, params: dict[str, Any]):
        super().__init__(params)
        self.start = self._t(params.get("allowed_start"), "allowed_start")
        self.end = self._t(params.get("allowed_end"), "allowed_end")
        if self.start == self.end:
            raise PolicyError("allowed_start and allowed_end must differ")

    @staticmethod
    def _t(v: Any, field: str) -> time:
        m = _HHMM.match(v) if isinstance(v, str) else None
        if not m:
            raise PolicyError(f"{field} must be HH:MM")
        return time(int(m.group(1)), int(m.group(2)))

    def evaluate(self, call: PreparedCall) -> DetectorResult:
        local = call.record.started_at.timetz().replace(tzinfo=None)
        if self.start < self.end:
            ok = self.start <= local < self.end
        else:  # window wraps midnight
            ok = local >= self.start or local < self.end
        if ok:
            return _OK
        hit = Hit(evidence=(event_ref(call, 0),),
                  detail=f"call started {local.strftime('%H:%M')} local, outside {self.start:%H:%M}-{self.end:%H:%M}")
        return DetectorResult(PolicyStatus.EVALUATED, (hit,))


@register
class PiiDisclosure(Detector):
    """Flags configured PII kinds spoken by `speakers` (normalized: spoken digits,
    separators, homoglyphs; checksum-validated where a checksum exists)."""

    kind = "pii_disclosure"
    version = "1"
    allowed_params = frozenset({"speakers", "kinds"})

    def __init__(self, params: dict[str, Any]):
        super().__init__(params)
        self.speakers = parse_speakers(params.get("speakers"), "speakers", ("agent",))
        kinds = params.get("kinds")
        if not isinstance(kinds, list) or not kinds or set(kinds) - set(KNOWN_KINDS):
            raise PolicyError(f"kinds must be a non-empty subset of {KNOWN_KINDS}")
        self.kinds = frozenset(kinds)

    def evaluate(self, call: PreparedCall) -> DetectorResult:
        hits = []
        for sp in self.speakers:
            for i in call.utterance_idx[sp]:
                for s in find_pii(call.norm(i).text, self.kinds):
                    hits.append(Hit(evidence=(span_ref(call, i, s.start, s.end),),
                                    detail=f"{s.kind} disclosed",
                                    min_asr_confidence=call.events[i].asr_confidence))
        return DetectorResult(PolicyStatus.EVALUATED, tuple(hits)) if hits else _OK
