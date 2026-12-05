"""Input parsing and validation.


Input format: JSON Lines, one call per line, schema_version 1 (docs/input-schema.md).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from . import SCHEMA_VERSION
from .config import Limits
from .model import CallRecord, Event, EventType, Speaker

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$")
_SCALARS = (str, int, float, bool, type(None))

_DEFAULT_SPEAKER = {
    EventType.TOOL_CALL: Speaker.AGENT,
    EventType.TOOL_RESULT: Speaker.SYSTEM,
    EventType.TRANSFER: Speaker.SYSTEM,
    EventType.CALL_END: Speaker.SYSTEM,
}


@dataclass(frozen=True, slots=True)
class Accepted:
    record: CallRecord
    canonical_json: str


@dataclass(frozen=True, slots=True)
class Rejected:
    reason: str  # stable code, e.g. "MISSING_FIELD:call_id"
    call_id: str | None = None  # only if it was itself valid


class _Invalid(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _req(obj: dict, key: str, typ: type | tuple, where: str = "") -> Any:
    if key not in obj or obj[key] is None:
        raise _Invalid(f"MISSING_FIELD:{where}{key}")
    v = obj[key]
    if isinstance(v, bool) or not isinstance(v, typ):  # bool is an int subclass: reject
        raise _Invalid(f"INVALID_TYPE:{where}{key}")
    return v


def _ident(obj: dict, key: str, where: str = "") -> str:
    v = _req(obj, key, str, where)
    if not ID_RE.match(v):
        raise _Invalid(f"INVALID_ID:{where}{key}")
    return v


def _parse_event(raw: Any, limits: Limits) -> Event:
    if not isinstance(raw, dict):
        raise _Invalid("INVALID_TYPE:event")
    w = "event."
    event_id = _ident(raw, "event_id", w)
    seq = _req(raw, "seq", int, w)
    offset_ms = _req(raw, "offset_ms", int, w)
    if seq < 0 or offset_ms < 0:
        raise _Invalid("NEGATIVE_VALUE:event")
    try:
        etype = EventType(_req(raw, "type", str, w))
    except ValueError:
        raise _Invalid("INVALID_ENUM:event.type") from None
    sp_raw = raw.get("speaker")
    if sp_raw is None:
        if etype is EventType.UTTERANCE:
            raise _Invalid("MISSING_FIELD:event.speaker")
        speaker = _DEFAULT_SPEAKER[etype]
    else:
        try:
            speaker = Speaker(sp_raw)
        except ValueError:
            raise _Invalid("INVALID_ENUM:event.speaker") from None
    text = raw.get("text", "")
    if text is None:
        text = ""
    if not isinstance(text, str):
        raise _Invalid("INVALID_TYPE:event.text")
    if etype is EventType.UTTERANCE and "text" not in raw:
        raise _Invalid("MISSING_FIELD:event.text")
    if len(text) > limits.max_text_chars:
        raise _Invalid("TEXT_TOO_LONG")
    name = ""
    if etype in (EventType.TOOL_CALL, EventType.TOOL_RESULT):
        name = _ident(raw, "name", w)
    asr = raw.get("asr_confidence")
    if asr is not None:
        if isinstance(asr, bool) or not isinstance(asr, (int, float)) or not math.isfinite(asr) or not 0.0 <= asr <= 1.0:
            raise _Invalid("INVALID_VALUE:event.asr_confidence")
        asr = float(asr)
    attrs_raw = raw.get("attributes") or {}
    if not isinstance(attrs_raw, dict):
        raise _Invalid("INVALID_TYPE:event.attributes")
    if len(attrs_raw) > 64:
        raise _Invalid("TOO_MANY_ATTRIBUTES")
    attrs = []
    for k, v in attrs_raw.items():
        if not isinstance(k, str) or len(k) > 64 or not isinstance(v, _SCALARS):
            raise _Invalid("INVALID_VALUE:event.attributes")
        if isinstance(v, float) and not math.isfinite(v):
            raise _Invalid("INVALID_VALUE:event.attributes")
        if isinstance(v, str) and len(v) > 1024:
            raise _Invalid("INVALID_VALUE:event.attributes")
        attrs.append((k, v))
    return Event(
        event_id=event_id, seq=seq, offset_ms=offset_ms, type=etype, speaker=speaker,
        text=text, name=name, asr_confidence=asr, attributes=tuple(sorted(attrs)),
    )


def _event_canon(e: Event) -> dict:
    return {
        "event_id": e.event_id, "seq": e.seq, "offset_ms": e.offset_ms, "type": e.type.value,
        "speaker": e.speaker.value, "text": e.text, "name": e.name,
        "asr_confidence": e.asr_confidence, "attributes": dict(e.attributes),
    }


def validate_record(obj: Any, limits: Limits) -> Accepted:
    if not isinstance(obj, dict):
        raise _Invalid("NOT_OBJECT")
    sv = obj.get("schema_version")
    if sv != SCHEMA_VERSION or isinstance(sv, bool):
        raise _Invalid("UNSUPPORTED_SCHEMA_VERSION")
    call_id = _ident(obj, "call_id")
    try:
        agent_id = _ident(obj, "agent_id")
        agent_version = _req(obj, "agent_version", str)
        if not 0 < len(agent_version) <= 64:
            raise _Invalid("INVALID_VALUE:agent_version")
        started_raw = _req(obj, "started_at", str)
        try:
            started_at = datetime.fromisoformat(started_raw)
        except ValueError:
            raise _Invalid("INVALID_TIMESTAMP:started_at") from None
        if started_at.tzinfo is None or started_at.utcoffset() is None:
            raise _Invalid("MISSING_TZ_OFFSET:started_at")
        locale = obj.get("locale", "und")
        if not isinstance(locale, str) or len(locale) > 35:
            raise _Invalid("INVALID_VALUE:locale")
        events_raw = _req(obj, "events", list)
        if not events_raw:
            raise _Invalid("EMPTY_CALL")
        if len(events_raw) > limits.max_events:
            raise _Invalid("TOO_MANY_EVENTS")
        by_id: dict[str, Event] = {}
        dropped = 0
        for raw in events_raw:
            ev = _parse_event(raw, limits)
            prior = by_id.get(ev.event_id)
            if prior is not None:
                if prior != ev:
                    raise _Invalid("DUPLICATE_EVENT_CONFLICT")
                dropped += 1
                continue
            by_id[ev.event_id] = ev
        events = sorted(by_id.values(), key=lambda e: e.seq)
        for a, b in zip(events, events[1:]):
            if a.seq == b.seq:
                raise _Invalid("DUPLICATE_SEQ")
    except _Invalid as exc:
        exc.call_id = call_id  # type: ignore[attr-defined]
        raise
    canon = {
        "schema_version": SCHEMA_VERSION, "call_id": call_id, "agent_id": agent_id,
        "agent_version": agent_version, "started_at": started_raw, "locale": locale,
        "events": [_event_canon(e) for e in events],
    }
    canonical_json = json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    content_hash = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    rec = CallRecord(
        call_id=call_id, agent_id=agent_id, agent_version=agent_version, started_at=started_at,
        locale=locale, events=tuple(events), content_hash=content_hash, duplicate_events_dropped=dropped,
    )
    return Accepted(rec, canonical_json)


def parse_obj(obj: Any, limits: Limits) -> Accepted | Rejected:
    try:
        return validate_record(obj, limits)
    except _Invalid as exc:
        return Rejected(exc.reason, getattr(exc, "call_id", None))


def parse_line(raw: bytes, limits: Limits) -> Accepted | Rejected:
    if len(raw) > limits.max_line_bytes:
        return Rejected("LINE_TOO_LARGE")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return Rejected("INVALID_UTF8")
    try:
        obj = json.loads(text)
    except RecursionError:
        return Rejected("NESTING_TOO_DEEP")
    except ValueError:
        return Rejected("PARSE_ERROR")
    return parse_obj(obj, limits)


def line_fingerprint(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:16]


# ---------------------------------------------------------------- text adapter
_SPEAKER_LINE = re.compile(r"^(AGENT|CUSTOMER|SYSTEM)\s*:\s?(.*)$")
_TAG_LINE = re.compile(r"^\[(TRANSFER|END|TOOL_CALL|TOOL_RESULT)(?:\s+([A-Za-z0-9._:\-]+))?(?:\s+(\{.*\}))?\]$")


def transcript_text_to_record(text: str) -> dict:
    """Convert a plain transcript into a schema-v1 record dict.

    Format: header lines `key: value` (call_id, agent_id, agent_version, started_at,
    locale), a line `---`, then `AGENT: ...` / `CUSTOMER: ...` lines and optional
    tags `[TRANSFER]`, `[END]`, `[TOOL_CALL name {json-attrs}]`, `[TOOL_RESULT name {..}]`.
    Offsets are synthesized (1s per line) because plain text carries no timing."""
    header: dict[str, str] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines) and lines[i].strip() != "---":
        if ":" in lines[i]:
            k, v = lines[i].split(":", 1)
            header[k.strip()] = v.strip()
        i += 1
    events: list[dict] = []
    for line in lines[i + 1:]:
        line = line.strip()
        if not line:
            continue
        seq = len(events)
        base = {"event_id": f"e{seq}", "seq": seq, "offset_ms": seq * 1000}
        m = _SPEAKER_LINE.match(line)
        if m:
            events.append({**base, "type": "utterance", "speaker": m.group(1).lower(), "text": m.group(2)})
            continue
        t = _TAG_LINE.match(line)
        if t:
            tag, name, attrs = t.groups()
            etype = {"TRANSFER": "transfer", "END": "call_end", "TOOL_CALL": "tool_call", "TOOL_RESULT": "tool_result"}[tag]
            ev = {**base, "type": etype}
            if name:
                ev["name"] = name
            if attrs:
                ev["attributes"] = json.loads(attrs)
            events.append(ev)
            continue
        if events and events[-1].get("type") == "utterance":  # continuation line
            events[-1]["text"] += " " + line
    return {
        "schema_version": SCHEMA_VERSION,
        "call_id": header.get("call_id"),
        "agent_id": header.get("agent_id"),
        "agent_version": header.get("agent_version", "unknown"),
        "started_at": header.get("started_at"),
        "locale": header.get("locale", "und"),
        "events": events,
    }
