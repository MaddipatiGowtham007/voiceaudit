"""Test helpers: concise call builders and shared fixtures."""

from __future__ import annotations

import json
import random
from dataclasses import replace
from pathlib import Path

from voiceaudit.config import AuditConfig, load_config
from voiceaudit.ingest import Accepted, parse_obj
from voiceaudit.policy import PolicySnapshot, build_snapshot, load_policies

ROOT = Path(__file__).resolve().parents[2]
POLICY_DIR = ROOT / "config" / "policies"
CONFIG_PATH = ROOT / "config" / "audit.json"

_SNAP: PolicySnapshot | None = None


def snapshot() -> PolicySnapshot:
    global _SNAP
    if _SNAP is None:
        _SNAP = load_policies(POLICY_DIR)
    return _SNAP


def config(**pipeline) -> AuditConfig:
    cfg = load_config(CONFIG_PATH)
    if pipeline:
        cfg = replace(cfg, pipeline=replace(cfg.pipeline, **pipeline))
    return cfg


def single_policy(doc: dict) -> PolicySnapshot:
    return build_snapshot([(doc, "test")])


def policy_doc(pid: str) -> dict:
    for f in POLICY_DIR.glob("*.json"):
        d = json.loads(f.read_text())
        if d["id"] == pid:
            return d
    raise KeyError(pid)


def call(turns, call_id="c-1", started_at="2026-11-02T10:00:00+05:30", end=True, agent_id="agent-1", **kw) -> dict:
    """turns: list of ("agent"|"customer", text) or dicts (raw events)."""
    events = []
    for i, t in enumerate(turns):
        if isinstance(t, dict):
            ev = {"event_id": f"e{i}", "seq": i, "offset_ms": i * 1000, **t}
        else:
            sp, text = t[0], t[1]
            ev = {"event_id": f"e{i}", "seq": i, "offset_ms": i * 1000, "type": "utterance", "speaker": sp, "text": text}
            if len(t) > 2:
                ev["asr_confidence"] = t[2]
        events.append(ev)
    if end:
        n = len(events)
        events.append({"event_id": f"e{n}", "seq": n, "offset_ms": n * 1000, "type": "call_end"})
    rec = {"schema_version": 1, "call_id": call_id, "agent_id": agent_id, "agent_version": "1.0",
           "started_at": started_at, "locale": "en-IN", "events": events}
    rec.update(kw)
    return rec


def record(obj: dict, cfg: AuditConfig | None = None):
    res = parse_obj(obj, (cfg or config()).limits)
    assert isinstance(res, Accepted), res
    return res.record


OPENING = [("agent", "Hi, I'm Asha, a virtual assistant from Acme Credit."), ("customer", "ok"),
           ("agent", "This call is being recorded for quality purposes.")]


def jsonl(objs) -> list[bytes]:
    return [json.dumps(o).encode() for o in objs]


def rng(seed: int) -> random.Random:
    return random.Random(seed)
