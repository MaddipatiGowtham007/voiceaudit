"""Policy definitions, separated from the engine.

A policy is a versioned JSON document naming a detector kind and its params. The
registry validates every policy at load time (so misconfiguration fails before
auditing), and exposes an immutable snapshot whose hash is stamped on every run and
every finding (invariant I3: findings are traceable to the exact policy text)."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .detectors import Detector, PolicyError, build_detector
from .model import Severity

POLICY_ID_RE = re.compile(r"^[A-Z][A-Z0-9\-]{2,63}$")
_ALLOWED = {"id", "version", "title", "description", "severity", "provenance", "applies_to", "detector", "review"}


@dataclass(frozen=True)
class Policy:
    id: str
    version: int
    title: str
    severity: Severity
    provenance: str
    detector: Detector
    content_hash: str
    agent_ids: frozenset[str] | None = None
    locales: frozenset[str] | None = None
    review_always: bool = False

    def applies(self, agent_id: str, locale: str) -> bool:
        if self.agent_ids is not None and agent_id not in self.agent_ids:
            return False
        if self.locales is not None and locale not in self.locales:
            return False
        return True


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse_policy(doc: Any, source: str = "<memory>") -> Policy:
    def err(msg: str) -> PolicyError:
        return PolicyError(f"{source}: {msg}")

    if not isinstance(doc, dict):
        raise err("policy must be a JSON object")
    unknown = set(doc) - _ALLOWED
    if unknown:
        raise err(f"unknown keys {sorted(unknown)}")
    pid = doc.get("id")
    if not isinstance(pid, str) or not POLICY_ID_RE.match(pid):
        raise err("id must match ^[A-Z][A-Z0-9-]{2,63}$")
    ver = doc.get("version")
    if isinstance(ver, bool) or not isinstance(ver, int) or ver < 1:
        raise err("version must be a positive integer")
    title = doc.get("title")
    if not isinstance(title, str) or not title.strip():
        raise err("title is required")
    try:
        sev = Severity.parse(doc.get("severity"))
    except ValueError as exc:
        raise err(str(exc)) from None
    prov = doc.get("provenance")
    if not isinstance(prov, str) or not prov:
        raise err("provenance is required (e.g. 'synthetic-example')")
    det = doc.get("detector")
    if not isinstance(det, dict) or set(det) - {"kind", "params"}:
        raise err("detector must be {kind, params}")
    try:
        detector = build_detector(det.get("kind"), det.get("params", {}))
    except PolicyError as exc:
        raise err(str(exc)) from None
    applies = doc.get("applies_to") or {}
    if not isinstance(applies, dict) or set(applies) - {"agent_ids", "locales"}:
        raise err("applies_to may only contain agent_ids, locales")

    def opt_set(key: str) -> frozenset[str] | None:
        v = applies.get(key)
        if v is None:
            return None
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise err(f"applies_to.{key} must be a list of strings")
        return frozenset(v)

    review = doc.get("review") or {}
    if not isinstance(review, dict) or set(review) - {"always"}:
        raise err("review may only contain 'always'")
    return Policy(
        id=pid, version=ver, title=title, severity=sev, provenance=prov, detector=detector,
        content_hash=hashlib.sha256(_canon(doc).encode()).hexdigest()[:16],
        agent_ids=opt_set("agent_ids"), locales=opt_set("locales"),
        review_always=bool(review.get("always", False)),
    )


@dataclass(frozen=True)
class PolicySnapshot:
    policies: tuple[Policy, ...]
    snapshot_hash: str
    documents: tuple[tuple[str, str], ...]  # (policy key, canonical json) for storage

    def get(self, policy_id: str) -> Policy | None:
        for p in self.policies:
            if p.id == policy_id:
                return p
        return None


def build_snapshot(docs: list[tuple[Any, str]]) -> PolicySnapshot:
    policies = []
    seen: dict[str, str] = {}
    documents = []
    for doc, source in docs:
        p = parse_policy(doc, source)
        if p.id in seen:
            raise PolicyError(f"{source}: duplicate policy id {p.id} (also in {seen[p.id]})")
        seen[p.id] = source
        policies.append(p)
        documents.append((f"{p.id}@{p.version}", _canon(doc)))
    if not policies:
        raise PolicyError("no policies configured")
    policies.sort(key=lambda p: p.id)
    documents.sort()
    h = hashlib.sha256("\n".join(f"{p.id}@{p.version}:{p.content_hash}" for p in policies).encode()).hexdigest()[:16]
    return PolicySnapshot(tuple(policies), h, tuple(documents))


def load_policies(directory: str | Path) -> PolicySnapshot:
    d = Path(directory)
    files = sorted(d.glob("*.json"))
    docs = []
    for f in files:
        try:
            docs.append((json.loads(f.read_text(encoding="utf-8")), f.name))
        except json.JSONDecodeError as exc:
            raise PolicyError(f"{f.name}: invalid JSON: {exc}") from None
    return build_snapshot(docs)
