
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .model import Severity

ROLES = ("AUDITOR", "REVIEWER", "ADMIN")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Limits:
    max_line_bytes: int = 1_048_576
    max_events: int = 2_000
    max_text_chars: int = 5_000


@dataclass(frozen=True)
class Routing:
    always_review_severities: tuple[str, ...] = ("CRITICAL",)
    model_confidence_floor: float = 0.35
    model_review_upper: float = 0.85
    low_asr_threshold: float = 0.6
    low_asr_to_review: bool = True
    inconclusive_to_review: bool = True
    clean_sample_rate: float = 0.01


@dataclass(frozen=True)
class Redaction:
    kinds: tuple[str, ...] = ("card", "aadhaar", "pan", "email", "phone")
    excerpt_context_chars: int = 60
    max_excerpt_chars: int = 240


@dataclass(frozen=True)
class Retention:
    retain_raw_transcripts: bool = False
    raw_transcript_hours: int = 24
    dead_letter_days: int = 30
    findings_days: int = 365


@dataclass(frozen=True)
class PipelineCfg:
    workers: int = 1
    batch_size: int = 256
    max_attempts: int = 3
    retry_backoff_ms: int = 2


@dataclass(frozen=True)
class Faults:
    """Deterministic fault injection, used by tests and the demo only.
    transient: call_id -> number of attempts that fail before success.
    permanent: call_ids that always fail."""

    transient: tuple[tuple[str, int], ...] = ()
    permanent: tuple[str, ...] = ()
    crash_after_batches: int | None = None


@dataclass(frozen=True)
class AuditConfig:
    limits: Limits = field(default_factory=Limits)
    routing: Routing = field(default_factory=Routing)
    redaction: Redaction = field(default_factory=Redaction)
    retention: Retention = field(default_factory=Retention)
    pipeline: PipelineCfg = field(default_factory=PipelineCfg)
    principals: tuple[tuple[str, str], ...] = ()
    faults: Faults = field(default_factory=Faults)

    def role_of(self, principal: str) -> str | None:
        for name, role in self.principals:
            if name == principal:
                return role
        return None

    def config_hash(self) -> str:
        blob = json.dumps(asdict(self), sort_keys=True, default=str).encode()
        return hashlib.sha256(blob).hexdigest()[:16]

    def with_overrides(self, **sections: Any) -> "AuditConfig":
        from dataclasses import replace

        return replace(self, **sections)


def _section(cls, data: dict[str, Any] | None, name: str):
    data = dict(data or {})
    known = {f for f in cls.__dataclass_fields__}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"{name}: unknown keys {sorted(unknown)}")
    for k, v in list(data.items()):
        if isinstance(v, list):
            data[k] = tuple(v)
    try:
        return cls(**data)
    except TypeError as exc:
        raise ConfigError(f"{name}: {exc}") from exc


def parse_config(data: dict[str, Any]) -> AuditConfig:
    allowed = {"limits", "routing", "redaction", "retention", "pipeline", "access", "faults", "comment"}
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"unknown top-level keys {sorted(unknown)}")
    principals_raw = (data.get("access") or {}).get("principals", {})
    for name, role in principals_raw.items():
        if role not in ROLES:
            raise ConfigError(f"principal {name!r} has unknown role {role!r}")
    faults_raw = dict(data.get("faults") or {})
    faults = Faults(
        transient=tuple(sorted((str(k), int(v)) for k, v in (faults_raw.get("transient") or {}).items())),
        permanent=tuple(sorted(str(x) for x in faults_raw.get("permanent") or [])),
        crash_after_batches=faults_raw.get("crash_after_batches"),
    )
    cfg = AuditConfig(
        limits=_section(Limits, data.get("limits"), "limits"),
        routing=_section(Routing, data.get("routing"), "routing"),
        redaction=_section(Redaction, data.get("redaction"), "redaction"),
        retention=_section(Retention, data.get("retention"), "retention"),
        pipeline=_section(PipelineCfg, data.get("pipeline"), "pipeline"),
        principals=tuple(sorted(principals_raw.items())),
        faults=faults,
    )
    validate_config(cfg)
    return cfg


def validate_config(cfg: AuditConfig) -> None:
    r = cfg.routing
    for s in r.always_review_severities:
        Severity.parse(s)
    if not 0.0 <= r.model_confidence_floor <= r.model_review_upper <= 1.0:
        raise ConfigError("routing: require 0 <= model_confidence_floor <= model_review_upper <= 1")
    if not 0.0 <= r.low_asr_threshold <= 1.0:
        raise ConfigError("routing: low_asr_threshold must be in [0,1]")
    if not 0.0 <= r.clean_sample_rate <= 1.0:
        raise ConfigError("routing: clean_sample_rate must be in [0,1]")
    p = cfg.pipeline
    if p.workers < 1 or p.batch_size < 1 or p.max_attempts < 1 or p.retry_backoff_ms < 0:
        raise ConfigError("pipeline: workers, batch_size, max_attempts must be >= 1")
    lim = cfg.limits
    if min(lim.max_line_bytes, lim.max_events, lim.max_text_chars) < 1:
        raise ConfigError("limits must be positive")
    from .pii import KNOWN_KINDS

    bad = set(cfg.redaction.kinds) - set(KNOWN_KINDS)
    if bad:
        raise ConfigError(f"redaction: unknown kinds {sorted(bad)}")


def load_config(path: str | Path) -> AuditConfig:
    with open(path, "r", encoding="utf-8") as fh:
        return parse_config(json.load(fh))
