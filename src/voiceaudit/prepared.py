
from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property

from .model import CallRecord, Event, EventType, Speaker
from .normalize import NormText, normalize


@dataclass(frozen=True)
class EvalContext:
    low_asr_threshold: float = 0.6
    redaction_kinds: tuple[str, ...] = ("card", "aadhaar", "pan", "email", "phone", "long_digit_run")
    fast_normalize: bool = True


class PreparedCall:
    def __init__(self, record: CallRecord, ctx: EvalContext):
        self.record = record
        self.ctx = ctx
        self.events: tuple[Event, ...] = record.events
        self._norm: dict[int, NormText] = {}
        seqs = [e.seq for e in self.events]
        # positions i such that a gap exists between events[i-1] and events[i]
        self.gap_before: frozenset[int] = frozenset(
            i for i in range(1, len(seqs)) if seqs[i] - seqs[i - 1] > 1
        )
        self.head_missing = bool(seqs) and seqs[0] > 0
        self.has_end = any(e.type is EventType.CALL_END for e in self.events)

    def norm(self, i: int) -> NormText:
        nt = self._norm.get(i)
        if nt is None:
            nt = normalize(self.events[i].text, fast_path=self.ctx.fast_normalize)
            self._norm[i] = nt
        return nt

    @cached_property
    def utterance_idx(self) -> dict[Speaker, list[int]]:
        out: dict[Speaker, list[int]] = {s: [] for s in Speaker}
        for i, e in enumerate(self.events):
            if e.type is EventType.UTTERANCE:
                out[e.speaker].append(i)
        return out

    def gap_in(self, lo: int, hi: int) -> bool:
        """True if any sequence gap lies strictly inside event positions [lo, hi]."""
        if lo <= 0 and self.head_missing:
            return True
        return any(lo < g <= hi for g in self.gap_before)

    def low_asr(self, i: int) -> bool:
        c = self.events[i].asr_confidence
        return c is not None and c < self.ctx.low_asr_threshold
