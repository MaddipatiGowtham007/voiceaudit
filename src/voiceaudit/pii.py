
from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import NormText

KNOWN_KINDS = ("card", "aadhaar", "pan", "email", "phone", "long_digit_run")

_DIGIT_RUN = re.compile(r"(?<!\d)\d(?:[ \-.]?\d){8,22}(?!\d)")
_GROUP = re.compile(r"\d+")
_PAN = re.compile(r"\b[a-z]{3}[abcfghljpt][a-z]\d{4}[a-z]\b")
_EMAIL = re.compile(r"\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")

_V_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_V_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def verhoeff_valid(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _V_D[c][_V_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(payload: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = _V_D[c][_V_P[(i + 1) % 8][ord(ch) - 48]]
    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    return str(inv[c])


def luhn_check_digit(payload: str) -> str:
    for d in "0123456789":
        if luhn_valid(payload + d):
            return d
    raise AssertionError("unreachable")


def classify_digits(digits: str) -> str | None:
    n = len(digits)
    if n == 12 and digits[0] not in "01" and verhoeff_valid(digits):
        return "aadhaar"
    if 13 <= n <= 19 and luhn_valid(digits):
        return "card"
    if n == 10 and digits[0] in "6789":
        return "phone"
    if n == 12 and digits.startswith("91") and digits[2] in "6789":
        return "phone"
    if n >= 9:
        return "long_digit_run"
    return None


@dataclass(frozen=True, slots=True)
class PiiSpan:
    kind: str
    start: int  # normalized offsets
    end: int


def _digit_spans(text: str) -> list[PiiSpan]:
    spans: list[PiiSpan] = []
    for m in _DIGIT_RUN.finditer(text):
        run = m.group(0)
        digits = re.sub(r"\D", "", run)
        kind = classify_digits(digits)
        if kind not in (None, "long_digit_run"):
            spans.append(PiiSpan(kind, m.start(), m.end()))
            continue
        # The run may glue an identifier to neighbouring numbers ("... 1111 2 more").
        # Try contiguous group windows, longest first, for a checksum-valid identifier.
        groups = list(_GROUP.finditer(run))
        found = None
        if 1 < len(groups) <= 12:
            for width in range(len(groups) - 1, 0, -1):
                for i in range(0, len(groups) - width + 1):
                    g0, g1 = groups[i], groups[i + width - 1]
                    d = re.sub(r"\D", "", run[g0.start(): g1.end()])
                    k = classify_digits(d)
                    if k in ("card", "aadhaar"):
                        found = PiiSpan(k, m.start() + g0.start(), m.start() + g1.end())
                        break
                if found:
                    break
        if found:
            spans.append(found)
        elif kind == "long_digit_run":
            spans.append(PiiSpan(kind, m.start(), m.end()))
    return spans


def find_pii(text: str, kinds: tuple[str, ...] | frozenset[str]) -> list[PiiSpan]:
    """Find PII in *normalized* text. Returns non-overlapping spans sorted by start."""
    found: list[PiiSpan] = []
    if any(k in kinds for k in ("card", "aadhaar", "phone", "long_digit_run")):
        found.extend(s for s in _digit_spans(text) if s.kind in kinds)
    if "pan" in kinds:
        found.extend(PiiSpan("pan", m.start(), m.end()) for m in _PAN.finditer(text))
    if "email" in kinds:
        found.extend(PiiSpan("email", m.start(), m.end()) for m in _EMAIL.finditer(text))
    found.sort(key=lambda s: (s.start, -s.end))
    merged: list[PiiSpan] = []
    for s in found:
        if merged and s.start < merged[-1].end:
            continue
        merged.append(s)
    return merged


def redact(original: str, nt: NormText, kinds: tuple[str, ...]) -> str:
    """Replace every detected PII span in the ORIGINAL text with a placeholder."""
    spans = find_pii(nt.text, kinds)
    if not spans:
        return original
    pieces: list[str] = []
    pos = 0
    for s in spans:
        a, b = nt.to_orig(s.start, s.end)
        if a < pos:
            continue
        pieces.append(original[pos:a])
        pieces.append(f"[REDACTED:{s.kind}]")
        pos = b
    pieces.append(original[pos:])
    return "".join(pieces)
