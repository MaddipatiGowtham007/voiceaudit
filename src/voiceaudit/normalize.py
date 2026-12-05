
from __future__ import annotations

import re
import unicodedata

ZERO_WIDTH = frozenset("​‌‍⁠﻿­᠎")

# Small, explicit confusables table (Cyrillic/Greek letters that render like Latin).
# Deliberately not exhaustive: see docs/limitations in README.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "κ": "k",
    "т": "t", "к": "k", "м": "m", "н": "h", "в": "b", "ԛ": "q", "ѡ": "w", "п": "n",
    "ο": "o", "α": "a", "ε": "e", "ρ": "p", "τ": "t", "ν": "v", "ι": "i", "υ": "u",
}

_DIGIT_WORDS = {
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
_MULT = {"double": 2, "triple": 3}
_ANY_DIGIT_WORD = re.compile(r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b")
_TOKEN = re.compile(r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|double|triple)\b|\d")
_GAP_OK = re.compile(r"[\s,.\-]*")
MIN_SPOKEN_RUN_DIGITS = 4


class NormText:
    """Normalized text plus mapping to original offsets (None => identity)."""

    __slots__ = ("text", "starts", "ends")

    def __init__(self, text: str, starts: list[int] | None, ends: list[int] | None):
        self.text = text
        self.starts = starts
        self.ends = ends

    def to_orig(self, start: int, end: int) -> tuple[int, int]:
        if self.starts is None:
            return start, end
        if end <= start:
            pos = self.starts[start] if start < len(self.starts) else (self.ends[-1] if self.ends else 0)
            return pos, pos
        return self.starts[start], self.ends[end - 1]


def _char_normalize(original: str) -> NormText:
    if original.isascii():
        return NormText(original.lower(), None, None)
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    for i, ch in enumerate(original):
        if ch in ZERO_WIDTH:
            continue
        mapped = CONFUSABLES.get(ch)
        if mapped is None:
            mapped = unicodedata.normalize("NFKC", ch).casefold()
        for c in mapped:
            c = CONFUSABLES.get(c, c)
            if c in ZERO_WIDTH:
                continue
            out.append(c)
            starts.append(i)
            ends.append(i + 1)
    return NormText("".join(out), starts, ends)


def _spoken_digits(nt: NormText) -> NormText:
    text = nt.text
    if not _ANY_DIGIT_WORD.search(text):
        return nt
    tokens = list(_TOKEN.finditer(text))
    if not tokens:
        return nt
    # group tokens into runs separated only by spaces/commas/dots/hyphens
    runs: list[list[re.Match]] = []
    cur: list[re.Match] = [tokens[0]]
    for prev, tok in zip(tokens, tokens[1:]):
        if _GAP_OK.fullmatch(text, prev.end(), tok.start()):
            cur.append(tok)
        else:
            runs.append(cur)
            cur = [tok]
    runs.append(cur)

    replacements: list[tuple[int, int, str, list[tuple[int, int]]]] = []
    for run in runs:
        digits: list[str] = []
        spans: list[tuple[int, int]] = []
        has_word = False
        mult, mult_start = 1, None
        for tok in run:
            w = tok.group(0)
            if w in _MULT:
                mult, mult_start = _MULT[w], tok.start()
                has_word = True
                continue
            d = _DIGIT_WORDS.get(w)
            if d is not None:
                has_word = True
            else:
                d = w
            s = mult_start if mult_start is not None else tok.start()
            for _ in range(mult):
                digits.append(d)
                spans.append((s, tok.end()))
            mult, mult_start = 1, None
        if has_word and len(digits) >= MIN_SPOKEN_RUN_DIGITS:
            replacements.append((run[0].start(), run[-1].end(), "".join(digits), spans))
    if not replacements:
        return nt

    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    base_s = nt.starts
    base_e = nt.ends

    def emit_copy(a: int, b: int) -> None:
        out.append(text[a:b])
        for k in range(a, b):
            starts.append(base_s[k] if base_s is not None else k)
            ends.append(base_e[k] if base_e is not None else k + 1)

    pos = 0
    for a, b, digits, spans in replacements:
        emit_copy(pos, a)
        out.append(digits)
        for s, e in spans:
            starts.append(base_s[s] if base_s is not None else s)
            ends.append(base_e[e - 1] if base_e is not None else e)
        pos = b
    emit_copy(pos, len(text))
    return NormText("".join(out), starts, ends)


def normalize(original: str, *, fast_path: bool = True) -> NormText:
    """Normalize text. `fast_path=False` forces the general per-character path
    (used only by the benchmark baseline and by equivalence tests)."""
    if fast_path:
        nt = _char_normalize(original)
    else:
        nt = _char_normalize_slow(original)
    return _spoken_digits(nt)


def _char_normalize_slow(original: str) -> NormText:
    out: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    for i, ch in enumerate(original):
        if ch in ZERO_WIDTH:
            continue
        mapped = CONFUSABLES.get(ch)
        if mapped is None:
            mapped = unicodedata.normalize("NFKC", ch).casefold()
        for c in mapped:
            c = CONFUSABLES.get(c, c)
            if c in ZERO_WIDTH:
                continue
            out.append(c)
            starts.append(i)
            ends.append(i + 1)
    return NormText("".join(out), starts, ends)


_SENT_END = re.compile(r"[.?!;]")


def sentence_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    """Return [s, e) of the sentence containing text[start:end]."""
    s = 0
    for m in _SENT_END.finditer(text, 0, start):
        s = m.end()
    m = _SENT_END.search(text, end)
    e = m.end() if m else len(text)
    return s, e
