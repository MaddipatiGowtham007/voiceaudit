"""MOCK model detector.

This is NOT a trained classifier and its scores are NOT calibrated probabilities. It
is a deterministic weighted-lexicon logistic score that stands in for an ML/LLM
judge so the framework's confidence handling (suppression floor, human-review band)
can be exercised and tested end to end. Findings carry method=MOCK_MODEL so they are
never mistaken for rule results. A real model plugs in behind the same interface.
"""

from __future__ import annotations

import math
from typing import Any

from ..model import Hit, Method, PolicyStatus
from .base import Detector, DetectorResult, PolicyError, compile_patterns, find_matches, parse_speakers, register, span_ref


@register
class MockLexiconClassifier(Detector):
    kind = "mock_lexicon_classifier"
    version = "mock-1"
    method = Method.MOCK_MODEL
    allowed_params = frozenset({"speakers", "terms", "bias"})

    def __init__(self, params: dict[str, Any]):
        super().__init__(params)
        self.speakers = parse_speakers(params.get("speakers"), "speakers", ("agent",))
        terms = params.get("terms")
        if not isinstance(terms, list) or not terms:
            raise PolicyError("terms must be a non-empty list of {pattern, weight}")
        self.terms = []
        for t in terms:
            if not isinstance(t, dict) or set(t) != {"pattern", "weight"}:
                raise PolicyError("each term needs exactly {pattern, weight}")
            w = t["weight"]
            if isinstance(w, bool) or not isinstance(w, (int, float)) or not math.isfinite(w):
                raise PolicyError("term weight must be a finite number")
            self.terms.append((compile_patterns([t["pattern"]], "terms.pattern"), float(w)))
        b = params.get("bias", -3.0)
        if isinstance(b, bool) or not isinstance(b, (int, float)):
            raise PolicyError("bias must be a number")
        self.bias = float(b)

    def evaluate(self, call):
        hits = []
        for sp in self.speakers:
            for i in call.utterance_idx[sp]:
                z = self.bias
                spans = []
                for pats, w in self.terms:
                    m = find_matches(call, i, pats, ())
                    if m:
                        z += w
                        spans.append(m[0])
                if not spans:
                    continue
                score = 1.0 / (1.0 + math.exp(-z))
                spans.sort()
                hits.append(Hit(
                    evidence=tuple(span_ref(call, i, s, e) for s, e in spans),
                    detail="mock lexicon score",
                    confidence=round(score, 4),
                    min_asr_confidence=call.events[i].asr_confidence,
                ))
        return DetectorResult(PolicyStatus.EVALUATED, tuple(hits))
