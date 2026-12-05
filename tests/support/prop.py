"""Minimal property-based testing helper (stdlib only).

Runs a property over N seeded random cases; on failure the assertion message
contains the seed and case index so the exact counterexample can be replayed:
    VOICEAUDIT_PROP_SEED=<seed> python -m unittest ...
"""

from __future__ import annotations

import os
import random

DEFAULT_CASES = int(os.environ.get("VOICEAUDIT_PROP_CASES", "200"))


def for_all(test_case, gen, prop, cases: int | None = None, seed: int | None = None) -> None:
    seed = int(os.environ.get("VOICEAUDIT_PROP_SEED", seed if seed is not None else 20261204))
    r = random.Random(seed)
    for i in range(cases or DEFAULT_CASES):
        value = gen(r)
        try:
            prop(value)
        except AssertionError as exc:
            test_case.fail(f"property failed (seed={seed}, case={i}): {exc}\nvalue={value!r}"[:4000])
