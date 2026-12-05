"""Mutation smoke test: do the tests actually catch invariant-breaking bugs?

Each mutation plants a deliberate bug in a temporary copy of the repository and
runs the test suite there. The mutation is "killed" if the suite fails. Usage:
    python scripts/mutation_smoke.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MUTATIONS = [
    ("I5: CRITICAL no longer forced to review", "src/voiceaudit/route.py",
     'if severity.name in cfg.always_review_severities:', 'if False:'),
    ("I2: finding id depends on run (non-deterministic)", "src/voiceaudit/engine.py",
     'key = "\\x1f".join([call_id,', 'import uuid; key = "\\x1f".join([uuid.uuid4().hex, call_id,'),
    ("I4: detector exception silently treated as clean", "src/voiceaudit/engine.py",
     "raise PolicyEvaluationError(policy.id, exc) from exc",
     "results.append(PolicyResult(policy.id, policy.version, PolicyStatus.EVALUATED)); continue"),
    ("I6: excerpts not redacted", "src/voiceaudit/engine.py",
     'out.append(f"[REDACTED:{kind}]")', 'out.append(text[a:b])'),
    ("I1: rejected records not recorded", "src/voiceaudit/pipeline.py",
     "dispositions[it.ordinal] = (Disposition.REJECTED.value, p.reason)", "pass"),
    ("Absence rule ignores gaps (guesses instead of abstaining)", "src/voiceaudit/detectors/rules.py",
     'if call.gap_in(0, hi):', 'if False:'),
    ("Exclusions ignored (negated warnings flagged)", "src/voiceaudit/detectors/base.py",
     "if any(x.search(text, s, e) for x in excludes):", "if False:"),
    # Note: removing only the compare-and-set clause is an *equivalent* mutant here,
    # because BEGIN IMMEDIATE already serializes read-then-write. The CAS is kept as
    # defence in depth (e.g. a Postgres port under READ COMMITTED). This mutation
    # removes both protections.
    ("I8: review without CAS and without write-locked transaction", [
        ("src/voiceaudit/review.py",
         "WHERE finding_id=? AND review_status=?\",\n                             (to_status, finding_id, cur))",
         "WHERE finding_id=?\",\n                             (to_status, finding_id))"),
        ("src/voiceaudit/store.py", 'self.db.execute("BEGIN IMMEDIATE")', 'self.db.execute("BEGIN")'),
    ]),
]


def main() -> int:
    survived = []
    for m in MUTATIONS:
        name, edits = (m[0], m[1]) if len(m) == 2 else (m[0], [m[1:]])
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "repo"
            shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", "out", "*.db", "__pycache__"))
            for rel, old, new in edits:
                f = dst / rel
                src = f.read_text()
                if src.count(old) != 1:
                    print(f"ERROR  {name}: anchor not found exactly once in {rel}")
                    return 2
                f.write_text(src.replace(old, new))
            env = {**os.environ, "PYTHONPATH": str(dst / "src"), "VOICEAUDIT_PROP_CASES": "60"}
            r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "."],
                               cwd=dst, env=env, capture_output=True, text=True, timeout=900)
            killed = r.returncode != 0
            tail = [l for l in r.stderr.splitlines() if l.startswith(("FAIL:", "ERROR:"))]
            print(f"{'KILLED ' if killed else 'SURVIVED'} {name}  ({len(tail)} failing tests)")
            if not killed:
                survived.append(name)
    print(f"\n{len(MUTATIONS) - len(survived)}/{len(MUTATIONS)} mutations killed")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
