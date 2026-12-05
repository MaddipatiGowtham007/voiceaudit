
from __future__ import annotations

import json
import math
import sys
import threading
import time
from typing import IO, Any

ALLOWED_FIELDS = frozenset({
    "run_id", "call_id", "policy_id", "reason", "disposition", "attempts", "error", "count",
    "records", "findings", "seconds", "workers", "batch", "snapshot_hash", "config_hash",
    "recovered", "crashed_runs", "actor", "role", "action", "target", "allowed", "source", "line_no",
    "removed",
})


class JsonLogger:
    def __init__(self, stream: IO[str] | None = None, level: str = "INFO"):
        self.stream = stream if stream is not None else sys.stderr
        self.lock = threading.Lock()
        self.quiet = level == "QUIET"

    def event(self, name: str, **fields: Any) -> None:
        bad = set(fields) - ALLOWED_FIELDS
        if bad:  # programming error: refuse rather than risk logging content
            raise ValueError(f"log fields not allow-listed: {sorted(bad)}")
        if self.quiet:
            return
        rec = {"ts": round(time.time(), 3), "event": name, **fields}
        line = json.dumps(rec, sort_keys=True, default=str)
        with self.lock:
            self.stream.write(line + "\n")
            self.stream.flush()


def percentile(sorted_values: list[float], p: float) -> float | None:
    """Nearest-rank percentile on a pre-sorted list."""
    if not sorted_values:
        return None
    k = max(0, min(len(sorted_values) - 1, math.ceil(p / 100.0 * len(sorted_values)) - 1))
    return sorted_values[k]
