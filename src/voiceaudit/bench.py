

from __future__ import annotations

import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import __version__
from .baseline import naive_flags
from .config import AuditConfig, PipelineCfg
from .engine import audit_call
from .ingest import Accepted, parse_line
from .pipeline import Pipeline
from .policy import PolicySnapshot
from .store import Store
from .synth import Generator


def environment() -> dict:
    cpu = platform.processor() or ""
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    mem = None
    try:
        with open("/proc/meminfo") as fh:
            mem = round(int(fh.readline().split()[1]) / 1024 / 1024, 1)
    except (OSError, ValueError, IndexError):
        pass
    commit = None
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                                timeout=5).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        pass
    import sqlite3
    return {"python": sys.version.split()[0], "implementation": platform.python_implementation(),
            "os": platform.platform(), "cpu": cpu, "logical_cpus": os.cpu_count(), "mem_gb": mem,
            "sqlite": sqlite3.sqlite_version, "voiceaudit": __version__, "git_commit": commit,
            "in_container": Path("/.dockerenv").exists()}


def _stats(xs: list[float]) -> dict:
    xs = sorted(xs)
    q = statistics.quantiles(xs, n=4) if len(xs) >= 2 else [xs[0], xs[0], xs[0]]
    return {"median": round(statistics.median(xs), 4), "iqr": [round(q[0], 4), round(q[2], 4)],
            "min": round(xs[0], 4), "max": round(xs[-1], 4), "n": len(xs)}


def _dataset(n: int, seed: int, family: str = "in_sample") -> tuple[list[bytes], list[list[str]]]:
    g = Generator(seed, family)
    lines, labels = [], []
    for i in range(n):
        rec, lab = g.call(i)
        lines.append(json.dumps(rec).encode())
        labels.append(lab)
    return lines, labels


def bench_engine(snapshot: PolicySnapshot, cfg: AuditConfig, n: int, repeats: int, seed: int) -> dict:
    lines, _ = _dataset(n, seed)
    recs = [p.record for p in (parse_line(l, cfg.limits) for l in lines) if isinstance(p, Accepted)]
    out = {}
    for label, fast in (("optimized_fast_path", True), ("baseline_no_fast_path", False)):
        rates, per_call = [], []
        for k in range(repeats + 1):
            t0 = time.perf_counter()
            for r in recs:
                audit_call(r, snapshot, cfg, fast_normalize=fast)
            dt = time.perf_counter() - t0
            if k:  # first iteration is warm-up
                rates.append(len(recs) / dt)
                per_call.append(dt / len(recs) * 1000)
        out[label] = {"calls_per_s": _stats(rates), "mean_ms_per_call": _stats(per_call)}
    t0 = time.perf_counter()
    for r in recs:
        naive_flags(r)
    out["naive_keyword_baseline_calls_per_s"] = round(len(recs) / (time.perf_counter() - t0), 1)
    out["calls"] = len(recs)
    out["mean_events_per_call"] = round(sum(len(r.events) for r in recs) / len(recs), 1)
    return out


def bench_pipeline(snapshot: PolicySnapshot, cfg: AuditConfig, n: int, repeats: int, seed: int,
                   workers: list[int], storage: list[str]) -> dict:
    lines, _ = _dataset(n, seed)
    res: dict = {}
    with tempfile.TemporaryDirectory() as td:
        data = Path(td) / "calls.jsonl"
        data.write_bytes(b"\n".join(lines) + b"\n")
        for st in storage:
            for w in workers:
                c = cfg.with_overrides(pipeline=PipelineCfg(workers=w, batch_size=cfg.pipeline.batch_size,
                                                            max_attempts=cfg.pipeline.max_attempts,
                                                            retry_backoff_ms=cfg.pipeline.retry_backoff_ms))
                walls, rates, p95, p99 = [], [], [], []
                for k in range(repeats + 1):
                    dbp = ":memory:" if st == "memory" else str(Path(td) / f"b{st}{w}{k}.db")
                    store = Store(dbp)
                    t0 = time.perf_counter()
                    s = Pipeline(store, snapshot, c).run([data])
                    wall = time.perf_counter() - t0
                    store.close()
                    assert s["conservation"]["holds"], "conservation violated during benchmark"
                    if k:
                        walls.append(wall)
                        rates.append(s["dispositions"].get("AUDITED", 0) / wall)
                        p95.append(s["engine_latency_ms"]["p95"])
                        p99.append(s["engine_latency_ms"]["p99"])
                res[f"{st}_workers{w}"] = {"wall_s": _stats(walls), "calls_per_s": _stats(rates),
                                           "engine_p95_ms": _stats(p95), "engine_p99_ms": _stats(p99)}
    res["calls"] = n
    return res


def run_benchmarks(snapshot: PolicySnapshot, cfg: AuditConfig, out_path: str | Path, *, engine_calls: int,
                   pipeline_calls: int, day_calls: int, repeats: int, workers: list[int], seed: int = 7) -> dict:
    result = {"environment": environment(), "seed": seed, "repeats": repeats,
              "policies": len(snapshot.policies), "snapshot_hash": snapshot.snapshot_hash}
    print(f"[bench] engine micro-benchmark: {engine_calls} calls x {repeats}", flush=True)
    result["engine"] = bench_engine(snapshot, cfg, engine_calls, repeats, seed)
    print(f"[bench] pipeline: {pipeline_calls} calls x {repeats}, workers {workers}", flush=True)
    result["pipeline"] = bench_pipeline(snapshot, cfg, pipeline_calls, repeats, seed, workers, ["file", "memory"])
    if day_calls:
        wmax = max(workers)
        print(f"[bench] one simulated day: {day_calls} calls, workers={wmax}, file-backed SQLite", flush=True)
        result["one_day"] = bench_pipeline(snapshot, cfg, day_calls, 1, seed + 1, [wmax], ["file"])
        med = result["one_day"][f"file_workers{wmax}"]["wall_s"]["median"]
        # sustained capacity (calls/day) divided by the 100k/day requirement
        result["one_day"]["capacity_multiple_of_100k_per_day"] = round(day_calls / med * 86400 / 100_000, 1) if med else None
    Path(out_path).write_text(json.dumps(result, indent=2, sort_keys=True))
    return result
