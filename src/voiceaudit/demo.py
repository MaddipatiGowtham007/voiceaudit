"""End-to-end demonstration (the `make run` target).

Every step prints what it demonstrates; the process exits non-zero if any invariant
check fails, so the one-command run is itself a verification."""

from __future__ import annotations

import json
import shutil
import time
from dataclasses import replace
from pathlib import Path

from .config import Faults, load_config
from .evaluate import evaluate
from .ingest import Accepted, parse_line
from .baseline import naive_flags
from .obs import JsonLogger
from .pipeline import Pipeline, SimulatedCrash
from .policy import load_policies
from .report import self_check, write_report
from .review import AccessDenied, ReviewService, purge
from .store import Store
from .synth import MALFORMED_LINES, write_dataset


def _say(msg: str) -> None:
    print(f"[demo] {msg}", flush=True)


def _naive_eval(calls: Path, labels: Path, cfg, policy_ids) -> dict:
    lab = {}
    for line in labels.read_text().splitlines():
        o = json.loads(line)
        lab[o["call_id"]] = set(o["violations"])
    tp = fp = fn = 0
    for raw in calls.read_bytes().splitlines():
        p = parse_line(raw, cfg.limits)
        if not isinstance(p, Accepted) or p.record.call_id not in lab:
            continue
        got = naive_flags(p.record)
        truth = lab[p.record.call_id]
        for pid in policy_ids:
            tp += pid in got and pid in truth
            fp += pid in got and pid not in truth
            fn += pid not in got and pid in truth
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(prec, 4) if prec else prec,
            "recall": round(rec, 4) if rec else rec}


def run_demo(out: Path, policies: Path, config: Path, workers: int, scale: float) -> int:
    t_start = time.perf_counter()
    out.mkdir(parents=True, exist_ok=True)
    for child in out.iterdir():  # clear contents, not the dir itself (it may be a mounted volume)
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()
    data = out / "data"
    data.mkdir(parents=True)
    snap = load_policies(policies)
    cfg = load_config(config)
    cfg = replace(cfg, pipeline=replace(cfg.pipeline, workers=workers))
    ids = [p.id for p in snap.policies]
    _say(f"loaded {len(ids)} policies (snapshot {snap.snapshot_hash}); workers={workers}")

    n_in, n_ho, n_adv = int(4000 * scale), int(1500 * scale), int(600 * scale)
    write_dataset(str(data / "in_sample.jsonl"), str(data / "in_sample.labels.jsonl"), n_in, 101, "in_sample")
    write_dataset(str(data / "held_out.jsonl"), str(data / "held_out.labels.jsonl"), n_ho, 202, "held_out")
    write_dataset(str(data / "adversarial.jsonl"), str(data / "adversarial.labels.jsonl"), n_adv, 303, "in_sample", True)
    _say(f"generated SYNTHETIC data: {n_in} in-sample, {n_ho} held-out, {n_adv} adversarial calls")

    # a messy "stream": real records + malformed lines + replays + one conflicting resubmission
    lines = (data / "in_sample.jsonl").read_bytes().splitlines()
    first = json.loads(lines[0])
    first["events"][0]["text"] += " (edited)"
    stream = lines + list(MALFORMED_LINES) + lines[:200] + [json.dumps(first).encode(), b"", b"   "]
    (data / "stream.jsonl").write_bytes(b"\n".join(stream) + b"\n")

    db = out / "audit.db"
    log = open(out / "audit.log", "w", encoding="utf-8")
    store = Store(db)
    pipe = Pipeline(store, snap, cfg, JsonLogger(log))
    s1 = pipe.run([data / "stream.jsonl"])
    _say(f"run 1 (stream): read={s1['records_read']} dispositions={s1['dispositions']} "
         f"conservation={'OK' if s1['conservation']['holds'] else 'VIOLATED'} wall={s1['wall_seconds']}s "
         f"({s1['throughput_calls_per_s']} calls/s)")
    s2 = pipe.run([data / "stream.jsonl"])
    replay_ok = s2["new_findings"] == 0 and s2["dispositions"].get("AUDITED", 0) == 0
    _say(f"run 2 (exact replay): new_findings={s2['new_findings']} dispositions={s2['dispositions']} -> "
         f"idempotent={'OK' if replay_ok else 'VIOLATED'}")
    s3 = pipe.run([data / "held_out.jsonl", data / "adversarial.jsonl"])
    _say(f"run 3 (held-out + adversarial): outcomes={s3['call_outcomes']}")

    quality = {}
    for name in ("in_sample", "held_out", "adversarial"):
        ev = evaluate(store, data / f"{name}.labels.jsonl", snap.snapshot_hash, ids)
        naive = _naive_eval(data / f"{name}.jsonl", data / f"{name}.labels.jsonl", cfg, ids)
        quality[name] = {"engine_micro": ev["micro"], "naive_keyword_baseline_micro": naive,
                         "per_policy_recall": {k: v["recall"] for k, v in ev["per_policy"].items()},
                         "per_policy_precision": {k: v["precision"] for k, v in ev["per_policy"].items()}}
        m = ev["micro"]
        _say(f"quality[{name}] (vs synthetic labels): engine P={m['precision']} R={m['recall']} "
             f"abstain={m['abstain']} | naive keyword P={naive['precision']} R={naive['recall']}")

    # ---- review workflow + access control
    svc = ReviewService(store, cfg)
    queue = svc.list_findings("reviewer", "PENDING_REVIEW", 2)
    review = {}
    if queue:
        review["decided"] = svc.decide("reviewer", queue[0]["finding_id"], "confirm", "verified against transcript")
    try:
        svc.decide("auditor", queue[1]["finding_id"] if len(queue) > 1 else "x", "dismiss")
        review["auditor_decide"] = "ALLOWED (unexpected)"
    except AccessDenied:
        review["auditor_decide"] = "denied as expected"
    review["access_log_rows"] = store.scalar("SELECT COUNT(*) FROM access_log")
    review["retention"] = purge(store, cfg, "admin")
    _say(f"review: {review}")

    # ---- failure handling: retries, dead letter, crash + recovery (separate database)
    fdb = out / "faults.db"
    calls = (data / "held_out.jsonl").read_bytes().splitlines()[:300]
    ids_f = [json.loads(c)["call_id"] for c in calls]
    fpath = data / "faults.jsonl"
    fpath.write_bytes(b"\n".join(calls) + b"\n")
    fcfg = replace(cfg, faults=Faults(transient=((ids_f[3], 2),), permanent=(ids_f[5],), crash_after_batches=1),
                   pipeline=replace(cfg.pipeline, batch_size=100))
    fstore = Store(fdb)
    crashed = False
    try:
        Pipeline(fstore, snap, fcfg).run([fpath])
    except SimulatedCrash:
        crashed = True
    pending_after_crash = fstore.scalar("SELECT COUNT(*) FROM inbox WHERE state='PENDING'")
    rcfg = replace(fcfg, faults=replace(fcfg.faults, crash_after_batches=None))
    fs = Pipeline(fstore, snap, rcfg).run([fpath])
    faults = {"simulated_crash": crashed, "pending_rows_left_by_crash": pending_after_crash,
              "recovered_on_restart": fs["recovered_from_crashed_runs"], "crashed_runs_detected": fs["crashed_runs_detected"],
              "recovery_dispositions": fs["recovery_dispositions"],
              "retries": fs["retries"], "input_dispositions_after_restart": fs["dispositions"],
              "dead_letter_rows": [dict(r) for r in fstore.q(
                  "SELECT call_id, last_error, attempts FROM inbox WHERE state='DEAD_LETTER'")],
              "transient_fault_call_audited": fstore.scalar(
                  "SELECT state FROM inbox WHERE call_id=?", (ids_f[3],)) == "AUDITED",
              "self_check_all_hold": self_check(fstore)["all_hold"]}
    _say(f"faults: {faults}")

    # ---- invariant self-check + report
    checks = self_check(store, s3["run_id"])
    log.close()
    leaked = _scan_for_pii(out, data)
    total = round(time.perf_counter() - t_start, 2)
    extra = {"replay_run": {"new_findings": s2["new_findings"], "dispositions": s2["dispositions"], "idempotent": replay_ok},
             "quality_vs_synthetic_labels": quality, "review_demo": review, "fault_demo": faults,
             "pii_canary_scan": leaked, "demo_total_seconds": total}
    report = write_report(store, s1, out, extra)
    ok = (checks["all_hold"] and replay_ok and s1["conservation"]["holds"] and faults["self_check_all_hold"]
          and faults["crashed_runs_detected"] and not leaked["leaks"] and s3["conservation"]["holds"])
    _say(f"invariant self-check: {'ALL HOLD' if checks['all_hold'] else 'FAILED'}; "
         f"PII leak scan of stored excerpts and log: {'clean' if not leaked['leaks'] else leaked}")
    _say(f"report: {report}  (total {total}s)")
    return 0 if ok else 3


def _scan_for_pii(out: Path, data: Path) -> dict:
    """Plant-free canary scan: every full card/Aadhaar the generator put in agent or
    customer speech must not appear (digits only) in the DB text columns, log, or report."""
    import re
    import sqlite3

    from .pii import classify_digits

    secrets: set[str] = set()
    for f in data.glob("*.jsonl"):
        if f.name.endswith("labels.jsonl"):
            continue
        for m in re.finditer(rb"(?<!\d)\d(?:[ \-]?\d){11,18}(?!\d)", f.read_bytes()):
            d = re.sub(rb"\D", b"", m.group(0)).decode()
            if classify_digits(d) in ("card", "aadhaar"):
                secrets.add(d)
    blobs = []
    con = sqlite3.connect(out / "audit.db")
    for (ex,) in con.execute("SELECT excerpts_json FROM findings"):
        blobs.append(ex)
    for (p,) in con.execute("SELECT payload FROM inbox WHERE payload IS NOT NULL AND state='AUDITED'"):
        blobs.append(p)
    con.close()
    for name in ("audit.log",):
        blobs.append((out / name).read_text(encoding="utf-8"))
    # join digit groups split by single separators so "4111-1111 1111" still matches
    hay = "\n".join(re.sub(r"(?<=\d)[ \-.](?=\d)", "", b) for b in blobs)
    leaks = sorted(s for s in secrets if s in hay)
    return {"secrets_checked": len(secrets), "leaks": leaks[:5]}
