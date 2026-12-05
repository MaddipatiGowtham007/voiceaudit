
from __future__ import annotations

import json
import math
from pathlib import Path

from .store import Store


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float | None, float | None]:
    if n == 0:
        return None, None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)


def evaluate(store: Store, labels_path: str | Path, snapshot_hash: str, policy_ids: list[str],
             call_prefix: str | None = None) -> dict:
    labels: dict[str, set[str]] = {}
    with open(labels_path, encoding="utf-8") as fh:
        for line in fh:
            o = json.loads(line)
            labels[o["call_id"]] = set(o["violations"])
    pred: dict[str, set[str]] = {}
    for r in store.q("SELECT call_id, policy_id FROM findings WHERE snapshot_hash=?", (snapshot_hash,)):
        pred.setdefault(r["call_id"], set()).add(r["policy_id"])
    status: dict[str, dict[str, str]] = {}
    for r in store.q("SELECT call_id, policy_results_json FROM call_results WHERE snapshot_hash=?", (snapshot_hash,)):
        status[r["call_id"]] = {p["policy_id"]: p["status"] for p in json.loads(r["policy_results_json"])}

    per: dict[str, dict] = {}
    totals = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "abstain": 0}
    missing = 0
    for pid in policy_ids:
        c = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "abstain": 0}
        for call_id, lab in labels.items():
            if call_id not in status:
                missing += 1
                continue
            truth = pid in lab
            got = pid in pred.get(call_id, set())
            if not got and status[call_id].get(pid) == "INCONCLUSIVE":
                c["abstain"] += 1
            elif got and truth:
                c["tp"] += 1
            elif got:
                c["fp"] += 1
            elif truth:
                c["fn"] += 1
            else:
                c["tn"] += 1
        for k in totals:
            totals[k] += c[k]
        per[pid] = _metrics(c)
    return {"per_policy": per, "micro": _metrics(totals), "calls_labelled": len(labels),
            "label_pairs_without_audit_result": missing // max(1, len(policy_ids))}


def _metrics(c: dict) -> dict:
    tp, fp, fn = c["tp"], c["fp"], c["fn"]
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
    return {**c, "precision": _r(prec), "precision_ci95": wilson(tp, tp + fp),
            "recall": _r(rec), "recall_ci95": wilson(tp, tp + fn), "f1": _r(f1)}


def _r(v):
    return None if v is None else round(v, 4)
