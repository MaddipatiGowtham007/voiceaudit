
from __future__ import annotations

import json
from pathlib import Path

from .model import PolicyStatus
from .store import Store


def self_check(store: Store, run_id: str | None = None) -> dict:
    checks: dict[str, dict] = {}

    # I1: nothing silently stuck: no PENDING rows unless a run is still RUNNING/CRASHED
    pending = store.scalar("SELECT COUNT(*) FROM inbox WHERE state='PENDING'")
    checks["I1_no_unaccounted_pending"] = {"pending_rows": pending, "holds": pending == 0}
    if run_id:
        s = store.q("SELECT summary_json FROM runs WHERE run_id=?", (run_id,))
        cons = json.loads(s[0]["summary_json"])["conservation"] if s and s[0]["summary_json"] else None
        checks["I1_conservation_last_run"] = {**(cons or {}), "holds": bool(cons and cons["holds"])}

    # I2: finding ids unique (PK) AND no two findings share the same logical key
    dup = store.scalar("""SELECT COUNT(*) FROM (SELECT call_id, policy_id, policy_version, evidence_json, COUNT(*) c
                          FROM findings GROUP BY 1,2,3,4 HAVING c > 1)""")
    checks["I2_no_duplicate_findings"] = {"duplicate_groups": dup, "holds": dup == 0}

    # I3: every finding references a stored policy document with matching version and evidence
    orphan = store.scalar("""SELECT COUNT(*) FROM findings f LEFT JOIN policy_docs d
                             ON d.policy_key = f.policy_id || '@' || f.policy_version WHERE d.policy_key IS NULL""")
    no_evidence = 0
    bad_span = 0
    for r in store.q("SELECT evidence_json FROM findings"):
        ev = json.loads(r["evidence_json"])
        if not ev:
            no_evidence += 1
        for e in ev:
            if e["kind"] == "span" and not (0 <= e["start"] <= e["end"]):
                bad_span += 1
    checks["I3_traceable_findings"] = {"orphan_policy_refs": orphan, "without_evidence": no_evidence,
                                       "invalid_spans": bad_span, "holds": orphan == no_evidence == bad_span == 0}

    # I4: a CLEAN call has every policy EVALUATED or NOT_APPLICABLE, and no findings
    bad_clean = 0
    for r in store.q("SELECT call_id, snapshot_hash, policy_results_json FROM call_results WHERE outcome='CLEAN'"):
        prs = json.loads(r["policy_results_json"])
        if any(p["status"] not in (PolicyStatus.EVALUATED.value, PolicyStatus.NOT_APPLICABLE.value) for p in prs):
            bad_clean += 1
    clean_with_findings = store.scalar("""SELECT COUNT(*) FROM call_results c JOIN findings f
        ON f.call_id=c.call_id AND f.snapshot_hash=c.snapshot_hash WHERE c.outcome='CLEAN'""")
    snapshot_sizes = {r["snapshot_hash"]: r["n"] for r in store.q(
        "SELECT snapshot_hash, COUNT(*) n FROM snapshot_members GROUP BY snapshot_hash")}
    partial = 0
    for r in store.q("SELECT snapshot_hash, policy_results_json FROM call_results"):
        if len(json.loads(r["policy_results_json"])) != snapshot_sizes.get(r["snapshot_hash"], -1):
            partial += 1
    checks["I4_no_silent_success"] = {"clean_with_non_evaluated_policy": bad_clean,
                                      "clean_with_findings": clean_with_findings,
                                      "results_missing_policies": partial,
                                      "holds": bad_clean == clean_with_findings == partial == 0}

    # I5 (persisted view): CRITICAL findings are never OPEN without review
    crit_open = store.scalar("SELECT COUNT(*) FROM findings WHERE severity='CRITICAL' AND routing_reason IN ('DETERMINISTIC_RULE','MODEL_HIGH_CONFIDENCE')")
    checks["I5_critical_always_reviewed"] = {"critical_auto_open": crit_open, "holds": crit_open == 0}

    # I7: findings only ever come from a successfully audited call (never from a
    # rejected or dead-lettered record)
    orphan_f = store.scalar("""SELECT COUNT(*) FROM findings f LEFT JOIN call_results c
        ON c.call_id=f.call_id AND c.snapshot_hash=f.snapshot_hash WHERE c.call_id IS NULL""")
    checks["I7_findings_only_from_audited_calls"] = {"orphan_findings": orphan_f, "holds": orphan_f == 0}

    # I10-ish: raw payloads only where intended
    audited_payload = store.scalar("SELECT COUNT(*) FROM inbox WHERE state='AUDITED' AND payload IS NOT NULL")
    checks["I6_no_raw_payload_after_audit"] = {"audited_rows_with_payload": audited_payload, "holds": audited_payload == 0}
    return {"all_hold": all(c["holds"] for c in checks.values()), "checks": checks}


def _table(headers: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join("" if v is None else str(v) for v in r) + " |" for r in rows]
    return "\n".join(out)


def write_report(store: Store, summary: dict, out_dir: str | Path, extra: dict | None = None) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    run_id = summary["run_id"]
    checks = self_check(store, run_id)
    (out / "run_summary.json").write_text(json.dumps({**summary, "self_check": checks, **(extra or {})},
                                                     indent=2, sort_keys=True))
    by_policy = store.q("""SELECT policy_id, policy_version, severity, method,
        SUM(review_status='PENDING_REVIEW') pending, SUM(review_status='OPEN') open,
        SUM(review_status='CONFIRMED') confirmed, SUM(review_status='DISMISSED') dismissed, COUNT(*) total
        FROM findings GROUP BY 1,2,3,4 ORDER BY 3 DESC, 1""")
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    by_policy = sorted(by_policy, key=lambda r: (sev_order.get(r["severity"], 9), r["policy_id"]))
    queue = store.q("""SELECT finding_id, policy_id, severity, routing_reason, confidence, excerpts_json
        FROM findings WHERE review_status='PENDING_REVIEW'
        ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 ELSE 2 END, finding_id LIMIT 8""")
    call_reviews = store.q("SELECT substr(reason,1,instr(reason||':',':')-1) kind, COUNT(*) n FROM review_calls "
                           "WHERE status='PENDING_REVIEW' GROUP BY 1 ORDER BY 1")
    lines = [
        "# Voice-agent audit report",
        "",
        "> Policies are **synthetic examples**; `ABUSIVE-LANGUAGE` uses a **MOCK** model whose scores are not "
        "calibrated probabilities. Findings are detections for review, not ground truth.",
        "",
        f"- Run `{run_id}` · policy snapshot `{summary['snapshot_hash']}` · config `{summary['config_hash']}` · workers {summary['workers']}",
        f"- Records read {summary['records_read']} (blank lines skipped {summary['blank_lines']}), "
        f"recovered from crashed runs {summary['recovered_from_crashed_runs']}",
        f"- Wall time {summary['wall_seconds']} s · throughput {summary['throughput_calls_per_s']} audited calls/s · "
        f"engine latency p50/p95/p99 = {summary['engine_latency_ms']['p50']}/{summary['engine_latency_ms']['p95']}/"
        f"{summary['engine_latency_ms']['p99']} ms",
        "",
        "## Accounting (invariant I1)",
        "",
        _table(["Disposition", "Count"], [[k, v] for k, v in summary["dispositions"].items()]),
        "",
        f"Conservation `records_read == Σ dispositions == run_inputs rows`: "
        f"**{'holds' if summary['conservation']['holds'] else 'VIOLATED'}** "
        f"({summary['conservation']['records_read']} / {summary['conservation']['dispositions_total']} / "
        f"{summary['conservation']['run_inputs_rows']})",
        "",
        _table(["Reason", "Count"], [[k, v] for k, v in summary["disposition_reasons"].items()]),
        "",
        "## Call outcomes",
        "",
        _table(["Outcome", "Calls"], [[k, v] for k, v in summary["call_outcomes"].items()]),
        "",
        f"New findings this run: {summary['new_findings']} · model hits suppressed below confidence floor: "
        f"{summary['suppressed_low_confidence_hits']} · retries: {summary['retries']}",
        "",
        "## Findings by policy (all runs in this database)",
        "",
        _table(["Policy", "Ver", "Severity", "Method", "Pending review", "Open", "Confirmed", "Dismissed", "Total"],
               [[r["policy_id"], r["policy_version"], r["severity"], r["method"], r["pending"], r["open"],
                 r["confirmed"], r["dismissed"], r["total"]] for r in by_policy]),
        "",
        "## Call-level review queue",
        "",
        _table(["Reason", "Calls"], [[r["kind"], r["n"]] for r in call_reviews]) if call_reviews else "_empty_",
        "",
        "## Top of the finding review queue (redacted excerpts)",
        "",
    ]
    for r in queue:
        ex = json.loads(r["excerpts_json"])
        conf = f" conf={r['confidence']}" if r["confidence"] is not None else ""
        lines.append(f"- `{r['finding_id'][:12]}` **{r['policy_id']}** ({r['severity']}, {r['routing_reason']}{conf})")
        for e in ex[:2]:
            lines.append(f"  - {e}")
    lines += ["", "## Invariant self-check (re-derived from the database)", "",
              _table(["Check", "Holds", "Detail"],
                     [[k, "yes" if v["holds"] else "**NO**", json.dumps({x: y for x, y in v.items() if x != "holds"})]
                      for k, v in checks["checks"].items()])]
    if extra:
        lines += ["", "## Additional results", "", "```json", json.dumps(extra, indent=2, sort_keys=True), "```"]
    path = out / "report.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
