"""Command-line interface. `python -m voiceaudit --help`."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from .config import ConfigError, load_config
from .detectors import PolicyError
from .ingest import transcript_text_to_record
from .obs import JsonLogger
from .pipeline import Pipeline, PipelineBusy
from .policy import load_policies
from .report import self_check, write_report
from .review import AccessDenied, InvalidTransition, ReviewService, purge
from .store import PolicyVersionError, Store

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICIES = ROOT / "config" / "policies"
DEFAULT_CONFIG = ROOT / "config" / "audit.json"


def _load(args) -> tuple:
    cfg = load_config(args.config)
    if getattr(args, "workers", None):
        cfg = replace(cfg, pipeline=replace(cfg.pipeline, workers=args.workers))
    return load_policies(args.policies), cfg


def _logger(path: str | None) -> JsonLogger:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        return JsonLogger(open(path, "a", encoding="utf-8"))
    return JsonLogger()


def cmd_validate(args) -> int:
    snap = load_policies(args.policies)
    load_config(args.config)
    for p in snap.policies:
        print(f"ok  {p.id + '@' + str(p.version):<24} {p.severity.name:<8} {p.detector.kind:<24} {p.title}")
    print(f"snapshot {snap.snapshot_hash}: {len(snap.policies)} policies valid")
    return 0


def cmd_generate(args) -> int:
    from .synth import MALFORMED_LINES, write_dataset

    write_dataset(args.out, args.labels, args.n, args.seed, args.family, args.adversarial)
    if args.malformed:
        with open(args.out, "ab") as fh:
            for line in MALFORMED_LINES:
                fh.write(line + b"\n")
    print(f"wrote {args.n} synthetic calls to {args.out} (labels: {args.labels})")
    return 0


def cmd_run(args) -> int:
    snap, cfg = _load(args)
    store = Store(args.db)
    summary = Pipeline(store, snap, cfg, _logger(args.log)).run(args.input)
    if args.report_dir:
        write_report(store, summary, args.report_dir)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["conservation"]["holds"] else 3


def cmd_convert(args) -> int:
    with open(args.out, "w", encoding="utf-8") as out:
        for f in args.files:
            out.write(json.dumps(transcript_text_to_record(Path(f).read_text(encoding="utf-8"))) + "\n")
    print(f"converted {len(args.files)} transcript(s) to {args.out}")
    return 0


def cmd_review(args) -> int:
    cfg = load_config(args.config)
    svc = ReviewService(Store(args.db), cfg)
    try:
        if args.action == "list":
            for f in svc.list_findings(args.as_, args.status, args.limit):
                print(json.dumps(f, ensure_ascii=False))
        elif args.action == "calls":
            for c in svc.list_calls(args.as_, args.limit):
                print(json.dumps(c))
        elif args.action == "decide":
            print(json.dumps(svc.decide(args.as_, args.finding_id, args.decision, args.note or "")))
        elif args.action == "reopen":
            print(json.dumps(svc.reopen(args.as_, args.finding_id, args.note or "")))
    except AccessDenied as exc:
        print(f"access denied: {exc}", file=sys.stderr)
        return 4
    except (InvalidTransition, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_purge(args) -> int:
    cfg = load_config(args.config)
    try:
        print(json.dumps(purge(Store(args.db), cfg, args.as_)))
    except AccessDenied as exc:
        print(f"access denied: {exc}", file=sys.stderr)
        return 4
    return 0


def cmd_self_check(args) -> int:
    res = self_check(Store(args.db))
    print(json.dumps(res, indent=2))
    return 0 if res["all_hold"] else 3


def cmd_evaluate(args) -> int:
    from .evaluate import evaluate

    snap = load_policies(args.policies)
    res = evaluate(Store(args.db), args.labels, snap.snapshot_hash, [p.id for p in snap.policies])
    print(json.dumps(res, indent=2))
    return 0


def cmd_bench(args) -> int:
    from .bench import run_benchmarks

    snap, cfg = _load(args)
    res = run_benchmarks(snap, cfg, args.out, engine_calls=args.engine_calls, pipeline_calls=args.pipeline_calls,
                         day_calls=args.day_calls, repeats=args.repeats,
                         workers=[int(w) for w in args.workers_list.split(",")])
    print(json.dumps({k: v for k, v in res.items() if k != "environment"}, indent=2)[:4000])
    print(f"full results: {args.out}")
    return 0


def cmd_demo(args) -> int:
    from .demo import run_demo

    return run_demo(Path(args.out), Path(args.policies), Path(args.config), args.workers, args.scale)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="voiceaudit", description="Policy-driven audit of voice-agent calls")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, db=False):
        sp.add_argument("--policies", default=str(DEFAULT_POLICIES))
        sp.add_argument("--config", default=str(DEFAULT_CONFIG))
        if db:
            sp.add_argument("--db", required=True)

    s = sub.add_parser("validate-policies", help="validate policy + config files")
    common(s)
    s.set_defaults(fn=cmd_validate)

    s = sub.add_parser("generate", help="write a SYNTHETIC labelled dataset")
    s.add_argument("--out", required=True)
    s.add_argument("--labels", required=True)
    s.add_argument("--n", type=int, default=1000)
    s.add_argument("--seed", type=int, default=1)
    s.add_argument("--family", choices=["in_sample", "held_out"], default="in_sample")
    s.add_argument("--adversarial", action="store_true")
    s.add_argument("--malformed", action="store_true", help="append malformed lines")
    s.set_defaults(fn=cmd_generate)

    s = sub.add_parser("run", help="audit JSONL call files")
    common(s, db=True)
    s.add_argument("--input", nargs="+", required=True)
    s.add_argument("--workers", type=int)
    s.add_argument("--report-dir")
    s.add_argument("--log")
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("convert-transcript", help="plain-text transcripts -> JSONL")
    s.add_argument("files", nargs="+")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_convert)

    s = sub.add_parser("review", help="human review queue")
    common(s, db=True)
    s.add_argument("action", choices=["list", "calls", "decide", "reopen"])
    s.add_argument("finding_id", nargs="?")
    s.add_argument("decision", nargs="?", choices=["confirm", "dismiss"])
    s.add_argument("--as", dest="as_", required=True, help="principal name (see config access.principals)")
    s.add_argument("--status", default="PENDING_REVIEW")
    s.add_argument("--note")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_review)

    s = sub.add_parser("purge", help="apply retention policy")
    common(s, db=True)
    s.add_argument("--as", dest="as_", required=True)
    s.set_defaults(fn=cmd_purge)

    s = sub.add_parser("self-check", help="re-verify invariants from a database")
    s.add_argument("--db", required=True)
    s.set_defaults(fn=cmd_self_check)

    s = sub.add_parser("evaluate", help="precision/recall vs SYNTHETIC labels")
    common(s, db=True)
    s.add_argument("--labels", required=True)
    s.set_defaults(fn=cmd_evaluate)

    s = sub.add_parser("bench", help="run benchmarks and write JSON results")
    common(s)
    s.add_argument("--out", default="out/benchmarks.json")
    s.add_argument("--engine-calls", type=int, default=5000)
    s.add_argument("--pipeline-calls", type=int, default=10000)
    s.add_argument("--day-calls", type=int, default=100000)
    s.add_argument("--repeats", type=int, default=5)
    s.add_argument("--workers-list", default="1,2")
    s.set_defaults(fn=cmd_bench)

    s = sub.add_parser("demo", help="end-to-end demo on generated sample data (used by `make run`)")
    common(s)
    s.add_argument("--out", default="out")
    s.add_argument("--workers", type=int, default=2)
    s.add_argument("--scale", type=float, default=1.0, help="multiply dataset sizes")
    s.set_defaults(fn=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (ConfigError, PolicyError, PolicyVersionError) as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except PipelineBusy as exc:
        print(f"busy: {exc}", file=sys.stderr)
        return 5
