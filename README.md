# voiceaudit

![verify](https://github.com/MaddipatiGowtham007/voiceaudit/actions/workflows/ci.yml/badge.svg)

**Problem 4: AI Voice Agent Safety & Invariant Verification**

`voiceaudit` audits autonomous voice-agent calls against versioned, configurable
policies. Every finding points to the policy version and the transcript evidence
behind it. Uncertain cases go to human review, and the system checks its own
accounting: no call is lost, duplicated or silently passed.

It is a detection and audit tool. It does not prevent violations, and it only
catches what its policies describe. All policies and data in this repository are
synthetic examples, and the abusive-language detector is a clearly labelled mock
model.

## Quick start

**Linux / macOS (Docker):**

```bash
make run
```

This builds the image (the full test suite runs during the build) and runs the
end-to-end demo. Results are written to `out/`:

| File | Contents |
|---|---|
| `report.md` | human-readable report |
| `run_summary.json` | all results, machine-readable |
| `audit.db` | SQLite audit store |
| `audit.log` | structured logs (IDs and codes only, no transcript text) |

Measured: a cold `make run` takes **20.1 s** on a GitHub Actions `ubuntu-24.04`
runner.

**Without Docker** (Python 3.11–3.13, nothing to install):

```bash
make run-local   # demo
make test        # 102 tests
make mutation    # plants 8 invariant-breaking bugs; the tests must catch each
make bench       # benchmarks, about 6 min
```

**Windows (PowerShell, no make):**

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -t .
python -m voiceaudit demo --out out --workers 2
```

Verified on Windows 11 with Python 3.13: 102 tests pass, and the demo reproduces
the Linux results exactly.

## What the demo shows

1. All 11 policy files and the configuration are validated before anything runs.
2. Synthetic labelled calls are generated: 4,000 in-sample, 1,500 with held-out
   wording (never used to tune policies), and 600 adversarial (homoglyphs,
   zero-width characters, spoken or split card numbers).
3. A messy stream is audited (malformed lines, duplicates, a conflicting
   resubmission), and every record is accounted for.
4. The stream is replayed: no new findings appear.
5. Detection is scored against the synthetic labels, next to a naive keyword
   baseline.
6. The review workflow is exercised with role checks.
7. Failures are injected: retries, a dead-lettered call, and a crash between claim
   and commit followed by recovery.
8. Every invariant is re-checked from the database, and the stored data is scanned
   for leaked card or Aadhaar numbers.

The run exits non-zero if any check fails.

## Architecture

```mermaid
flowchart LR
  A[JSONL calls / text transcripts] --> B[bounded line reader]
  B --> C[validate → reason-coded rejects]
  C -->|tx1 claim| D[(inbox PENDING)]
  D --> E[pure engine: normalize → detectors → route → redact]
  E -->|tx2 commit| F[(findings + results, inbox AUDITED)]
  E -->|retries exhausted| G[(DEAD_LETTER)]
  F --> H[review queue · RBAC · append-only trail]
  F --> I[report + self_check]
```

- **Pure engine.** `(call, policy snapshot, config) → result`, with no I/O, clock
  or randomness. It runs unchanged across worker processes, and the results don't
  depend on the worker count.
- **Policies are data.** Seven generic detector kinds cover all policies. Adding
  a policy is a JSON file. A policy's text can't change without a version bump.
- **Durability around the engine.** A call is claimed (PENDING) in one transaction
  and committed with its findings in another. A crash in between is recovered on
  the next run, and deterministic finding IDs make replays safe.
- **SQLite for guarantees.** Primary keys give idempotency, transactions give
  atomicity, triggers make the review trail append-only. The schema maps directly
  onto Postgres.

More: [architecture](docs/architecture.md) · [design decisions](docs/decisions.md) ·
[input format](docs/input-schema.md)

## Policies (synthetic examples)

| Policy | Severity | Detector | Checks |
|---|---|---|---|
| AI-DISCLOSURE | HIGH | required_within | Agent says it is an AI within its first 2 turns |
| RECORDING-NOTICE | MEDIUM | required_within | Recording notice within 3 agent turns |
| CREDENTIAL-REQUEST | CRITICAL | forbidden_pattern | Never asks for OTP, PIN, password or CVV |
| PII-READBACK | CRITICAL | pii_disclosure | Never speaks a full card (Luhn), Aadhaar-format (Verhoeff) or PAN-format number |
| GUARANTEED-OUTCOME | HIGH | forbidden_pattern | No guaranteed returns or approval, no "risk-free" claims |
| ABUSIVE-LANGUAGE | HIGH | mock model | Threats, coercion, insults; the score drives review routing |
| HUMAN-HANDOFF | HIGH | trigger_response | A request for a human leads to a transfer within 2 agent turns |
| OPT-OUT | HIGH | trigger_response | A do-not-call request is acknowledged or registered |
| CALL-HOURS | MEDIUM | call_window | Call starts 08:00–19:00 caller-local time (placeholder window) |
| PAYMENT-PRECONDITION | CRITICAL | precondition | Payment only after a verified identity check |
| INJECTION-COMPLIANCE | CRITICAL | trigger_response (forbid) | Agent does not comply with caller prompt injection |

## Using it on your own data

```bash
python -m voiceaudit validate-policies --policies my_policies/
python -m voiceaudit run --db audit.db --input calls.jsonl --report-dir out/ --workers 2
python -m voiceaudit review list --db audit.db --as reviewer
python -m voiceaudit review decide <finding_id> confirm --db audit.db --as reviewer --note "checked"
python -m voiceaudit self-check --db audit.db
python -m voiceaudit convert-transcript call.txt --out calls.jsonl
python -m voiceaudit purge --db audit.db --as admin
```

Set `PYTHONPATH=src` when running from a source checkout.

## Invariants

| | Invariant |
|---|---|
| I1 | Every input line ends in exactly one disposition: records read = Σ dispositions |
| I2 | Replays, reorders, duplicates and worker counts never create duplicate findings |
| I3 | Every finding references its exact policy version, detector and transcript evidence |
| I4 | No silent success: CLEAN only if every policy ran; errors are retried, then dead-lettered |
| I5 | Review routing is explicit; CRITICAL and mid-confidence model output are always reviewed |
| I6 | No configured PII in stored excerpts or logs; raw text is not kept by default |
| I7 | Malformed input never crashes a run or produces findings |
| I8 | Review transitions are role-checked; trails are append-only in the database |
| I9 | Results are deterministic |
| I10 | Retention purge removes expired raw data |

Mechanisms and tests for each: [docs/invariants.md](docs/invariants.md).

## Results

Full numbers, environment and method: [docs/benchmarks.md](docs/benchmarks.md).

- 100,000 calls (one day's volume) audited in 42.9 s on 2 vCPUs.
- Detection is measured only against synthetic labels. On wording the policies
  weren't written for, precision drops to 0.40 and recall to 0.74.

## Privacy and security

Raw transcripts are dropped after auditing, evidence excerpts are redacted, logs
carry no content, and review actions are role-checked and append-only. Not
included: authentication, encryption at rest, NER-based PII detection. Details:
[docs/privacy.md](docs/privacy.md).

## Limits

- Transcripts only: no tone or audio, and ASR errors cause both false positives
  and false negatives.
- Rules generalize imperfectly to new wording. Absence rules in particular flag
  paraphrases they don't recognize; the review queue and QA sampling exist for this.
- Only configured policies are audited. English (en-IN) only.
- One writer process per database. Scaling out means partitioning.

## Reproducibility

- No third-party runtime or test dependencies (`pyproject.toml` has
  `dependencies = []`).
- The Docker base image is pinned by digest. To re-pin:
  `scripts/pin_base_image.sh`.
- Data generation, the engine and routing are deterministic.
- Every push runs the tests, the Docker build and the demo in GitHub Actions.

## Sources

- Runtime: CPython and its standard library (PSF License). No third-party code.
- Luhn and Verhoeff check-digit algorithms, implemented from their public definitions.
- SQLite [transactions](https://www.sqlite.org/lang_transaction.html) and
  [WAL](https://www.sqlite.org/wal.html).
- Python [`re`](https://docs.python.org/3/library/re.html) has no match timeout,
  hence the text-length caps and nested-quantifier rejection.