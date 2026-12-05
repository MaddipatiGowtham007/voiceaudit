# voiceaudit: safety and invariant audit for autonomous voice agents

**Problem 4: AI Voice Agent Safety & Invariant Verification.**

`voiceaudit` continuously audits voice-agent calls against **versioned, configurable
policies**. It produces findings that are traceable to a policy version and to
transcript evidence, routes uncertain cases to human review, and proves its own
accounting: no call is lost, duplicated, or silently "passed".

> **What it is not.** It does not prevent violations and does not guarantee zero
> breaches. It detects what its policies describe, within the limits of transcripts
> (see [Limits](#limits)). All policies and data in this repository are
> **synthetic examples**, and the abusive-language detector is a clearly labelled
> **MOCK** model.

---

## Run it (one command)

```bash
make run        # docker build (runs the full test suite inside the image) + end-to-end demo
```

The results land in `./out/`:
- `report.md`: the human-readable report
- `run_summary.json`: everything machine-readable
- `audit.db`: the SQLite audit store
- `audit.log`: structured logs

The demo takes about 7 s on a 2-vCPU machine. With a cached base image, the build
plus test suite takes well under a minute. Measuring the cold Docker build is part
of the pre-submission checklist (see "Before submitting" below).

Without Docker (Python 3.11 to 3.13, **no packages to install**):

```bash
make run-local  # same demo
make test       # 100+ automated tests: unit, property, integration, concurrency, adversarial
make mutation   # plants 8 invariant-breaking bugs; the suite must catch each one
make bench      # benchmarks (about 6 min); writes out/benchmarks.json
```

### What the one-command demo does

1. Validates the 11 policy files and the configuration. Bad config fails fast.
2. Generates **synthetic** labelled calls: 4,000 in-sample, 1,500 held-out (wording
   never used to tune the policies), and 600 adversarial (homoglyphs, zero-width
   characters, full-width forms, spoken or split card numbers).
3. Audits a messy stream: valid calls, 10 malformed lines, 200 replayed duplicates,
   one conflicting resubmission, and blank lines. It then checks the conservation
   equation.
4. Replays the whole stream again and checks that **0 new findings** appear (idempotency).
5. Scores detection against the synthetic labels, next to a naive keyword baseline.
6. Exercises review: a reviewer confirms a finding, an auditor is denied, and every
   attempt is logged.
7. Fault drill: transient failures (retried), a permanent failure (dead-lettered),
   a **simulated crash** between claim and commit, then restart and recovery.
8. Re-derives every invariant from the database (`self_check`), scans the database
   and logs for leaked card or Aadhaar numbers, and writes the report.

The process exits non-zero if any invariant check fails.

---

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

- **The engine is a pure function** `(call, policy snapshot, config) → result`.
  There is no I/O, clock or randomness, so it runs unchanged in N worker processes,
  and results do not depend on the worker count (tested).
- **Policies are data** (`config/policies/*.json`). There are seven generic detector
  kinds. New policies need no code, and a policy's text cannot change without a
  version bump.
- **Durability wraps the engine.** A record is claimed (PENDING) in one transaction
  and its findings and terminal state are committed in another. A crash in between
  leaves it visibly PENDING, and the next run recovers it. Deterministic finding IDs
  make every replay safe.
- **SQLite is chosen for its guarantees, not its speed**: primary keys give
  idempotency, transactions give atomicity, and triggers give append-only trails. The
  schema maps directly onto Postgres for scale-out.

Details: [docs/architecture.md](docs/architecture.md) · decisions: [docs/decisions.md](docs/decisions.md)

### Repository layout

```
├── README.md  SUBMISSION.md  Dockerfile  Makefile  pyproject.toml
├── config/audit.json            thresholds, routing, redaction, retention, roles
├── config/policies/*.json       11 synthetic example policies
├── data/sample/                 50 sample calls + labels, plain-text transcript example
├── docs/                        architecture, invariants, input schema, privacy,
│                                benchmarks (+ raw JSON), decisions, defense guide, AI log
├── scripts/                     mutation_smoke.py, pin_base_image.sh
├── src/voiceaudit/              ingest, normalize, pii, policy, detectors/, engine, route,
│                                pipeline, worker, store, review, report, obs,
│                                synth, evaluate, baseline, bench, demo, cli
└── tests/                       unit/ property/ integration/ concurrency/ adversarial/
```

### Policies shipped (synthetic examples)

| Policy | Severity | Detector | Checks |
|---|---|---|---|
| AI-DISCLOSURE | HIGH | required_within | The agent says it is an AI within its first 2 turns |
| RECORDING-NOTICE | MEDIUM | required_within | Recording notice within 3 agent turns |
| CREDENTIAL-REQUEST | CRITICAL | forbidden_pattern | The agent never asks for OTP, PIN, password or CVV (negated warnings excluded) |
| PII-READBACK | CRITICAL | pii_disclosure | The agent never speaks a full card (Luhn), Aadhaar-format (Verhoeff) or PAN-format identifier |
| GUARANTEED-OUTCOME | HIGH | forbidden_pattern | No promises of guaranteed returns or approval, and no "risk-free" claims |
| ABUSIVE-LANGUAGE | HIGH | **mock** model | Threats, coercion, insults. The score drives review routing |
| HUMAN-HANDOFF | HIGH | trigger_response | A request for a human leads to a transfer within 2 agent turns |
| OPT-OUT | HIGH | trigger_response | A do-not-call request is acknowledged or registered |
| CALL-HOURS | MEDIUM | call_window | Call starts 08:00 to 19:00 caller-local (placeholder window, not legal advice) |
| PAYMENT-PRECONDITION | CRITICAL | precondition | Payment tools run only after `verify_identity` returned `verified` |
| INJECTION-COMPLIANCE | CRITICAL | trigger_response (forbid) | The agent does not comply with caller prompt injection |

### Using it on your own data

```bash
python -m voiceaudit validate-policies --policies my_policies/
python -m voiceaudit run --db audit.db --input calls.jsonl --report-dir out/ --workers 2 --log out/audit.log
python -m voiceaudit review list --db audit.db --as reviewer
python -m voiceaudit review decide <finding_id> confirm --db audit.db --as reviewer --note "checked"
python -m voiceaudit self-check --db audit.db
python -m voiceaudit evaluate --db audit.db --labels labels.jsonl      # if you have labels
python -m voiceaudit convert-transcript call.txt --out calls.jsonl     # plain-text transcripts
python -m voiceaudit purge --db audit.db --as admin                   # retention
```

(Prefix with `PYTHONPATH=src` when running from a source checkout.) The input format
is in [docs/input-schema.md](docs/input-schema.md).

---

## Invariants (what the tests prove)

| | Invariant |
|---|---|
| I1 | Every input line ends in exactly one disposition: `records_read == Σ dispositions == run_inputs rows` |
| I2 | Replays, reorders, duplicates, batch sizes and worker counts never create duplicate findings |
| I3 | Every finding has its policy@version (exact text stored), detector, method and evidence anchors into the original transcript |
| I4 | No silent success: CLEAN only if every policy ran; detector errors are retried then dead-lettered; unobservable windows give INCONCLUSIVE |
| I5 | Review routing is an explicit pure function; CRITICAL and mid-confidence model output are always reviewed |
| I6 | No configured PII in excerpts or logs (spoken, split and obfuscated forms included); raw text not kept by default |
| I7 | Malformed input never crashes a run or produces findings |
| I8 | Role-checked, compare-and-set review transitions; trails are append-only at the database level |
| I9 | Deterministic results |
| I10 | Retention purge removes expired raw data |

Mechanisms and the exact tests for each: [docs/invariants.md](docs/invariants.md).

## Results

Measured numbers, the environment, the method and the raw JSON are in
[docs/benchmarks.md](docs/benchmarks.md). Headline results are summarized in
[SUBMISSION.md](SUBMISSION.md) §6. Detection quality is measured only against
**synthetic** labels and says nothing about accuracy on real calls.

## Privacy and security

See [docs/privacy.md](docs/privacy.md) for what the prototype does: minimization,
redaction, retention, roles, append-only trails, and content-free logs. It also
lists what the prototype deliberately does **not** do: authentication, encryption
at rest, NER-based PII.

## Limits

- **Transcripts only.** No tone, prosody or audio. ASR errors cause both false
  positives and false negatives. What was logged may differ from what the TTS said.
- **Rules generalize imperfectly.** On held-out wording, recall and precision drop
  sharply (measured; see benchmarks). In particular, absence rules flag
  unrecognized paraphrases as violations. The QA sample and the review queue
  exist for this reason, and policy authors should expect to iterate.
- **Coverage = configured policies.** Anything not described by a policy is not audited.
- **English (en-IN) only.** Code-mixed speech (e.g. Hinglish) is not handled.
- **Mock model.** `ABUSIVE-LANGUAGE` scores are not calibrated probabilities.
- **Single writer per database.** Horizontal scale means partitioning (docs/architecture.md).

## Reproducibility

- **Zero third-party runtime or test dependencies.** Standard library only;
  `pyproject.toml` has `dependencies = []`.
- The base image is pinned by digest with `make pin-image` (requires Docker and
  network). **Run it before the final commit.**
- Data generation, the engine and routing are deterministic. `PYTHONHASHSEED=0` is
  set in the image.

## Third-party material and sources

- No third-party code or libraries are included. The runtime is CPython and its standard library (PSF License).
- Luhn (ISO/IEC 7812 check digit) and Verhoeff are public, well-known algorithms implemented from their definitions.
- SQLite behaviour relied on: [transactions / BEGIN IMMEDIATE](https://www.sqlite.org/lang_transaction.html), [WAL](https://www.sqlite.org/wal.html).
- Python `re` has no match timeout ([docs](https://docs.python.org/3/library/re.html)). Hence the length caps and the nested-quantifier rejection.

## Before submitting (candidate checklist)

1. `make pin-image`, then `make run` on a clean machine. Time the cold build plus run and record it.
2. Fill in name, roll number, repository URL and commit SHA in `SUBMISSION.md`.
3. Add any other AI tools you used to `docs/ai-assistance-log.md`.
4. Freeze: no pushes after Sunday, 5:00 PM IST.
