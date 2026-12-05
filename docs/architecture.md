# Architecture

## Problem framing

At 100,000 calls/day, nobody can read every call, and "the agent is safe" cannot be
proven from transcripts. What *can* be built is an audit whose own behaviour is
verifiable:

- every call is accounted for
- every finding is traceable to a versioned policy and to evidence
- uncertainty is routed to people instead of being guessed
- failures are never reported as passes

We formalize a policy as a predicate over a call, **P(call) → {pass, violation(evidence), not_applicable, inconclusive(reason)}**.
A call is CLEAN only when every policy passes or does not apply.

## Data flow

```mermaid
flowchart LR
  A[JSONL calls / text transcripts] --> B[iter_lines<br/>bounded reader]
  B --> C[parse + validate<br/>reason-coded rejects]
  C -->|tx1: claim| D[(inbox: PENDING + payload)]
  D --> E[engine: pure function<br/>normalize → detectors → route → redact]
  E -->|retry ≤ N| E
  E -->|tx2: commit| F[(findings / call_results<br/>inbox: AUDITED, payload dropped)]
  E -->|after N failures| G[(inbox: DEAD_LETTER + error code)]
  C -->|malformed| H[(rejects + run_inputs)]
  F --> I[review queue<br/>RBAC + append-only trail]
  F --> J[report.md / run_summary.json<br/>+ self_check]
```

## Components (src/voiceaudit)

| Module | Responsibility | Key decision |
|---|---|---|
| `ingest` | Parse and validate JSONL. Canonical content hash. Text-transcript adapter. | A total function: returns `Accepted` or `Rejected(code)` and never raises on input |
| `normalize` | NFKC, casefold, zero-width removal, confusables, spoken digits → digits, **with an offset map back to the original** | ASCII fast path, so the common case allocates no maps |
| `pii` | Card (Luhn), Aadhaar-format (Verhoeff), PAN, email, phone, long digit runs. Redaction. | Checksums cut false positives on arbitrary numbers |
| `policy` | Loads and validates versioned policy JSON. Immutable snapshot plus hash. | Policies are data. The engine has no policy-specific code. |
| `detectors/*` | Six generic detector kinds (table below). A plug-in registry. | Absence and response rules abstain on gaps, truncation and low ASR |
| `engine` | `audit_call(record, snapshot, cfg) → CallAuditResult` | Pure: no I/O, clock or randomness, so it is safe in N processes and deterministic |
| `route` | Review routing | A pure, total function, property-tested |
| `pipeline` | Batching, claim/commit transactions, retries, dead-letter, crash recovery, process pool, single-writer lock | Durability is around the engine, never inside it |
| `store` | SQLite schema, constraints, triggers | Constraints enforce the invariants, not just the code |
| `review` | Review queue, roles, compare-and-set transitions, retention purge | Authorization only (the prototype asserts identity) |
| `report` | Markdown/JSON report, database-level `self_check` | Re-derives invariants from stored state |
| `synth`, `evaluate`, `baseline`, `bench` | Synthetic data, quality metrics with Wilson intervals, naive baseline, benchmark harness | Separate in-sample, held-out and adversarial families |

### Detector kinds

| Kind | Semantics | Shipped policies |
|---|---|---|
| `forbidden_pattern` | An utterance by the given speakers matches a pattern, unless the same sentence matches an exclusion (negation) | CREDENTIAL-REQUEST, GUARANTEED-OUTCOME |
| `required_within` | A pattern must appear within the first N turns. Absence is a violation **only if the window is fully observable**. | AI-DISCLOSURE, RECORDING-NOTICE |
| `trigger_response` | After a trigger, a response must (or must not) occur within N agent turns. Transfers and tool calls count. | HUMAN-HANDOFF, OPT-OUT, INJECTION-COMPLIANCE |
| `precondition` | An action event requires a prior event with matching attributes | PAYMENT-PRECONDITION |
| `call_window` | Call start in local time, taken from the ISO offset, within allowed hours | CALL-HOURS |
| `pii_disclosure` | Checksum-validated identifiers spoken by the agent | PII-READBACK |
| `mock_lexicon_classifier` | **MOCK** weighted-lexicon logistic score, a stand-in for an ML/LLM judge | ABUSIVE-LANGUAGE |

Adding a policy is a JSON file. Adding a method (an LLM judge, say) is a `Detector`
subclass registered under a new kind, with `method` set accordingly. The router then
treats its confidence through the review band automatically.

## Why this stack 

- **Load.** 100k calls/day is about 1.2 calls/s on average. Assume a 10× peak, so
  about 12 calls/s. Measured single-process engine throughput is in
  `docs/benchmarks.md`. It is far above that, so a broker, cluster or
  external database would add failure modes without adding needed capacity.
- **SQLite (WAL).** Chosen for its *guarantees*: primary keys (idempotency),
  transactions (atomic claim and commit), triggers (append-only trails), and
  zero operational cost. The schema maps directly onto Postgres.
- **Python standard library only.** No dependency can drift, which makes the
  reproducibility mandate trivial to meet. The cost is raw speed (see trade-offs).
- **Process pool, not threads.** The engine is CPU-bound and pure. Processes avoid
  the GIL, and determinism makes parallelism invisible in the results (I9).

## Concurrency model

- One writer process per database, enforced by a file lock.
- Inside it, N worker processes evaluate batches. `map` preserves input order, so
  conflict resolution ("first in input order wins") is deterministic.
- Transactions use `BEGIN IMMEDIATE` (write lock taken before reading), so
  read-decide-write sequences cannot interleave.
- Review decisions also use compare-and-set.

## Scale-out path (10× and beyond)

See `SUBMISSION.md` §7 and `docs/benchmarks.md` for measured limits. In short:

1. Partition the input stream by `hash(call_id)` (Kafka or Kinesis keys).
2. Run one pipeline per partition with its own writer, so the single-writer
   invariant holds per partition.
3. Move the store to Postgres with the **same keys and constraints** (`finding_id`
   PK, inbox state machine, append-only trails through REVOKE UPDATE/DELETE).
4. Move any slow model detector (an LLM judge) to an asynchronous tier that
   consumes CLEAN/INCONCLUSIVE results and writes findings with the same
   deterministic IDs.

The invariants live in keys and state transitions, so they survive this move unchanged.
