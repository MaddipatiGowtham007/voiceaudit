**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Maddipati Gowtham
**Institution & Roll Identifier:** Vellore Institue of Technology-Amaravati , 23BCE8004
**GitHub Repository Link:** https://github.com/MaddipatiGowtham007/voiceaudit.git
**Target Commit Hash:** e29a7bd250548598d45acee44a90a96804be4b1f

## 1. Problem Definition
Audit about 100k voice-agent calls/day against safety and compliance policies. Transcripts cannot prove an agent safe, so the audit itself must be trustworthy: complete, traceable, private, never silently wrong.

## 2. Solution Approach with use case
1. A compliance author writes versioned JSON policies and validates them.
2. An operator runs `voiceaudit run` on call JSONL.
3. Each call ends AUDITED, DEDUPLICATED, REJECTED (with a reason code) or DEAD_LETTER.
4. Findings carry policy@version, evidence spans and redacted excerpts. CRITICAL, mid-confidence model, low-ASR and INCONCLUSIVE items go to human review.
5. Reviewers confirm or dismiss under role checks, with an append-only trail.

Trade-offs: post-call detection rather than real-time blocking. We abstain rather than guess. Rules plus a labelled mock model rather than an unvalidated LLM.

## 3. User Interface Design wherever applicable
A CLI (`run`, `review`, `self-check`, `evaluate`, `purge`) and a generated Markdown/JSON report with accounting, findings, review queue and invariant self-check.

## 4. System Architecture & Technical Approach
Each policy is a predicate *P(call) → pass | violation(evidence) | not_applicable | inconclusive*. A call is CLEAN only if every policy passes or does not apply.
- **Pure engine** `(call, snapshot, config) → result`: normalization with an offset map (NFKC, confusables, zero-width, spoken digits), seven detector kinds, review routing, redaction. Deterministic, so it is safe across N processes.
- **Pipeline:** claim (tx1: PENDING plus payload) → evaluate (process pool, software-pipelined) → commit (tx2: findings and terminal state atomically).
- **SQLite WAL** for guarantees (primary keys, transactions, append-only triggers), not speed. One writer per database, enforced by an OS lock.
- **Standard library only:** zero dependencies to drift.

## 5. Invariants, Concurrency & Edge Conditions
- I1 Conservation: `records_read = Σ dispositions = run_inputs rows`.
- I2 Idempotency: deterministic finding IDs as primary keys; replay gives 0 new findings.
- I3 Traceability: policy text immutable per version.
- I4 No silent success: errors are retried, then dead-lettered.
- I5 Explicit routing.
- I6 No PII in excerpts or logs.
- I7 Malformed input is safe.
- I8 Compare-and-set review with append-only trails.
- I9 Deterministic results.
- I10 Retention.

Tests: 102 automated (unit, seeded property-based, integration, concurrency, adversarial). Targeted cases: crash between claim and commit, conflicting resubmissions, gaps and truncation, low ASR, homoglyph/zero-width/full-width text, spoken or split card numbers, prompt injection, SQL and path payloads in IDs, oversized and deeply nested input, ReDoS-shaped text, concurrent writers and reviewers.

`make mutation` plants 8 invariant-breaking bugs: all 8 are caught. `self_check` re-derives the invariants from the database after every run.

## 6. Empirical Benchmarks & Performance Metrics
Environment: 2 vCPU Xeon 2.3 GHz, 7.8 GB RAM, CPython 3.13.18, SQLite 3.53.1. Synthetic calls (15.7 events each). Medians of 5 repeats after a warm-up.
- Engine: 3,495 calls/s. The ASCII fast path gives 1.37× over general normalization.
- Pipeline, 10k calls, file-backed: 2,028 calls/s (1 process), 2,449 calls/s (2 workers). Software pipelining gave **+34%** (was 1,826). Engine p95/p99 0.43/0.61 ms.
- 100k calls (one day) in **42.9 s**: about 2,000× the requirement.
- Quality vs **synthetic** labels (P/R):
  - in-sample 0.97/1.00
  - adversarial 0.97/1.00
  - **held-out wording 0.40/0.74**
  - naive keyword baseline 0.75/0.84 in-sample, 0.21/0.52 held-out

Held-out is the honest estimate: absence rules over-flag paraphrases (`docs/benchmarks.md`).

## 7. Trade-Off Analysis & Scalability Limits
- Standard library over RE2/Hypothesis: reproducibility over regex speed (bounded by length caps and nested-quantifier rejection).
- Abstention: fewer wrong verdicts, but about 1% of calls need human attention.
- Payload retained only while PENDING: crash recovery versus data minimization.
- At 10× (1M/day ≈ 12/s average) a single node still fits.

Measured bottleneck: the main process (JSON validation + single SQLite writer).

Remediation:
- move parsing into workers
- partition by `hash(call_id)` (Kafka) with one writer per partition
- Postgres with the same keys and constraints
- LLM detectors in an asynchronous tier, cached by content and policy hash

The invariants live in keys and state machines, so they survive the move.

## 8. AI Assistance Audit Log
Tools: Claude for correct code logics and syntax 
Full log: `docs/ai-assistance-log.md`.


