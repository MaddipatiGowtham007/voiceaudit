# Invariants and the evidence for each

"Holds" below means two things. Automated tests check it, and `self_check`
re-derives it from the persisted database after every demo run. None of these
invariants says that the agent is safe. They say that **the audit itself is
trustworthy**: what it reports is complete, traceable, private and not silently wrong.

| ID | Invariant | Mechanism | Evidence |
|---|---|---|---|
| **I1** Conservation | Every non-blank input line ends in exactly one disposition: AUDITED, DEDUPLICATED, REJECTED or DEAD_LETTER. `records_read == Σ dispositions == run_inputs rows`. Accepted records are PENDING (with payload) until a terminal state commits, so a crash leaves them visible, never lost. | `run_inputs` table; inbox state machine; terminal state written in the same transaction as results | `tests/property/test_properties.py::test_conservation_and_idempotency` (random mixes of valid, malformed, duplicated and reordered lines across batch sizes); `integration::test_file_run_accounts_for_every_line`; `test_crash_between_claim_and_commit_is_recovered_without_duplicates`; `self_check.I1_*` |
| **I2** Idempotency | Replaying any input, in any order, with any batch size or worker count, creates no duplicate findings. The finding set is identical to a single clean run. | `finding_id = sha256(call_id, policy_id, policy_version, sorted evidence anchors)`; `PRIMARY KEY` plus `INSERT OR IGNORE`; content-hash dedup; conflicting resubmissions dead-lettered | property test above; `integration::test_replay_creates_no_duplicates`; `concurrency::test_one_vs_two_worker_processes_identical`; demo replay run (`new_findings = 0`) |
| **I3** Traceability | Every finding names a stored `policy_id@version` whose exact text is retained, a policy content hash, a detector kind and version, a method, and at least one evidence anchor into the original transcript (character span, event, or the examined window for an absence). A policy cannot change text without a version bump. | `policy_docs` table; `PolicyVersionError`; `EvidenceRef` with offsets mapped back through normalization | `unit::test_evidence_span_points_at_original_text`; `test_disclosure_absent_is_window_evidence`; `integration::TestPolicyVersioning`; `self_check.I3` |
| **I4** No silent success | A call is CLEAN only if *every* policy in the snapshot reported EVALUATED or NOT_APPLICABLE. A detector exception is retried, then dead-lettered with a code. It never becomes a clean audit. Unobservable windows give INCONCLUSIVE, not CLEAN. | `PolicyEvaluationError` propagates; bounded retry; CLEAN computed from the per-policy statuses | `integration::test_detector_exception_becomes_dead_letter`, `test_permanent_failure_dead_letters_and_is_never_clean`; `unit::test_truncated_transcript_is_inconclusive_not_clean`; `self_check.I4` |
| **I5** Explicit review routing | Routing is a pure, total function of severity, method, confidence, evidence ASR confidence and configuration. CRITICAL is always reviewed. Model output in the [floor, upper) band is always reviewed. Model output below the floor is suppressed and counted. Low-ASR evidence is reviewed. INCONCLUSIVE calls go to the call-level queue. A deterministic 1% sample of CLEAN calls goes to QA, to estimate false negatives. | `route.py` | `property::test_routing` (2,000 random cases); `unit::TestRoute`; `self_check.I5` |
| **I6** Privacy | Stored excerpts and logs never contain a configured PII kind in the clear, including spoken-digit, hyphenated, zero-width-split and customer-spoken forms. Raw transcripts are not retained unless configured (then they expire, and only ADMIN can read them). | redaction over the normalized offset map; excerpt edges expanded so a PII span is never cut in half; allow-listed logger; payload nulled when a call reaches AUDITED | `property::test_excerpts_never_contain_pii` (300 random placements); `adversarial::test_customer_pii_still_redacted_in_any_excerpt`; `integration::test_logs_contain_no_content`, `test_raw_retention_admin_only_and_purged`; demo PII canary scan |
| **I7** Fail-safe input | Malformed input never crashes a run, never produces findings, is reason-coded, and is counted. Memory per line is bounded. | `parse_line` is total; `iter_lines` bounded reader | `unit::test_ingest.py`; `adversarial::TestHostileInput`; `self_check.I7` |
| **I8** Review integrity | Review transitions are role-checked and compare-and-set. Trails are append-only at the database level (triggers). Denied attempts are logged. | `review.py`; SQLite triggers; `BEGIN IMMEDIATE` | `integration::test_rbac`, `test_trails_are_append_only_at_db_level`; `concurrency::test_concurrent_decisions_exactly_one_wins` |
| **I9** Determinism | Same input, policies and configuration give the same findings, IDs, routing and outcomes, independent of the number of worker processes. | Pure engine (no clock, randomness or I/O) | `concurrency::test_one_vs_two_worker_processes_identical` |
| **I10** Retention | After `purge`, expired raw transcripts and dead-letter payloads are gone, and decided findings past `findings_days` are deleted. | `review.purge` | `integration::test_raw_retention_admin_only_and_purged` |

**Single writer.** One pipeline process writes to a database at a time. This is
enforced with an OS file lock (`PipelineBusy`). It is what makes "a run still
RUNNING at start-up has crashed" a sound inference.
Test: `concurrency::test_second_concurrent_pipeline_is_refused_not_interleaved`.

**Do the tests bite?** `make mutation` plants eight invariant-breaking bugs in a
temporary copy of the repository and checks that the suite fails for each one:
- CRITICAL not reviewed
- non-deterministic finding IDs
- exceptions treated as clean
- redaction removed
- rejects not recorded
- gaps ignored
- exclusions ignored
- review without its concurrency protections

Result at the time of writing: **8/8 killed**. A first version of the last mutation
(removing only the compare-and-set clause) survived. Diagnosis: `BEGIN IMMEDIATE`
already serializes read-then-write, so that mutant is equivalent. The concurrency
test was also too gentle (with the GIL, threads rarely interleave). A test seam now
widens the race window deterministically, and the mutation removes both protections.
