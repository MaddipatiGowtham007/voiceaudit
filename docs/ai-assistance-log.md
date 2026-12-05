# AI assistance log

The incident entries below were recorded during development.

## My contributions

- **Problem selection and specification.** I selected Problem 4 and wrote a detailed
  engineering brief that defined the project: the full requirements checklist,
  the candidate system invariants (input accounting, replay idempotency,
  traceable findings, fail-safe input, explicit review thresholds, redaction,
  no silent success), the privacy and security requirements, integrity rules
  (no fabricated data, results or incidents; synthetic data clearly labelled).
- **Design and direction.** I made the proposed
  architecture and plan and directed the build. I decided to keep the benchmark
  evidence and design docs in the submission.
- **Verification on Windows.** I ran the full suite on my Windows laptop (12
  threads, Python 3.13): 102 tests passing after the fix in incident 5. The
  end-to-end demo completed in 37.1 s cold and 20.6 s warm with all invariant
  self-checks passing. Its detection-quality results and finding IDs were identical
  to the Linux runs, which confirms the deterministic design across operating systems.
- **Verification on Linux and image pinning.** I pushed the repository with its
  GitHub Actions workflow. On GitHub's Linux runner, the tests, the Docker build and
  the one-command demo pass, and cold `make run` took 20.1 s against the 3-minute
  limit. I pinned the base image by the digest the workflow reported
  (`python:3.13-slim@sha256:168d3a5d…`) and confirmed the pinned build passes.

## AI assistance

Took help from claude, working from
my brief and approved plan:
- Helped to write the source code, policies and configuration.
- made the database writer lock work on Windows (`msvcrt` alongside `fcntl`) and
  diagnosed the failures I reported from my Windows runs.



## Incidents: flawed AI output, diagnosis, fix

Incidents 1–4 were found and fixed during the development session.
Incident 5 was found by me.

### 1. Policy regex assumed a fixed word order (GUARANTEED-OUTCOME v1)

- **Flaw.** The first `GUARANTEED-OUTCOME` pattern required "guaranteed" to come
  *before* its object (`guarantee… → return|approval|…`). It therefore missed the
  generator's own in-sample phrase *"Your loan approval is guaranteed if you pay today"*.
- **Detection.** Unit tests shared the same assumption and passed. The first
  end-to-end demo exposed it: in-sample recall for this policy was **0.65** while
  every other rule policy was ≥ 0.99. The gap was visible because metrics are
  reported per policy.
- **Diagnosis.** Re-running the three in-sample phrases through the detector showed
  that the "approval … guaranteed" form produced no match: a pattern design error,
  not noise in the data.
- **Fix.** Added the reverse-order pattern and bumped the policy to **version 2**.
  `PolicyVersionError` forbids changing a policy's text without a version bump.
  Added a regression test,
  `tests/unit/test_detectors.py::test_guarantee_object_first`.
- **Deliberately not done.** Held-out phrases were not used for tuning, so their
  lower recall stays an honest generalization result.

### 2. Generator could make labels untrue (synthetic oracle bug)

- **Flaw.** The generator simulated transcript loss by deleting a random event but
  kept the call's labels unchanged. If the deleted event was the violating
  utterance, the label still said "violation", which produced a false negative
  against the engine (in-sample CREDENTIAL-REQUEST recall 0.9968 instead of 1.0).
- **Diagnosis.** The single false negative traced to a call whose violating
  utterance had been dropped by the noise step.
- **Fix.** The generator now never deletes turns that carry an injected violation.
  Gaps elsewhere remain, and the engine returns INCONCLUSIVE when a gap falls
  inside a window it needs.

### 3. A concurrency test that could not fail

- **Flaw.** A four-thread test of concurrent review decisions still passed when
  the mutation smoke test (`scripts/mutation_smoke.py`) removed the
  compare-and-set guard.
- **Diagnosis.** (a) `BEGIN IMMEDIATE` already takes the write lock before the read,
  so removing only the CAS clause is an equivalent mutant. (b) Under the GIL,
  threads rarely interleaved between the read and the write, so the test only
  exercised the happy path.
- **Fix.** Added a test seam (`ReviewService._after_read`) that sleeps between the
  read and the write, forcing the worst-case interleaving. The mutation now removes
  both protections and is killed. The CAS clause is kept as defence in depth for a
  future Postgres port.

### 4. Wrong test data (minor)

- An adversarial test meant to contain a 16-digit card number spoken as words
  contained only 15 digits. The Luhn check correctly rejected it. The test input
  was fixed after checking the normalizer's output.

### 5. Platform-dependent failure in an adversarial test

- **Found.** Running the suite on my Windows laptop, 1 of 102 tests errored:
  `test_deeply_nested_json_rejected_not_crashing` failed with "maximum recursion
  depth exceeded while encoding a JSON object". It had passed on Linux.
- **Diagnosis** The written test built its 5,000-level
  nested input with `json.dumps`, which itself hit the recursion limit on Windows
  before the parser under test was called. The test was broken, not the parser.
- **Fix** The test now builds the nested document directly as raw
  bytes, so it exercises `parse_line`, which still rejects it. The full suite passes
  on Windows and on Linux.