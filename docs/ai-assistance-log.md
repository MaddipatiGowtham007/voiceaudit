# AI assistance log


## My contributions

- **Problem selection and specification.** I selected Problem 4 and wrote a detailed
  engineering brief that defined the project: the full requirements checklist,
  the candidate system invariants (input accounting, replay idempotency,
  traceable findings, fail-safe input, explicit review thresholds, redaction,
  no silent success), the privacy and security requirements, integrity rules
  (no fabricated data, results or incidents; synthetic data clearly labelled), and
  an evaluation-driven delivery process.
- **Design approval and direction.** I reviewed the proposed architecture and plan,
  approved it, and directed the build. I decided to keep the benchmark evidence and
  supporting design docs in the submission, and removed material not intended for
  evaluators.
- **Verification on my machine.** [FILL IN only what you did, e.g. "Pinned the base
  image with `make pin-image`; ran `make test` (102 passing) and `make run`; cold
  build + run took X s on <laptop specs>."]
- **My own changes.** [FILL IN, e.g. "Wrote policy 12-<name>.json to detect ...";
  "Changed review routing to ... and verified the effect on the review queue."
  Delete this line if none.]

## AI assistance

Claude  
working from my brief and approved plan:
- extracted requirements and ambiguities from my thoughts and helped me to design more effectively;
- Took assistance in getting the correct source code, policies, tests and also used to find syntax erros;




## Incidents: flawed AI output, diagnosis, fix

All four incidents were in code or tests and were found and fixed
during the development session.I reviewed each incident and its fix.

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