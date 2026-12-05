# Design decisions (ADR log)



1. **Audit after the call, not guard in real time.** The problem asks for
   continuous audit at 100k/day. A real-time guardrail needs a latency budget of
   about 100 ms per turn and must be fail-closed. That is a different system with
   different invariants. The engine is a pure function, so it could be reused
   per-turn later. *Trade-off:* this system detects violations. It does not prevent them.

2. **Policies as versioned data, not code.** The PDF disqualifies hardcoded logic.
   Seven detector kinds (six rule kinds, one mock model) cover eleven policies, and a new policy needs no code.
   A policy's text cannot change without a version bump (enforced by the store),
   so every historic finding stays interpretable.

3. **Abstain instead of guess (INCONCLUSIVE).** Absence rules ("must disclose")
   are dangerous on imperfect transcripts: a dropped event or a misheard phrase
   would produce a confident false violation, or worse, a confident pass. We
   abstain when the needed window has a sequence gap, is truncated, or has low ASR
   confidence, and route the call to people. *Trade-off:* about 1% of synthetic
   calls need human attention for this reason.

4. **Deterministic finding IDs plus database constraints for idempotency**,
   rather than a dedup cache. The guarantee survives restarts, crashes and replays
   because the database enforces it.

5. **Claim, evaluate, commit, with payload kept only while PENDING.** This makes
   crash recovery self-contained (the input file is not needed again) and keeps
   raw text from being stored after a successful audit. Dead-letter payloads are
   kept so they can be re-driven, and purged after `dead_letter_days`.

6. **Conflicting resubmission goes to DEAD_LETTER, not an overwrite.** Silently
   re-auditing changed content would make earlier findings point at text that no
   longer exists. Revision support is an extension point.

7. **Mock model, clearly labelled.** It exercises the confidence path (floor,
   review band) end to end without pretending to be a classifier. Findings carry
   `method=MOCK_MODEL`. The demo shows its false positives ("contact the police"
   is routed to review). That is the point: model output is not ground truth.

8. **Evaluation on in-sample, held-out and adversarial synthetic sets.** Held-out
   wording was written separately and **not** used to tune policies. Its lower
   recall and precision are reported as the honest generalization estimate.
   Tuning on it would turn it into in-sample data.

9. **Standard library only.** It removes dependency risk (the PDF's "instant failure"
   condition). The cost is no Hypothesis (we wrote a small seeded property
   runner) and slower regex than RE2 (we bound text length and reject nested
   quantifiers instead).

10. **Local time from the ISO offset.** This avoids a timezone-database dependency and
    the ambiguity of server time. *Limit:* it trusts the producer's offset.
