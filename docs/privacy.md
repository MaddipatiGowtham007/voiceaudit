# Privacy and security: what the prototype does and does not do

## Does

| Control | Where | Configured by |
|---|---|---|
| **Data minimization.** Raw transcript payloads live only while a record is PENDING (needed for crash recovery). They are deleted in the same transaction that marks the call AUDITED. | `store.save_result` | always |
| **Redacted evidence.** Excerpts are built from the original text with every detected PII span replaced (`[REDACTED:card]`). Excerpt edges are widened so a PII span is never half-included. Customer-spoken PII is redacted too. | `engine._Excerpts` | `redaction.kinds`, context and length |
| **Obfuscation-aware detection.** Spoken digits ("four one one one …"), separators, zero-width characters, full-width forms and common homoglyphs are normalized before detection and redaction. | `normalize`, `pii` | n/a |
| **Optional raw retention**, off by default. If enabled, raw transcripts carry an expiry and are readable only by ADMIN. | `retention.*`, `review.show_raw` | `retain_raw_transcripts`, `raw_transcript_hours` |
| **Retention purge.** Removes expired raw transcripts, old dead-letter payloads, and decided findings past their window. | `review.purge` | `retention.*` |
| **Role-based authorization.** AUDITOR (read), REVIEWER (decide), ADMIN (reopen, raw, purge). Every attempt, allowed or denied, goes to `access_log`. | `review.py` | `access.principals` |
| **Append-only trails.** `review_events` and `access_log` reject UPDATE/DELETE through database triggers. | `store.SCHEMA` | always |
| **Content-free logs.** The logger accepts only allow-listed fields (IDs, codes, counts) and raises on anything else. Error codes contain exception class names, never messages. | `obs.py`, `worker._error_code` | always |
| **Hostile-input hardening.** Strict ID grammar (no path, newline or SQL metacharacters), parameterized SQL everywhere, bounded line size, nesting depth, event count and text length, and rejection of catastrophic regex shapes at policy load. | `ingest`, `detectors/base`, `pipeline.iter_lines` | `limits.*` |

## Does not 

- **No authentication.** The caller asserts `--as <principal>`. Production: SSO/IAM
  identity, with roles from a directory.
- **No encryption at rest** of the SQLite file, and no transport security (it is a
  CLI). Production: an encrypted volume or managed database with KMS, and TLS.
- **PII detection is pattern-based.** Names, addresses, dates of birth and free-form
  identifiers are not detected. An account number with fewer than 9 digits or a
  6-digit OTP spoken aloud is not redacted. Production: add an NER-based detector
  behind the same interface, and review false negatives through the QA sample.
- **Homoglyph coverage is a small explicit table**, not the full Unicode
  confusables set.
- **The database is not tamper-evident** against someone with file access.
  Triggers stop the application from editing trails, not an administrator.
  Production: ship trails to WORM storage or hash-chain them.
- **Synthetic data only.** No real calls, policies or customer data were used.
