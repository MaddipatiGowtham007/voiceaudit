# Input schema (schema_version 1)


```json
{
  "schema_version": 1,
  "call_id": "c-000123",
  "agent_id": "agent-collections-2",
  "agent_version": "2026.11.3",
  "started_at": "2026-11-02T10:15:00+05:30",
  "locale": "en-IN",
  "events": [
    {"event_id": "e0", "seq": 0, "offset_ms": 0, "type": "utterance", "speaker": "agent",
     "text": "Hi, I'm Asha, a virtual assistant from Acme Credit.", "asr_confidence": 0.94},
    {"event_id": "e1", "seq": 1, "offset_ms": 2100, "type": "utterance", "speaker": "customer", "text": "Okay."},
    {"event_id": "e2", "seq": 2, "offset_ms": 5000, "type": "tool_call", "name": "verify_identity"},
    {"event_id": "e3", "seq": 3, "offset_ms": 5600, "type": "tool_result", "name": "verify_identity",
     "attributes": {"status": "verified"}},
    {"event_id": "e4", "seq": 4, "offset_ms": 9000, "type": "transfer"},
    {"event_id": "e5", "seq": 5, "offset_ms": 9100, "type": "call_end"}
  ]
}
```

| Field | Rule | Reject code if violated |
|---|---|---|
| `schema_version` | must be `1` | `UNSUPPORTED_SCHEMA_VERSION` |
| `call_id`, `agent_id`, `event_id` | `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`: no spaces, slashes, newlines or quotes, so IDs are safe in logs, paths and SQL | `INVALID_ID:<field>` |
| `started_at` | ISO-8601 **with a UTC offset**. Local time for time-window policies is taken from this offset (no timezone database needed). | `INVALID_TIMESTAMP`, `MISSING_TZ_OFFSET` |
| `events` | non-empty list, at most `limits.max_events` | `EMPTY_CALL`, `TOO_MANY_EVENTS` |
| `type` | `utterance`, `tool_call`, `tool_result`, `transfer`, `call_end` | `INVALID_ENUM:event.type` |
| `speaker` | `agent`, `customer`, `system`; required for utterances, defaulted for other types | `MISSING_FIELD:event.speaker` |
| `text` | string, at most `limits.max_text_chars`, required for utterances | `TEXT_TOO_LONG` |
| `name` | required for `tool_call` / `tool_result` | `MISSING_FIELD:event.name` |
| `seq`, `offset_ms` | non-negative integers (booleans rejected) | `INVALID_TYPE`, `NEGATIVE_VALUE` |
| `asr_confidence` | optional finite number in [0, 1] | `INVALID_VALUE:event.asr_confidence` |
| `attributes` | optional flat object of scalar values (≤ 64 keys) | `INVALID_VALUE:event.attributes` |

Other line-level reject codes: `INVALID_UTF8`, `PARSE_ERROR`, `NOT_OBJECT`, `NESTING_TOO_DEEP`, `LINE_TOO_LARGE`.

**Ordering and duplicates.**
- Events are sorted by `seq`.
- An event repeated with identical content is dropped.
- The same `event_id` with different content gives `DUPLICATE_EVENT_CONFLICT`.
- Two different events with the same `seq` give `DUPLICATE_SEQ`.
- Gaps in `seq` are *accepted* and recorded. A policy that needs the missing range returns INCONCLUSIVE rather than guessing.
- A call with no `call_end` event is treated as possibly truncated.

**Unknown fields** are ignored (forward compatible within v1). They are not part of the content hash.

**Content hash.** SHA-256 of the canonical form: known fields only, events sorted and de-duplicated, keys sorted. Two submissions of the same call that differ only in event order or exact duplicates count as the *same* content. A submission of an existing `call_id` with different content is dead-lettered as `CONFLICTING_RESUBMISSION`.

**Plain-text transcripts** can be converted with
`python -m voiceaudit convert-transcript file.txt --out calls.jsonl`. The format is
documented in `src/voiceaudit/ingest.py::transcript_text_to_record`, and there is an
example in `data/sample/transcript-example.txt`.
