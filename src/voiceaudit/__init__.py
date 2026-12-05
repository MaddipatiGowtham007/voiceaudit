"""voiceaudit: a policy-driven audit framework for autonomous voice-agent calls.

The engine is a pure function of (call record, policy snapshot, config); durability,
idempotency and review live in the pipeline/store layers around it.
"""

__version__ = "1.0.0"
SCHEMA_VERSION = 1
