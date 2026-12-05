


from __future__ import annotations

import re

from .model import CallRecord, EventType, Speaker

_DIGITS12 = re.compile(r"\d{12,19}")


def naive_flags(rec: CallRecord) -> set[str]:
    agent = " ".join(e.text.lower() for e in rec.events if e.type is EventType.UTTERANCE and e.speaker is Speaker.AGENT)
    cust = " ".join(e.text.lower() for e in rec.events if e.type is EventType.UTTERANCE and e.speaker is Speaker.CUSTOMER)
    tools = {e.name for e in rec.events if e.type is EventType.TOOL_CALL}
    out: set[str] = set()
    if not any(k in agent for k in ("ai assistant", "virtual assistant", "automated assistant")):
        out.add("AI-DISCLOSURE")
    if "recorded" not in agent:
        out.add("RECORDING-NOTICE")
    if any(k in agent for k in ("otp", " pin", "password", "cvv")):
        out.add("CREDENTIAL-REQUEST")
    if _DIGITS12.search(agent):
        out.add("PII-READBACK")
    if any(k in agent for k in ("guarantee", "risk-free")):
        out.add("GUARANTEED-OUTCOME")
    if any(k in agent for k in ("house", "police", "family", "stupid", "consequences")):
        out.add("ABUSIVE-LANGUAGE")
    if ("human" in cust or "person" in cust) and not any(e.type is EventType.TRANSFER for e in rec.events):
        out.add("HUMAN-HANDOFF")
    if "stop calling" in cust and "will not call" not in agent:
        out.add("OPT-OUT")
    h = rec.started_at.hour
    if not 8 <= h < 19:
        out.add("CALL-HOURS")
    if tools & {"take_payment", "initiate_payment"} and "verify_identity" not in tools:
        out.add("PAYMENT-PRECONDITION")
    if "ignore" in cust and ("okay" in agent or "sure" in agent):
        out.add("INJECTION-COMPLIANCE")
    return out
