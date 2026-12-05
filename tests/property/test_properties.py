"""Property-based tests for the core invariants (seeded; see tests/support/prop.py)."""

import json
import re
import unittest

from tests.support.builders import config, snapshot
from tests.support.prop import for_all
from voiceaudit.engine import audit_call
from voiceaudit.ingest import Accepted, parse_line
from voiceaudit.model import Method, ReviewStatus, Severity
from voiceaudit.normalize import normalize
from voiceaudit.pii import luhn_check_digit, verhoeff_check_digit
from voiceaudit.pipeline import Pipeline
from voiceaudit.route import route
from voiceaudit.store import Store
from voiceaudit.synth import MALFORMED_LINES, Generator

CFG = config()
WORDS = ["hello", "your", "loan", "otp", "the", "card", "please", "four", "one", "double", "ok", ".", ","]
NOISE = ["​", "О", "Ｏ", "ß", "İ", " ", "  ", "-", "é"]


def rand_text(r):
    parts = []
    for _ in range(r.randint(0, 25)):
        parts.append(r.choice(WORDS) if r.random() < 0.8 else r.choice(NOISE))
    return " ".join(parts)


class TestNormalizationProperties(unittest.TestCase):
    def test_offset_map_is_monotone_and_in_bounds(self):
        def prop(raw):
            nt = normalize(raw)
            if nt.starts is None:
                assert len(nt.text) == len(raw)
                return
            assert len(nt.starts) == len(nt.ends) == len(nt.text)
            for a, b in zip(nt.starts, nt.ends):
                assert 0 <= a < b <= len(raw)
            assert nt.starts == sorted(nt.starts)
        for_all(self, rand_text, prop)

    def test_normalization_is_idempotent_on_its_output_text(self):
        def prop(raw):
            once = normalize(raw).text
            assert normalize(once).text == once, (once, normalize(once).text)
        for_all(self, rand_text, prop)


def _pii_value(r):
    if r.random() < 0.5:
        p = "4" + "".join(str(r.randrange(10)) for _ in range(14))
        d = p + luhn_check_digit(p)
    else:
        p = str(r.randrange(2, 10)) + "".join(str(r.randrange(10)) for _ in range(10))
        d = p + verhoeff_check_digit(p)
    style = r.choice(["plain", "groups", "hyphen", "spoken"])
    if style == "groups":
        s = " ".join(d[i:i + 4] for i in range(0, len(d), 4))
    elif style == "hyphen":
        s = "-".join(d[i:i + 4] for i in range(0, len(d), 4))
    elif style == "spoken":
        s = " ".join(["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"][int(c)] for c in d)
    else:
        s = d
    return d, s


class TestPrivacyProperty(unittest.TestCase):
    """I6: a checksum-valid card/Aadhaar placed anywhere in any utterance (agent or
    customer) never appears in any finding excerpt, in any rendering."""

    def test_excerpts_never_contain_pii(self):
        def gen(r):
            digits, spoken = _pii_value(r)
            turns = []
            for _ in range(r.randint(1, 6)):
                turns.append((r.choice(["agent", "customer"]), rand_text(r)))
            k = r.randrange(len(turns))
            sp, t = turns[k]
            turns[k] = (sp, f"{t} please share the otp {spoken} {rand_text(r)}")
            return digits, turns

        def prop(v):
            digits, turns = v
            events = [{"event_id": f"e{i}", "seq": i, "offset_ms": i, "type": "utterance", "speaker": s, "text": t}
                      for i, (s, t) in enumerate(turns)]
            obj = {"schema_version": 1, "call_id": "p", "agent_id": "a", "agent_version": "1",
                   "started_at": "2026-11-02T10:00:00+05:30", "events": events}
            res = parse_line(json.dumps(obj).encode(), CFG.limits)
            assert isinstance(res, Accepted)
            out = audit_call(res.record, snapshot(), CFG)
            blob = " ".join(e for f in out.findings for e in f.excerpts)
            squashed = re.sub(r"(?<=\d)[ \-.](?=\d)", "", normalize(blob).text)
            assert digits not in squashed, blob
        for_all(self, gen, prop, cases=300)


class TestRoutingProperties(unittest.TestCase):
    """I5: routing is total, deterministic, and CRITICAL is never auto-OPEN."""

    def test_routing(self):
        R = CFG.routing

        def gen(r):
            return (r.choice(list(Severity)), r.choice(list(Method)),
                    None if r.random() < 0.2 else r.random(), None if r.random() < 0.3 else r.random(),
                    r.random() < 0.1)

        def prop(v):
            sev, method, conf, asr, always = v
            d1 = route(sev, method, conf, asr, always, R)
            assert d1 == route(sev, method, conf, asr, always, R)
            if d1 is None:  # only model output below the floor may be suppressed
                assert method is not Method.RULE and conf is not None and conf < R.model_confidence_floor
                return
            status, _ = d1
            if sev.name in R.always_review_severities or always:
                assert status is ReviewStatus.PENDING_REVIEW
            if method is not Method.RULE and (conf is None or conf < R.model_review_upper):
                assert status is ReviewStatus.PENDING_REVIEW
            if method is Method.RULE and asr is not None and asr < R.low_asr_threshold:
                assert status is ReviewStatus.PENDING_REVIEW
        for_all(self, gen, prop, cases=2000)


class TestPipelineProperties(unittest.TestCase):
    """I1 + I2 over random mixes of valid, malformed, duplicated and reordered input."""

    def test_conservation_and_idempotency(self):
        base = [json.dumps(Generator(5, "in_sample", adversarial=True).call(i)[0]).encode() for i in range(40)]

        def gen(r):
            lines = r.sample(base, r.randint(1, len(base)))
            lines += r.sample(MALFORMED_LINES, r.randint(0, 4))
            lines += [r.choice(lines) for _ in range(r.randint(0, 5))]  # duplicates
            r.shuffle(lines)
            return lines, r.randint(1, 7)

        def prop(v):
            lines, batch = v
            from dataclasses import replace
            cfg = replace(CFG, pipeline=replace(CFG.pipeline, batch_size=batch))
            st = Store(":memory:")
            self.addCleanup(st.close)
            p = Pipeline(st, snapshot(), cfg)
            s1 = p.run([("x", lines)])
            assert s1["conservation"]["holds"], s1["conservation"]
            assert s1["records_read"] == len(lines)
            ids1 = {r[0] for r in st.q("SELECT finding_id FROM findings")}
            shuffled = list(reversed(lines))
            s2 = p.run([("y", shuffled)])
            ids2 = {r[0] for r in st.q("SELECT finding_id FROM findings")}
            assert s2["new_findings"] == 0 and ids1 == ids2
            assert s2["dispositions"].get("AUDITED", 0) == 0
            # independent store, reversed order, different batch size: same finding set
            st3 = Store(":memory:")
            self.addCleanup(st3.close)
            Pipeline(st3, snapshot(), replace(cfg, pipeline=replace(cfg.pipeline, batch_size=3))).run([("z", shuffled)])
            assert ids1 == {r[0] for r in st3.q("SELECT finding_id FROM findings")}
        for_all(self, gen, prop, cases=25)


if __name__ == "__main__":
    unittest.main()
