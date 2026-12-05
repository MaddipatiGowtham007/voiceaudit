import copy
import unittest

from tests.support.builders import config, policy_doc, snapshot
from voiceaudit.config import ConfigError, parse_config
from voiceaudit.detectors import PolicyError
from voiceaudit.model import Method, ReviewStatus, Severity
from voiceaudit.policy import build_snapshot, parse_policy
from voiceaudit.route import route, sampled_for_qa


class TestPolicyValidation(unittest.TestCase):
    def bad(self, mutate, msg):
        d = copy.deepcopy(policy_doc("CREDENTIAL-REQUEST"))
        mutate(d)
        with self.assertRaisesRegex(PolicyError, msg):
            parse_policy(d)

    def test_rejects_bad_policies(self):
        self.bad(lambda d: d.update(extra=1), "unknown keys")
        self.bad(lambda d: d.update(id="lower-case"), "id must match")
        self.bad(lambda d: d.update(version=0), "version")
        self.bad(lambda d: d.update(severity="SEVERE"), "unknown severity")
        self.bad(lambda d: d.pop("provenance"), "provenance")
        self.bad(lambda d: d["detector"].update(kind="magic"), "unknown detector kind")
        self.bad(lambda d: d["detector"]["params"].update(patterns=["(unclosed"]), "invalid regex")
        self.bad(lambda d: d["detector"]["params"].update(patterns=["(a+)+$"]), "nested quantifier")
        self.bad(lambda d: d["detector"]["params"].update(colour="red"), "unknown params")

    def test_duplicate_ids_rejected(self):
        d = policy_doc("CREDENTIAL-REQUEST")
        with self.assertRaisesRegex(PolicyError, "duplicate policy id"):
            build_snapshot([(d, "a.json"), (d, "b.json")])

    def test_snapshot_hash_is_order_independent_and_content_sensitive(self):
        a, b = policy_doc("CREDENTIAL-REQUEST"), policy_doc("CALL-HOURS")
        h1 = build_snapshot([(a, "1"), (b, "2")]).snapshot_hash
        h2 = build_snapshot([(b, "2"), (a, "1")]).snapshot_hash
        b2 = copy.deepcopy(b)
        b2["detector"]["params"]["allowed_end"] = "20:00"
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, build_snapshot([(a, "1"), (b2, "2")]).snapshot_hash)

    def test_applies_to_scoping(self):
        d = copy.deepcopy(policy_doc("CALL-HOURS"))
        d["applies_to"] = {"agent_ids": ["agent-x"]}
        p = parse_policy(d)
        self.assertTrue(p.applies("agent-x", "en-IN"))
        self.assertFalse(p.applies("agent-y", "en-IN"))

    def test_shipped_policies_are_all_valid_and_synthetic(self):
        for p in snapshot().policies:
            self.assertTrue(p.provenance.startswith("synthetic-example"), p.id)


class TestConfig(unittest.TestCase):
    def test_bad_configs(self):
        for data, msg in [({"routing": {"model_confidence_floor": 0.9, "model_review_upper": 0.5}}, "require"),
                          ({"pipeline": {"workers": 0}}, "pipeline"),
                          ({"access": {"principals": {"x": "ROOT"}}}, "unknown role"),
                          ({"redaction": {"kinds": ["dna"]}}, "unknown kinds"),
                          ({"nonsense": 1}, "unknown top-level"),
                          ({"limits": {"max_bytes": 1}}, "unknown keys")]:
            with self.subTest(msg=msg), self.assertRaisesRegex(ConfigError, msg):
                parse_config(data)


class TestRoute(unittest.TestCase):
    R = config().routing

    def test_table(self):
        R = self.R
        self.assertEqual(route(Severity.CRITICAL, Method.RULE, None, None, False, R),
                         (ReviewStatus.PENDING_REVIEW, "SEVERITY_CRITICAL"))
        self.assertEqual(route(Severity.HIGH, Method.RULE, None, 0.95, False, R),
                         (ReviewStatus.OPEN, "DETERMINISTIC_RULE"))
        self.assertEqual(route(Severity.HIGH, Method.RULE, None, 0.3, False, R),
                         (ReviewStatus.PENDING_REVIEW, "LOW_ASR_EVIDENCE"))
        self.assertIsNone(route(Severity.CRITICAL, Method.MOCK_MODEL, 0.1, None, False, R))
        self.assertEqual(route(Severity.HIGH, Method.MOCK_MODEL, 0.6, None, False, R),
                         (ReviewStatus.PENDING_REVIEW, "MODEL_CONFIDENCE_BAND"))
        self.assertEqual(route(Severity.HIGH, Method.MOCK_MODEL, 0.9, None, False, R),
                         (ReviewStatus.OPEN, "MODEL_HIGH_CONFIDENCE"))
        self.assertEqual(route(Severity.LOW, Method.RULE, None, None, True, R),
                         (ReviewStatus.PENDING_REVIEW, "POLICY_ALWAYS_REVIEW"))
        self.assertEqual(route(Severity.LOW, Method.MOCK_MODEL, None, None, False, R),
                         (ReviewStatus.PENDING_REVIEW, "MODEL_NO_CONFIDENCE"))

    def test_qa_sampling_deterministic_and_bounded(self):
        picks = [sampled_for_qa(f"c{i}", "h", 0.1) for i in range(5000)]
        self.assertEqual(picks, [sampled_for_qa(f"c{i}", "h", 0.1) for i in range(5000)])
        self.assertTrue(350 < sum(picks) < 650)
        self.assertFalse(any(sampled_for_qa(f"c{i}", "h", 0.0) for i in range(100)))


if __name__ == "__main__":
    unittest.main()
