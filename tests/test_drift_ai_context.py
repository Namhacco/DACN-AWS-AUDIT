
"""
DACN - Drift AI Context Integration Tests.

Real Drift Risk Service.
Temporary approved repositories.
Synthetic ADMIN authentication.
No real AWS, SQL or Ollama connections.
"""

import unittest
import hashlib

from copy import deepcopy
from unittest.mock import patch

import test_baseline_drift_service as support

from test_drift_risk_service import (
    extra_source_snapshot
)

from baseline.baseline_manager import (
    BASELINE_DIR
)

from audit.drift_risk_service import (
    DriftRiskService
)

from ai.drift_ai_context import (
    CONTEXT_VERSION,
    DriftAIContextError,
    build_drift_ai_context,
    calculate_context_hash,
    verify_context_hash,
    canonical_json
)


# ==================================================
# PROTECTED SOURCE FILES
# ==================================================

AI_PROTECTED_FILES = (
    "ai/drift_ai_context.py",
    "ai/ai_diagnosis_context.py",
    "ai/ai_diagnosis_prompt.py",
    "ai/ai_structured_analysis.py",
    "ai/ai_content_validator.py",
    "ai/validate_ai_structured_v3.py",
    "validate_ai_structured.py",
    "tests/test_drift_ai_context.py"
)


def ai_source_snapshot():

    return {
        name: hashlib.sha256(
            (support.ROOT / name).read_bytes()
        ).hexdigest()

        for name in AI_PROTECTED_FILES
    }


class TestDriftAIContext(unittest.TestCase):

    # ==============================================
    # TEST ENVIRONMENT
    # ==============================================

    @classmethod
    def setUpClass(cls):

        support.TestBaselineDriftService.setUpClass()

        cls.ai_sources_before = (
            ai_source_snapshot()
        )

        cls.risk_sources_before = (
            extra_source_snapshot()
        )

        cls.repository_before = (
            support.repository_snapshot(
                BASELINE_DIR
            )
        )

        cls.lock_before = (
            support.official_lock_snapshot()
        )

    @classmethod
    def tearDownClass(cls):

        if (
            ai_source_snapshot()
            != cls.ai_sources_before
        ):

            raise AssertionError(
                "Protected AI sources changed"
            )

        if (
            extra_source_snapshot()
            != cls.risk_sources_before
        ):

            raise AssertionError(
                "Protected risk sources changed"
            )

        if (
            support.repository_snapshot(BASELINE_DIR)
            != cls.repository_before
        ):

            raise AssertionError(
                "Official repository changed"
            )

        if (
            support.official_lock_snapshot()
            != cls.lock_before
        ):

            raise AssertionError(
                "Official lock changed"
            )

        support.TestBaselineDriftService.tearDownClass()

        print()
        print("=" * 65)
        print("DRIFT AI CONTEXT SAFETY VERIFICATION")
        print("=" * 65)
        print("AI SOURCES: UNCHANGED")
        print("RISK SOURCES: UNCHANGED")
        print("OFFICIAL REPOSITORY: UNCHANGED")
        print("OFFICIAL LOCK: UNCHANGED")
        print("OFFICIAL BASELINE: DRAFT")
        print("AUTO REMEDIATION: OFF")
        print("=" * 65)

    def setUp(self):

        self.fixture = (
            support.TestBaselineDriftService()
        )

        self.addCleanup(
            self.fixture.doCleanups
        )

        self.fixture.setUp()

        self.storage = self.fixture.storage

        self.draft = self.fixture.draft

        self.baseline_id = (
            self.draft["baseline_id"]
        )

        aws_patch = patch(
            "baseline.baseline_manager.boto3.Session",
            side_effect=AssertionError(
                "Real AWS connection forbidden"
            )
        )

        self.aws = aws_patch.start()

        self.addCleanup(
            aws_patch.stop
        )

        http_patch = patch(
            "requests.sessions.Session.request",
            side_effect=AssertionError(
                "HTTP connection forbidden"
            )
        )

        self.http = http_patch.start()

        self.addCleanup(
            http_patch.stop
        )

        self.fixture.approve()

        self.service = DriftRiskService(
            storage_dir=self.storage
        )

    def public_ssh(self):

        rule = deepcopy(
            self.draft["rules"][0]
        )

        rule["target_value"] = "0.0.0.0/0"

        return rule

    def public_rdp(self):

        rule = self.public_ssh()

        rule["from_port"] = 3389
        rule["to_port"] = 3389

        rule["aws_rule_id"] = (
            "sgr-00000000000000002"
        )

        return rule

    def assess(self, rules=None):

        snapshot = self.fixture.snapshot(
            rules
        )

        return self.service.assess_from_snapshot(
            self.baseline_id,
            snapshot
        )

    def build(self, rules=None):

        return build_drift_ai_context(
            self.assess(rules)
        )

    # ==============================================
    # GROUP 1: DRIFT RISK INTEGRATION
    # ==============================================

    def test_01_no_drift_context(self):

        context = self.build()

        self.assertEqual(
            context["context_version"],
            CONTEXT_VERSION
        )

        self.assertEqual(
            context["drift_status"],
            "NO_DRIFT"
        )

        self.assertEqual(
            context["risk_trend"],
            "UNCHANGED"
        )

        self.assertEqual(
            context["changes"],
            []
        )

        self.assertTrue(
            verify_context_hash(context)
        )

    def test_02_modified_public_ssh(self):

        context = self.build(
            [self.public_ssh()]
        )

        self.assertEqual(
            context["drift_status"],
            "DRIFT_DETECTED"
        )

        self.assertEqual(
            context["risk_trend"],
            "INCREASED"
        )

        self.assertEqual(
            context["summary"]["after_max_score"],
            95
        )

        change = context["changes"][0]

        self.assertEqual(
            change["change_type"],
            "MODIFIED"
        )

        self.assertEqual(
            change["change_id"],
            "CHANGE-0001"
        )

        self.assertEqual(
            change["after_rules"][0]["target_value"],
            "0.0.0.0/0"
        )

    def test_03_added_rule_context(self):

        rules = deepcopy(
            self.draft["rules"]
        )

        rules.append(
            self.public_rdp()
        )

        context = self.build(rules)

        self.assertEqual(
            context["summary"]["total_drift"],
            1
        )

        change = context["changes"][0]

        self.assertEqual(
            change["change_type"],
            "ADDED"
        )

        self.assertEqual(
            change["before_rules"],
            []
        )

        self.assertEqual(
            change["after_rules"][0]["from_port"],
            3389
        )

    def test_04_removed_rule_context(self):

        context = self.build([])

        change = context["changes"][0]

        self.assertEqual(
            change["change_type"],
            "REMOVED"
        )

        self.assertEqual(
            change["after_rules"],
            []
        )

        self.assertTrue(
            context["requires_context_review"]
        )

    def test_05_zero_score_drift_review(self):

        rule = deepcopy(
            self.draft["rules"][0]
        )

        rule["target_value"] = "10.0.0.20/32"

        context = self.build([rule])

        self.assertEqual(
            context["drift_status"],
            "DRIFT_DETECTED"
        )

        self.assertEqual(
            context["summary"]["before_max_score"],
            0
        )

        self.assertEqual(
            context["summary"]["after_max_score"],
            0
        )

        self.assertEqual(
            context["risk_trend"],
            "REVIEW_REQUIRED"
        )

        self.assertTrue(
            context["requires_context_review"]
        )

    # ==============================================
    # GROUP 2: APPROVAL CONTROL
    # ==============================================

    def test_06_unverified_approval_rejected(self):

        result = self.assess()

        result["approval_reference_verified"] = False

        with self.assertRaises(
            DriftAIContextError
        ):

            build_drift_ai_context(result)

    def test_07_draft_reference_rejected(self):

        result = self.assess()

        result["drift_result"][
            "baseline_status"
        ] = "DRAFT"

        with self.assertRaises(
            DriftAIContextError
        ):

            build_drift_ai_context(result)

    def test_08_approval_identity_mismatch(self):

        result = self.assess()

        result["drift_result"][
            "approval_id"
        ] = "invalid-approval"

        with self.assertRaises(
            DriftAIContextError
        ):

            build_drift_ai_context(result)

    def test_09_approval_hash_mismatch(self):

        result = self.assess()

        result["approved_sha256"] = "0" * 64

        with self.assertRaises(
            DriftAIContextError
        ):

            build_drift_ai_context(result)

    # ==============================================
    # GROUP 3: RISK EVIDENCE VALIDATION
    # ==============================================

    def test_10_risk_score_mismatch(self):

        result = self.assess(
            [self.public_ssh()]
        )

        result["summary"][
            "after_max_score"
        ] = 10

        with self.assertRaises(
            DriftAIContextError
        ):

            build_drift_ai_context(result)

    def test_11_invalid_score_delta(self):

        result = self.assess(
            [self.public_ssh()]
        )

        result["summary"][
            "score_delta"
        ] = 999

        result["risk_assessment"]["summary"] = (
            deepcopy(result["summary"])
        )

        with self.assertRaises(
            DriftAIContextError
        ):

            build_drift_ai_context(result)

    def test_12_invalid_change_inventory(self):

        result = self.assess(
            [self.public_ssh()]
        )

        result["risk_assessment"][
            "changes"
        ] = []

        with self.assertRaises(
            DriftAIContextError
        ):

            build_drift_ai_context(result)

    def test_13_finding_evidence_preserved(self):

        result = self.assess(
            [self.public_ssh()]
        )

        context = build_drift_ai_context(
            result
        )

        source = (
            result["risk_assessment"]
            ["after"]["findings"][0]
        )

        finding = context["after"]["findings"][0]

        self.assertEqual(
            finding["finding_id"],
            source["FindingId"]
        )

        self.assertEqual(
            finding["rule_id"],
            source["RuleId"]
        )

        self.assertEqual(
            finding["calculated_score"],
            source["RiskAssessment"]["score"]
        )

        self.assertEqual(
            finding["calculated_severity"],
            source["RiskClassification"]
            ["score_severity"]
        )

    # ==============================================
    # GROUP 4: CONTEXT SHA-256
    # ==============================================

    def test_14_context_hash_valid(self):

        context = self.build()

        self.assertEqual(
            len(context["context_sha256"]),
            64
        )

        self.assertTrue(
            verify_context_hash(context)
        )

    def test_15_context_tampering_detected(self):

        context = self.build(
            [self.public_ssh()]
        )

        context["summary"][
            "after_max_score"
        ] = 0

        self.assertFalse(
            verify_context_hash(context)
        )

    def test_16_context_hash_deterministic(self):

        result = self.assess()

        first = build_drift_ai_context(
            result
        )

        second = build_drift_ai_context(
            deepcopy(result)
        )

        self.assertEqual(
            first["context_sha256"],
            second["context_sha256"]
        )

        self.assertEqual(
            first["context_sha256"],
            calculate_context_hash(first)
        )

    # ==============================================
    # GROUP 5: SYSTEM SAFETY
    # ==============================================

    def test_17_auto_remediation_rejected(self):

        result = self.assess()

        result["auto_remediation"] = True

        with self.assertRaises(
            DriftAIContextError
        ):

            build_drift_ai_context(result)

    def test_18_rule_description_excluded(self):

        marker = "UNTRUSTED_DESCRIPTION_MARKER"

        rule = self.public_ssh()

        rule["description"] = marker

        context = self.build([rule])

        self.assertNotIn(
            marker,
            canonical_json(context)
        )

        change = context["changes"][0]

        self.assertNotIn(
            "description",
            change["after_rules"][0]
        )

        self.assertNotIn(
            "aws_rule_id",
            change["after_rules"][0]
        )

    def test_19_input_and_repository_preserved(self):

        result = self.assess(
            [self.public_ssh()]
        )

        original = deepcopy(result)

        repository_before = (
            support.repository_snapshot(
                self.storage
            )
        )

        context = build_drift_ai_context(
            result
        )

        self.assertEqual(
            result,
            original
        )

        self.assertEqual(
            support.repository_snapshot(
                self.storage
            ),
            repository_before
        )

        self.assertIs(
            context["auto_remediation"],
            False
        )

    def test_20_no_external_connection_or_write(self):

        result = self.assess(
            [self.public_ssh()]
        )

        with patch(
            "baseline.baseline_manager."
            "BaselineManager.save_baseline",
            side_effect=AssertionError(
                "Baseline write forbidden"
            )
        ) as save:

            with patch(
                "baseline.baseline_manager."
                "BaselineManager.save_approval",
                side_effect=AssertionError(
                    "Approval write forbidden"
                )
            ) as approval:

                context = build_drift_ai_context(
                    result
                )

                save.assert_not_called()
                approval.assert_not_called()

        self.aws.assert_not_called()
        self.http.assert_not_called()

        self.assertIs(
            context["analysis_policy"]
            ["aws_write_allowed"],
            False
        )

        self.assertIs(
            context["analysis_policy"]
            ["risk_score_override_allowed"],
            False
        )

        self.assertIs(
            context["analysis_policy"]
            ["human_review_required"],
            True
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
