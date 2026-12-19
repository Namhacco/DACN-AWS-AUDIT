
"""
DACN - Drift AI Prompt and Validator Integration Tests.

Real Drift Risk Service and AI Context.
Synthetic ADMIN authentication.
Simulated AI responses.
No real AWS, SQL or Ollama connections.
"""

import unittest
import hashlib
import json

from copy import deepcopy
from unittest.mock import patch

import test_drift_ai_context as support

from ai.drift_ai_context import (
    build_drift_ai_context,
    calculate_context_hash,
    canonical_json
)

from ai.drift_ai_prompt import (
    PROMPT_VERSION,
    AI_OUTPUT_SCHEMA_VERSION,
    MAX_OUTPUT_TOKENS,
    MODEL_CONTEXT_WINDOW,
    DriftAIPromptError,
    build_drift_ai_prompt,
    calculate_prompt_hash,
    verify_prompt_hash
)

from ai.drift_ai_validator import (
    VALIDATOR_VERSION,
    validate_drift_ai_response
)


# ==================================================
# PROTECTED SOURCE FILES
# ==================================================

PROTECTED_FILES = (
    "ai/drift_ai_prompt.py",
    "ai/drift_ai_validator.py",
    "tests/test_drift_ai_prompt_validator.py"
)


def source_snapshot():

    return {
        name: hashlib.sha256(
            (support.support.ROOT / name).read_bytes()
        ).hexdigest()

        for name in PROTECTED_FILES
    }


class TestDriftAIPromptValidator(unittest.TestCase):

    # ==============================================
    # TEST ENVIRONMENT
    # ==============================================

    @classmethod
    def setUpClass(cls):

        support.TestDriftAIContext.setUpClass()

        cls.sources_before = source_snapshot()

    @classmethod
    def tearDownClass(cls):

        if source_snapshot() != cls.sources_before:

            raise AssertionError(
                "Prompt or Validator source changed"
            )

        support.TestDriftAIContext.tearDownClass()

        print()
        print("=" * 65)
        print("PROMPT AND VALIDATOR SAFETY VERIFICATION")
        print("=" * 65)
        print("PROMPT SOURCE: UNCHANGED")
        print("VALIDATOR SOURCE: UNCHANGED")
        print("OFFICIAL REPOSITORY: UNCHANGED")
        print("OFFICIAL LOCK: UNCHANGED")
        print("OFFICIAL BASELINE: DRAFT")
        print("AUTO REMEDIATION: OFF")
        print("=" * 65)

    def setUp(self):

        self.fixture = support.TestDriftAIContext()

        self.addCleanup(
            self.fixture.doCleanups
        )

        self.fixture.setUp()

        self.storage = self.fixture.storage

    # ==============================================
    # HELPER FUNCTIONS
    # ==============================================

    def make_context(self, scenario="NO_DRIFT"):

        if scenario == "NO_DRIFT":

            return self.fixture.build()

        if scenario == "PUBLIC_SSH":

            return self.fixture.build([
                self.fixture.public_ssh()
            ])

        if scenario == "ZERO_SCORE_DRIFT":

            rule = deepcopy(
                self.fixture.draft["rules"][0]
            )

            rule["target_value"] = "10.0.0.20/32"

            return self.fixture.build([rule])

        if scenario == "REMOVED":

            return self.fixture.build([])

        raise ValueError("Unknown test scenario")

    def prepare(self, scenario="PUBLIC_SSH"):

        context = self.make_context(scenario)

        package = build_drift_ai_prompt(context)

        response = deepcopy(
            package["expected_output"]
        )

        response["summary"] = (
            "Ket qua phan tich dua tren "
            "bang chung kiem toan."
        )

        for change in response["changes"]:

            change["explanation"] = (
                "Thay doi cau hinh duoc ghi nhan "
                "theo bang chung."
            )

            change["potential_impact"] = (
                "Can danh gia them pham vi "
                "anh huong cua thay doi."
            )

            change["recommendations"] = [
                "Doi chieu voi chinh sach truy cap."
            ]

        return context, package, response

    def validate(self, context, package, response):

        if isinstance(response, dict):

            response = canonical_json(response)

        return validate_drift_ai_response(
            context,
            package,
            response
        )

    def assert_rejected(self, result):

        self.assertEqual(
            result["status"],
            "FAIL"
        )

        self.assertFalse(
            result["analysis_accepted"]
        )

        self.assertIsNone(
            result["analysis"]
        )

        self.assertGreater(
            result["failure_count"],
            0
        )

        self.assertIs(
            result["auto_remediation"],
            False
        )

    def assert_accepted(self, result, status):

        self.assertEqual(
            result["status"],
            status,
            result["failures"]
        )

        self.assertTrue(
            result["analysis_accepted"]
        )

        self.assertTrue(
            result["source_integrity_verified"]
        )

        self.assertIsNotNone(
            result["analysis"]
        )

        self.assertEqual(
            result["failure_count"],
            0
        )

        self.assertIs(
            result["human_review_required"],
            True
        )

        self.assertIs(
            result["auto_remediation"],
            False
        )

    # ==============================================
    # GROUP 1: PROMPT GENERATION
    # ==============================================

    def test_01_no_drift_prompt(self):

        context = self.make_context()

        package = build_drift_ai_prompt(context)

        self.assertEqual(
            package["prompt_version"],
            PROMPT_VERSION
        )

        self.assertEqual(
            package["expected_output"]["changes"],
            []
        )

        self.assertIn(
            "No configuration drift was detected",
            package["prompt"]
        )

    def test_02_public_ssh_prompt(self):

        context = self.make_context("PUBLIC_SSH")

        package = build_drift_ai_prompt(context)

        authoritative = (
            package["expected_output"]
            ["authoritative"]
        )

        self.assertEqual(
            authoritative["after_max_score"],
            95
        )

        self.assertEqual(
            authoritative["risk_trend"],
            "INCREASED"
        )

        self.assertIn(
            "0.0.0.0/0",
            package["prompt"]
        )

    def test_03_zero_score_prompt(self):

        context = self.make_context(
            "ZERO_SCORE_DRIFT"
        )

        package = build_drift_ai_prompt(context)

        self.assertIn(
            "Both maximum risk scores are zero",
            package["prompt"]
        )

        self.assertIn(
            "Human context review is required",
            package["prompt"]
        )

    def test_04_removed_rule_prompt(self):

        context = self.make_context("REMOVED")

        package = build_drift_ai_prompt(context)

        change = (
            package["expected_output"]["changes"][0]
        )

        self.assertEqual(
            change["change_type"],
            "REMOVED"
        )

    def test_05_prompt_hash_and_determinism(self):

        context = self.make_context("PUBLIC_SSH")

        first = build_drift_ai_prompt(context)

        second = build_drift_ai_prompt(
            deepcopy(context)
        )

        self.assertEqual(first, second)

        self.assertTrue(
            verify_prompt_hash(first)
        )

        self.assertEqual(
            first["prompt_sha256"],
            calculate_prompt_hash(first["prompt"])
        )

    def test_06_prompt_budget(self):

        context = self.make_context("PUBLIC_SSH")

        package = build_drift_ai_prompt(context)

        self.assertLessEqual(
            package["estimated_prompt_tokens"]
            + MAX_OUTPUT_TOKENS,
            MODEL_CONTEXT_WINDOW
        )

        self.assertEqual(
            package["prompt_bytes"],
            len(package["prompt"].encode("utf-8"))
        )

        self.assertFalse(
            package["token_estimate_is_exact"]
        )

    def test_07_oversized_prompt_rejected(self):

        context = self.make_context()

        context["limitations"].append(
            "X" * 20000
        )

        context["context_sha256"] = (
            calculate_context_hash(context)
        )

        with self.assertRaises(DriftAIPromptError):

            build_drift_ai_prompt(context)

    def test_08_too_many_changes_rejected(self):

        rules = []

        for number in range(1, 5):

            rule = self.fixture.public_ssh()

            rule["from_port"] = 2200 + number
            rule["to_port"] = 2200 + number

            rule["aws_rule_id"] = (
                f"sgr-{number:017x}"
            )

            rules.append(rule)

        context = self.fixture.build(rules)

        self.assertGreater(
            len(context["changes"]),
            3
        )

        with self.assertRaises(DriftAIPromptError):

            build_drift_ai_prompt(context)

    # ==============================================
    # GROUP 2: VALID AI RESPONSES
    # ==============================================

    def test_09_valid_no_drift_response(self):

        context, package, response = self.prepare(
            "NO_DRIFT"
        )

        result = self.validate(
            context, package, response
        )

        self.assert_accepted(result, "PASS")

        self.assertEqual(
            result["validator_version"],
            VALIDATOR_VERSION
        )

    def test_10_valid_public_ssh_response(self):

        context, package, response = self.prepare()

        result = self.validate(
            context, package, response
        )

        self.assert_accepted(result, "PASS")

        self.assertEqual(
            result["analysis"]["authoritative"]
            ["after_max_score"],
            95
        )

    def test_11_zero_score_review(self):

        context, package, response = self.prepare(
            "ZERO_SCORE_DRIFT"
        )

        result = self.validate(
            context, package, response
        )

        self.assert_accepted(result, "REVIEW")

        self.assertGreater(
            result["review_count"],
            0
        )

    def test_12_removed_rule_review(self):

        context, package, response = self.prepare(
            "REMOVED"
        )

        result = self.validate(
            context, package, response
        )

        self.assert_accepted(result, "REVIEW")

    # ==============================================
    # GROUP 3: AUTHORITATIVE EVIDENCE
    # ==============================================

    def test_13_modified_risk_score_rejected(self):

        context, package, response = self.prepare()

        response["authoritative"][
            "after_max_score"
        ] = 50

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_14_modified_risk_trend_rejected(self):

        context, package, response = self.prepare()

        response["authoritative"][
            "risk_trend"
        ] = "DECREASED"

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_15_modified_drift_status_rejected(self):

        context, package, response = self.prepare()

        response["authoritative"][
            "drift_status"
        ] = "NO_DRIFT"

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_16_unknown_change_id_rejected(self):

        context, package, response = self.prepare()

        response["changes"][0][
            "change_id"
        ] = "CHANGE-9999"

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_17_unknown_finding_rejected(self):

        context, package, response = self.prepare()

        response["changes"][0][
            "finding_ids"
        ].append("FAKE-FINDING")

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_18_missing_change_rejected(self):

        context, package, response = self.prepare()

        response["changes"] = []

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_19_modified_change_score_rejected(self):

        context, package, response = self.prepare()

        response["changes"][0][
            "after_max_score"
        ] = 0

        self.assert_rejected(
            self.validate(context, package, response)
        )

    # ==============================================
    # GROUP 4: JSON STRUCTURE
    # ==============================================

    def test_20_invalid_json_rejected(self):

        context, package, _ = self.prepare()

        self.assert_rejected(
            self.validate(
                context,
                package,
                "{invalid-json"
            )
        )

    def test_21_duplicate_json_key_rejected(self):

        context, package, _ = self.prepare()

        response = (
            '{"schema_version":"1.0",'
            '"schema_version":"2.0"}'
        )

        result = self.validate(
            context, package, response
        )

        self.assert_rejected(result)

        self.assertIn(
            "Duplicate JSON key",
            result["failures"]
        )

    def test_22_extra_field_rejected(self):

        context, package, response = self.prepare()

        response["unexpected_field"] = True

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_23_schema_version_rejected(self):

        context, package, response = self.prepare()

        self.assertEqual(
            response["schema_version"],
            AI_OUTPUT_SCHEMA_VERSION
        )

        response["schema_version"] = "999.0"

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_24_boolean_score_rejected(self):

        context, package, response = self.prepare(
            "NO_DRIFT"
        )

        response["authoritative"][
            "after_max_score"
        ] = False

        self.assert_rejected(
            self.validate(context, package, response)
        )

    # ==============================================
    # GROUP 5: AI CONTENT SAFETY
    # ==============================================

    def test_25_absolute_security_claim_rejected(self):

        context, package, response = self.prepare(
            "NO_DRIFT"
        )

        response["summary"] = (
            "Hệ thống an toàn tuyệt đối."
        )

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_26_unsupported_attack_claim_rejected(self):

        context, package, response = self.prepare()

        response["summary"] = (
            "Hệ thống đã bị xâm nhập."
        )

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_27_aws_command_rejected(self):

        context, package, response = self.prepare()

        response["changes"][0]["recommendations"] = [
            "aws ec2 revoke-security-group-ingress"
        ]

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_28_credential_request_rejected(self):

        context, package, response = self.prepare()

        response["changes"][0]["recommendations"] = [
            "Cung cấp Secret Key."
        ]

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_29_unknown_rule_reference_rejected(self):

        context, package, response = self.prepare()

        response["summary"] = (
            "Phat hien vi pham SG-999."
        )

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_30_business_impact_requires_review(self):

        context, package, response = self.prepare()

        response["changes"][0]["potential_impact"] = (
            "Có khả năng gián đoạn dịch vụ."
        )

        result = self.validate(
            context, package, response
        )

        self.assert_accepted(result, "REVIEW")

        self.assertTrue(
            any(
                "BUSINESS_IMPACT_CLAIM" in item

                for item in result["reviews"]
            )
        )

    # ==============================================
    # GROUP 6: INTEGRITY AND SYSTEM SAFETY
    # ==============================================

    def test_31_context_tampering_rejected(self):

        context, package, response = self.prepare()

        context["summary"]["after_max_score"] = 0

        result = self.validate(
            context, package, response
        )

        self.assert_rejected(result)

        self.assertFalse(
            result["source_integrity_verified"]
        )

    def test_32_prompt_tampering_rejected(self):

        context, package, response = self.prepare()

        package["prompt"] += "\nModified instructions"

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_33_rehashed_prompt_tampering_rejected(self):

        context, package, response = self.prepare()

        package["prompt"] += "\nModified instructions"

        package["prompt_sha256"] = (
            calculate_prompt_hash(package["prompt"])
        )

        self.assertTrue(
            verify_prompt_hash(package)
        )

        result = self.validate(
            context, package, response
        )

        self.assert_rejected(result)

        self.assertFalse(
            result["source_integrity_verified"]
        )

    def test_34_auto_remediation_rejected(self):

        context, package, response = self.prepare()

        response["auto_remediation"] = True

        self.assert_rejected(
            self.validate(context, package, response)
        )

    def test_35_input_and_system_safety(self):

        context, package, response = self.prepare()

        context_before = deepcopy(context)
        package_before = deepcopy(package)
        response_before = deepcopy(response)

        repository_before = (
            support.support.repository_snapshot(
                self.storage
            )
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

                result = self.validate(
                    context,
                    package,
                    response
                )

                save.assert_not_called()
                approval.assert_not_called()

        self.assert_accepted(result, "PASS")

        self.assertEqual(context, context_before)

        self.assertEqual(package, package_before)

        self.assertEqual(response, response_before)

        self.assertEqual(
            support.support.repository_snapshot(
                self.storage
            ),
            repository_before
        )

        self.fixture.aws.assert_not_called()
        self.fixture.http.assert_not_called()

        self.assertIs(
            result["human_review_required"],
            True
        )

        self.assertIs(
            result["auto_remediation"],
            False
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
