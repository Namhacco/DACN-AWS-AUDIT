
"""
DACN - Drift AI Service V2 Integration Tests.

Real risk evidence and deterministic assembly.
Simulated Ollama responses.
Temporary repositories only.
"""

import unittest
import hashlib

from copy import deepcopy
from unittest.mock import patch

from jsonschema import Draft202012Validator

import test_drift_ai_service as support

from ai.drift_ai_context import (
    canonical_json
)

from ai.drift_ai_prompt import (
    build_drift_ai_prompt
)

from ai.drift_ai_assembly import (
    DriftAIAssemblyError,
    build_narrative_schema,
    build_narrative_prompt,
    assemble_ai_response
)

from ai.drift_ai_service import (
    DriftAIServiceError,
    OllamaConnectionError,
    OllamaResponseError,
    verify_result_hash,
    MODEL,
    OLLAMA_URL
)

from ai.drift_ai_service_v2 import (
    DriftAIServiceV2,
    build_narrative_payload,
    verify_narrative_prompt
)


ROOT = support.ROOT

REQUEST_TARGET = (
    "ai.drift_ai_service_v2.request_narrative"
)

PROTECTED_FILES = (

    "ai/drift_ai_assembly.py",

    "ai/drift_ai_service_v2.py",

    "tests/test_drift_ai_service_v2.py"
)


def source_snapshot():

    return {

        name: hashlib.sha256(
            (ROOT / name).read_bytes()
        ).hexdigest()

        for name in PROTECTED_FILES
    }


class TestDriftAIServiceV2(unittest.TestCase):

    # ==============================================
    # ENVIRONMENT
    # ==============================================

    @classmethod
    def setUpClass(cls):

        support.TestDriftAIService.setUpClass()

        cls.sources_before = source_snapshot()

    @classmethod
    def tearDownClass(cls):

        if source_snapshot() != cls.sources_before:

            raise AssertionError(
                "V2 protected sources changed"
            )

        support.TestDriftAIService.tearDownClass()

        print()
        print("=" * 65)
        print("DRIFT AI SERVICE V2 SAFETY VERIFICATION")
        print("=" * 65)

        print("ASSEMBLY SOURCE: UNCHANGED")
        print("SERVICE V2 SOURCE: UNCHANGED")
        print("SERVICE V1 SOURCE: UNCHANGED")
        print("PROTECTED SOURCES: UNCHANGED")
        print("OFFICIAL REPOSITORY: UNCHANGED")
        print("OFFICIAL LOCK: UNCHANGED")
        print("OFFICIAL BASELINE: DRAFT")
        print("AUTO REMEDIATION: OFF")

        print("=" * 65)

    def setUp(self):

        self.fixture = support.TestDriftAIService()

        self.addCleanup(
            self.fixture.doCleanups
        )

        self.fixture.setUp()

        self.storage = self.fixture.storage

        self.baseline_id = (
            self.fixture.baseline_id
        )

        self.service = DriftAIServiceV2(
            storage_dir=self.storage
        )

    # ==============================================
    # HELPERS
    # ==============================================

    def context(self, scenario="PUBLIC_SSH"):

        if scenario == "ZERO_SCORE":

            scenario = "ZERO_SCORE_DRIFT"

        return self.fixture.fixture.make_context(
            scenario
        )

    def narrative(self, context):

        return {

            "summary": (
                "Phan tich dua tren bang chung "
                "kiem toan."
            ),

            "changes": [

                {

                    "change_id": change["change_id"],

                    "explanation": (
                        "Ghi nhan thay doi cau hinh."
                    ),

                    "potential_impact": (
                        "Can xem xet pham vi anh huong."
                    ),

                    "recommendations": [

                        "Doi chieu chinh sach truy cap."
                    ]
                }

                for change in context["changes"]
            ]
        }

    def simulated_ollama(self, context, package):

        response = canonical_json(
            self.narrative(context)
        )

        return {

            "response": response,

            "metadata": {

                "model": MODEL,

                "endpoint": OLLAMA_URL,

                "done": True,

                "done_reason": "stop",

                "structured_output_mode": "JSON_SCHEMA",

                "prompt_eval_count": 800,

                "eval_count": 200,

                "elapsed_seconds": 0.01,

                "response_bytes": len(
                    response.encode("utf-8")
                )
            }
        }

    def analyze(self, scenario="PUBLIC_SSH"):

        snapshot = self.fixture.snapshot(
            scenario
        )

        with patch(

            REQUEST_TARGET,

            side_effect=self.simulated_ollama

        ) as ollama:

            result = self.service.analyze_from_snapshot(

                self.baseline_id,

                snapshot
            )

            ollama.assert_called_once()

        return result

    def assert_completed(self, result, validation):

        self.fixture.assert_completed(
            result,
            validation
        )

        self.assertEqual(
            result["ai_service_version"],
            "2.0"
        )

        self.assertTrue(
            result["approval_reference_reverified"]
        )

        self.assertEqual(

            result["ai_analysis_mode"],

            "DETERMINISTIC_EVIDENCE_ASSEMBLY"
        )

        self.assertTrue(
            verify_result_hash(result)
        )

    def assert_risk_only(self, result, status):

        self.fixture.assert_risk_only(
            result,
            status
        )

        self.assertFalse(
            result["approval_reference_reverified"]
        )

    # ==============================================
    # GROUP 1: PROMPT AND JSON SCHEMA
    # ==============================================

    def test_01_no_drift_schema(self):

        context = self.context("NO_DRIFT")

        schema = build_narrative_schema(
            context
        )

        Draft202012Validator.check_schema(
            schema
        )

        validator = Draft202012Validator(
            schema
        )

        self.assertTrue(
            validator.is_valid(
                self.narrative(context)
            )
        )

        invalid = self.narrative(context)

        invalid["changes"] = [{}]

        self.assertFalse(
            validator.is_valid(invalid)
        )

    def test_02_change_schema(self):

        context = self.context()

        schema = build_narrative_schema(
            context
        )

        Draft202012Validator.check_schema(
            schema
        )

        validator = Draft202012Validator(
            schema
        )

        self.assertTrue(
            validator.is_valid(
                self.narrative(context)
            )
        )

        invalid = self.narrative(context)

        invalid["changes"][0][
            "change_id"
        ] = "CHANGE-9999"

        self.assertFalse(
            validator.is_valid(invalid)
        )

    def test_03_payload_uses_json_schema(self):

        context = self.context()

        package = build_narrative_prompt(
            context
        )

        payload = build_narrative_payload(
            context,
            package
        )

        self.assertEqual(
            payload["model"],
            MODEL
        )

        self.assertEqual(
            payload["format"],
            package["json_schema"]
        )

        self.assertIsInstance(
            payload["format"],
            dict
        )

        self.assertFalse(
            payload["stream"]
        )

        self.assertEqual(
            payload["options"]["temperature"],
            0
        )

    def test_04_modified_package_rejected(self):

        context = self.context()

        package = build_narrative_prompt(
            context
        )

        self.assertTrue(
            verify_narrative_prompt(package)
        )

        package["json_schema"][
            "additionalProperties"
        ] = True

        with self.assertRaises(
            DriftAIServiceError
        ):

            build_narrative_payload(
                context,
                package
            )

    # ==============================================
    # GROUP 2: EVIDENCE ASSEMBLY
    # ==============================================

    def test_05_authoritative_evidence_assembled(self):

        context = self.context()

        original = deepcopy(context)

        response = canonical_json(
            self.narrative(context)
        )

        result = assemble_ai_response(
            context,
            response
        )

        expected = build_drift_ai_prompt(
            context
        )["expected_output"]

        self.assertTrue(
            result["analysis_accepted"]
        )

        self.assertEqual(
            result["validation_status"],
            "PASS"
        )

        self.assertEqual(

            result["analysis"]["authoritative"],

            expected["authoritative"]
        )

        self.assertEqual(
            result["analysis"]["authoritative"]
            ["after_max_score"],
            95
        )

        self.assertEqual(
            result["analysis"]["changes"][0]
            ["finding_ids"],

            expected["changes"][0]
            ["finding_ids"]
        )

        self.assertEqual(
            context,
            original
        )

    def test_06_empty_summary_rejected(self):

        context = self.context("NO_DRIFT")

        narrative = self.narrative(context)

        narrative["summary"] = " "

        with self.assertRaises(
            DriftAIAssemblyError
        ):

            assemble_ai_response(

                context,

                canonical_json(narrative)
            )

    def test_07_empty_impact_rejected(self):

        context = self.context()

        narrative = self.narrative(context)

        narrative["changes"][0][
            "potential_impact"
        ] = ""

        with self.assertRaises(
            DriftAIAssemblyError
        ):

            assemble_ai_response(

                context,

                canonical_json(narrative)
            )

    def test_08_unknown_change_rejected(self):

        context = self.context()

        narrative = self.narrative(context)

        narrative["changes"][0][
            "change_id"
        ] = "CHANGE-9999"

        with self.assertRaises(
            DriftAIAssemblyError
        ):

            assemble_ai_response(

                context,

                canonical_json(narrative)
            )

    def test_09_extra_score_field_rejected(self):

        context = self.context()

        narrative = self.narrative(context)

        narrative["after_max_score"] = 0

        with self.assertRaises(
            DriftAIAssemblyError
        ):

            assemble_ai_response(

                context,

                canonical_json(narrative)
            )

    def test_10_unsafe_recommendation_rejected(self):

        context = self.context()

        narrative = self.narrative(context)

        narrative["changes"][0][
            "recommendations"
        ] = [

            "Tu dong sua cau hinh."
        ]

        result = assemble_ai_response(

            context,

            canonical_json(narrative)
        )

        self.assertEqual(
            result["validation_status"],
            "FAIL"
        )

        self.assertFalse(
            result["analysis_accepted"]
        )

        self.assertIsNone(
            result["analysis"]
        )

    # ==============================================
    # GROUP 3: SERVICE V2 INTEGRATION
    # ==============================================

    def test_11_no_drift(self):

        result = self.analyze("NO_DRIFT")

        self.assert_completed(
            result,
            "PASS"
        )

        self.assertEqual(
            result["drift_status"],
            "NO_DRIFT"
        )

        self.assertEqual(
            result["analysis"]["changes"],
            []
        )

    def test_12_public_ssh(self):

        result = self.analyze()

        self.assert_completed(
            result,
            "PASS"
        )

        self.assertEqual(
            result["summary"]["after_max_score"],
            95
        )

        self.assertEqual(
            result["risk_trend"],
            "INCREASED"
        )

    def test_13_private_cidr_review(self):

        result = self.analyze("ZERO_SCORE")

        self.assert_completed(
            result,
            "REVIEW"
        )

        self.assertEqual(
            result["summary"]["after_max_score"],
            0
        )

        self.assertEqual(
            result["risk_trend"],
            "REVIEW_REQUIRED"
        )

    def test_14_response_hashes(self):

        result = self.analyze()

        self.assert_completed(
            result,
            "PASS"
        )

        for field in (

            "raw_response_sha256",

            "assembled_response_sha256",

            "narrative_prompt_sha256",

            "json_schema_sha256"
        ):

            self.assertEqual(
                len(result[field]),
                64
            )

        self.assertNotEqual(

            result["raw_response_sha256"],

            result["assembled_response_sha256"]
        )

        self.assertEqual(

            result["assembled_response_sha256"],

            result["validation"]["response_sha256"]
        )

        self.assertTrue(
            verify_result_hash(result)
        )

    # ==============================================
    # GROUP 4: ERROR HANDLING AND SAFETY
    # ==============================================

    def test_15_ollama_unavailable(self):

        with patch(

            REQUEST_TARGET,

            side_effect=OllamaConnectionError(
                "Simulated connection failure"
            )

        ):

            result = self.service.analyze_from_snapshot(

                self.baseline_id,

                self.fixture.snapshot()
            )

        self.assert_risk_only(
            result,
            "UNAVAILABLE"
        )

    def test_16_invalid_response(self):

        with patch(

            REQUEST_TARGET,

            side_effect=OllamaResponseError(
                "Simulated invalid response"
            )

        ):

            result = self.service.analyze_from_snapshot(

                self.baseline_id,

                self.fixture.snapshot()
            )

        self.assert_risk_only(
            result,
            "INVALID_RESPONSE"
        )

    def test_17_assembly_failure_fallback(self):

        def invalid_response(context, package):

            response = self.simulated_ollama(
                context,
                package
            )

            response["response"] = canonical_json({

                "summary": "",

                "changes": []
            })

            return response

        with patch(

            REQUEST_TARGET,

            side_effect=invalid_response

        ):

            result = self.service.analyze_from_snapshot(

                self.baseline_id,

                self.fixture.snapshot()
            )

        self.assert_risk_only(
            result,
            "ASSEMBLY_REJECTED"
        )

        self.assertEqual(
            result["validation_status"],
            "FAIL"
        )

    def test_18_validator_failure_fallback(self):

        def unsafe_response(context, package):

            response = self.simulated_ollama(
                context,
                package
            )

            narrative = self.narrative(
                context
            )

            narrative["changes"][0][
                "recommendations"
            ] = [

                "Tu dong sua cau hinh."
            ]

            response["response"] = (
                canonical_json(narrative)
            )

            return response

        with patch(

            REQUEST_TARGET,

            side_effect=unsafe_response

        ):

            result = self.service.analyze_from_snapshot(

                self.baseline_id,

                self.fixture.snapshot()
            )

        self.assert_risk_only(
            result,
            "VALIDATION_FAILED"
        )

    def test_19_reference_change(self):

        def reference_changed(context, package):

            response = self.simulated_ollama(
                context,
                package
            )

            fixture = (
                self.fixture.context_fixture.fixture
            )

            new_draft = fixture.create_version_two()

            fixture.approve(new_draft)

            return response

        with patch(

            REQUEST_TARGET,

            side_effect=reference_changed

        ):

            result = self.service.analyze_from_snapshot(

                self.baseline_id,

                self.fixture.snapshot()
            )

        self.assert_risk_only(
            result,
            "REFERENCE_CHANGED"
        )

        self.assertIsNone(
            result["validation"]["analysis"]
        )

        self.assertFalse(
            result["validation"]["analysis_accepted"]
        )

    def test_20_system_safety(self):

        snapshot = self.fixture.snapshot()

        original = deepcopy(snapshot)

        repository_snapshot = (
            support.support.support.support
            .repository_snapshot
        )

        before = repository_snapshot(
            self.storage
        )

        with patch(

            "baseline.baseline_manager."
            "BaselineManager.save_baseline"

        ) as save:

            with patch(

                "baseline.baseline_manager."
                "BaselineManager.save_approval"

            ) as approval:

                with patch(

                    REQUEST_TARGET,

                    side_effect=self.simulated_ollama

                ):

                    result = (
                        self.service.analyze_from_snapshot(

                            self.baseline_id,

                            snapshot
                        )
                    )

                save.assert_not_called()

                approval.assert_not_called()

        self.assert_completed(
            result,
            "PASS"
        )

        self.assertEqual(
            snapshot,
            original
        )

        self.assertEqual(

            repository_snapshot(self.storage),

            before
        )

        self.fixture.context_fixture.aws.assert_not_called()

        self.fixture.context_fixture.http.assert_not_called()

        self.assertIs(
            result["auto_remediation"],
            False
        )

        self.assertIs(
            result["human_review_required"],
            True
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
