
"""
DACN - Drift AI Service Integration Tests.

Real risk assessment, context, prompt and validator.
Temporary repositories and synthetic authentication.
Simulated Ollama responses.
No real AWS, SQL or HTTP connections.
"""

import unittest
import hashlib
import json

from copy import deepcopy
from unittest.mock import patch, MagicMock

import requests

import test_drift_ai_prompt_validator as support

from ai.drift_ai_context import canonical_json

from ai.drift_ai_service import (
    AI_SERVICE_VERSION,
    MODEL,
    OLLAMA_URL,
    MAX_OUTPUT_TOKENS,
    MODEL_CONTEXT_WINDOW,
    MAX_HTTP_RESPONSE_BYTES,
    DriftAIService,
    DriftAIServiceError,
    OllamaConnectionError,
    OllamaResponseError,
    build_ollama_payload,
    validate_ollama_response,
    request_ollama,
    read_http_response,
    verify_result_hash
)


# ==================================================
# CONFIGURATION
# ==================================================

ROOT = support.support.support.ROOT

REQUEST_TARGET = (
    "ai.drift_ai_service.request_ollama"
)

PROTECTED_FILES = (
    "ai/drift_ai_service.py",
    "tests/test_drift_ai_service.py"
)


def source_snapshot():

    return {
        name: hashlib.sha256(
            (ROOT / name).read_bytes()
        ).hexdigest()

        for name in PROTECTED_FILES
    }


class TestDriftAIService(unittest.TestCase):

    # ==============================================
    # TEST ENVIRONMENT
    # ==============================================

    @classmethod
    def setUpClass(cls):

        support.TestDriftAIPromptValidator.setUpClass()

        cls.sources_before = source_snapshot()

    @classmethod
    def tearDownClass(cls):

        if source_snapshot() != cls.sources_before:

            raise AssertionError(
                "AI service sources changed"
            )

        support.TestDriftAIPromptValidator.tearDownClass()

        print()
        print("=" * 65)
        print("DRIFT AI SERVICE SAFETY VERIFICATION")
        print("=" * 65)
        print("SERVICE SOURCE: UNCHANGED")
        print("PROTECTED SOURCES: UNCHANGED")
        print("OFFICIAL REPOSITORY: UNCHANGED")
        print("OFFICIAL LOCK: UNCHANGED")
        print("OFFICIAL BASELINE: DRAFT")
        print("AUTO REMEDIATION: OFF")
        print("=" * 65)

    def setUp(self):

        self.fixture = (
            support.TestDriftAIPromptValidator()
        )

        self.addCleanup(
            self.fixture.doCleanups
        )

        self.fixture.setUp()

        self.context_fixture = (
            self.fixture.fixture
        )

        self.storage = self.fixture.storage

        self.baseline_id = (
            self.context_fixture.baseline_id
        )

        self.service = DriftAIService(
            storage_dir=self.storage
        )

    # ==============================================
    # HELPER FUNCTIONS
    # ==============================================

    def snapshot(self, scenario="PUBLIC_SSH"):

        if scenario == "NO_DRIFT":

            return self.context_fixture.fixture.snapshot()

        if scenario == "PUBLIC_SSH":

            return self.context_fixture.fixture.snapshot([
                self.context_fixture.public_ssh()
            ])

        if scenario == "ZERO_SCORE":

            rule = deepcopy(
                self.context_fixture.draft["rules"][0]
            )

            rule["target_value"] = "10.0.0.20/32"

            return self.context_fixture.fixture.snapshot([
                rule
            ])

        raise ValueError("Unknown scenario")

    def simulated_ollama(self, package):

        analysis = deepcopy(
            package["expected_output"]
        )

        analysis["summary"] = (
            "Phan tich dua tren bang chung kiem toan."
        )

        for change in analysis["changes"]:

            change["explanation"] = (
                "Ghi nhan thay doi cau hinh."
            )

            change["potential_impact"] = (
                "Can xem xet pham vi anh huong."
            )

            change["recommendations"] = [
                "Doi chieu chinh sach truy cap."
            ]

        return {
            "response": canonical_json(analysis),

            "metadata": {
                "model": MODEL,
                "endpoint": OLLAMA_URL,
                "done": True,
                "done_reason": "stop",
                "prompt_eval_count": 1000,
                "eval_count": 500,
                "elapsed_seconds": 0.01,
                "response_bytes": len(
                    canonical_json(
                        analysis
                    ).encode("utf-8")
                )
            }
        }

    def analyze(self, scenario="PUBLIC_SSH"):

        with patch(
            REQUEST_TARGET,
            side_effect=self.simulated_ollama
        ) as ollama:

            result = self.service.analyze_from_snapshot(
                self.baseline_id,
                self.snapshot(scenario)
            )

            ollama.assert_called_once()

        return result

    def assert_completed(self, result, validation):

        self.assertEqual(
            result["status"],
            "COMPLETED"
        )

        self.assertEqual(
            result["ai_status"],
            "COMPLETED"
        )

        self.assertEqual(
            result["validation_status"],
            validation
        )

        self.assertTrue(
            result["analysis_accepted"]
        )

        self.assertIsNotNone(
            result["analysis"]
        )

        self.assertTrue(
            result["risk_result_preserved"]
        )

        self.assertTrue(
            verify_result_hash(result)
        )

        self.assertIs(
            result["auto_remediation"],
            False
        )

    def assert_risk_only(self, result, ai_status):

        self.assertEqual(
            result["status"],
            "RISK_ONLY"
        )

        self.assertEqual(
            result["ai_status"],
            ai_status
        )

        self.assertFalse(
            result["analysis_accepted"]
        )

        self.assertIsNone(
            result["analysis"]
        )

        self.assertTrue(
            result["risk_result_preserved"]
        )

        self.assertIsNotNone(
            result["risk_result"]
        )

        self.assertEqual(
            result["summary"],
            result["risk_result"]["summary"]
        )

        validation = result.get("validation")

        if isinstance(validation, dict):

            self.assertIsNone(
                validation["analysis"]
            )

            self.assertFalse(
                validation["analysis_accepted"]
            )

        self.assertTrue(
            verify_result_hash(result)
        )

        self.assertIs(
            result["auto_remediation"],
            False
        )

    def valid_http_data(self):

        return {
            "model": MODEL,
            "done": True,
            "done_reason": "stop",
            "response": '{"example":"valid"}',
            "prompt_eval_count": 1000,
            "eval_count": 500
        }

    # ==============================================
    # GROUP 1: SERVICE INTEGRATION
    # ==============================================

    def test_01_no_drift_analysis(self):

        result = self.analyze("NO_DRIFT")

        self.assert_completed(result, "PASS")

        self.assertEqual(
            result["ai_service_version"],
            AI_SERVICE_VERSION
        )

        self.assertEqual(
            result["drift_status"],
            "NO_DRIFT"
        )

        self.assertEqual(
            result["analysis"]["changes"],
            []
        )

    def test_02_public_ssh_analysis(self):

        result = self.analyze()

        self.assert_completed(result, "PASS")

        self.assertEqual(
            result["summary"]["after_max_score"],
            95
        )

        self.assertEqual(
            result["risk_trend"],
            "INCREASED"
        )

    def test_03_zero_score_review(self):

        result = self.analyze("ZERO_SCORE")

        self.assert_completed(result, "REVIEW")

        self.assertEqual(
            result["summary"]["after_max_score"],
            0
        )

        self.assertEqual(
            result["drift_status"],
            "DRIFT_DETECTED"
        )

    def test_04_live_entry_point(self):

        risk_result = self.service.risk_service.assess_from_snapshot(
            self.baseline_id,
            self.snapshot()
        )

        # Simulate the live service entry point.
        # This test does not prove real AWS provenance.

        risk_result["detection_mode"] = "LIVE_AWS"

        risk_result["snapshot_sha256"] = "a" * 64

        for field in (
            "drift_result",
            "risk_assessment"
        ):

            risk_result[field][
                "detection_mode"
            ] = "LIVE_AWS"

            risk_result[field][
                "snapshot_sha256"
            ] = "a" * 64

        with patch.object(
            self.service.risk_service,
            "assess_live",
            return_value=risk_result
        ) as live:

            with patch(
                REQUEST_TARGET,
                side_effect=self.simulated_ollama
            ):

                result = self.service.analyze_live(
                    self.baseline_id
                )

            live.assert_called_once_with(
                self.baseline_id
            )

        self.assert_completed(result, "PASS")

        self.assertEqual(
            result["detection_mode"],
            "LIVE_AWS"
        )

    def test_05_authoritative_evidence_preserved(self):

        result = self.analyze()

        self.assertEqual(
            result["risk_result"]["summary"],
            result["summary"]
        )

        self.assertEqual(
            result["analysis"]["authoritative"]
            ["after_max_score"],
            result["summary"]["after_max_score"]
        )

        self.assertEqual(
            result["detection_id"],
            result["risk_result"]["detection_id"]
        )

        self.assertEqual(
            result["approval_id"],
            result["risk_result"]["approval_id"]
        )

    # ==============================================
    # GROUP 2: GRACEFUL DEGRADATION
    # ==============================================

    def test_06_ollama_unavailable(self):

        with patch(
            REQUEST_TARGET,
            side_effect=OllamaConnectionError(
                "Simulated connection failure"
            )
        ):

            result = self.service.analyze_from_snapshot(
                self.baseline_id,
                self.snapshot()
            )

        self.assert_risk_only(
            result,
            "UNAVAILABLE"
        )

    def test_07_invalid_ollama_response(self):

        with patch(
            REQUEST_TARGET,
            side_effect=OllamaResponseError(
                "Simulated invalid response"
            )
        ):

            result = self.service.analyze_from_snapshot(
                self.baseline_id,
                self.snapshot()
            )

        self.assert_risk_only(
            result,
            "INVALID_RESPONSE"
        )

    def test_08_ai_score_override_rejected(self):

        def invalid_response(package):

            response = self.simulated_ollama(
                package
            )

            analysis = json.loads(
                response["response"]
            )

            analysis["authoritative"][
                "after_max_score"
            ] = 50

            response["response"] = (
                canonical_json(analysis)
            )

            return response

        with patch(
            REQUEST_TARGET,
            side_effect=invalid_response
        ):

            result = self.service.analyze_from_snapshot(
                self.baseline_id,
                self.snapshot()
            )

        self.assert_risk_only(
            result,
            "VALIDATION_FAILED"
        )

        self.assertEqual(
            result["validation_status"],
            "FAIL"
        )

        self.assertEqual(
            result["summary"]["after_max_score"],
            95
        )

    def test_09_prompt_rejected_without_http(self):

        rules = []

        for number in range(1, 5):

            rule = self.context_fixture.public_ssh()

            rule["from_port"] = 2200 + number
            rule["to_port"] = 2200 + number

            rule["aws_rule_id"] = (
                f"sgr-{number:017x}"
            )

            rules.append(rule)

        snapshot = (
            self.context_fixture.fixture.snapshot(
                rules
            )
        )

        with patch(REQUEST_TARGET) as ollama:

            result = self.service.analyze_from_snapshot(
                self.baseline_id,
                snapshot
            )

            ollama.assert_not_called()

        self.assert_risk_only(
            result,
            "PROMPT_REJECTED"
        )

    def test_10_reference_change_discards_analysis(self):

        original_verify = (
            self.service.risk_service.verify_reference
        )

        def simulated_change(package):

            response = self.simulated_ollama(
                package
            )

            # Create and approve a new version
            # in the temporary repository only.

            fixture = self.context_fixture.fixture

            new_draft = fixture.create_version_two()

            fixture.approve(new_draft)

            return response

        with patch(
            REQUEST_TARGET,
            side_effect=simulated_change
        ):

            result = self.service.analyze_from_snapshot(
                self.baseline_id,
                self.snapshot()
            )

        self.assert_risk_only(
            result,
            "REFERENCE_CHANGED"
        )

        self.assertEqual(
            result["validation_status"],
            "PASS"
        )

        self.assertEqual(
            result["baseline_version"],
            1
        )

        with self.assertRaises(Exception):

            original_verify(
                result["risk_result"]["drift_result"]
            )

    def test_11_risk_failure_stops_ai(self):

        with patch.object(
            self.service.risk_service,
            "assess_from_snapshot",
            side_effect=RuntimeError(
                "Risk assessment failed"
            )
        ):

            with patch(REQUEST_TARGET) as ollama:

                with self.assertRaises(
                    DriftAIServiceError
                ):

                    self.service.analyze_from_snapshot(
                        self.baseline_id,
                        self.snapshot()
                    )

                ollama.assert_not_called()

    # ==============================================
    # GROUP 3: OLLAMA RESPONSE VALIDATION
    # ==============================================

    def test_12_valid_ollama_response(self):

        data = self.valid_http_data()

        self.assertEqual(
            validate_ollama_response(data),
            data["response"]
        )

    def test_13_wrong_model_rejected(self):

        data = self.valid_http_data()

        data["model"] = "unexpected-model"

        with self.assertRaises(
            OllamaResponseError
        ):

            validate_ollama_response(data)

    def test_14_incomplete_generation_rejected(self):

        data = self.valid_http_data()

        data["done"] = False

        with self.assertRaises(
            OllamaResponseError
        ):

            validate_ollama_response(data)

    def test_15_truncated_generation_rejected(self):

        data = self.valid_http_data()

        data["done_reason"] = "length"

        with self.assertRaises(
            OllamaResponseError
        ):

            validate_ollama_response(data)

    def test_16_empty_response_rejected(self):

        data = self.valid_http_data()

        data["response"] = " "

        with self.assertRaises(
            OllamaResponseError
        ):

            validate_ollama_response(data)

    def test_17_output_token_limit(self):

        data = self.valid_http_data()

        data["eval_count"] = (
            MAX_OUTPUT_TOKENS + 1
        )

        with self.assertRaises(
            OllamaResponseError
        ):

            validate_ollama_response(data)

    def test_18_context_token_limit(self):

        data = self.valid_http_data()

        data["prompt_eval_count"] = (
            MODEL_CONTEXT_WINDOW
        )

        with self.assertRaises(
            OllamaResponseError
        ):

            validate_ollama_response(data)

    # ==============================================
    # GROUP 4: LOCAL HTTP SECURITY
    # ==============================================

    def test_19_local_request_configuration(self):

        _, package, _ = self.fixture.prepare()

        payload = build_ollama_payload(package)

        self.assertEqual(
            payload["model"],
            MODEL
        )

        self.assertFalse(payload["stream"])

        self.assertEqual(
            payload["format"],
            "json"
        )

        self.assertEqual(
            payload["options"]["num_ctx"],
            MODEL_CONTEXT_WINDOW
        )

        response = MagicMock()

        response.status_code = 200

        response.iter_content.return_value = [
            canonical_json(
                self.valid_http_data()
            ).encode("utf-8")
        ]

        session = MagicMock()

        session.post.return_value.__enter__.return_value = (
            response
        )

        with patch(
            "ai.drift_ai_service.requests.Session"
        ) as session_class:

            session_class.return_value.__enter__.return_value = (
                session
            )

            result = request_ollama(package)

        self.assertFalse(session.trust_env)

        session.post.assert_called_once()

        args, kwargs = session.post.call_args

        self.assertEqual(args[0], OLLAMA_URL)

        self.assertFalse(
            kwargs["allow_redirects"]
        )

        self.assertTrue(kwargs["stream"])

        self.assertEqual(
            kwargs["timeout"],
            (5, 180)
        )

        self.assertEqual(
            result["metadata"]["model"],
            MODEL
        )

    def test_20_timeout_handling(self):

        _, package, _ = self.fixture.prepare()

        session = MagicMock()

        session.post.side_effect = (
            requests.exceptions.Timeout()
        )

        with patch(
            "ai.drift_ai_service.requests.Session"
        ) as session_class:

            session_class.return_value.__enter__.return_value = (
                session
            )

            with self.assertRaises(
                OllamaConnectionError
            ):

                request_ollama(package)

    def test_21_oversized_http_response(self):

        response = MagicMock()

        response.iter_content.return_value = [
            b"x" * (
                MAX_HTTP_RESPONSE_BYTES + 1
            )
        ]

        with self.assertRaises(
            OllamaResponseError
        ):

            read_http_response(response)

    # ==============================================
    # GROUP 5: INTEGRITY AND SYSTEM SAFETY
    # ==============================================

    def test_22_result_hash_valid(self):

        result = self.analyze()

        self.assertEqual(
            len(result["result_sha256"]),
            64
        )

        self.assertTrue(
            verify_result_hash(result)
        )

    def test_23_result_tampering_detected(self):

        result = self.analyze()

        result["summary"][
            "after_max_score"
        ] = 0

        self.assertFalse(
            verify_result_hash(result)
        )

    def test_24_external_endpoint_rejected(self):

        with patch(
            "ai.drift_ai_service.OLLAMA_URL",
            "https://example.com/api/generate"
        ):

            with self.assertRaises(
                DriftAIServiceError
            ):

                DriftAIService(
                    storage_dir=self.storage
                )

    def test_25_system_safety(self):

        snapshot = self.snapshot()

        original = deepcopy(snapshot)

        repository_before = (
            support.support.support.repository_snapshot(
                self.storage
            )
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

        self.assert_completed(result, "PASS")

        self.assertEqual(snapshot, original)

        self.assertEqual(
            support.support.support.repository_snapshot(
                self.storage
            ),
            repository_before
        )

        self.context_fixture.aws.assert_not_called()

        self.context_fixture.http.assert_not_called()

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
