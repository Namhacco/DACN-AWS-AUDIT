
"""
DACN - Drift Risk Integration Service Tests.

Temporary repositories.
Synthetic ADMIN authentication.
No real AWS connections.
No official Baseline modifications.
"""

import unittest
import hashlib

from copy import deepcopy
from unittest.mock import patch

import test_baseline_drift_service as support

from audit.drift_risk_service import (
    DriftRiskService,
    DriftRiskServiceError
)

from baseline.baseline_manager import (
    BASELINE_DIR
)


EXTRA_PROTECTED_FILES = (
    "audit/security_audit_engine.py",
    "audit/security_audit_engine_v3.py",
    "audit/risk_scoring.py",
    "audit/risk_classification.py",
    "audit/drift_risk_assessment.py",
    "audit/drift_risk_service.py",
    "baseline/baseline_live_drift.py",
    "ground_truth/security_ground_truth_v3.json",
    "tests/test_drift_risk_assessment.py",
    "tests/test_drift_risk_service.py"
)


def extra_source_snapshot():

    return {
        name: hashlib.sha256(
            (support.ROOT / name).read_bytes()
        ).hexdigest()

        for name in EXTRA_PROTECTED_FILES
    }


class TestDriftRiskService(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        support.TestBaselineDriftService.setUpClass()

        cls.sources_before = (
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
            extra_source_snapshot()
            != cls.sources_before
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
        print("RISK INTEGRATION SAFETY VERIFICATION")
        print("=" * 65)
        print("PROTECTED SOURCES: UNCHANGED")
        print("OFFICIAL REPOSITORY: UNCHANGED")
        print("OFFICIAL LOCK: UNCHANGED")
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

        self.aws = patch(
            "baseline.baseline_manager.boto3.Session",
            side_effect=AssertionError(
                "Real AWS connection forbidden"
            )
        ).start()

        self.addCleanup(
            patch.stopall
        )

        self.service = DriftRiskService(
            storage_dir=self.storage
        )

    def approve(self, draft=None):

        return self.fixture.approve(draft)

    def snapshot(self, rules=None):

        return self.fixture.snapshot(rules)

    def public_ssh(self):

        rule = deepcopy(
            self.draft["rules"][0]
        )

        rule["target_value"] = "0.0.0.0/0"

        return rule

    def public_http(self):

        rule = self.public_ssh()

        rule["from_port"] = 80
        rule["to_port"] = 80

        return rule

    def assess(self, rules=None):

        return self.service.assess_from_snapshot(
            self.baseline_id,
            self.snapshot(rules)
        )

    def make_verified_drift(self):

        self.approve()

        return (
            self.service.drift_service
            .detect_from_snapshot(
                self.baseline_id,
                self.snapshot(
                    [self.public_ssh()]
                )
            )
        )

    # ==================================================
    # GROUP 1: APPROVAL CONTROL
    # ==================================================

    def test_01_draft_rejected(self):

        with self.assertRaises(
            DriftRiskServiceError
        ):

            self.assess()

    def test_02_approved_baseline_accepted(self):

        self.approve()

        result = self.assess()

        self.assertEqual(
            result["status"],
            "COMPLETED"
        )

        self.assertTrue(
            result["approval_reference_verified"]
        )

    def test_03_missing_baseline_rejected(self):

        with self.assertRaises(
            DriftRiskServiceError
        ):

            self.service.assess_from_snapshot(
                "00000000-0000-0000-0000-000000000000",
                self.snapshot()
            )

    def test_04_wrong_resource_scope_rejected(self):

        self.approve()

        snapshot = self.snapshot()

        snapshot["region"] = "us-east-1"

        with self.assertRaises(
            DriftRiskServiceError
        ):

            self.service.assess_from_snapshot(
                self.baseline_id,
                snapshot
            )

    # ==================================================
    # GROUP 2: DRIFT AND RISK INTEGRATION
    # ==================================================

    def test_05_no_drift(self):

        self.approve()

        result = self.assess()

        self.assertEqual(
            result["drift_status"],
            "NO_DRIFT"
        )

        self.assertEqual(
            result["risk_trend"],
            "UNCHANGED"
        )

        self.assertEqual(
            result["summary"]["total_drift"],
            0
        )

    def test_06_public_ssh_risk_increased(self):

        self.approve()

        result = self.assess(
            [self.public_ssh()]
        )

        self.assertEqual(
            result["drift_status"],
            "DRIFT_DETECTED"
        )

        self.assertEqual(
            result["risk_trend"],
            "INCREASED"
        )

        self.assertEqual(
            result["summary"]["after_max_score"],
            95
        )

    def test_07_public_http_context_review(self):

        self.approve()

        result = self.assess(
            [self.public_http()]
        )

        self.assertEqual(
            result["risk_trend"],
            "REVIEW_REQUIRED"
        )

        self.assertTrue(
            result["requires_context_review"]
        )

    def test_08_removed_rule_review(self):

        self.approve()

        result = self.assess([])

        self.assertEqual(
            result["drift_status"],
            "DRIFT_DETECTED"
        )

        self.assertTrue(
            result["requires_context_review"]
        )

        self.assertEqual(
            result["risk_assessment"]
            ["changes"][0]["change_type"],
            "REMOVED"
        )

    def test_09_detection_identity_preserved(self):

        self.approve()

        result = self.assess(
            [self.public_ssh()]
        )

        self.assertEqual(
            result["detection_id"],
            result["drift_result"]["detection_id"]
        )

        self.assertEqual(
            result["detection_id"],
            result["risk_assessment"]["detection_id"]
        )

    def test_10_live_entry_point_integration(self):

        drift = self.make_verified_drift()

        # Synthetic live-entry-point test.
        # This does not establish real AWS provenance.

        drift["detection_mode"] = "LIVE_AWS"

        with patch.object(
            self.service.live_drift,
            "detect_live",
            return_value=drift
        ) as detect:

            result = self.service.assess_live(
                self.baseline_id
            )

            detect.assert_called_once_with(
                self.baseline_id
            )

        self.assertEqual(
            result["detection_mode"],
            "LIVE_AWS"
        )

        self.assertEqual(
            result["risk_trend"],
            "INCREASED"
        )

        self.aws.assert_not_called()

    # ==================================================
    # GROUP 3: INTEGRITY VERIFICATION
    # ==================================================

    def test_11_approval_id_tampering(self):

        drift = self.make_verified_drift()

        drift["approval_id"] = "invalid"

        with self.assertRaises(
            DriftRiskServiceError
        ):

            self.service._assess_verified_drift(
                drift
            )

    def test_12_approved_hash_tampering(self):

        drift = self.make_verified_drift()

        drift["approved_sha256"] = "0" * 64

        with self.assertRaises(
            DriftRiskServiceError
        ):

            self.service._assess_verified_drift(
                drift
            )

    def test_13_evidence_hash_tampering(self):

        drift = self.make_verified_drift()

        drift["evidence_sha256"] = "0" * 64

        with self.assertRaises(
            DriftRiskServiceError
        ):

            self.service._assess_verified_drift(
                drift
            )

    def test_14_reconstructed_baseline_tampering(self):

        drift = self.make_verified_drift()

        # Construct an internally consistent comparison
        # using a different, unauthorized baseline.

        fake_before = deepcopy(
            self.draft["rules"]
        )

        fake_before[0]["target_value"] = (
            "192.0.2.100/32"
        )

        comparison = (
            self.service.drift_service.detector
            .compare_rules(
                fake_before,
                [self.public_ssh()]
            )
        )

        for field in (
            "status",
            "summary",
            "unchanged",
            "added",
            "removed",
            "modified"
        ):

            drift[field] = comparison[field]

        with self.assertRaises(
            DriftRiskServiceError
        ):

            self.service._assess_verified_drift(
                drift
            )

    def test_15_auto_remediation_rejected(self):

        drift = self.make_verified_drift()

        drift["auto_remediation"] = True

        with self.assertRaises(
            DriftRiskServiceError
        ):

            self.service._assess_verified_drift(
                drift
            )

    # ==================================================
    # GROUP 4: BASELINE VERSION CONTROL
    # ==================================================

    def test_16_new_draft_keeps_approved_v1(self):

        self.approve()

        self.fixture.create_version_two()

        result = self.assess()

        self.assertEqual(
            result["baseline_version"],
            1
        )

    def test_17_new_approved_version_used(self):

        self.approve()

        self.fixture.create_version_two()

        version_two = (
            self.fixture.manager.load_baseline(
                self.baseline_id,
                2,
                storage_dir=self.storage
            )
        )

        self.approve(version_two)

        result = self.assess()

        self.assertEqual(
            result["baseline_version"],
            2
        )

    def test_18_reference_change_during_assessment(self):

        drift = self.make_verified_drift()

        original_assess = (
            self.service.risk_engine.assess_drift
        )

        def assess_and_approve_new_version(data):

            result = original_assess(data)

            self.fixture.create_version_two()

            version_two = (
                self.fixture.manager.load_baseline(
                    self.baseline_id,
                    2,
                    storage_dir=self.storage
                )
            )

            self.approve(version_two)

            return result

        with patch.object(
            self.service.risk_engine,
            "assess_drift",
            side_effect=assess_and_approve_new_version
        ):

            with self.assertRaises(
                DriftRiskServiceError
            ):

                self.service._assess_verified_drift(
                    drift
                )

    # ==================================================
    # GROUP 5: SYSTEM SAFETY
    # ==================================================

    def test_19_snapshot_and_repository_preserved(self):

        self.approve()

        snapshot = self.snapshot(
            [self.public_ssh()]
        )

        original = deepcopy(snapshot)

        repository_before = (
            support.repository_snapshot(
                self.storage
            )
        )

        result = self.service.assess_from_snapshot(
            self.baseline_id,
            snapshot
        )

        self.assertEqual(
            snapshot,
            original
        )

        self.assertEqual(
            support.repository_snapshot(
                self.storage
            ),
            repository_before
        )

        self.assertIs(
            result["auto_remediation"],
            False
        )

    def test_20_no_aws_or_baseline_writes(self):

        self.approve()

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

                with patch(
                    "baseline.baseline_manager."
                    "BaselineManager.collect_security_group",
                    side_effect=AssertionError(
                        "AWS collection forbidden"
                    )
                ) as collect:

                    result = self.assess(
                        [self.public_ssh()]
                    )

                    save.assert_not_called()
                    approval.assert_not_called()
                    collect.assert_not_called()
                    self.aws.assert_not_called()

                    self.assertIs(
                        result["auto_remediation"],
                        False
                    )


if __name__ == "__main__":

    unittest.main(verbosity=2)
