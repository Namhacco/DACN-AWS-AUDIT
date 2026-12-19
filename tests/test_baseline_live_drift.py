
"""
DACN - Live AWS Drift Integration Testing.

Synthetic AWS collection data.
Temporary repositories.
No real AWS or SQL Server connections.
"""

import unittest

from copy import deepcopy
from datetime import datetime, timezone
from unittest.mock import patch

import baseline.baseline_manager as config

from baseline.baseline_manager import BaselineManager

from baseline.baseline_live_drift import (
    BaselineLiveDrift,
    LiveDriftError
)

import test_baseline_drift_service as support


class TestBaselineLiveDrift(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        support.TestBaselineDriftService.setUpClass()

    @classmethod
    def tearDownClass(cls):

        support.TestBaselineDriftService.tearDownClass()

    def setUp(self):

        self.fixture = support.TestBaselineDriftService(
            "test_06_no_drift"
        )

        self.addCleanup(self.fixture.doCleanups)

        self.fixture.setUp()

        self.storage = self.fixture.storage

        self.draft = self.fixture.draft

        self.live = BaselineLiveDrift(
            storage_dir=self.storage
        )

        self.addCleanup(patch.stopall)

        self.aws = patch(
            "baseline.baseline_manager.boto3.Session",
            side_effect=AssertionError(
                "Real AWS connection forbidden"
            )
        ).start()

    def approve(self):

        return self.fixture.approve()

    def raw_rule(self, rule):

        result = {
            "GroupId": self.draft["resource_id"],
            "GroupOwnerId": self.draft["account_id"],
            "SecurityGroupRuleId": rule["aws_rule_id"],
            "IsEgress": rule["direction"] == "OUTBOUND",
            "IpProtocol": rule["protocol"],
            "FromPort": rule["from_port"],
            "ToPort": rule["to_port"],
            "Description": rule["description"]
        }

        target_fields = {
            "CIDR_IPV4": "CidrIpv4",
            "CIDR_IPV6": "CidrIpv6",
            "PREFIX_LIST": "PrefixListId"
        }

        if rule["target_type"] == "SECURITY_GROUP":

            result["ReferencedGroupInfo"] = {
                "GroupId": rule["target_value"]
            }

        else:

            result[
                target_fields[rule["target_type"]]
            ] = rule["target_value"]

        return result

    def collection(self, rules=None):

        if rules is None:
            rules = self.draft["rules"]

        rules = deepcopy(rules)

        now = datetime.now(
            timezone.utc
        ).isoformat()

        result = {
            field: self.draft[field]
            for field in support.SCOPE_FIELDS
        }

        result.update({
            "manager_version": config.MANAGER_VERSION,
            "collection_mode": "LIVE_AWS",
            "identity_arn": config.AUDITOR_ARN,
            "profile": config.AWS_PROFILE,
            "collection_started_at": now,
            "collection_completed_at": now,
            "description": "Synthetic Lab collection",

            "tags": {
                "Name": self.draft["resource_name"],
                "Project": "DACN",
                "Environment": "Lab"
            },

            "inbound_count": sum(
                rule["direction"] == "INBOUND"
                for rule in rules
            ),

            "outbound_count": sum(
                rule["direction"] == "OUTBOUND"
                for rule in rules
            ),

            "total_rules": len(rules),

            "attached_interface_count": 0,
            "attached_interfaces": [],

            "raw_rules": [
                self.raw_rule(rule)
                for rule in rules
            ]
        })

        return result

    def detect(self, collected=None):

        if collected is None:
            collected = self.collection()

        with patch.object(
            self.live.manager,
            "collect_security_group",
            return_value=collected
        ) as collect:

            result = self.live.detect_live(
                support.BASELINE_ID
            )

            collect.assert_called_once_with(
                self.draft["resource_id"]
            )

        self.assertIs(
            result["auto_remediation"], False
        )

        self.assertEqual(
            result["detection_mode"], "LIVE_AWS"
        )

        self.aws.assert_not_called()

        return result

    def assert_invalid_collection(self, field, value):

        self.approve()

        collected = self.collection()

        collected[field] = value

        with self.assertRaises(LiveDriftError):

            self.detect(collected)

    # ==================================================
    # GROUP 1: APPROVAL CONTROL
    # ==================================================

    def test_01_unapproved_baseline_rejected(self):

        with patch.object(
            self.live.manager,
            "collect_security_group"
        ) as collect:

            with self.assertRaisesRegex(
                LiveDriftError,
                "Verified approved baseline required"
            ):

                self.live.detect_live(
                    support.BASELINE_ID
                )

            collect.assert_not_called()

    def test_02_approved_baseline_accepted(self):

        self.approve()

        result = self.detect()

        self.assertEqual(
            result["baseline_status"],
            "APPROVED"
        )

        self.assertEqual(
            result["baseline_version"], 1
        )

    def test_03_invalid_baseline_id_rejected(self):

        with patch.object(
            self.live.manager,
            "collect_security_group"
        ) as collect:

            with self.assertRaises(LiveDriftError):

                self.live.detect_live(
                    "../invalid-baseline"
                )

            collect.assert_not_called()

    # ==================================================
    # GROUP 2: DRIFT DETECTION
    # ==================================================

    def test_04_no_drift(self):

        self.approve()

        result = self.detect()

        self.assertEqual(
            result["status"], "NO_DRIFT"
        )

        self.assertEqual(
            result["summary"]["total_drift"], 0
        )

    def test_05_added_rule(self):

        self.approve()

        rules = deepcopy(self.draft["rules"])

        added = support.make_rule(number=2)

        added["from_port"] = 443
        added["to_port"] = 443

        rules.append(added)

        result = self.detect(
            self.collection(rules)
        )

        self.assertEqual(
            result["status"], "DRIFT_DETECTED"
        )

        self.assertEqual(
            result["summary"]["added"], 1
        )

    def test_06_removed_rule(self):

        self.approve()

        result = self.detect(
            self.collection([])
        )

        self.assertEqual(
            result["summary"]["removed"], 1
        )

    def test_07_modified_rule(self):

        self.approve()

        rules = deepcopy(self.draft["rules"])

        rules[0]["target_value"] = "0.0.0.0/0"

        result = self.detect(
            self.collection(rules)
        )

        self.assertEqual(
            result["summary"]["modified"], 1
        )

        self.assertEqual(
            result["modified"][0]
            ["changed_fields"]
            ["target_value"]["after"],
            "0.0.0.0/0"
        )

    # ==================================================
    # GROUP 3: AWS SCOPE VALIDATION
    # ==================================================

    def test_08_wrong_account_rejected(self):

        self.assert_invalid_collection(
            "account_id", "000000000000"
        )

    def test_09_wrong_region_rejected(self):

        self.assert_invalid_collection(
            "region", "invalid-region"
        )

    def test_10_wrong_security_group_rejected(self):

        self.assert_invalid_collection(
            "resource_id",
            "sg-00000000000000000"
        )

    def test_11_wrong_vpc_rejected(self):

        self.assert_invalid_collection(
            "vpc_id",
            "vpc-00000000000000000"
        )

    def test_12_wrong_identity_rejected(self):

        self.assert_invalid_collection(
            "identity_arn",
            "invalid-identity"
        )

    def test_13_attached_interface_rejected(self):

        self.assert_invalid_collection(
            "attached_interface_count", 1
        )

    # ==================================================
    # GROUP 4: INTEGRITY AND ERROR HANDLING
    # ==================================================

    def test_14_invalid_rule_count_rejected(self):

        self.assert_invalid_collection(
            "total_rules", 999
        )

    def test_15_invalid_timestamp_rejected(self):

        self.assert_invalid_collection(
            "collection_completed_at",
            "invalid-timestamp"
        )

    def test_16_snapshot_hash_verified(self):

        self.approve()

        result = self.detect()

        snapshot = {
            field: self.draft[field]
            for field in support.SCOPE_FIELDS
        }

        snapshot["rules"] = deepcopy(
            self.draft["rules"]
        )

        expected = (
            self.live.calculate_snapshot_hash(
                snapshot
            )
        )

        self.assertEqual(
            result["snapshot_sha256"],
            expected
        )

        self.assertEqual(len(expected), 64)

        snapshot["rules"][0]["target_value"] = (
            "0.0.0.0/0"
        )

        self.assertNotEqual(
            self.live.calculate_snapshot_hash(
                snapshot
            ),
            expected
        )

    def test_17_collection_failure_rejected(self):

        self.approve()

        with patch.object(
            self.live.manager,
            "collect_security_group",
            side_effect=RuntimeError(
                "Synthetic AWS failure"
            )
        ):

            with self.assertRaisesRegex(
                LiveDriftError,
                "AWS collection or validation failed"
            ):

                self.live.detect_live(
                    support.BASELINE_ID
                )

    def test_18_approval_change_rejected(self):

        self.approve()

        collected = self.collection()

        def collect_and_change(resource_id):

            self.assertEqual(
                resource_id,
                self.draft["resource_id"]
            )

            version_two = (
                self.fixture.create_version_two()
            )

            self.fixture.approve(version_two)

            return collected

        with patch.object(
            self.live.manager,
            "collect_security_group",
            side_effect=collect_and_change
        ):

            with self.assertRaisesRegex(
                LiveDriftError,
                "Approved version changed"
            ):

                self.live.detect_live(
                    support.BASELINE_ID
                )

    # ==================================================
    # GROUP 5: SYSTEM SAFETY
    # ==================================================

    def test_19_repository_and_input_preserved(self):

        self.approve()

        before = support.repository_snapshot(
            self.storage
        )

        collected = self.collection()

        original = deepcopy(collected)

        result = self.detect(collected)

        self.assertEqual(
            collected, original
        )

        self.assertEqual(
            support.repository_snapshot(
                self.storage
            ),
            before
        )

        self.assertEqual(
            result["collection"]["total_rules"],
            collected["total_rules"]
        )

    def test_20_no_aws_sql_or_repository_writes(self):

        self.approve()

        with patch(
            support.AUTH_TARGET,
            side_effect=AssertionError(
                "Authentication forbidden"
            )
        ) as auth:

            with patch.object(
                BaselineManager,
                "save_baseline",
                side_effect=AssertionError(
                    "Baseline write forbidden"
                )
            ) as save:

                with patch.object(
                    BaselineManager,
                    "save_approval",
                    side_effect=AssertionError(
                        "Approval write forbidden"
                    )
                ) as approval:

                    result = self.detect()

                    auth.assert_not_called()
                    save.assert_not_called()
                    approval.assert_not_called()

                    self.aws.assert_not_called()

                    self.assertIs(
                        result["auto_remediation"],
                        False
                    )


if __name__ == "__main__":

    unittest.main(verbosity=2)
