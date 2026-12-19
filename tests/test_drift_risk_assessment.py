
"""
DACN - Drift Risk Assessment Unit Tests.

Synthetic Security Group rules.
No real AWS or SQL connections.
No official Baseline modifications.
"""

import unittest

from copy import deepcopy
from unittest.mock import patch

from audit.drift_risk_assessment import (
    DriftRiskAssessment,
    DriftRiskError
)

from baseline.baseline_drift_detector import (
    BaselineDriftDetector
)


RESOURCE = {
    "account_id": "326204937233",
    "region": "ap-southeast-2",
    "resource_type": "SECURITY_GROUP",
    "resource_id": "sg-0123456789abcdef0",
    "resource_name": "DACN-Risk-Test",
    "vpc_id": "vpc-0123456789abcdef0"
}


def make_rule(
    number=1,
    port=22,
    target="0.0.0.0/0",
    direction="INBOUND",
    protocol="tcp",
    target_type="CIDR_IPV4",
    to_port=None
):

    return {
        "aws_rule_id": f"sgr-{number:017x}",
        "direction": direction,
        "protocol": protocol,

        "from_port": (
            None if protocol == "-1"
            else port
        ),

        "to_port": (
            None if protocol == "-1"
            else port if to_port is None
            else to_port
        ),

        "target_type": target_type,
        "target_value": target,
        "description": "Synthetic risk test"
    }


class TestDriftRiskAssessment(unittest.TestCase):

    def setUp(self):

        self.aws = patch(
            "baseline.baseline_manager.boto3.Session",
            side_effect=AssertionError(
                "Real AWS connection forbidden"
            )
        ).start()

        self.addCleanup(patch.stopall)

        self.engine = DriftRiskAssessment()
        self.detector = BaselineDriftDetector()

    def make_drift(self, before, after):

        drift = self.detector.compare_rules(
            before,
            after
        )

        drift["resource"] = deepcopy(RESOURCE)

        return drift

    def assess(self, before, after):

        drift = self.make_drift(before, after)

        return self.engine.assess_drift(drift)

    def assert_rule_score(
        self,
        rule,
        expected_score,
        expected_severity
    ):

        result = self.engine.assess_rules(
            [rule],
            RESOURCE
        )

        self.assertEqual(
            result["finding_count"], 1
        )

        self.assertEqual(
            result["max_score"],
            expected_score
        )

        self.assertEqual(
            result["max_severity"],
            expected_severity
        )

        return result

    # ==================================================
    # GROUP 1: DATA ADAPTER
    # ==================================================

    def test_01_ipv4_conversion(self):

        group = self.engine.convert_rules(
            [make_rule()],
            RESOURCE
        )

        permission = group["IpPermissions"][0]

        self.assertEqual(
            permission["IpRanges"],
            [{"CidrIp": "0.0.0.0/0"}]
        )

        self.assertEqual(
            permission["FromPort"], 22
        )

        self.assertEqual(
            permission["ToPort"], 22
        )

    def test_02_ipv6_conversion(self):

        rule = make_rule(
            target="::/0",
            target_type="CIDR_IPV6"
        )

        group = self.engine.convert_rules(
            [rule], RESOURCE
        )

        self.assertEqual(
            group["IpPermissions"][0]["Ipv6Ranges"],
            [{"CidrIpv6": "::/0"}]
        )

    def test_03_security_group_conversion(self):

        rule = make_rule(
            target="sg-0123456789abcdef1",
            target_type="SECURITY_GROUP"
        )

        group = self.engine.convert_rules(
            [rule], RESOURCE
        )

        self.assertEqual(
            group["IpPermissions"][0]
            ["UserIdGroupPairs"],
            [{"GroupId": rule["target_value"]}]
        )

    def test_04_prefix_list_conversion(self):

        rule = make_rule(
            target="pl-0123456789abcdef0",
            target_type="PREFIX_LIST"
        )

        group = self.engine.convert_rules(
            [rule], RESOURCE
        )

        self.assertEqual(
            group["IpPermissions"][0]
            ["PrefixListIds"],
            [{"PrefixListId": rule["target_value"]}]
        )

    def test_05_outbound_conversion(self):

        rule = make_rule(
            direction="OUTBOUND"
        )

        group = self.engine.convert_rules(
            [rule], RESOURCE
        )

        self.assertEqual(
            group["IpPermissions"], []
        )

        self.assertEqual(
            len(group["IpPermissionsEgress"]), 1
        )

    def test_06_all_protocol_conversion(self):

        rule = make_rule(protocol="-1")

        group = self.engine.convert_rules(
            [rule], RESOURCE
        )

        permission = group["IpPermissions"][0]

        self.assertEqual(
            permission["IpProtocol"], "-1"
        )

        self.assertNotIn("FromPort", permission)
        self.assertNotIn("ToPort", permission)

    # ==================================================
    # GROUP 2: GROUND TRUTH RISK SCORES
    # ==================================================

    def test_07_sg001_ssh(self):

        self.assert_rule_score(
            make_rule(port=22),
            95,
            "CRITICAL"
        )

    def test_08_sg002_rdp(self):

        self.assert_rule_score(
            make_rule(port=3389),
            95,
            "CRITICAL"
        )

    def test_09_sg003_all_inbound(self):

        self.assert_rule_score(
            make_rule(protocol="-1"),
            100,
            "CRITICAL"
        )

    def test_10_sg004_mysql(self):

        self.assert_rule_score(
            make_rule(port=3306),
            80,
            "HIGH"
        )

    def test_11_sg005_postgresql(self):

        self.assert_rule_score(
            make_rule(port=5432),
            80,
            "HIGH"
        )

    def test_12_sg006_sql_server(self):

        self.assert_rule_score(
            make_rule(port=1433),
            80,
            "HIGH"
        )

    def test_13_sg007_http(self):

        result = self.assert_rule_score(
            make_rule(port=80),
            20,
            "INFO"
        )

        self.assertTrue(
            result["requires_context_review"]
        )

    def test_14_sg008_https(self):

        result = self.assert_rule_score(
            make_rule(port=443),
            10,
            "INFO"
        )

        self.assertTrue(
            result["requires_context_review"]
        )

    def test_15_sg009_all_outbound(self):

        result = self.assert_rule_score(
            make_rule(
                protocol="-1",
                direction="OUTBOUND"
            ),
            50,
            "MEDIUM"
        )

        self.assertTrue(
            result["requires_context_review"]
        )

    # ==================================================
    # GROUP 3: DRIFT RISK TRENDS
    # ==================================================

    def test_16_no_drift(self):

        rules = [make_rule()]

        result = self.assess(rules, rules)

        self.assertEqual(
            result["risk_trend"],
            "UNCHANGED"
        )

        self.assertEqual(
            result["summary"]["total_drift"], 0
        )

    def test_17_public_ssh_added(self):

        result = self.assess(
            [], [make_rule()]
        )

        self.assertEqual(
            result["risk_trend"],
            "INCREASED"
        )

        self.assertEqual(
            result["summary"]["score_delta"], 95
        )

    def test_18_public_ssh_removed(self):

        result = self.assess(
            [make_rule()], []
        )

        self.assertEqual(
            result["modeled_risk_trend"],
            "DECREASED"
        )

        self.assertEqual(
            result["changes"][0]["risk_trend"],
            "DECREASED"
        )

        self.assertTrue(
            result["requires_context_review"]
        )

    def test_19_ssh_source_expanded(self):

        before = make_rule(
            target="192.0.2.10/32"
        )

        after = make_rule()

        result = self.assess(
            [before], [after]
        )

        self.assertEqual(
            result["risk_trend"],
            "INCREASED"
        )

        self.assertEqual(
            result["changes"][0]["change_type"],
            "MODIFIED"
        )

    def test_20_ssh_source_restricted(self):

        before = make_rule()

        after = make_rule(
            target="192.0.2.10/32"
        )

        result = self.assess(
            [before], [after]
        )

        self.assertEqual(
            result["modeled_risk_trend"],
            "DECREASED"
        )

        self.assertTrue(
            result["requires_context_review"]
        )

    def test_21_public_http_review(self):

        result = self.assess(
            [], [make_rule(port=80)]
        )

        self.assertEqual(
            result["risk_trend"],
            "REVIEW_REQUIRED"
        )

    def test_22_unmatched_rule_review(self):

        result = self.assess(
            [], [make_rule(port=8080)]
        )

        self.assertEqual(
            result["risk_trend"],
            "REVIEW_REQUIRED"
        )

        self.assertEqual(
            result["after"]["finding_count"], 0
        )

    def test_23_mixed_risk_changes(self):

        before = [
            make_rule(number=1, port=22)
        ]

        after = [
            make_rule(number=2, port=3306)
        ]

        result = self.assess(before, after)

        self.assertEqual(
            result["risk_trend"],
            "REVIEW_REQUIRED"
        )

        self.assertEqual(
            result["summary"]["increased"], 1
        )

        self.assertEqual(
            result["summary"]["decreased"], 1
        )

    # ==================================================
    # GROUP 4: RISK AGGREGATION
    # ==================================================

    def test_24_max_score_not_sum(self):

        rules = [
            make_rule(number=1, port=22),
            make_rule(number=2, port=3389)
        ]

        result = self.engine.assess_rules(
            rules, RESOURCE
        )

        self.assertEqual(
            result["max_score"], 95
        )

        self.assertEqual(
            result["finding_count"], 2
        )

    def test_25_severity_counts(self):

        rules = [
            make_rule(number=1, port=22),
            make_rule(number=2, port=3306),
            make_rule(number=3, port=443)
        ]

        result = self.engine.assess_rules(
            rules, RESOURCE
        )

        self.assertEqual(
            result["severity_counts"],
            {
                "CRITICAL": 1,
                "HIGH": 1,
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 1
            }
        )

    def test_26_introduced_finding(self):

        result = self.assess(
            [], [make_rule()]
        )

        self.assertEqual(
            result["summary"]
            ["introduced_findings"], 1
        )

    def test_27_removed_finding(self):

        result = self.assess(
            [make_rule()], []
        )

        self.assertEqual(
            result["summary"]
            ["removed_findings"], 1
        )

    # ==================================================
    # GROUP 5: INVALID INPUT
    # ==================================================

    def test_28_invalid_input_type(self):

        with self.assertRaises(DriftRiskError):

            self.engine.assess_drift(None)

    def test_29_missing_resource(self):

        drift = self.make_drift(
            [], [make_rule()]
        )

        del drift["resource"]

        with self.assertRaises(DriftRiskError):

            self.engine.assess_drift(drift)

    def test_30_invalid_summary(self):

        drift = self.make_drift(
            [], [make_rule()]
        )

        drift["summary"]["total_drift"] = 999

        with self.assertRaises(DriftRiskError):

            self.engine.assess_drift(drift)

    def test_31_invalid_drift_status(self):

        drift = self.make_drift(
            [], [make_rule()]
        )

        drift["status"] = "NO_DRIFT"

        with self.assertRaises(DriftRiskError):

            self.engine.assess_drift(drift)

    def test_32_unsupported_resource_type(self):

        drift = self.make_drift(
            [], [make_rule()]
        )

        drift["resource"]["resource_type"] = (
            "INVALID_RESOURCE"
        )

        with self.assertRaises(DriftRiskError):

            self.engine.assess_drift(drift)

    # ==================================================
    # GROUP 6: SYSTEM SAFETY
    # ==================================================

    def test_33_input_preserved(self):

        drift = self.make_drift(
            [], [make_rule()]
        )

        original = deepcopy(drift)

        self.engine.assess_drift(drift)

        self.assertEqual(drift, original)

    def test_34_auto_remediation_disabled(self):

        result = self.assess(
            [], [make_rule()]
        )

        self.assertIs(
            result["auto_remediation"], False
        )

        drift = self.make_drift(
            [], [make_rule()]
        )

        drift["auto_remediation"] = True

        with self.assertRaises(DriftRiskError):

            self.engine.assess_drift(drift)

    def test_35_no_aws_or_baseline_writes(self):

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
                        [], [make_rule()]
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
