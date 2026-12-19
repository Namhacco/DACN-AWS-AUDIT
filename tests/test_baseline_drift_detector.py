
"""
DACN - Baseline Drift Detection Unit Testing.

Synthetic rule comparison only.
No AWS connection, SQL connection or repository modification.
"""

import unittest
from copy import deepcopy
from unittest.mock import patch

from baseline.baseline_drift_detector import (
    BaselineDriftDetector,
    DriftDetectionError
)


def make_rule(
    number=1,
    direction="INBOUND",
    protocol="tcp",
    from_port=22,
    to_port=22,
    target_type="CIDR_IPV4",
    target_value="10.0.0.10/32",
    description="Synthetic test rule"
):

    return {
        "direction": direction,
        "protocol": protocol,
        "from_port": from_port,
        "to_port": to_port,
        "target_type": target_type,
        "target_value": target_value,
        "description": description,
        "aws_rule_id": f"sgr-{number:017x}"
    }


class TestBaselineDriftDetector(unittest.TestCase):

    def setUp(self):

        self.detector = BaselineDriftDetector()

        self.rule = make_rule()

    def compare(self, baseline, current):

        return self.detector.compare_rules(
            baseline,
            current
        )

    def assert_summary(
        self,
        result,
        unchanged=0,
        added=0,
        removed=0,
        modified=0
    ):

        summary = result["summary"]

        self.assertEqual(
            summary["unchanged"], unchanged
        )

        self.assertEqual(
            summary["added"], added
        )

        self.assertEqual(
            summary["removed"], removed
        )

        self.assertEqual(
            summary["modified"], modified
        )

        total = added + removed + modified

        self.assertEqual(
            summary["total_drift"], total
        )

        self.assertEqual(
            result["status"],
            "DRIFT_DETECTED" if total else "NO_DRIFT"
        )

        self.assertIs(
            result["auto_remediation"], False
        )

    # ==================================================
    # GROUP 1: BASIC COMPARISON
    # ==================================================

    def test_01_empty_rules(self):

        result = self.compare([], [])

        self.assert_summary(result)

    def test_02_identical_rule(self):

        result = self.compare(
            [self.rule],
            [self.rule]
        )

        self.assert_summary(
            result, unchanged=1
        )

    def test_03_added_rule(self):

        result = self.compare(
            [],
            [self.rule]
        )

        self.assert_summary(
            result, added=1
        )

        self.assertEqual(
            result["added"][0], self.rule
        )

    def test_04_removed_rule(self):

        result = self.compare(
            [self.rule],
            []
        )

        self.assert_summary(
            result, removed=1
        )

        self.assertEqual(
            result["removed"][0], self.rule
        )

    def test_05_multiple_identical_rules(self):

        second = make_rule(
            number=2,
            from_port=443,
            to_port=443
        )

        rules = [self.rule, second]

        result = self.compare(rules, rules)

        self.assert_summary(
            result, unchanged=2
        )

    def test_06_rule_order_ignored(self):

        second = make_rule(
            number=2,
            from_port=443,
            to_port=443
        )

        result = self.compare(
            [self.rule, second],
            [second, self.rule]
        )

        self.assert_summary(
            result, unchanged=2
        )

    # ==================================================
    # GROUP 2: CONFIGURATION CHANGES
    # ==================================================

    def test_07_modified_ipv4_source(self):

        current = deepcopy(self.rule)

        current["target_value"] = "0.0.0.0/0"

        result = self.compare(
            [self.rule],
            [current]
        )

        self.assert_summary(
            result, modified=1
        )

        change = result["modified"][0]

        self.assertEqual(
            change["changed_fields"],
            {
                "target_value": {
                    "before": "10.0.0.10/32",
                    "after": "0.0.0.0/0"
                }
            }
        )

    def test_08_modified_port(self):

        current = deepcopy(self.rule)

        current["from_port"] = 3389
        current["to_port"] = 3389

        result = self.compare(
            [self.rule],
            [current]
        )

        self.assert_summary(
            result, modified=1
        )

        self.assertEqual(
            set(
                result["modified"][0]
                ["changed_fields"]
            ),
            {"from_port", "to_port"}
        )

    def test_09_modified_protocol(self):

        current = deepcopy(self.rule)

        current["protocol"] = "udp"

        result = self.compare(
            [self.rule],
            [current]
        )

        self.assert_summary(
            result, modified=1
        )

        self.assertIn(
            "protocol",
            result["modified"][0]["changed_fields"]
        )

    def test_10_modified_direction(self):

        current = deepcopy(self.rule)

        current["direction"] = "OUTBOUND"

        result = self.compare(
            [self.rule],
            [current]
        )

        self.assert_summary(
            result, modified=1
        )

        self.assertIn(
            "direction",
            result["modified"][0]["changed_fields"]
        )

    def test_11_modified_ipv6_source(self):

        before = make_rule(
            target_type="CIDR_IPV6",
            target_value="2001:db8::1/128"
        )

        after = deepcopy(before)

        after["target_value"] = "::/0"

        result = self.compare(
            [before], [after]
        )

        self.assert_summary(
            result, modified=1
        )

    def test_12_modified_target_type(self):

        current = deepcopy(self.rule)

        current["target_type"] = "SECURITY_GROUP"
        current["target_value"] = "sg-0123456789abcdef0"

        result = self.compare(
            [self.rule],
            [current]
        )

        self.assert_summary(
            result, modified=1
        )

        self.assertEqual(
            set(
                result["modified"][0]
                ["changed_fields"]
            ),
            {"target_type", "target_value"}
        )

    def test_13_changed_id_and_content(self):

        current = make_rule(
            number=2,
            target_value="0.0.0.0/0"
        )

        result = self.compare(
            [self.rule],
            [current]
        )

        self.assert_summary(
            result,
            added=1,
            removed=1
        )

    def test_14_mixed_drift(self):

        unchanged = make_rule(
            number=1
        )

        removed = make_rule(
            number=2,
            from_port=80,
            to_port=80
        )

        modified_before = make_rule(
            number=3,
            from_port=443,
            to_port=443
        )

        modified_after = deepcopy(
            modified_before
        )

        modified_after["target_value"] = (
            "0.0.0.0/0"
        )

        added = make_rule(
            number=4,
            from_port=3306,
            to_port=3306
        )

        result = self.compare(
            [
                unchanged,
                removed,
                modified_before
            ],
            [
                unchanged,
                modified_after,
                added
            ]
        )

        self.assert_summary(
            result,
            unchanged=1,
            added=1,
            removed=1,
            modified=1
        )

    # ==================================================
    # GROUP 3: RULE IDENTITY AND NORMALIZATION
    # ==================================================

    def test_15_description_ignored(self):

        current = deepcopy(self.rule)

        current["description"] = (
            "Updated description"
        )

        result = self.compare(
            [self.rule],
            [current]
        )

        self.assert_summary(
            result, unchanged=1
        )

    def test_16_rule_id_ignored_if_same_content(self):

        current = deepcopy(self.rule)

        current["aws_rule_id"] = (
            "sgr-" + "f" * 17
        )

        result = self.compare(
            [self.rule],
            [current]
        )

        self.assert_summary(
            result, unchanged=1
        )

    def test_17_missing_optional_rule_id(self):

        before = deepcopy(self.rule)

        before.pop("aws_rule_id")

        result = self.compare(
            [before],
            [self.rule]
        )

        self.assert_summary(
            result, unchanged=1
        )

    def test_18_all_protocols(self):

        rule = make_rule(
            protocol="-1",
            from_port=None,
            to_port=None
        )

        result = self.compare(
            [rule], [rule]
        )

        self.assert_summary(
            result, unchanged=1
        )

    def test_19_icmp_rule(self):

        rule = make_rule(
            protocol="icmp",
            from_port=-1,
            to_port=-1
        )

        result = self.compare(
            [rule], [rule]
        )

        self.assert_summary(
            result, unchanged=1
        )

    def test_20_prefix_list_rule(self):

        rule = make_rule(
            target_type="PREFIX_LIST",
            target_value="pl-0123456789abcdef0"
        )

        result = self.compare(
            [rule], [rule]
        )

        self.assert_summary(
            result, unchanged=1
        )

    # ==================================================
    # GROUP 4: INVALID INPUT REJECTION
    # ==================================================

    def test_21_invalid_rules_type(self):

        with self.assertRaises(
            DriftDetectionError
        ):

            self.compare({}, [])

    def test_22_missing_required_field(self):

        rule = deepcopy(self.rule)

        rule.pop("protocol")

        with self.assertRaises(
            DriftDetectionError
        ):

            self.compare([rule], [])

    def test_23_invalid_direction(self):

        rule = deepcopy(self.rule)

        rule["direction"] = "UNKNOWN"

        with self.assertRaises(
            DriftDetectionError
        ):

            self.compare([rule], [])

    def test_24_invalid_port_range(self):

        rule = deepcopy(self.rule)

        rule["from_port"] = 100
        rule["to_port"] = 22

        with self.assertRaises(
            DriftDetectionError
        ):

            self.compare([rule], [])

    def test_25_invalid_cidr(self):

        rule = deepcopy(self.rule)

        rule["target_value"] = (
            "999.999.999.999/32"
        )

        with self.assertRaises(
            DriftDetectionError
        ):

            self.compare([rule], [])

    def test_26_duplicate_semantic_rule(self):

        second = deepcopy(self.rule)

        second["aws_rule_id"] = (
            "sgr-" + "f" * 17
        )

        with self.assertRaises(
            DriftDetectionError
        ):

            self.compare(
                [self.rule, second],
                []
            )

    def test_27_duplicate_aws_rule_id(self):

        second = deepcopy(self.rule)

        second["from_port"] = 443
        second["to_port"] = 443

        with self.assertRaises(
            DriftDetectionError
        ):

            self.compare(
                [self.rule, second],
                []
            )

    # ==================================================
    # GROUP 5: INTEGRITY AND SAFETY
    # ==================================================

    def test_28_input_data_preserved(self):

        baseline = [deepcopy(self.rule)]

        current = [deepcopy(self.rule)]

        current[0]["target_value"] = (
            "0.0.0.0/0"
        )

        original_baseline = deepcopy(baseline)
        original_current = deepcopy(current)

        result = self.compare(
            baseline, current
        )

        self.assertEqual(
            baseline, original_baseline
        )

        self.assertEqual(
            current, original_current
        )

        result["modified"][0]["before"][
            "description"
        ] = "Changed result"

        self.assertEqual(
            baseline, original_baseline
        )

    def test_29_deterministic_result(self):

        first = make_rule(number=1)

        second = make_rule(
            number=2,
            from_port=443,
            to_port=443
        )

        result_one = self.compare(
            [], [first, second]
        )

        result_two = self.compare(
            [], [second, first]
        )

        self.assertEqual(
            result_one, result_two
        )

        self.assert_summary(
            result_one, added=2
        )

    def test_30_no_aws_or_repository_operations(self):

        with patch.object(
            self.detector.manager,
            "connect_aws",
            side_effect=AssertionError(
                "AWS connection forbidden"
            )
        ) as connect:

            with patch.object(
                self.detector.manager,
                "save_baseline",
                side_effect=AssertionError(
                    "Baseline write forbidden"
                )
            ) as save:

                with patch.object(
                    self.detector.manager,
                    "save_approval",
                    side_effect=AssertionError(
                        "Approval forbidden"
                    )
                ) as approve:

                    result = self.compare(
                        [], [self.rule]
                    )

                    self.assert_summary(
                        result, added=1
                    )

                    connect.assert_not_called()
                    save.assert_not_called()
                    approve.assert_not_called()

                    self.assertIs(
                        result["auto_remediation"],
                        False
                    )


if __name__ == "__main__":

    unittest.main(verbosity=2)
