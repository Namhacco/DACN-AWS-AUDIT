
"""
DACN - Security Group Drift Detection Engine.

Compare normalized Security Group rules.
No AWS modification, approval or automatic remediation.
"""

from copy import deepcopy

from baseline.baseline_manager import BaselineManager


DRIFT_ENGINE_VERSION = "1.0"

SECURITY_FIELDS = (
    "direction",
    "protocol",
    "from_port",
    "to_port",
    "target_type",
    "target_value"
)

REQUIRED_FIELDS = set(SECURITY_FIELDS) | {
    "description"
}

ALLOWED_FIELDS = REQUIRED_FIELDS | {
    "aws_rule_id"
}


class DriftDetectionError(Exception):
    pass


class BaselineDriftDetector:

    def __init__(self):
        self.manager = BaselineManager()

    def validate_rules(self, rules):

        if not isinstance(rules, list):
            raise DriftDetectionError(
                "Rules must be a list"
            )

        identities = set()
        rule_ids = set()

        for rule in rules:

            if not isinstance(rule, dict):
                raise DriftDetectionError(
                    "Invalid rule object"
                )

            if not REQUIRED_FIELDS.issubset(rule):
                raise DriftDetectionError(
                    "Missing required rule fields"
                )

            if not set(rule).issubset(ALLOWED_FIELDS):
                raise DriftDetectionError(
                    "Unexpected rule fields"
                )

            if rule["direction"] not in (
                "INBOUND", "OUTBOUND"
            ):
                raise DriftDetectionError(
                    "Invalid rule direction"
                )

            target_fields = {
                "CIDR_IPV4": "CidrIpv4",
                "CIDR_IPV6": "CidrIpv6",
                "SECURITY_GROUP": "ReferencedGroupInfo",
                "PREFIX_LIST": "PrefixListId"
            }

            target_type = rule["target_type"]

            if (
                not isinstance(target_type, str)
                or target_type not in target_fields
            ):
                raise DriftDetectionError(
                    "Invalid target type"
                )

            rule_id = rule.get("aws_rule_id")

            raw = {
                "IsEgress": (
                    rule["direction"] == "OUTBOUND"
                ),
                "IpProtocol": rule["protocol"],
                "FromPort": rule["from_port"],
                "ToPort": rule["to_port"],
                "Description": rule["description"],
                "SecurityGroupRuleId": (
                    rule_id if rule_id is not None
                    else "sgr-" + "0" * 17
                )
            }

            target_value = rule["target_value"]

            if target_type == "SECURITY_GROUP":
                raw["ReferencedGroupInfo"] = {
                    "GroupId": target_value
                }
            else:
                raw[target_fields[target_type]] = (
                    target_value
                )

            try:
                normalized = self.manager.normalize_rule(
                    raw
                )
            except Exception as exc:
                raise DriftDetectionError(
                    "Invalid normalized rule"
                ) from exc

            for field in SECURITY_FIELDS:

                if (
                    type(normalized[field])
                    is not type(rule[field])
                    or normalized[field] != rule[field]
                ):
                    raise DriftDetectionError(
                        "Non-canonical rule field: "
                        + field
                    )

            description = rule["description"]

            if (
                not isinstance(description, str)
                or len(description) > 255
            ):
                raise DriftDetectionError(
                    "Invalid rule description"
                )

            identity = self.manager.rule_identity(rule)

            if identity in identities:
                raise DriftDetectionError(
                    "Duplicate semantic rule"
                )

            identities.add(identity)

            if rule_id is not None:

                if rule_id in rule_ids:
                    raise DriftDetectionError(
                        "Duplicate AWS rule ID"
                    )

                rule_ids.add(rule_id)

        return True

    @staticmethod
    def sort_rules(rules):

        return sorted(
            rules,
            key=lambda rule: (
                rule["direction"],
                rule["protocol"],
                -2 if rule["from_port"] is None
                else rule["from_port"],
                -2 if rule["to_port"] is None
                else rule["to_port"],
                rule["target_type"],
                rule["target_value"],
                rule.get("aws_rule_id") or ""
            )
        )

    def compare_rules(
        self,
        baseline_rules,
        current_rules
    ):

        baseline_rules = deepcopy(baseline_rules)
        current_rules = deepcopy(current_rules)

        self.validate_rules(baseline_rules)
        self.validate_rules(current_rules)

        baseline_map = {
            self.manager.rule_identity(rule): rule
            for rule in baseline_rules
        }

        current_map = {
            self.manager.rule_identity(rule): rule
            for rule in current_rules
        }

        baseline_keys = set(baseline_map)
        current_keys = set(current_map)

        unchanged_keys = (
            baseline_keys & current_keys
        )

        removed_keys = (
            baseline_keys - current_keys
        )

        added_keys = (
            current_keys - baseline_keys
        )

        unchanged = self.sort_rules([
            current_map[key]
            for key in unchanged_keys
        ])

        removed = self.sort_rules([
            baseline_map[key]
            for key in removed_keys
        ])

        added = self.sort_rules([
            current_map[key]
            for key in added_keys
        ])

        removed_by_id = {
            rule["aws_rule_id"]: rule
            for rule in removed
            if rule.get("aws_rule_id") is not None
        }

        added_by_id = {
            rule["aws_rule_id"]: rule
            for rule in added
            if rule.get("aws_rule_id") is not None
        }

        modified_ids = (
            set(removed_by_id) & set(added_by_id)
        )

        modified = []

        for rule_id in sorted(modified_ids):

            before = removed_by_id[rule_id]
            after = added_by_id[rule_id]

            changed_fields = {}

            for field in SECURITY_FIELDS:

                if before[field] != after[field]:

                    changed_fields[field] = {
                        "before": before[field],
                        "after": after[field]
                    }

            modified.append({
                "aws_rule_id": rule_id,
                "before": before,
                "after": after,
                "changed_fields": changed_fields
            })

        removed = [
            rule for rule in removed
            if rule.get("aws_rule_id")
            not in modified_ids
        ]

        added = [
            rule for rule in added
            if rule.get("aws_rule_id")
            not in modified_ids
        ]

        total_drift = (
            len(added)
            + len(removed)
            + len(modified)
        )

        return {
            "engine_version": DRIFT_ENGINE_VERSION,

            "comparison_mode": "RULE_COMPARISON_ONLY",

            "status": (
                "DRIFT_DETECTED"
                if total_drift > 0
                else "NO_DRIFT"
            ),

            "auto_remediation": False,

            "summary": {
                "baseline_rules": len(baseline_rules),
                "current_rules": len(current_rules),
                "unchanged": len(unchanged),
                "added": len(added),
                "removed": len(removed),
                "modified": len(modified),
                "total_drift": total_drift
            },

            "unchanged": unchanged,
            "added": added,
            "removed": removed,
            "modified": modified
        }


if __name__ == "__main__":

    print("=" * 65)
    print("DACN SECURITY GROUP DRIFT DETECTION ENGINE")
    print("=" * 65)

    detector = BaselineDriftDetector()

    print("ENGINE VERSION:", DRIFT_ENGINE_VERSION)
    print("SEMANTIC COMPARISON: SUPPORTED")
    print("ADDED DETECTION: SUPPORTED")
    print("REMOVED DETECTION: SUPPORTED")
    print("MODIFIED DETECTION: SUPPORTED")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
