
"""
DACN - Security Group Drift Risk Assessment Engine.

Reuse Security Audit Engine V3 and existing risk policies.
Read-only configuration assessment.
No AWS changes or automatic remediation.
"""

from copy import deepcopy
from collections import Counter
from datetime import datetime, timezone

from audit.security_audit_engine_v3 import (
    audit_security_groups
)

from baseline.baseline_drift_detector import (
    BaselineDriftDetector
)


DRIFT_RISK_VERSION = "1.0"


class DriftRiskError(Exception):
    pass


class DriftRiskAssessment:

    def __init__(self):
        self.detector = BaselineDriftDetector()

    # Convert normalized Baseline rules to AWS format.

    def convert_rules(self, rules, resource):

        self.detector.validate_rules(rules)

        group = {
            "GroupId": resource["resource_id"],
            "GroupName": resource["resource_name"],
            "VpcId": resource["vpc_id"],
            "IpPermissions": [],
            "IpPermissionsEgress": []
        }

        for rule in rules:

            permission = {
                "IpProtocol": rule["protocol"],
                "IpRanges": [],
                "Ipv6Ranges": [],
                "UserIdGroupPairs": [],
                "PrefixListIds": []
            }

            if rule["from_port"] is not None:

                permission["FromPort"] = (
                    rule["from_port"]
                )

            if rule["to_port"] is not None:

                permission["ToPort"] = (
                    rule["to_port"]
                )

            target_type = rule["target_type"]
            target_value = rule["target_value"]

            if target_type == "CIDR_IPV4":

                permission["IpRanges"].append({
                    "CidrIp": target_value
                })

            elif target_type == "CIDR_IPV6":

                permission["Ipv6Ranges"].append({
                    "CidrIpv6": target_value
                })

            elif target_type == "SECURITY_GROUP":

                permission["UserIdGroupPairs"].append({
                    "GroupId": target_value
                })

            elif target_type == "PREFIX_LIST":

                permission["PrefixListIds"].append({
                    "PrefixListId": target_value
                })

            else:

                raise DriftRiskError(
                    "Unsupported target type"
                )

            field = (
                "IpPermissions"
                if rule["direction"] == "INBOUND"
                else "IpPermissionsEgress"
            )

            group[field].append(permission)

        return group

    # Reuse the existing Security Audit Engine V3.

    def assess_rules(self, rules, resource):

        group = self.convert_rules(
            rules,
            resource
        )

        findings = audit_security_groups(
            [group]
        )

        scores = [
            finding["RiskAssessment"]["score"]
            for finding in findings
        ]

        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }

        for finding in findings:

            severity = finding[
                "RiskClassification"
            ]["score_severity"]

            severity_counts[severity] += 1

        requires_review = any(
            finding["RiskClassification"][
                "requires_context_review"
            ]
            for finding in findings
        )

        max_score = max(
            scores,
            default=0
        )

        if findings:

            highest = max(
                findings,
                key=lambda finding: finding[
                    "RiskAssessment"
                ]["score"]
            )

            max_severity = highest[
                "RiskClassification"
            ]["score_severity"]

        else:

            max_severity = "NO_MATCHED_FINDING"

        return {
            "rule_count": len(rules),
            "finding_count": len(findings),
            "max_score": max_score,
            "max_severity": max_severity,
            "severity_counts": severity_counts,
            "requires_context_review": requires_review,
            "findings": findings
        }

    # Determine the direction of modeled risk change.

    @staticmethod
    def classify_trend(before, after):

        before_map = {
            item["FindingId"]:
            item["RiskAssessment"]["score"]
            for item in before["findings"]
        }

        after_map = {
            item["FindingId"]:
            item["RiskAssessment"]["score"]
            for item in after["findings"]
        }

        if before_map == after_map:

            return "UNCHANGED"

        before_scores = sorted(
            before_map.values(),
            reverse=True
        )

        after_scores = sorted(
            after_map.values(),
            reverse=True
        )

        if after_scores > before_scores:

            return "INCREASED"

        if after_scores < before_scores:

            return "DECREASED"

        return "REVIEW_REQUIRED"

    # Assess an individual drift change.

    def assess_change(
        self,
        change_type,
        before_rules,
        after_rules,
        resource
    ):

        before = self.assess_rules(
            before_rules,
            resource
        )

        after = self.assess_rules(
            after_rules,
            resource
        )

        score_delta = (
            after["max_score"]
            - before["max_score"]
        )

        modeled_trend = self.classify_trend(
            before,
            after
        )

        requires_review = (
            before["requires_context_review"]
            or after["requires_context_review"]
            or modeled_trend in (
                "UNCHANGED",
                "REVIEW_REQUIRED"
            )
            or change_type == "REMOVED"
            or (
                change_type == "MODIFIED"
                and modeled_trend == "DECREASED"
            )
        )

        risk_trend = (
            "REVIEW_REQUIRED"
            if requires_review
            else modeled_trend
        )

        # Preserve modeled reduction separately from
        # operational review requirements.

        if modeled_trend == "DECREASED":

            risk_trend = "DECREASED"

        return {
            "change_type": change_type,

            "before_rules": deepcopy(
                before_rules
            ),

            "after_rules": deepcopy(
                after_rules
            ),

            "before": before,

            "after": after,

            "score_delta": score_delta,

            "modeled_risk_trend": modeled_trend,

            "risk_trend": risk_trend,

            "requires_context_review": (
                requires_review
            ),

            "auto_remediation": False
        }

    # Validate and reconstruct both configurations.

    def reconstruct_rules(self, drift):

        required_fields = {
            "status",
            "summary",
            "unchanged",
            "added",
            "removed",
            "modified",
            "resource",
            "auto_remediation"
        }

        if not isinstance(drift, dict):

            raise DriftRiskError(
                "Invalid drift result"
            )

        if not required_fields.issubset(drift):

            raise DriftRiskError(
                "Missing drift result fields"
            )

        if drift["auto_remediation"] is not False:

            raise DriftRiskError(
                "Auto remediation must be disabled"
            )

        if drift["status"] not in (
            "NO_DRIFT",
            "DRIFT_DETECTED"
        ):

            raise DriftRiskError(
                "Invalid drift status"
            )

        resource = drift["resource"]

        if not isinstance(resource, dict):

            raise DriftRiskError(
                "Invalid resource"
            )

        for field in (
            "account_id",
            "region",
            "resource_type",
            "resource_id",
            "resource_name",
            "vpc_id"
        ):

            if (
                not isinstance(
                    resource.get(field), str
                )
                or not resource[field].strip()
            ):

                raise DriftRiskError(
                    "Missing resource field: " + field
                )

        if resource["resource_type"] != "SECURITY_GROUP":

            raise DriftRiskError(
                "Unsupported resource type"
            )

        for field in (
            "unchanged",
            "added",
            "removed",
            "modified"
        ):

            if not isinstance(drift[field], list):

                raise DriftRiskError(
                    "Invalid drift list: " + field
                )

        before_rules = (
            deepcopy(drift["unchanged"])
            + deepcopy(drift["removed"])
        )

        after_rules = (
            deepcopy(drift["unchanged"])
            + deepcopy(drift["added"])
        )

        for item in drift["modified"]:

            if (
                not isinstance(item, dict)
                or "before" not in item
                or "after" not in item
            ):

                raise DriftRiskError(
                    "Invalid modified rule"
                )

            before_rules.append(
                deepcopy(item["before"])
            )

            after_rules.append(
                deepcopy(item["after"])
            )

        # Recompute comparison to reject inconsistent
        # drift classifications and summary values.

        verified = self.detector.compare_rules(
            before_rules,
            after_rules
        )

        for field in (
            "status",
            "summary",
            "unchanged",
            "added",
            "removed",
            "modified"
        ):

            if verified[field] != drift[field]:

                raise DriftRiskError(
                    "Inconsistent drift field: "
                    + field
                )

        return before_rules, after_rules

    # Main assessment entry point.

    def assess_drift(self, drift_result):

        drift = deepcopy(drift_result)

        before_rules, after_rules = (
            self.reconstruct_rules(drift)
        )

        resource = drift["resource"]

        before = self.assess_rules(
            before_rules,
            resource
        )

        after = self.assess_rules(
            after_rules,
            resource
        )

        changes = []

        for rule in drift["added"]:

            changes.append(
                self.assess_change(
                    "ADDED",
                    [],
                    [rule],
                    resource
                )
            )

        for rule in drift["removed"]:

            changes.append(
                self.assess_change(
                    "REMOVED",
                    [rule],
                    [],
                    resource
                )
            )

        for item in drift["modified"]:

            changes.append(
                self.assess_change(
                    "MODIFIED",
                    [item["before"]],
                    [item["after"]],
                    resource
                )
            )

        trend_counts = Counter(
            item["risk_trend"]
            for item in changes
        )

        before_ids = {
            item["FindingId"]
            for item in before["findings"]
        }

        after_ids = {
            item["FindingId"]
            for item in after["findings"]
        }

        introduced = [
            item
            for item in after["findings"]
            if item["FindingId"] not in before_ids
        ]

        removed = [
            item
            for item in before["findings"]
            if item["FindingId"] not in after_ids
        ]

        modeled_trend = self.classify_trend(
            before,
            after
        )

        requires_review = any(
            item["requires_context_review"]
            for item in changes
        )

        # Mixed changes must not be hidden by a
        # single maximum risk score.

        if not changes:

            overall_trend = "UNCHANGED"

        elif (
            trend_counts["INCREASED"] > 0
            and trend_counts["DECREASED"] > 0
        ):

            overall_trend = "REVIEW_REQUIRED"

        elif requires_review:

            overall_trend = "REVIEW_REQUIRED"

        else:

            overall_trend = modeled_trend

        return {
            "risk_engine_version": DRIFT_RISK_VERSION,

            "assessed_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "assessment_status": "PROVISIONAL",

            "assessment_mode": (
                "DRIFT_CONFIGURATION_RISK"
            ),

            "detection_id": drift.get(
                "detection_id"
            ),

            "detection_mode": drift.get(
                "detection_mode"
            ),

            "baseline_id": drift.get(
                "baseline_id"
            ),

            "baseline_version": drift.get(
                "baseline_version"
            ),

            "approval_id": drift.get(
                "approval_id"
            ),

            "approved_sha256": drift.get(
                "approved_sha256"
            ),

            "snapshot_sha256": drift.get(
                "snapshot_sha256"
            ),

            "resource": deepcopy(resource),

            "drift_status": drift["status"],

            "modeled_risk_trend": modeled_trend,

            "risk_trend": overall_trend,

            "requires_context_review": (
                requires_review
                or before["requires_context_review"]
                or after["requires_context_review"]
            ),

            "summary": {
                "total_drift": len(changes),

                "before_max_score": (
                    before["max_score"]
                ),

                "after_max_score": (
                    after["max_score"]
                ),

                "score_delta": (
                    after["max_score"]
                    - before["max_score"]
                ),

                "before_finding_count": (
                    before["finding_count"]
                ),

                "after_finding_count": (
                    after["finding_count"]
                ),

                "introduced_findings": (
                    len(introduced)
                ),

                "removed_findings": len(removed),

                "increased": (
                    trend_counts["INCREASED"]
                ),

                "decreased": (
                    trend_counts["DECREASED"]
                ),

                "unchanged": (
                    trend_counts["UNCHANGED"]
                ),

                "review_required": (
                    trend_counts["REVIEW_REQUIRED"]
                )
            },

            "before": before,

            "after": after,

            "introduced_findings": introduced,

            "removed_findings": removed,

            "changes": changes,

            "auto_remediation": False,

            "limitations": [
                "Internal project risk model",
                "Not a CVSS score",
                "Limited to SG-001 through SG-009",
                "No finding does not mean no risk",
                "Actual reachability is not assessed",
                "Actual business impact is not assessed",
                "Operational availability is not assessed",
                "Input approval provenance is not independently verified",
                "No automatic remediation"
            ]
        }


if __name__ == "__main__":

    print("=" * 65)
    print("DACN DRIFT RISK ASSESSMENT ENGINE")
    print("=" * 65)

    engine = DriftRiskAssessment()

    print("ENGINE VERSION:", DRIFT_RISK_VERSION)
    print("AUDIT ENGINE: 3.0")
    print("GROUND TRUTH: 3.0")
    print("RISK SCORING: 1.1")
    print("RISK CLASSIFICATION: 1.0")
    print("BEFORE AND AFTER ASSESSMENT: SUPPORTED")
    print("INDIVIDUAL DRIFT ASSESSMENT: SUPPORTED")
    print("RISK TREND: SUPPORTED")
    print("CONTEXT REVIEW: SUPPORTED")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("SQL CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
