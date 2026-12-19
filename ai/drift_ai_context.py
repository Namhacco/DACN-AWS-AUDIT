
"""Build evidence-based AI context for AWS configuration drift."""

import hashlib
import json

from copy import deepcopy
from uuid import UUID


CONTEXT_VERSION = "1.0"

MAX_CONTEXT_BYTES = 256 * 1024

VALID_DRIFT_STATUS = {
    "NO_DRIFT",
    "DRIFT_DETECTED"
}

VALID_RISK_TRENDS = {
    "INCREASED",
    "DECREASED",
    "UNCHANGED",
    "REVIEW_REQUIRED"
}

SECURITY_FIELDS = (
    "direction",
    "protocol",
    "from_port",
    "to_port",
    "target_type",
    "target_value"
)


class DriftAIContextError(Exception):
    """Invalid drift risk evidence."""


# ==================================================
# CONTEXT INTEGRITY
# ==================================================

def canonical_json(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    )


def calculate_context_hash(context):

    payload = deepcopy(context)

    payload.pop("context_sha256", None)

    return hashlib.sha256(
        canonical_json(payload).encode("utf-8")
    ).hexdigest()


def verify_context_hash(context):

    if not isinstance(context, dict):
        return False

    try:

        return (
            context.get("context_sha256")
            == calculate_context_hash(context)
        )

    except (ValueError, TypeError):
        return False


# ==================================================
# BASIC VALIDATION
# ==================================================

def validate_uuid(value, field):

    if not isinstance(value, str):
        raise DriftAIContextError(
            f"Invalid UUID: {field}"
        )

    try:

        if str(UUID(value)) != value:
            raise ValueError()

    except ValueError as exc:

        raise DriftAIContextError(
            f"Invalid UUID: {field}"
        ) from exc


def validate_sha256(value, field):

    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(
            char not in "0123456789abcdef"
            for char in value
        )
    ):

        raise DriftAIContextError(
            f"Invalid SHA-256: {field}"
        )


def validate_score(value, field):

    if (
        type(value) is not int
        or not 0 <= value <= 100
    ):

        raise DriftAIContextError(
            f"Invalid risk score: {field}"
        )


def validate_count(value, field):

    if type(value) is not int or value < 0:

        raise DriftAIContextError(
            f"Invalid count: {field}"
        )


# ==================================================
# RISK RESULT VALIDATION
# ==================================================

def validate_risk_result(result):

    if not isinstance(result, dict):

        raise DriftAIContextError(
            "Risk result must be a dictionary"
        )

    required = {
        "assessment_id",
        "status",
        "assessment_status",
        "detection_id",
        "detection_mode",
        "baseline_id",
        "baseline_version",
        "approval_id",
        "approved_sha256",
        "evidence_sha256",
        "approval_reference_verified",
        "resource",
        "drift_status",
        "risk_trend",
        "modeled_risk_trend",
        "requires_context_review",
        "summary",
        "drift_result",
        "risk_assessment",
        "auto_remediation"
    }

    missing = required - set(result)

    if missing:

        raise DriftAIContextError(
            f"Missing fields: {sorted(missing)}"
        )

    if result["status"] != "COMPLETED":

        raise DriftAIContextError(
            "Risk assessment is not completed"
        )

    if result["assessment_status"] != "PROVISIONAL":

        raise DriftAIContextError(
            "Unexpected assessment status"
        )

    if result["approval_reference_verified"] is not True:

        raise DriftAIContextError(
            "Verified approval reference required"
        )

    if result["auto_remediation"] is not False:

        raise DriftAIContextError(
            "Auto remediation must be disabled"
        )

    for field in (
        "assessment_id",
        "detection_id",
        "baseline_id"
    ):

        validate_uuid(result[field], field)

    for field in (
        "approved_sha256",
        "evidence_sha256"
    ):

        validate_sha256(result[field], field)

    version = result["baseline_version"]

    if type(version) is not int or version < 1:

        raise DriftAIContextError(
            "Invalid baseline version"
        )

    if result["drift_status"] not in VALID_DRIFT_STATUS:

        raise DriftAIContextError(
            "Invalid drift status"
        )

    for field in (
        "risk_trend",
        "modeled_risk_trend"
    ):

        if result[field] not in VALID_RISK_TRENDS:

            raise DriftAIContextError(
                f"Invalid risk trend: {field}"
            )

    if type(result["requires_context_review"]) is not bool:

        raise DriftAIContextError(
            "Invalid context review state"
        )

    mode = result["detection_mode"]

    if mode not in (
        "LIVE_AWS",
        "SNAPSHOT_COMPARISON"
    ):

        raise DriftAIContextError(
            "Invalid detection mode"
        )

    if mode == "LIVE_AWS":

        validate_sha256(
            result.get("snapshot_sha256"),
            "snapshot_sha256"
        )

    drift = result["drift_result"]
    risk = result["risk_assessment"]
    summary = result["summary"]

    if not all(
        isinstance(item, dict)
        for item in (drift, risk, summary)
    ):

        raise DriftAIContextError(
            "Invalid nested evidence"
        )

    if drift.get("baseline_status") != "APPROVED":

        raise DriftAIContextError(
            "Approved baseline required"
        )

    for item in (drift, risk):

        if item.get("auto_remediation") is not False:

            raise DriftAIContextError(
                "Unsafe nested remediation state"
            )

    for field in (
        "detection_id",
        "detection_mode",
        "baseline_id",
        "baseline_version",
        "approval_id",
        "approved_sha256",
        "resource"
    ):

        if (
            canonical_json(drift.get(field))
            != canonical_json(result[field])
            or canonical_json(risk.get(field))
            != canonical_json(result[field])
        ):

            raise DriftAIContextError(
                f"Evidence mismatch: {field}"
            )

    if drift.get("evidence_sha256") != result["evidence_sha256"]:

        raise DriftAIContextError(
            "Approval evidence mismatch"
        )

    if drift.get("status") != result["drift_status"]:

        raise DriftAIContextError(
            "Drift status mismatch"
        )

    for field in (
        "drift_status",
        "risk_trend",
        "modeled_risk_trend",
        "requires_context_review",
        "summary"
    ):

        if (
            canonical_json(risk.get(field))
            != canonical_json(result[field])
        ):

            raise DriftAIContextError(
                f"Risk evidence mismatch: {field}"
            )

    if mode == "LIVE_AWS":

        for item in (drift, risk):

            if (
                item.get("snapshot_sha256")
                != result["snapshot_sha256"]
            ):

                raise DriftAIContextError(
                    "Snapshot hash mismatch"
                )

    return True


# ==================================================
# RISK SUMMARY VALIDATION
# ==================================================

def validate_summary(result):

    summary = result["summary"]
    risk = result["risk_assessment"]
    drift = result["drift_result"]

    for field in (
        "before_max_score",
        "after_max_score"
    ):

        validate_score(summary[field], field)

    for field in (
        "total_drift",
        "before_finding_count",
        "after_finding_count",
        "introduced_findings",
        "removed_findings",
        "increased",
        "decreased",
        "unchanged",
        "review_required"
    ):

        validate_count(summary[field], field)

    expected_delta = (
        summary["after_max_score"]
        - summary["before_max_score"]
    )

    if (
        type(summary["score_delta"]) is not int
        or summary["score_delta"] != expected_delta
    ):

        raise DriftAIContextError(
            "Risk score delta mismatch"
        )

    if (
        summary["total_drift"]
        != drift["summary"]["total_drift"]
    ):

        raise DriftAIContextError(
            "Drift count mismatch"
        )

    changes = risk["changes"]

    if not isinstance(changes, list):

        raise DriftAIContextError(
            "Invalid change inventory"
        )

    if len(changes) != summary["total_drift"]:

        raise DriftAIContextError(
            "Risk change count mismatch"
        )

    total = sum(
        summary[field]
        for field in (
            "increased",
            "decreased",
            "unchanged",
            "review_required"
        )
    )

    if total != summary["total_drift"]:

        raise DriftAIContextError(
            "Risk trend count mismatch"
        )

    expected_status = (
        "DRIFT_DETECTED"
        if summary["total_drift"]
        else "NO_DRIFT"
    )

    if result["drift_status"] != expected_status:

        raise DriftAIContextError(
            "Inconsistent drift status"
        )

    for side in ("before", "after"):

        assessment = risk[side]

        if (
            assessment["max_score"]
            != summary[f"{side}_max_score"]
            or assessment["finding_count"]
            != summary[f"{side}_finding_count"]
        ):

            raise DriftAIContextError(
                f"Risk summary mismatch: {side}"
            )

        if (
            not isinstance(assessment["findings"], list)
            or len(assessment["findings"])
            != assessment["finding_count"]
        ):

            raise DriftAIContextError(
                f"Finding inventory mismatch: {side}"
            )

    if expected_status == "NO_DRIFT":

        if (
            expected_delta != 0
            or result["risk_trend"] != "UNCHANGED"
            or result["modeled_risk_trend"] != "UNCHANGED"
        ):

            raise DriftAIContextError(
                "Inconsistent no-drift assessment"
            )

    return True


# ==================================================
# MINIMIZE EVIDENCE FOR AI
# ==================================================

def compact_rule(rule):

    if not isinstance(rule, dict):

        raise DriftAIContextError(
            "Invalid security rule"
        )

    return {
        field: deepcopy(rule[field])
        for field in SECURITY_FIELDS
    }


def compact_finding(finding):

    assessment = finding["RiskAssessment"]
    classification = finding["RiskClassification"]

    score = assessment["score"]

    validate_score(score, "finding score")

    return {
        "finding_id": finding["FindingId"],
        "rule_id": finding["RuleId"],
        "direction": finding["Direction"],
        "protocol": finding["Protocol"],
        "from_port": finding["FromPort"],
        "to_port": finding["ToPort"],
        "service": finding["Service"],
        "sources": deepcopy(finding["Sources"]),
        "calculated_score": score,
        "calculated_severity": (
            classification["score_severity"]
        ),
        "requires_context_review": (
            classification["requires_context_review"]
        )
    }


def compact_assessment(assessment):

    return {
        "rule_count": assessment["rule_count"],
        "finding_count": assessment["finding_count"],
        "max_score": assessment["max_score"],
        "max_severity": assessment["max_severity"],
        "requires_context_review": (
            assessment["requires_context_review"]
        ),
        "findings": [
            compact_finding(finding)
            for finding in assessment["findings"]
        ]
    }


def compact_change(change, index):

    change_type = change["change_type"]

    if change_type not in (
        "ADDED",
        "REMOVED",
        "MODIFIED"
    ):

        raise DriftAIContextError(
            "Invalid change type"
        )

    if change["auto_remediation"] is not False:

        raise DriftAIContextError(
            "Unsafe change remediation state"
        )

    before_rules = [
        compact_rule(rule)
        for rule in change["before_rules"]
    ]

    after_rules = [
        compact_rule(rule)
        for rule in change["after_rules"]
    ]

    expected_counts = {
        "ADDED": (0, 1),
        "REMOVED": (1, 0),
        "MODIFIED": (1, 1)
    }

    if (
        len(before_rules),
        len(after_rules)
    ) != expected_counts[change_type]:

        raise DriftAIContextError(
            "Invalid change rule count"
        )

    before = compact_assessment(change["before"])
    after = compact_assessment(change["after"])

    if change["score_delta"] != (
        after["max_score"] - before["max_score"]
    ):

        raise DriftAIContextError(
            "Change score delta mismatch"
        )

    return {
        "change_id": f"CHANGE-{index:04d}",
        "change_type": change_type,
        "before_rules": before_rules,
        "after_rules": after_rules,
        "before": before,
        "after": after,
        "score_delta": change["score_delta"],
        "modeled_risk_trend": (
            change["modeled_risk_trend"]
        ),
        "risk_trend": change["risk_trend"],
        "requires_context_review": (
            change["requires_context_review"]
        )
    }


# ==================================================
# BUILD AI CONTEXT
# ==================================================

def build_drift_ai_context(risk_result):

    try:

        result = deepcopy(risk_result)

        validate_risk_result(result)
        validate_summary(result)

        risk = result["risk_assessment"]

        resource = result["resource"]

        if resource["resource_type"] != "SECURITY_GROUP":

            raise DriftAIContextError(
                "Unsupported resource type"
            )

        context = {
            "context_version": CONTEXT_VERSION,

            "assessment_id": result["assessment_id"],

            "detection_id": result["detection_id"],

            "detection_mode": result["detection_mode"],

            "baseline": {
                "baseline_id": result["baseline_id"],
                "version": result["baseline_version"],
                "status": "APPROVED",
                "approval_id": result["approval_id"],
                "approved_sha256": (
                    result["approved_sha256"]
                ),
                "evidence_sha256": (
                    result["evidence_sha256"]
                ),
                "approval_reference_verified": True
            },

            "resource": {
                "resource_type": resource["resource_type"],
                "resource_id": resource["resource_id"],
                "region": resource["region"]
            },

            "snapshot_sha256": result.get(
                "snapshot_sha256"
            ),

            "assessment_status": "PROVISIONAL",

            "drift_status": result["drift_status"],

            "risk_trend": result["risk_trend"],

            "modeled_risk_trend": (
                result["modeled_risk_trend"]
            ),

            "requires_context_review": (
                result["requires_context_review"]
            ),

            "summary": deepcopy(result["summary"]),

            "before": compact_assessment(
                risk["before"]
            ),

            "after": compact_assessment(
                risk["after"]
            ),

            "changes": [
                compact_change(change, index)
                for index, change in enumerate(
                    risk["changes"],
                    start=1
                )
            ],

            "auto_remediation": False,

            "analysis_policy": {
                "evidence_only": True,
                "risk_score_override_allowed": False,
                "drift_status_override_allowed": False,
                "aws_write_allowed": False,
                "human_review_required": True
            },

            "limitations": [
                "Risk scoring is provisional.",
                "Risk scoring is not CVSS.",
                "Zero score does not imply security.",
                "No finding does not imply no vulnerability.",
                "Actual network reachability is not verified.",
                "Business impact is not verified.",
                "Approval verification is point in time.",
                "AI recommendations are advisory only."
            ]
        }

        context["context_sha256"] = (
            calculate_context_hash(context)
        )

        size = len(
            canonical_json(context).encode("utf-8")
        )

        if size > MAX_CONTEXT_BYTES:

            raise DriftAIContextError(
                "AI context exceeds size limit"
            )

        if not verify_context_hash(context):

            raise DriftAIContextError(
                "Context integrity check failed"
            )

        return context

    except DriftAIContextError:
        raise

    except (
        KeyError,
        TypeError,
        ValueError,
        AttributeError
    ) as exc:

        raise DriftAIContextError(
            "Invalid drift risk evidence"
        ) from exc


# ==================================================
# MODULE INITIALIZATION
# ==================================================

if __name__ == "__main__":

    print("=" * 65)
    print("DACN DRIFT AI CONTEXT")
    print("=" * 65)

    print("CONTEXT VERSION:", CONTEXT_VERSION)

    print("VERIFIED APPROVAL REQUIRED: YES")
    print("RISK EVIDENCE VALIDATION: SUPPORTED")
    print("DRIFT SUMMARY VALIDATION: SUPPORTED")
    print("CHANGE EVIDENCE EXTRACTION: SUPPORTED")
    print("FINDING EVIDENCE EXTRACTION: SUPPORTED")
    print("CONTEXT SHA-256: SUPPORTED")
    print("CONTEXT SIZE LIMIT:", MAX_CONTEXT_BYTES)
    print("RISK SCORE OVERRIDE: DISABLED")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("SQL CONNECTION: NOT PERFORMED")
    print("OLLAMA CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
