
"""Module kiểm chứng kết quả phân tích AI có cấu trúc phiên bản 3.0.

Mở rộng kiểm chứng v2.0 bằng cách đối chiếu sâu các trường của Audit Engine 3.0
và Ground Truth 3.0:
- Bằng chứng phát hiện (`DetectionEvidence`) theo từng tiêu chí direction/protocol/port/cidr.
- Chính sách rủi ro (`RiskPolicy`), tính toán điểm (`RiskAssessment`) và phân loại (`RiskClassification`).
- Metadata đầy đủ của quy tắc (`RuleName`, `SecurityObjective`, `RemediationSteps`, v.v.).
- Nội dung phân tích AI thông qua `validate_ai_content`.
"""

import json

from audit.security_audit_engine_v3 import (
    load_ground_truth as load_rules
)

from audit.risk_scoring import calculate_risk
from audit.risk_classification import classify_risk

from validate_ai_structured import (
    check_ground_truth as check_legacy_ground_truth
)


VALIDATOR_VERSION = "3.0"
GROUND_TRUTH_VERSION = "3.0"

EXPECTED_RULE_IDS = {
    f"SG-{i:03d}" for i in range(1, 10)
}


# So sanh hai cau truc du lieu JSON.
def same_data(actual, expected):
    """So sánh đẳng trị hai cấu trúc JSON bất kể thứ tự khóa trong dictionary."""
    return json.dumps(
        actual,
        sort_keys=True,
        ensure_ascii=False
    ) == json.dumps(
        expected,
        sort_keys=True,
        ensure_ascii=False
    )


# Nap va kiem tra bo quy tac Ground Truth 3.0.
def load_ground_truth():
    """Nạp và kiểm tra tính đầy đủ của bộ quy tắc Ground Truth 3.0 (SG-001..SG-009)."""
    rules = load_rules()

    index = {}

    required_fields = {
        "rule_id",
        "detection_criteria",
        "risk_assessment",
        "expected_recommendations",
        "forbidden_recommendations",
        "rule_name",
        "security_objective",
        "potential_impact",
        "remediation_steps",
        "verification_criteria",
        "limitations",
        "references"
    }

    for rule in rules:

        missing = required_fields - set(rule)

        if missing:
            raise ValueError(
                f"Missing rule fields: {sorted(missing)}"
            )

        rule_id = rule["rule_id"]

        if rule_id in index:
            raise ValueError(
                f"Duplicate rule: {rule_id}"
            )

        index[rule_id] = rule

    if set(index) != EXPECTED_RULE_IDS:
        raise ValueError("Invalid rule inventory")

    return index


# Tai tinh va doi chieu bang chung phat hien.
def check_detection_evidence(finding, rule):
    """Tái tính toán và đối chiếu `DetectionEvidence` của finding với tiêu chí Ground Truth."""
    failures = []

    criteria = rule["detection_criteria"]
    sources = finding["Sources"]

    start = finding["FromPort"]
    end = finding["ToPort"]

    if criteria["port_match"] == "ANY":
        port_matched = True

    elif criteria["port_match"] == "RANGE_CONTAINS":
        port_matched = (
            type(start) is int
            and type(end) is int
            and 0 <= start <= criteria["port"] <= end <= 65535
        )

    else:
        raise ValueError("Unsupported port match mode")

    if (
        criteria["match_operator"] != "ALL"
        or criteria["cidr_match"] != "ANY_OF"
    ):
        raise ValueError("Unsupported detection criteria")

    matched_sources = sorted(
        set(sources) & set(criteria["cidrs"])
    )

    checks = {
        "direction": {
            "expected": criteria["direction"],
            "actual": finding["Direction"],
            "matched": (
                finding["Direction"] == criteria["direction"]
            )
        },
        "protocol": {
            "expected": criteria["protocol"],
            "actual": finding["Protocol"],
            "matched": (
                finding["Protocol"] == criteria["protocol"]
            )
        },
        "port": {
            "operator": criteria["port_match"],
            "expected": criteria["port"],
            "actual_from": start,
            "actual_to": end,
            "matched": port_matched
        },
        "cidr": {
            "expected": criteria["cidrs"],
            "actual_matched": matched_sources,
            "matched": bool(matched_sources)
        }
    }

    expected = {
        "matched": all(
            item["matched"]
            for item in checks.values()
        ),
        "match_operator": "ALL",
        "checks": checks,
        "matched_sources": matched_sources
    }

    if not expected["matched"]:
        failures.append(
            "[G3-01] Detection criteria not satisfied."
        )

    if not same_data(
        finding.get("DetectionEvidence"),
        expected
    ):
        failures.append(
            "[G3-02] Detection evidence mismatch."
        )

    return failures


# Kiem chung diem so va chinh sach rui ro.
def check_risk_assessment(finding, rule):
    """Kiểm tra tính nhất quán giữa `RiskPolicy`, `RiskAssessment` và `RiskClassification`."""
    failures = []

    policy = rule["risk_assessment"]

    if not same_data(
        finding.get("RiskPolicy"),
        policy
    ):
        failures.append(
            "[R3-01] Risk policy mismatch."
        )

    # Tái tính điểm rủi ro từ finding để xác nhận Audit Engine không bị sửa lệch.
    expected = calculate_risk(finding)

    if not same_data(
        finding.get("RiskAssessment"),
        expected
    ):
        failures.append(
            "[R3-02] Risk assessment mismatch."
        )

    score = expected["score"]
    score_range = policy["score_range"]

    if not (
        score_range["minimum"]
        <= score
        <= score_range["maximum"]
    ):
        failures.append(
            "[R3-03] Risk score outside policy range."
        )

    # Kiểm tra từng thành phần điểm (exposure, privilege, impact...) nằm trong ngưỡng chính sách.
    for name, component in expected["components"].items():

        limits = policy["component_ranges"][name]

        if not (
            limits["minimum"]
            <= component["score"]
            <= limits["maximum"]
            and component["max_score"] == limits["max_score"]
        ):
            failures.append(
                f"[R3-04] Invalid component: {name}."
            )

    classification = classify_risk(
        score,
        finding["RuleId"]
    )

    if not same_data(
        finding.get("RiskClassification"),
        classification
    ):
        failures.append(
            "[R3-05] Risk classification mismatch."
        )

    if (
        classification["requires_context_review"]
        != policy["requires_context_review"]
    ):
        failures.append(
            "[R3-06] Context review mismatch."
        )

    levels = [
        "INFO",
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    ]

    severity = classification["score_severity"]

    # Đảm bảo mức độ phân loại nằm giữa baseline_severity và maximum_severity của quy tắc.
    if not (
        levels.index(policy["baseline_severity"])
        <= levels.index(severity)
        <= levels.index(policy["maximum_severity"])
    ):
        failures.append(
            "[R3-07] Severity outside policy range."
        )

    if (
        expected["model_version"] != policy["model_version"]
        or classification["classification_version"]
        != policy["classification_version"]
        or expected["formula"] != policy["formula"]
        or expected["method"] != policy["method"]
        or expected["status"] != policy["status"]
        or expected["max_score"] != policy["max_score"]
    ):
        failures.append(
            "[R3-08] Risk model metadata mismatch."
        )

    return failures


# Doi chieu finding voi cac quy tac chuan.
def check_ground_truth(finding, rule):
    failures = []

    failures.extend(
        check_legacy_ground_truth(finding, rule)
    )

    if (
        finding.get("AuditEngineVersion") != "3.0"
        or finding.get("GroundTruthVersion") != "3.0"
    ):
        failures.append(
            "[G3-03] Invalid finding version."
        )

    fields = {
        "RuleName": "rule_name",
        "SecurityObjective": "security_objective",
        "PotentialImpact": "potential_impact",
        "RemediationSteps": "remediation_steps",
        "VerificationCriteria": "verification_criteria",
        "Limitations": "limitations",
        "References": "references"
    }

    for finding_field, rule_field in fields.items():

        if not same_data(
            finding.get(finding_field),
            rule[rule_field]
        ):
            failures.append(
                f"[G3-04] Metadata mismatch: {finding_field}."
            )

    failures.extend(
        check_detection_evidence(finding, rule)
    )

    failures.extend(
        check_risk_assessment(finding, rule)
    )

    return list(dict.fromkeys(failures))


# Kiem chung metadata va noi dung AI cua tung finding.
def validate_finding(analysis, finding, rules):

    from validate_ai_structured import (
        check_metadata,
        validate_ai_content
    )

    failures = []
    reviews = []
    matched_keywords = []

    rule_id = finding["RuleId"]

    failures.extend(
        check_metadata(
            analysis,
            finding
        )
    )

    rule = rules.get(rule_id)

    if rule is None:

        failures.append(
            f"[G3-05] Rule not found: {rule_id}."
        )

    else:

        failures.extend(
            check_ground_truth(
                finding,
                rule
            )
        )

        content_result = validate_ai_content(
            analysis,
            finding,
            rule
        )

        failures.extend(
            content_result["failures"]
        )

        reviews.extend(
            content_result["reviews"]
        )

        matched_keywords = (
            content_result["matched_keywords"]
        )

    failures = list(
        dict.fromkeys(failures)
    )

    reviews = list(
        dict.fromkeys(reviews)
    )

    if failures:
        status = "FAIL"

    elif reviews:
        status = "REVIEW"

    else:
        status = "PASS"

    assessment = finding["RiskAssessment"]
    classification = finding["RiskClassification"]

    return {
        "finding_id": finding["FindingId"],
        "rule_id": rule_id,
        "group_id": finding["GroupId"],
        "direction": finding["Direction"],
        "protocol": finding["Protocol"],
        "from_port": finding["FromPort"],
        "to_port": finding["ToPort"],
        "port": finding["Port"],
        "service": finding["Service"],
        "severity": finding["Severity"],
        "risk_score": finding["RiskScore"],
        "sources": finding["Sources"],

        "ai_validator_version": VALIDATOR_VERSION,
        "ground_truth_version": GROUND_TRUTH_VERSION,

        "calculated_risk_score": assessment["score"],
        "calculated_severity": (
            classification["score_severity"]
        ),
        "requires_context_review": (
            classification["requires_context_review"]
        ),

        "status": status,
        "matched_keywords": matched_keywords,
        "failures": failures,
        "reviews": reviews,
        "reasons": failures + reviews
    }





# Thuc hien toan bo quy trinh AI Validator 3.0.
def validate(mode):

    import hashlib

    from datetime import datetime, timezone

    from validate_ai_structured import (
        FILES,
        SCHEMA_VERSION,
        parse_json,
        read_json,
        build_findings_index,
        build_analyses_index,
        validate_ai_header,
        write_json_atomic
    )

    if mode not in FILES:
        raise ValueError("Mode must be TEST or LIVE")

    paths = FILES[mode]
    output_file = paths["output"]

    output_file.unlink(missing_ok=True)

    rules = load_ground_truth()

    if not paths["findings"].is_file():
        raise FileNotFoundError(
            paths["findings"]
        )

    raw_findings = paths["findings"].read_bytes()

    input_sha256 = hashlib.sha256(
        raw_findings
    ).hexdigest()

    findings = parse_json(raw_findings)

    findings_index = build_findings_index(
        findings
    )

    for finding in findings:

        if (
            finding.get("AuditEngineVersion") != "3.0"
            or finding.get("GroundTruthVersion") != "3.0"
        ):
            raise ValueError(
                "AI Validator 3.0 requires "
                "Audit Engine 3.0 findings"
            )

    ai_data = read_json(paths["ai"])

    analyses = validate_ai_header(
        ai_data,
        mode,
        findings,
        input_sha256
    )

    analyses_index = build_analyses_index(
        analyses
    )

    if set(findings_index) != set(analyses_index):
        raise ValueError("Finding ID mismatch")

    results = []

    for finding in findings:

        finding_id = finding["FindingId"]

        result = validate_finding(
            analyses_index[finding_id],
            finding,
            rules
        )

        results.append(result)

    passed = sum(
        item["status"] == "PASS"
        for item in results
    )

    reviewed = sum(
        item["status"] == "REVIEW"
        for item in results
    )

    failed = sum(
        item["status"] == "FAIL"
        for item in results
    )

    total = len(findings)

    if passed + reviewed + failed != total:
        raise ValueError("Invalid validation counts")

    pass_rate = round(
        passed / total * 100, 2
    ) if total else 0.0

    if failed:
        overall_status = "FAIL"

    elif reviewed or total == 0:
        overall_status = "REVIEW"

    else:
        overall_status = "PASS"

    summary = {
        "schema_version": SCHEMA_VERSION,
        "ai_validator_version": VALIDATOR_VERSION,
        "ground_truth_version": GROUND_TRUTH_VERSION,
        "mode": mode,
        "status": "SUCCESS",
        "overall_status": overall_status,
        "validated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "input_sha256": input_sha256,
        "integrity_check": "PASS",
        "total_findings": total,
        "total_analyses": len(analyses),
        "pass": passed,
        "review": reviewed,
        "fail": failed,
        "pass_rate": pass_rate,
        "results": results,
        "limitation": (
            "PASS indicates compliance with "
            "implemented validation rules only. "
            "AI content validation remains heuristic. "
            "Risk scoring is provisional and is not CVSS. "
            "Actual reachability and business impact "
            "are not assessed. "
            "No findings does not imply AWS security."
        )
    }

    write_json_atomic(
        output_file,
        summary
    )

    print("=" * 65)
    print("AWS AI VALIDATOR 3.0")
    print("=" * 65)
    print("MODE:", mode)
    print("VALIDATOR VERSION:", VALIDATOR_VERSION)
    print("GROUND TRUTH VERSION:", GROUND_TRUTH_VERSION)
    print("TOTAL FINDINGS:", total)
    print("PASS:", passed)
    print("REVIEW:", reviewed)
    print("FAIL:", failed)
    print("PASS RATE:", pass_rate, "%")
    print("OVERALL STATUS:", overall_status)
    print("OUTPUT:", output_file)
    print("=" * 65)

    return summary


if __name__ == "__main__":

    import sys

    try:

        if len(sys.argv) != 2:
            raise ValueError(
                "Specify TEST or LIVE explicitly"
            )

        mode = sys.argv[1].upper()

        summary = validate(mode)

        sys.exit(
            2 if summary["fail"] else 0
        )

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:

        print("AI VALIDATOR 3.0 ERROR:", error)

        sys.exit(1)
