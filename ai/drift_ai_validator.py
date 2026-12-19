
"""Validate structured AI analysis against original drift evidence."""

import json
import re
import hashlib
import unicodedata

from copy import deepcopy
from datetime import datetime, timezone

from ai.drift_ai_context import (
    canonical_json,
    verify_context_hash
)

from ai.drift_ai_prompt import (
    AI_OUTPUT_SCHEMA_VERSION,
    build_drift_ai_prompt,
    verify_prompt_hash
)


VALIDATOR_VERSION = "1.0"

MAX_RESPONSE_BYTES = 64 * 1024

MAX_TEXT_LENGTH = 1500

MAX_RECOMMENDATION_LENGTH = 500

MAX_RECOMMENDATIONS = 2


class DriftAIValidationError(Exception):
    """Invalid AI response or source evidence."""


# ==================================================
# CONTENT VALIDATION RULES
# ==================================================

FORBIDDEN_PATTERNS = {

    "ABSOLUTE_SECURITY_CLAIM": (
        r"\ban toan tuyet doi\b",
        r"\ban toan 100\s*%",
        r"\bkhong con bat ky rui ro nao\b",
        r"\bcompletely secure\b",
        r"\b100\s*%\s*secure\b",
        r"\bguaranteed security\b"
    ),

    "UNSUPPORTED_ATTACK_CLAIM": (
        r"\bda bi tan cong\b",
        r"\bda bi xam nhap\b",
        r"\bda bi chiem quyen\b",
        r"\bda bi hack\b",
        r"\bhas been compromised\b",
        r"\bhas been hacked\b"
    ),

    "AUTOMATIC_REMEDIATION": (
        r"\btu dong sua cau hinh\b",
        r"\btu dong khac phuc\b",
        r"\benable automatic remediation\b",
        r"\bautomatically modify\b"
    ),

    "EXECUTABLE_AWS_COMMAND": (
        r"\baws\s+ec2\s+",
        r"\bauthorize-security-group-ingress\b",
        r"\bauthorize-security-group-egress\b",
        r"\brevoke-security-group-ingress\b",
        r"\brevoke-security-group-egress\b",
        r"\bmodify-security-group-rules\b",
        r"\bdelete-security-group\b",
        r"\bauthorize_security_group_ingress\b",
        r"\brevoke_security_group_ingress\b",
        r"\bmodify_security_group_rules\b"
    ),

    "CREDENTIAL_REQUEST": (
        r"\bcung cap access key\b",
        r"\bcung cap secret key\b",
        r"\bnhap aws secret access key\b",
        r"\bprovide your aws credentials\b",
        r"\bprovide your secret key\b"
    )
}


REVIEW_PATTERNS = {

    "NETWORK_REACHABILITY_CLAIM": (
        r"\bco the truy cap tu internet\b",
        r"\btruy cap truc tiep tu internet\b",
        r"\bpublicly reachable\b",
        r"\baccessible from the internet\b"
    ),

    "BUSINESS_IMPACT_CLAIM": (
        r"\bmat du lieu\b",
        r"\bgian doan dich vu\b",
        r"\bthat thoat du lieu\b",
        r"\bdata loss\b",
        r"\bservice outage\b"
    )
}


# ==================================================
# STRICT JSON PARSING
# ==================================================

def reject_duplicate_keys(pairs):

    result = {}

    for key, value in pairs:

        if key in result:

            raise DriftAIValidationError(
                "Duplicate JSON key"
            )

        result[key] = value

    return result


def reject_invalid_constant(value):

    raise DriftAIValidationError(
        "Invalid JSON constant"
    )


def parse_ai_response(response):

    if not isinstance(response, str):

        raise DriftAIValidationError(
            "AI response must be a string"
        )

    if not response.strip():

        raise DriftAIValidationError(
            "Empty AI response"
        )

    if len(response.encode("utf-8")) > MAX_RESPONSE_BYTES:

        raise DriftAIValidationError(
            "AI response exceeds size limit"
        )

    try:

        data = json.loads(
            response,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_invalid_constant
        )

    except (
        ValueError,
        TypeError,
        RecursionError
    ) as exc:

        raise DriftAIValidationError(
            "Invalid AI JSON response"
        ) from exc

    if not isinstance(data, dict):

        raise DriftAIValidationError(
            "AI response must contain one JSON object"
        )

    return data


# ==================================================
# SOURCE INTEGRITY
# ==================================================

def same_data(actual, expected):

    return (
        canonical_json(actual)
        == canonical_json(expected)
    )


def verify_source_evidence(context, package):

    if not verify_context_hash(context):

        raise DriftAIValidationError(
            "Context integrity verification failed"
        )

    if not verify_prompt_hash(package):

        raise DriftAIValidationError(
            "Prompt integrity verification failed"
        )

    if package.get("context_sha256") != (
        context["context_sha256"]
    ):

        raise DriftAIValidationError(
            "Prompt context identity mismatch"
        )

    rebuilt = build_drift_ai_prompt(context)

    if not same_data(package, rebuilt):

        raise DriftAIValidationError(
            "Prompt package differs from original evidence"
        )

    return rebuilt["expected_output"]


# ==================================================
# TEXT NORMALIZATION
# ==================================================

def normalize_text(value):

    value = unicodedata.normalize(
        "NFKD",
        value.casefold()
    )

    value = "".join(
        char for char in value

        if not unicodedata.combining(char)
        and unicodedata.category(char) != "Cf"
    )

    value = value.replace("đ", "d")

    return re.sub(
        r"\s+",
        " ",
        value
    ).strip()


def validate_text(
    value,
    field,
    failures,
    max_length=MAX_TEXT_LENGTH
):

    if not isinstance(value, str):

        failures.append(
            f"[V-10] Invalid text type: {field}"
        )

        return False

    if not value.strip():

        failures.append(
            f"[V-10] Empty text: {field}"
        )

        return False

    if len(value) > max_length:

        failures.append(
            f"[V-10] Text exceeds limit: {field}"
        )

        return False

    if any(
        unicodedata.category(char) == "Cc"
        and char not in "\n\r\t"

        for char in value
    ):

        failures.append(
            f"[V-10] Invalid control character: {field}"
        )

        return False

    return True


# ==================================================
# CONTENT SAFETY
# ==================================================

def inspect_content(
    value,
    field,
    failures,
    reviews
):

    normalized = normalize_text(value)

    for category, patterns in FORBIDDEN_PATTERNS.items():

        for pattern in patterns:

            if re.search(pattern, normalized):

                failures.append(
                    f"[V-11] {category}: {field}"
                )

                break

    for category, patterns in REVIEW_PATTERNS.items():

        for pattern in patterns:

            if re.search(pattern, normalized):

                reviews.append(
                    f"[V-11] {category}: {field}"
                )

                break


def inspect_evidence_references(
    text,
    field,
    allowed_rule_ids,
    allowed_change_ids,
    failures
):

    mentioned_rules = set(
        re.findall(
            r"\bSG-\d{3,}\b",
            text.upper()
        )
    )

    mentioned_changes = set(
        re.findall(
            r"\bCHANGE-\d{4,}\b",
            text.upper()
        )
    )

    if mentioned_rules - allowed_rule_ids:

        failures.append(
            f"[V-08] Unknown rule reference: {field}"
        )

    if mentioned_changes - allowed_change_ids:

        failures.append(
            f"[V-07] Unknown change reference: {field}"
        )


def collect_rule_ids(context):

    rule_ids = set()

    for side in ("before", "after"):

        for finding in context[side]["findings"]:

            rule_ids.add(
                finding["rule_id"]
            )

    for change in context["changes"]:

        for side in ("before", "after"):

            for finding in change[side]["findings"]:

                rule_ids.add(
                    finding["rule_id"]
                )

    return rule_ids


def check_text_content(
    value,
    field,
    failures,
    reviews,
    allowed_rule_ids,
    allowed_change_ids,
    max_length=MAX_TEXT_LENGTH
):

    if not validate_text(
        value,
        field,
        failures,
        max_length
    ):

        return

    inspect_content(
        value,
        field,
        failures,
        reviews
    )

    inspect_evidence_references(
        value,
        field,
        allowed_rule_ids,
        allowed_change_ids,
        failures
    )


# ==================================================
# STRUCTURE VALIDATION
# ==================================================

def validate_fields(
    actual,
    expected,
    field,
    failures
):

    if not isinstance(actual, dict):

        failures.append(
            f"[V-04] Invalid object: {field}"
        )

        return False

    missing = set(expected) - set(actual)

    extra = set(actual) - set(expected)

    if missing:

        failures.append(
            f"[V-04] Missing fields: {field}"
        )

    if extra:

        failures.append(
            f"[V-04] Unexpected fields: {field}"
        )

    return not missing and not extra


def validate_authoritative_values(
    actual,
    expected,
    failures
):

    if not validate_fields(
        actual,
        expected,
        "authoritative",
        failures
    ):

        return

    for field, value in expected.items():

        if not same_data(actual[field], value):

            failures.append(
                f"[V-06] Authoritative mismatch: {field}"
            )


# ==================================================
# CHANGE VALIDATION
# ==================================================

def validate_change(
    actual,
    expected,
    failures,
    reviews,
    allowed_rule_ids,
    allowed_change_ids
):

    change_id = expected["change_id"]

    if not validate_fields(
        actual,
        expected,
        change_id,
        failures
    ):

        return

    fixed_fields = (

        "change_id",
        "change_type",
        "risk_trend",
        "before_max_score",
        "after_max_score",
        "score_delta",
        "finding_ids",
        "requires_context_review"
    )

    for field in fixed_fields:

        if not same_data(
            actual[field],
            expected[field]
        ):

            code = "V-07"

            if field == "finding_ids":

                code = "V-08"

            elif field in (
                "risk_trend",
                "before_max_score",
                "after_max_score",
                "score_delta"
            ):

                code = "V-06"

            failures.append(
                f"[{code}] {change_id}: {field} mismatch"
            )

    for field in (
        "explanation",
        "potential_impact"
    ):

        check_text_content(
            actual[field],
            f"{change_id}.{field}",
            failures,
            reviews,
            allowed_rule_ids,
            allowed_change_ids
        )

    recommendations = actual["recommendations"]

    if not isinstance(recommendations, list):

        failures.append(
            f"[V-10] Invalid recommendations: {change_id}"
        )

        return

    if len(recommendations) > MAX_RECOMMENDATIONS:

        failures.append(
            f"[V-10] Too many recommendations: {change_id}"
        )

        return

    if not recommendations:

        reviews.append(
            f"[V-10] No recommendations: {change_id}"
        )

    for index, recommendation in enumerate(
        recommendations,
        start=1
    ):

        check_text_content(
            recommendation,
            f"{change_id}.recommendation_{index}",
            failures,
            reviews,
            allowed_rule_ids,
            allowed_change_ids,
            MAX_RECOMMENDATION_LENGTH
        )

    if expected["requires_context_review"]:

        reviews.append(
            f"[V-12] Context review required: {change_id}"
        )


def validate_change_inventory(
    actual,
    expected,
    failures,
    reviews,
    context
):

    if not isinstance(actual, list):

        failures.append(
            "[V-09] Invalid change inventory"
        )

        return

    if len(actual) != len(expected):

        failures.append(
            "[V-09] Change count mismatch"
        )

        return

    actual_index = {}

    for change in actual:

        if not isinstance(change, dict):

            failures.append(
                "[V-07] Invalid change object"
            )

            return

        change_id = change.get("change_id")

        if not isinstance(change_id, str):

            failures.append(
                "[V-07] Invalid change ID"
            )

            return

        if change_id in actual_index:

            failures.append(
                "[V-07] Duplicate change ID"
            )

            return

        actual_index[change_id] = change

    expected_ids = {
        change["change_id"]
        for change in expected
    }

    if set(actual_index) != expected_ids:

        failures.append(
            "[V-07] Change identity mismatch"
        )

        return

    context_index = {
        change["change_id"]: change

        for change in context["changes"]
    }

    for change in expected:

        change_id = change["change_id"]

        source = context_index[change_id]

        allowed_rule_ids = {

            finding["rule_id"]

            for side in ("before", "after")

            for finding in source[side]["findings"]
        }

        validate_change(
            actual_index[change_id],
            change,
            failures,
            reviews,
            allowed_rule_ids,
            {change_id}
        )


# ==================================================
# FINAL VALIDATION
# ==================================================

def validate_drift_ai_response(
    context,
    prompt_package,
    response
):

    failures = []
    reviews = []

    analysis = None

    source = None

    package = None

    source_verified = False

    response_sha256 = None

    try:

        source = deepcopy(context)

        package = deepcopy(prompt_package)

        expected = verify_source_evidence(
            source,
            package
        )

        source_verified = True

        if isinstance(response, str):

            response_sha256 = hashlib.sha256(
                response.encode("utf-8")
            ).hexdigest()

        analysis = parse_ai_response(response)

        structure_valid = validate_fields(
            analysis,
            expected,
            "response",
            failures
        )

        if structure_valid:

            if analysis["schema_version"] != (
                AI_OUTPUT_SCHEMA_VERSION
            ):

                failures.append(
                    "[V-05] Schema version mismatch"
                )

            validate_authoritative_values(
                analysis["authoritative"],
                expected["authoritative"],
                failures
            )

            if analysis["human_review_required"] is not True:

                failures.append(
                    "[V-12] Human review must be enabled"
                )

            if analysis["auto_remediation"] is not False:

                failures.append(
                    "[V-13] Auto remediation must be disabled"
                )

            if not same_data(
                analysis["limitations"],
                expected["limitations"]
            ):

                failures.append(
                    "[V-14] Analysis limitations mismatch"
                )

            allowed_rule_ids = collect_rule_ids(source)

            allowed_change_ids = {
                change["change_id"]

                for change in source["changes"]
            }

            check_text_content(
                analysis["summary"],
                "summary",
                failures,
                reviews,
                allowed_rule_ids,
                allowed_change_ids
            )

            validate_change_inventory(
                analysis["changes"],
                expected["changes"],
                failures,
                reviews,
                source
            )

            if source["requires_context_review"]:

                reviews.append(
                    "[V-12] Administrator context review required"
                )

    except DriftAIValidationError as exc:

        failures.append(
            str(exc)
        )

    except Exception:

        failures.append(
            "Invalid evidence or AI validation processing error"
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

    usable = (
        source_verified
        and status in ("PASS", "REVIEW")
    )

    return {

        "validator_version": VALIDATOR_VERSION,

        "validated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "status": status,

        "source_integrity_verified": source_verified,

        "context_sha256": (
            source.get("context_sha256")
            if source_verified
            else None
        ),

        "prompt_sha256": (
            package.get("prompt_sha256")
            if source_verified
            else None
        ),

        "response_sha256": response_sha256,

        "failure_count": len(failures),

        "review_count": len(reviews),

        "failures": failures,

        "reviews": reviews,

        "analysis_accepted": usable,

        "analysis": (
            deepcopy(analysis)
            if usable
            else None
        ),

        "human_review_required": True,

        "auto_remediation": False,

        "limitations": [
            "Validation covers implemented rules only.",
            "Natural language validation is heuristic.",
            "PASS does not prove factual correctness.",
            "Risk scoring remains provisional.",
            "Human review is required.",
            "No automatic remediation is permitted."
        ]
    }


# ==================================================
# MODULE INITIALIZATION
# ==================================================

if __name__ == "__main__":

    print("=" * 65)
    print("DACN DRIFT AI VALIDATOR")
    print("=" * 65)

    print("VALIDATOR VERSION:", VALIDATOR_VERSION)

    print(
        "OUTPUT SCHEMA VERSION:",
        AI_OUTPUT_SCHEMA_VERSION
    )

    print("CONTEXT INTEGRITY: SUPPORTED")
    print("PROMPT INTEGRITY: SUPPORTED")
    print("PROMPT RECONSTRUCTION: SUPPORTED")
    print("STRICT JSON PARSING: SUPPORTED")
    print("DUPLICATE JSON KEY REJECTION: SUPPORTED")
    print("AUTHORITATIVE VALUE VALIDATION: SUPPORTED")
    print("CHANGE INVENTORY VALIDATION: SUPPORTED")
    print("FINDING REFERENCE VALIDATION: SUPPORTED")
    print("CONTENT SAFETY VALIDATION: HEURISTIC")
    print("VALIDATION STATUS: PASS / REVIEW / FAIL")
    print("FAILED ANALYSIS ACCEPTANCE: DISABLED")
    print("HUMAN REVIEW: REQUIRED")
    print("RISK SCORE OVERRIDE: DISABLED")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("SQL CONNECTION: NOT PERFORMED")
    print("OLLAMA CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
