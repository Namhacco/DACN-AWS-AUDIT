
"""
DACN - Live AWS Drift Risk Verification.

Real AWS read-only collection.
Temporary approved baselines.
Synthetic ADMIN authentication.
No AWS configuration changes.
"""

import sys
import json
import hashlib
import tempfile
import traceback

from pathlib import Path
from copy import deepcopy
from datetime import datetime, timezone

from baseline.baseline_manager import (
    BaselineManager,
    BASELINE_DIR
)

from baseline.baseline_live_drift import (
    BaselineLiveDrift
)

from audit.drift_risk_service import (
    DriftRiskService
)

from audit.drift_risk_assessment import (
    DriftRiskAssessment
)


ROOT = Path(__file__).resolve().parent

sys.path.insert(0, str(ROOT / "tests"))

import test_baseline_drift_service as support

from test_drift_risk_service import (
    extra_source_snapshot
)

from test_baseline_live_aws import (
    prepare_approved_repository
)


EXPECTED_CHECKS = 25

RESULTS = []


def check(name, condition):

    passed = bool(condition)

    RESULTS.append({
        "name": name,
        "passed": passed
    })

    print(
        f"[{'PASS' if passed else 'FAIL'}] {name}"
    )

    if not passed:

        raise AssertionError(name)


def group(name):

    print("-" * 70)
    print(name)
    print("-" * 70)


def source_snapshot():

    return {
        "baseline_sources": (
            support.source_snapshot()
        ),

        "risk_sources": (
            extra_source_snapshot()
        ),

        "live_test_source": hashlib.sha256(
            Path(__file__).read_bytes()
        ).hexdigest()
    }


def make_snapshot(validated):

    snapshot = {
        field: validated[field]

        for field in support.SCOPE_FIELDS
    }

    snapshot["rules"] = deepcopy(
        validated["rules"]
    )

    return snapshot


def collect_snapshot(manager, resource_id):

    collected = manager.collect_security_group(
        resource_id
    )

    validated = manager.create_draft(
        collected_data=collected,
        baseline_name="Live Risk Verification",
        created_by="live-risk-test"
    )

    return collected, make_snapshot(validated)


def verify_result(result):

    risk = result["risk_assessment"]
    drift = result["drift_result"]

    return (
        result["status"] == "COMPLETED"

        and result["assessment_status"]
        == "PROVISIONAL"

        and result["detection_mode"]
        == "LIVE_AWS"

        and result["approval_reference_verified"]
        is True

        and result["auto_remediation"]
        is False

        and risk["auto_remediation"]
        is False

        and drift["auto_remediation"]
        is False

        and result["detection_id"]
        == risk["detection_id"]
        == drift["detection_id"]

        and result["summary"]["total_drift"]
        == drift["summary"]["total_drift"]
    )


def print_risk(result):

    summary = result["summary"]

    print(
        "DRIFT STATUS:",
        result["drift_status"]
    )

    print(
        "BEFORE MAX SCORE:",
        summary["before_max_score"]
    )

    print(
        "AFTER MAX SCORE:",
        summary["after_max_score"]
    )

    print(
        "SCORE DELTA:",
        summary["score_delta"]
    )

    print(
        "MODELED RISK TREND:",
        result["modeled_risk_trend"]
    )

    print(
        "RISK TREND:",
        result["risk_trend"]
    )

    print(
        "CONTEXT REVIEW:",
        result["requires_context_review"]
    )


def main():

    started = datetime.now(timezone.utc)

    log_dir = ROOT / "logs"

    log_dir.mkdir(exist_ok=True)

    stamp = started.strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    report_path = (
        log_dir /
        f"drift_risk_live_aws_{stamp}.json"
    )

    report = {
        "collection_mode": "LIVE_AWS",
        "authentication_mode": "SYNTHETIC_MOCKED",
        "test_storage": "TEMPORARY_REPOSITORIES",
        "auto_remediation": False,
        "scenarios": {},
        "checks": RESULTS
    }

    error = None

    sources_before = source_snapshot()

    repository_before = (
        support.repository_snapshot(
            BASELINE_DIR
        )
    )

    lock_before = (
        support.official_lock_snapshot()
    )

    print("=" * 70)
    print("DACN LIVE AWS DRIFT RISK VERIFICATION")
    print("=" * 70)

    try:

        group("GROUP 1: SECURITY PREFLIGHT")

        support.TestBaselineDriftService.setUpClass()

        fixture = deepcopy(
            support.TestBaselineDriftService.fixture
        )

        check(
            "Official baseline remains DRAFT",
            fixture["status"] == "DRAFT"
        )

        check(
            "Official auto remediation disabled",
            fixture["auto_remediation"] is False
        )

        check(
            "Official fixture integrity verified",
            support.sha256_file(
                support.OFFICIAL_FIXTURE
            ) == support.FIXTURE_SHA256
        )

        with tempfile.TemporaryDirectory(
            prefix="dacn_live_risk_"
        ) as directory:

            parent = Path(directory)

            group("GROUP 2: REAL AWS COLLECTION")

            manager = BaselineManager()

            collected, snapshot = collect_snapshot(
                manager,
                fixture["resource_id"]
            )

            check(
                "Real AWS collection completed",
                collected["collection_mode"]
                == "LIVE_AWS"
            )

            check(
                "Resource scope verified",
                all(
                    snapshot[field] == fixture[field]

                    for field in support.SCOPE_FIELDS
                )
            )

            check(
                "Security Group is unattached",
                collected["attached_interface_count"]
                == 0
            )

            actual_rules = deepcopy(
                snapshot["rules"]
            )

            check(
                "Collected rule count verified",
                len(actual_rules)
                == collected["total_rules"]
            )

            check(
                "AWS rules available for test scenarios",
                len(actual_rules) > 0
            )

            snapshot_hash = (
                BaselineLiveDrift.calculate_snapshot_hash(
                    snapshot
                )
            )

            engine = DriftRiskAssessment()

            expected_risk = engine.assess_rules(
                actual_rules,
                snapshot
            )

            report["initial_snapshot_sha256"] = (
                snapshot_hash
            )

            report["initial_risk"] = expected_risk

            print(
                "TOTAL AWS RULES:",
                len(actual_rules)
            )

            group("GROUP 3: NO DRIFT SCENARIO")

            storage = prepare_approved_repository(
                parent,
                "no_drift",
                actual_rules
            )

            service = DriftRiskService(
                storage_dir=storage
            )

            result = service.assess_live(
                support.BASELINE_ID
            )

            report["scenarios"]["no_drift"] = result

            check(
                "Verified live risk result",
                verify_result(result)
            )

            check(
                "No drift correctly detected",
                result["drift_status"] == "NO_DRIFT"
                and result["summary"]["total_drift"] == 0
            )

            check(
                "Risk trend remains unchanged",
                result["risk_trend"] == "UNCHANGED"
            )

            check(
                "Before and after risk scores match",
                result["summary"]["before_max_score"]
                == result["summary"]["after_max_score"]
                == expected_risk["max_score"]
            )

            check(
                "Live snapshot hash matches initial collection",
                result["snapshot_sha256"] == snapshot_hash
            )

            print_risk(result)

            group("GROUP 4: ADDED RULE SCENARIO")

            reduced_rules = deepcopy(actual_rules)

            removed_reference_rule = (
                reduced_rules.pop(0)
            )

            storage = prepare_approved_repository(
                parent,
                "added_rule",
                reduced_rules
            )

            service = DriftRiskService(
                storage_dir=storage
            )

            result = service.assess_live(
                support.BASELINE_ID
            )

            report["scenarios"]["added_rule"] = result

            check(
                "Verified added-rule risk result",
                verify_result(result)
            )

            check(
                "Exactly one added rule detected",
                result["drift_status"]
                == "DRIFT_DETECTED"

                and result["drift_result"]
                ["summary"]["added"] == 1

                and result["summary"]["total_drift"] == 1
            )

            check(
                "Added rule assessment available",
                len(
                    result["risk_assessment"]["changes"]
                ) == 1

                and result["risk_assessment"]
                ["changes"][0]["change_type"] == "ADDED"
            )

            check(
                "Current risk matches initial AWS risk",
                result["summary"]["after_max_score"]
                == expected_risk["max_score"]

                and result["summary"]["after_finding_count"]
                == expected_risk["finding_count"]

                and result["snapshot_sha256"]
                == snapshot_hash
            )

            print_risk(result)

            group("GROUP 5: MODIFIED RULE SCENARIO")

            modified_rules = deepcopy(actual_rules)

            selected_index = None

            for index, rule in enumerate(modified_rules):

                if rule["target_type"] in (
                    "CIDR_IPV4",
                    "CIDR_IPV6"
                ) and rule.get("aws_rule_id"):

                    selected_index = index
                    break

            if selected_index is None:

                raise AssertionError(
                    "No suitable CIDR rule for modification"
                )

            selected_rule = modified_rules[
                selected_index
            ]

            original_target = selected_rule[
                "target_value"
            ]

            if selected_rule["target_type"] == "CIDR_IPV4":

                candidates = (
                    "192.0.2.10/32",
                    "198.51.100.10/32",
                    "203.0.113.10/32"
                )

            else:

                candidates = (
                    "2001:db8::10/128",
                    "2001:db8::20/128",
                    "2001:db8::30/128"
                )

            changed = False

            for target in candidates:

                if target == original_target:

                    continue

                candidate_rules = deepcopy(
                    modified_rules
                )

                candidate_rules[selected_index][
                    "target_value"
                ] = target

                try:

                    engine.detector.validate_rules(
                        candidate_rules
                    )

                except Exception:

                    continue

                modified_rules = candidate_rules

                changed = True

                break

            if not changed:

                raise AssertionError(
                    "Unable to create valid modified reference"
                )

            storage = prepare_approved_repository(
                parent,
                "modified_rule",
                modified_rules
            )

            service = DriftRiskService(
                storage_dir=storage
            )

            result = service.assess_live(
                support.BASELINE_ID
            )

            report["scenarios"][
                "modified_rule"
            ] = result

            check(
                "Verified modified-rule risk result",
                verify_result(result)
            )

            check(
                "Exactly one modified rule detected",
                result["drift_result"]
                ["summary"]["modified"] == 1

                and result["summary"]["total_drift"] == 1
            )

            check(
                "Modified rule assessment available",
                len(
                    result["risk_assessment"]["changes"]
                ) == 1

                and result["risk_assessment"]
                ["changes"][0]["change_type"] == "MODIFIED"
            )

            check(
                "Modified scenario current risk verified",
                result["summary"]["after_max_score"]
                == expected_risk["max_score"]

                and result["snapshot_sha256"]
                == snapshot_hash
            )

            print_risk(result)

        group("GROUP 6: FINAL SAFETY VALIDATION")

        check(
            "Temporary repositories removed",
            not parent.exists()
        )

    except Exception as exc:

        error = repr(exc)

        print("ERROR:", error)

        traceback.print_exc()

    finally:

        safety_checks = (

            (
                "Protected sources unchanged",
                lambda: (
                    source_snapshot()
                    == sources_before
                )
            ),

            (
                "Official repository unchanged",
                lambda: (
                    support.repository_snapshot(
                        BASELINE_DIR
                    ) == repository_before
                )
            ),

            (
                "Official lock unchanged",
                lambda: (
                    support.official_lock_snapshot()
                    == lock_before
                )
            )
        )

        for name, condition in safety_checks:

            try:

                check(name, condition())

            except Exception as exc:

                if error is None:

                    error = repr(exc)

        passed = sum(
            item["passed"] for item in RESULTS
        )

        failed = len(RESULTS) - passed

        duration = (
            datetime.now(timezone.utc) - started
        ).total_seconds()

        success = (
            error is None
            and failed == 0
            and len(RESULTS) == EXPECTED_CHECKS
        )

        report.update({
            "expected_checks": EXPECTED_CHECKS,
            "executed_checks": len(RESULTS),
            "passed": passed,
            "failed": failed,
            "duration_seconds": duration,
            "error": error,
            "final_result": (
                "PASS" if success else "FAIL"
            )
        })

        report_path.write_text(
            json.dumps(
                report,
                indent=4,
                ensure_ascii=False
            ),
            encoding="utf-8"
        )

        print("=" * 70)
        print("LIVE AWS RISK VERIFICATION SUMMARY")
        print("=" * 70)

        print("EXPECTED CHECKS:", EXPECTED_CHECKS)
        print("EXECUTED CHECKS:", len(RESULTS))
        print("PASSED:", passed)
        print("FAILED:", failed)
        print("AWS COLLECTION: LIVE")
        print("AUTHENTICATION: SYNTHETIC_MOCKED")
        print("AUTO REMEDIATION: OFF")
        print("DURATION SECONDS:", duration)
        print("OUTPUT:", report_path)
        print("FINAL RESULT:", report["final_result"])

        print("=" * 70)

    return 0 if success else 1


if __name__ == "__main__":

    sys.exit(main())
