
"""
DACN - Live AWS Drift Detection Verification.

Real AWS read-only collection.
Temporary approved baselines.
Synthetic ADMIN authentication.
No AWS configuration changes.
"""

import hashlib
import json
import tempfile
import sys

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from baseline.baseline_manager import (
    BaselineManager,
    BASELINE_DIR
)

from baseline.baseline_live_drift import (
    BaselineLiveDrift
)

from baseline.baseline_drift_service import (
    BaselineDriftService
)


ROOT = Path(__file__).resolve().parent

sys.path.insert(0, str(ROOT / "tests"))

import test_baseline_drift_service as support


LOG_DIR = ROOT / "logs"

EXPECTED_CHECKS = 20

RESULTS = []

PROTECTED_FILES = tuple(
    support.PROTECTED_FILES
) + (
    "baseline/baseline_live_drift.py",
    "tests/test_baseline_drift_service.py",
    "tests/test_baseline_live_drift.py"
)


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
        name: hashlib.sha256(
            (ROOT / name).read_bytes()
        ).hexdigest()

        for name in PROTECTED_FILES
    }


def prepare_approved_repository(
    parent,
    name,
    rules
):

    fixture = support.TestBaselineDriftService(
        "test_06_no_drift"
    )

    fixture.storage = parent / name

    fixture.storage.mkdir()

    fixture.manager = BaselineManager()

    from baseline.baseline_approval_service import (
        BaselineApprovalService
    )

    fixture.approval_service = (
        BaselineApprovalService(
            storage_dir=fixture.storage
        )
    )

    fixture.draft = deepcopy(
        support.TestBaselineDriftService.fixture
    )

    fixture.draft["rules"] = deepcopy(rules)

    fixture.draft["content_sha256"] = (
        fixture.manager.calculate_content_hash(
            fixture.draft
        )
    )

    fixture.manager.save_baseline(
        fixture.draft,
        storage_dir=fixture.storage
    )

    # Synthetic authentication only.
    fixture.approve()

    return fixture.storage


def main():

    started = datetime.now(timezone.utc)

    LOG_DIR.mkdir(exist_ok=True)

    stamp = started.strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    report_path = (
        LOG_DIR /
        f"baseline_live_aws_{stamp}.json"
    )

    report = {
        "authentication_mode": "SYNTHETIC_MOCKED",
        "collection_mode": "LIVE_AWS",
        "test_storage": "TEMPORARY_REPOSITORIES",
        "auto_remediation": False,
        "scenarios": {},
        "checks": RESULTS
    }

    error = None

    print("=" * 70)
    print("DACN LIVE AWS DRIFT DETECTION VERIFICATION")
    print("=" * 70)

    sources_before = source_snapshot()

    repository_before = (
        support.repository_snapshot(
            BASELINE_DIR
        )
    )

    lock_before = support.official_lock_snapshot()

    try:

        group("GROUP 1: SECURITY PREFLIGHT")

        support.TestBaselineDriftService.setUpClass()

        fixture = deepcopy(
            support.TestBaselineDriftService.fixture
        )

        check(
            "Official Baseline remains DRAFT",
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
            prefix="dacn_live_aws_"
        ) as directory:

            parent = Path(directory)

            check(
                "Temporary test environment created",
                parent.is_dir()
            )

            group("GROUP 2: REAL AWS COLLECTION")

            manager = BaselineManager()

            collected = (
                manager.collect_security_group(
                    fixture["resource_id"]
                )
            )

            validated = manager.create_draft(
                collected_data=collected,
                baseline_name="Live AWS Test Snapshot",
                created_by="live-drift-test"
            )

            check(
                "Real AWS collection completed",
                collected["collection_mode"]
                == "LIVE_AWS"
            )

            check(
                "AWS resource scope verified",
                all(
                    validated[field] == fixture[field]
                    for field in support.SCOPE_FIELDS
                )
            )

            check(
                "Security Group is unattached",
                collected["attached_interface_count"]
                == 0
            )

            check(
                "Collected rule count verified",
                len(validated["rules"])
                == collected["total_rules"]
            )

            actual_rules = deepcopy(
                validated["rules"]
            )

            print(
                "INBOUND RULES:",
                collected["inbound_count"]
            )

            print(
                "OUTBOUND RULES:",
                collected["outbound_count"]
            )

            print(
                "TOTAL RULES:",
                len(actual_rules)
            )

            group("GROUP 3: NO DRIFT SCENARIO")

            storage = prepare_approved_repository(
                parent,
                "no_drift",
                actual_rules
            )

            live = BaselineLiveDrift(
                storage_dir=storage
            )

            result = live.detect_live(
                support.BASELINE_ID
            )

            report["scenarios"]["no_drift"] = result

            check(
                "Verified approved baseline used",
                result["baseline_status"]
                == "APPROVED"
            )

            check(
                "Live AWS detection mode verified",
                result["detection_mode"]
                == "LIVE_AWS"
            )

            check(
                "No drift correctly detected",
                result["status"] == "NO_DRIFT"
                and result["summary"]["total_drift"]
                == 0
            )

            check(
                "Snapshot SHA256 available",
                len(result["snapshot_sha256"]) == 64
            )

            group("GROUP 4: DRIFT DETECTED SCENARIO")

            different_rules = deepcopy(actual_rules)

            if different_rules:

                # Remove a rule from the temporary
                # baseline only, never from AWS.

                different_rules.pop(0)

                expected_added = 1
                expected_removed = 0

            else:

                # If AWS has no rules, introduce
                # a synthetic rule in the temporary
                # baseline only.

                different_rules.append(
                    support.make_rule()
                )

                expected_added = 0
                expected_removed = 1

            storage = prepare_approved_repository(
                parent,
                "drift_detected",
                different_rules
            )

            live = BaselineLiveDrift(
                storage_dir=storage
            )

            result = live.detect_live(
                support.BASELINE_ID
            )

            report["scenarios"][
                "drift_detected"
            ] = result

            check(
                "Different approved baseline used",
                result["baseline_status"]
                == "APPROVED"
            )

            check(
                "Drift correctly detected",
                result["status"]
                == "DRIFT_DETECTED"
            )

            check(
                "Expected drift classification verified",
                result["summary"]["added"]
                == expected_added
                and result["summary"]["removed"]
                == expected_removed
                and result["summary"]["modified"]
                == 0
                and result["summary"]["total_drift"]
                == 1
            )

            check(
                "Auto remediation remains disabled",
                result["auto_remediation"] is False
            )

            print(
                "DRIFT SUMMARY:",
                json.dumps(result["summary"])
            )

        group("GROUP 5: FINAL SAFETY VALIDATION")

        check(
            "Temporary environment removed",
            not parent.exists()
        )

    except Exception as exc:

        error = repr(exc)

        print("ERROR:", error)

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
                "Official lock state unchanged",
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
            and len(RESULTS) == EXPECTED_CHECKS
            and failed == 0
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
        print("LIVE AWS DRIFT VERIFICATION SUMMARY")
        print("=" * 70)

        print("EXPECTED CHECKS:", EXPECTED_CHECKS)
        print("EXECUTED CHECKS:", len(RESULTS))
        print("PASSED:", passed)
        print("FAILED:", failed)
        print("AWS COLLECTION: LIVE")
        print("AUTHENTICATION: SYNTHETIC_MOCKED")
        print("TEST STORAGE: TEMPORARY_REPOSITORIES")
        print("AUTO REMEDIATION: OFF")
        print("DURATION SECONDS:", duration)
        print("OUTPUT:", report_path)

        print(
            "FINAL RESULT:",
            report["final_result"]
        )

        print("=" * 70)

    return 0 if success else 1


if __name__ == "__main__":

    sys.exit(main())
