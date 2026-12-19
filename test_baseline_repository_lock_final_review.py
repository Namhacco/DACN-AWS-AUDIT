
import copy
import hashlib
import json
import tempfile
import time

from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import test_baseline_repository_lock_integration as support

from baseline.baseline_manager import BaselineManager

from baseline.baseline_approval_service import (
    BaselineApprovalService
)

from baseline.baseline_repository_lock import (
    repository_lock
)


ROOT = Path(__file__).resolve().parent

LOG_DIR = ROOT / "logs"

EXPECTED_CHECKS = 30

RESULTS = []


def group(name):

    print("-" * 70)
    print(name)
    print("-" * 70)


def check(name, condition):

    passed = bool(condition)

    RESULTS.append({
        "name": name,
        "passed": passed
    })

    status = "PASS" if passed else "FAIL"

    print(f"[{status}] {name}")

    if not passed:

        raise RuntimeError(name)


def file_hash(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def create_version_two(manager, storage, draft):

    return manager.create_next_version(
        support.BASELINE_ID,
        copy.deepcopy(draft["rules"]),
        "test-operator",
        storage
    )


def main():

    started = time.monotonic()

    stamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    LOG_DIR.mkdir(exist_ok=True)

    output = LOG_DIR / (
        "baseline_repository_lock_final_review_"
        + stamp
        + ".json"
    )

    sources_before = support.source_snapshot()

    repository_before = (
        support.repository_snapshot()
    )

    lock_before = (
        support.official_lock_snapshot()
    )

    helper_path = (
        ROOT
        / "test_baseline_repository_lock_integration.py"
    )

    helper_hash = file_hash(helper_path)

    temporary = tempfile.TemporaryDirectory(
        prefix="baseline_lock_final_review_"
    )

    temp_path = Path(temporary.name)

    print("=" * 70)
    print("BASELINE REPOSITORY LOCK FINAL SECURITY REVIEW")
    print("=" * 70)

    try:

        group("GROUP 1: SECURITY PREFLIGHT")

        draft = support.load_fixture()

        check(
            "Official fixture integrity verified",
            draft["content_sha256"]
            == support.DRAFT_HASH
        )

        check(
            "Official Baseline remains DRAFT",
            draft["status"] == "DRAFT"
        )

        check(
            "Official auto remediation disabled",
            draft["auto_remediation"] is False
        )

        check(
            "Temporary test environment exists",
            temp_path.is_dir()
        )

        control = temp_path / "control"

        control.mkdir()

        manager = BaselineManager()

        group("GROUP 2: APPROVAL FIRST")

        storage = support.prepare_repository(
            temp_path,
            "approval_first",
            draft
        )

        next_draft = create_version_two(
            manager,
            storage,
            draft
        )

        payload = control / "approval_first_v2.json"

        payload.write_text(
            json.dumps(next_draft),
            encoding="utf-8"
        )

        service = BaselineApprovalService(
            storage_dir=storage
        )

        draft_path = storage / (
            support.BASELINE_ID + "_v1.json"
        )

        original_draft = draft_path.read_bytes()

        gate = control / "approval_first.gate"

        with repository_lock(storage):

            process, ready = support.start_worker(
                "save",
                storage,
                control,
                "approval_first",
                gate,
                payload
            )

            support.wait_for_file(ready)

            gate.touch()

            time.sleep(0.8)

            check(
                "Version writer waits for repository lock",
                process.poll() is None
            )

            check(
                "Version one remains latest before approval",
                manager.get_latest_version(
                    support.BASELINE_ID,
                    storage
                ) == 1
            )

            with patch(
                support.AUTH_TARGET,
                return_value=dict(support.ADMIN)
            ):

                approval = service.approve(
                    **support.REQUEST
                )

            check(
                "Version one approved before version two",
                bool(approval["approval_id"])
            )

            check(
                "Approval auto remediation disabled",
                approval["auto_remediation"] is False
            )

            check(
                "Approval evidence valid before release",
                support.validate_evidence(storage)
            )

        result = support.collect(process)

        check(
            "Waiting version writer completed",
            result["status"] == "SAVED"
        )

        check(
            "Version two becomes latest",
            manager.get_latest_version(
                support.BASELINE_ID,
                storage
            ) == 2
        )

        check(
            "Exactly one approval evidence preserved",
            len(
                support.approval_files(storage)
            ) == 1
        )

        check(
            "Original version one bytes preserved",
            draft_path.read_bytes()
            == original_draft
        )

        check(
            "Version two remains DRAFT",
            manager.load_baseline(
                support.BASELINE_ID,
                2,
                storage
            )["status"] == "DRAFT"
        )

        group("GROUP 3: VERSION SAVE FIRST")

        storage = support.prepare_repository(
            temp_path,
            "version_first",
            draft
        )

        next_draft = create_version_two(
            manager,
            storage,
            draft
        )

        draft_path = storage / (
            support.BASELINE_ID + "_v1.json"
        )

        original_draft = draft_path.read_bytes()

        gate = control / "version_first.gate"

        with repository_lock(storage):

            process, ready = support.start_worker(
                "approve",
                storage,
                control,
                "version_first",
                gate
            )

            support.wait_for_file(ready)

            gate.touch()

            time.sleep(0.8)

            check(
                "Approval process waits for repository lock",
                process.poll() is None
            )

            check(
                "No approval persisted while locked",
                len(
                    support.approval_files(storage)
                ) == 0
            )

            manager.save_baseline(
                next_draft,
                storage
            )

            check(
                "Version two saved before approval",
                manager.get_latest_version(
                    support.BASELINE_ID,
                    storage
                ) == 2
            )

        result = support.collect(process)

        check(
            "Waiting approval request rejected",
            result["status"] == "REJECTED"
        )

        check(
            "Correct stale version rejection reason",
            "Only latest Baseline version"
            in result.get("error", "")
        )

        check(
            "No stale approval evidence persisted",
            len(
                support.approval_files(storage)
            ) == 0
        )

        check(
            "Original version one bytes preserved",
            draft_path.read_bytes()
            == original_draft
        )

        saved = manager.load_baseline(
            support.BASELINE_ID,
            2,
            storage
        )

        check(
            "Version two content preserved",
            saved == next_draft
        )

        check(
            "Version two auto remediation disabled",
            saved["auto_remediation"] is False
        )

        check(
            "Version chain remains valid",
            manager.validate_version_chain(
                support.BASELINE_ID,
                storage
            ) is not False
        )

    except Exception as exc:

        print("[ERROR]", repr(exc))

        RESULTS.append({
            "name": "Final review execution",
            "passed": False,
            "error": repr(exc)
        })

    finally:

        group("GROUP 4: FINAL SAFETY VALIDATION")

        try:

            support.cleanup_workers()

            check(
                "All worker processes completed",
                all(
                    process.poll() is not None
                    for process in support.PROCESSES
                )
            )

            temporary.cleanup()

            check(
                "Temporary environment removed",
                not temp_path.exists()
            )

            check(
                "Protected sources unchanged",
                support.source_snapshot()
                == sources_before
            )

            check(
                "Integration test helper unchanged",
                file_hash(helper_path)
                == helper_hash
            )

            check(
                "Official repository unchanged",
                support.repository_snapshot()
                == repository_before
            )

            check(
                "Official lock state unchanged",
                support.official_lock_snapshot()
                == lock_before
            )

        except Exception as exc:

            print("[ERROR]", repr(exc))

            RESULTS.append({
                "name": "Final safety validation",
                "passed": False,
                "error": repr(exc)
            })

    passed = sum(
        item["passed"]
        for item in RESULTS
    )

    failed = len(RESULTS) - passed

    final_result = (
        "PASS"
        if (
            failed == 0
            and len(RESULTS) == EXPECTED_CHECKS
        )
        else "FAIL"
    )

    duration = round(
        time.monotonic() - started,
        6
    )

    report = {
        "final_result": final_result,
        "expected_checks": EXPECTED_CHECKS,
        "executed_checks": len(RESULTS),
        "passed": passed,
        "failed": failed,
        "worker_processes": len(
            support.PROCESSES
        ),
        "mixed_operation_tested":
            final_result == "PASS",
        "authentication_mode":
            "SYNTHETIC_MOCKED",
        "test_storage":
            "TEMPORARY_REPOSITORIES",
        "duration_seconds": duration,
        "checks": RESULTS
    }

    output.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("=" * 70)
    print("BASELINE FINAL SECURITY REVIEW SUMMARY")
    print("=" * 70)

    print("EXPECTED CHECKS:", EXPECTED_CHECKS)
    print("EXECUTED CHECKS:", len(RESULTS))
    print("PASSED:", passed)
    print("FAILED:", failed)

    print(
        "WORKER PROCESSES:",
        len(support.PROCESSES)
    )

    print(
        "MIXED OPERATION TESTED:",
        "YES" if final_result == "PASS" else "NO"
    )

    print(
        "AUTHENTICATION MODE: SYNTHETIC_MOCKED"
    )

    print(
        "TEST STORAGE: TEMPORARY_REPOSITORIES"
    )

    print("DURATION SECONDS:", duration)
    print("OUTPUT:", output)
    print("FINAL RESULT:", final_result)

    print("=" * 70)

    return 0 if final_result == "PASS" else 1


if __name__ == "__main__":

    raise SystemExit(main())
