
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from baseline.baseline_manager import (
    BaselineManager,
    BaselineError
)

from baseline.baseline_approval_service import (
    BaselineApprovalService,
    ApprovalRequestError
)

from baseline.baseline_repository_lock import (
    repository_lock
)


ROOT = Path(__file__).resolve().parent

LOG_DIR = ROOT / "logs"

OFFICIAL_REPOSITORY = (
    ROOT / "data" / "baselines"
)

OFFICIAL_LOCK = (
    ROOT / "data" / ".baselines.repository.lock"
)

BASELINE_ID = (
    "6cc3b08b-f7f3-4ff1-a27e-49a10bbd2056"
)

FIXTURE_HASH = (
    "772b9d87b14c1ddd56595ed9957ee7a"
    "208904b2e6b8f4735089b715add8fba2c"
)

DRAFT_HASH = (
    "9ab593fc5a33de723958ba9570dc733a"
    "45221500107c95ff2933690f1ae03659"
)

AUTH_TARGET = (
    "baseline.baseline_approval_service.authenticate_user"
)

ADMIN = {
    "user_id": 1,
    "username": "test-admin",
    "full_name": "Synthetic Administrator",
    "role": "ADMIN"
}

REQUEST = {
    "baseline_id": BASELINE_ID,
    "version": 1,
    "expected_draft_hash": DRAFT_HASH,
    "username": "test-admin",
    "password": "synthetic-test-password"
}

PROTECTED_FILES = [
    "baseline/baseline_manager.py",
    "baseline/baseline_approval_service.py",
    "baseline/baseline_repository_lock.py",
    "baseline/baseline_schema.json",
    "tests/test_baseline_approval_service.py",
    "web/web_auth.py",
    "database/database.py",
    "web_app.py"
]

RESULTS = []
PROCESSES = []


def digest(data):

    return hashlib.sha256(data).hexdigest()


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

    print(
        f"[{'PASS' if passed else 'FAIL'}] {name}"
    )

    if not passed:

        raise RuntimeError(name)


def source_snapshot():

    return {
        name: digest(
            (ROOT / name).read_bytes()
        )
        for name in PROTECTED_FILES
    }


def repository_snapshot():

    snapshot = {}

    for path in sorted(
        OFFICIAL_REPOSITORY.rglob("*")
    ):

        relative = path.relative_to(
            OFFICIAL_REPOSITORY
        ).as_posix()

        if path.is_symlink():

            raise RuntimeError(
                "Unexpected repository symlink"
            )

        if path.is_file():

            snapshot[relative] = digest(
                path.read_bytes()
            )

        elif path.is_dir():

            snapshot[relative] = "DIRECTORY"

    return snapshot


def official_lock_snapshot():

    if not OFFICIAL_LOCK.exists():

        return None

    return digest(
        OFFICIAL_LOCK.read_bytes()
    )


def load_fixture():

    path = OFFICIAL_REPOSITORY / (
        BASELINE_ID + "_v1.json"
    )

    raw = path.read_bytes()

    if digest(raw) != FIXTURE_HASH:

        raise RuntimeError(
            "Official fixture hash mismatch"
        )

    draft = json.loads(raw)

    if (
        draft["status"] != "DRAFT"
        or draft["auto_remediation"] is not False
        or draft["content_sha256"] != DRAFT_HASH
    ):

        raise RuntimeError(
            "Unexpected fixture state"
        )

    return draft


def prepare_repository(parent, name, draft):

    storage = parent / name

    storage.mkdir()

    manager = BaselineManager()

    manager.save_baseline(
        copy.deepcopy(draft),
        storage
    )

    return storage


def approval_files(storage):

    return sorted(
        storage.rglob("*_approval.json")
    )


def worker():

    action = sys.argv[2]

    storage = Path(sys.argv[3]).resolve()

    ready = Path(sys.argv[4])

    gate = Path(sys.argv[5])

    payload = sys.argv[6]

    # Refuse to run workers against official storage.

    if (
        storage == OFFICIAL_REPOSITORY.resolve()
        or OFFICIAL_REPOSITORY.resolve()
        in storage.parents
    ):

        raise RuntimeError(
            "Official repository is forbidden"
        )

    manager = BaselineManager()

    service = BaselineApprovalService(
        storage_dir=storage
    )

    ready.write_text(
        str(os.getpid()),
        encoding="utf-8"
    )

    deadline = time.monotonic() + 30

    while not gate.exists():

        if time.monotonic() >= deadline:

            raise TimeoutError(
                "Worker start gate timed out"
            )

        time.sleep(0.02)

    started = time.monotonic()

    result = {
        "pid": os.getpid(),
        "action": action
    }

    try:

        if action == "approve":

            with patch(
                AUTH_TARGET,
                return_value=dict(ADMIN)
            ):

                approval = service.approve(
                    **REQUEST
                )

            result.update({
                "status": "APPROVED",
                "approval_id": approval["approval_id"],
                "auto_remediation":
                    approval["auto_remediation"]
            })

        elif action == "latest":

            version = manager.get_latest_version(
                BASELINE_ID,
                storage
            )

            result.update({
                "status": "SUCCESS",
                "version": version
            })

        elif action == "save":

            draft = json.loads(
                Path(payload).read_text(
                    encoding="utf-8"
                )
            )

            path = manager.save_baseline(
                draft,
                storage
            )

            result.update({
                "status": "SAVED",
                "path": str(path)
            })

        else:

            raise RuntimeError(
                "Unknown worker action"
            )

    except ApprovalRequestError as exc:

        result.update({
            "status": "REJECTED",
            "error": str(exc)
        })

    except BaselineError as exc:

        result.update({
            "status": "BASELINE_ERROR",
            "error": str(exc)
        })

    except Exception as exc:

        result.update({
            "status": "ERROR",
            "error": repr(exc)
        })

    result["elapsed"] = round(
        time.monotonic() - started,
        6
    )

    print(json.dumps(result))

    return 0


def wait_for_file(path, timeout=15):

    deadline = time.monotonic() + timeout

    while not path.exists():

        if time.monotonic() >= deadline:

            raise TimeoutError(
                "Worker marker timed out: "
                + str(path)
            )

        time.sleep(0.02)


def start_worker(
    action,
    storage,
    control,
    name,
    gate,
    payload=""
):

    ready = control / (
        name + ".ready"
    )

    process = subprocess.Popen(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker",
            action,
            str(storage),
            str(ready),
            str(gate),
            str(payload)
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )

    PROCESSES.append(process)

    return process, ready


def collect(process):

    stdout, stderr = process.communicate(
        timeout=45
    )

    if process.returncode != 0:

        raise RuntimeError(
            "Worker failed: " + stderr
        )

    lines = stdout.strip().splitlines()

    if not lines:

        raise RuntimeError(
            "Worker returned no result"
        )

    result = json.loads(lines[-1])

    print(
        "WORKER:",
        json.dumps(result)
    )

    return result


def run_workers(
    action,
    storage,
    control,
    prefix,
    count,
    payload=""
):

    gate = control / (
        prefix + ".gate"
    )

    workers = []

    for index in range(count):

        process, ready = start_worker(
            action,
            storage,
            control,
            prefix + "_" + str(index),
            gate,
            payload
        )

        workers.append(
            (process, ready)
        )

    for process, ready in workers:

        wait_for_file(ready)

    gate.touch()

    return [
        collect(process)
        for process, ready in workers
    ]


def cleanup_workers():

    for process in PROCESSES:

        if process.poll() is None:

            process.kill()

        process.communicate(timeout=10)


def validate_evidence(storage):

    manager = BaselineManager()

    evidence = manager.load_approval(
        BASELINE_ID,
        1,
        storage
    )

    return manager.validate_approval_evidence(
        evidence,
        storage
    )


def main():

    os.chdir(ROOT)

    started = time.monotonic()

    stamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    LOG_DIR.mkdir(exist_ok=True)

    output = LOG_DIR / (
        "baseline_repository_cross_process_integration_"
        + stamp
        + ".json"
    )

    sources_before = source_snapshot()

    repository_before = repository_snapshot()

    lock_before = official_lock_snapshot()

    temp = tempfile.TemporaryDirectory(
        prefix="baseline_cross_process_integration_"
    )

    temp_path = Path(temp.name)

    print("=" * 70)
    print("BASELINE CROSS PROCESS INTEGRATION TESTING")
    print("=" * 70)

    try:

        group("GROUP 1: TEST ENVIRONMENT")

        draft = load_fixture()

        check(
            "Official fixture verified",
            draft["content_sha256"] == DRAFT_HASH
        )

        check(
            "Temporary environment exists",
            temp_path.is_dir()
        )

        check(
            "Official repository snapshot captured",
            bool(repository_before)
        )

        control = temp_path / "control"

        control.mkdir()

        group("GROUP 2: INDEPENDENT APPROVAL")

        storage = prepare_repository(
            temp_path,
            "single",
            draft
        )

        results = run_workers(
            "approve",
            storage,
            control,
            "single",
            1
        )

        check(
            "Independent process approved Baseline",
            results[0]["status"] == "APPROVED"
        )

        check(
            "Independent process PID verified",
            results[0]["pid"] != os.getpid()
        )

        check(
            "Exactly one approval file created",
            len(approval_files(storage)) == 1
        )

        check(
            "Approval evidence integrity valid",
            validate_evidence(storage)
        )

        check(
            "Auto remediation remains disabled",
            results[0]["auto_remediation"] is False
        )

        group("GROUP 3: TWO PROCESS APPROVAL")

        storage = prepare_repository(
            temp_path,
            "two",
            draft
        )

        results = run_workers(
            "approve",
            storage,
            control,
            "two",
            2
        )

        check(
            "Two independent processes executed",
            len({r["pid"] for r in results}) == 2
        )

        check(
            "Exactly one process approved",
            sum(
                r["status"] == "APPROVED"
                for r in results
            ) == 1
        )

        check(
            "Duplicate approval rejected",
            sum(
                r["status"] == "REJECTED"
                and "already approved"
                in r.get("error", "").lower()
                for r in results
            ) == 1
        )

        check(
            "Only one approval evidence persisted",
            len(approval_files(storage)) == 1
        )

        check(
            "Concurrent approval evidence valid",
            validate_evidence(storage)
        )

        group("GROUP 4: EIGHT PROCESS APPROVAL")

        storage = prepare_repository(
            temp_path,
            "eight",
            draft
        )

        draft_path = storage / (
            BASELINE_ID + "_v1.json"
        )

        original = draft_path.read_bytes()

        results = run_workers(
            "approve",
            storage,
            control,
            "eight",
            8
        )

        check(
            "Eight independent processes executed",
            len({r["pid"] for r in results}) == 8
        )

        check(
            "Exactly one successful approval",
            sum(
                r["status"] == "APPROVED"
                for r in results
            ) == 1
        )

        check(
            "Seven duplicate approvals rejected",
            sum(
                r["status"] == "REJECTED"
                and "already approved"
                in r.get("error", "").lower()
                for r in results
            ) == 7
        )

        check(
            "Exactly one evidence file remains",
            len(approval_files(storage)) == 1
        )

        check(
            "Evidence integrity preserved",
            validate_evidence(storage)
        )

        check(
            "Original DRAFT bytes preserved",
            draft_path.read_bytes() == original
        )

        group("GROUP 5: MANAGER LOCK CONTENTION")

        storage = prepare_repository(
            temp_path,
            "manager_block",
            draft
        )

        gate = control / "manager_block.gate"

        with repository_lock(storage):

            process, ready = start_worker(
                "latest",
                storage,
                control,
                "manager_block",
                gate
            )

            wait_for_file(ready)

            gate.touch()

            time.sleep(0.8)

            check(
                "Manager process remains blocked",
                process.poll() is None
            )

        result = collect(process)

        check(
            "Manager completed after lock release",
            result["status"] == "SUCCESS"
        )

        check(
            "Manager returned correct version",
            result["version"] == 1
        )

        check(
            "Manager lock wait observed",
            result["elapsed"] >= 0.5
        )

        group("GROUP 6: APPROVAL LOCK CONTENTION")

        storage = prepare_repository(
            temp_path,
            "approval_block",
            draft
        )

        gate = control / "approval_block.gate"

        with repository_lock(storage):

            process, ready = start_worker(
                "approve",
                storage,
                control,
                "approval_block",
                gate
            )

            wait_for_file(ready)

            gate.touch()

            time.sleep(0.8)

            check(
                "Approval process remains blocked",
                process.poll() is None
            )

            check(
                "No approval saved while locked",
                len(approval_files(storage)) == 0
            )

        result = collect(process)

        check(
            "Approval completed after release",
            result["status"] == "APPROVED"
        )

        check(
            "Approval lock wait observed",
            result["elapsed"] >= 0.5
        )

        check(
            "Released transaction evidence valid",
            validate_evidence(storage)
        )

        group("GROUP 7: OLD VERSION REJECTION")

        storage = prepare_repository(
            temp_path,
            "old_version",
            draft
        )

        manager = BaselineManager()

        next_draft = manager.create_next_version(
            BASELINE_ID,
            copy.deepcopy(draft["rules"]),
            "test-operator",
            storage
        )

        manager.save_baseline(
            next_draft,
            storage
        )

        check(
            "Version two persisted",
            manager.get_latest_version(
                BASELINE_ID,
                storage
            ) == 2
        )

        results = run_workers(
            "approve",
            storage,
            control,
            "old_version",
            1
        )

        check(
            "Independent process rejected old version",
            results[0]["status"] == "REJECTED"
            and "Only latest Baseline version"
            in results[0].get("error", "")
        )

        check(
            "No stale approval persisted",
            len(approval_files(storage)) == 0
        )

        group("GROUP 8: CONCURRENT VERSION SAVE")

        storage = prepare_repository(
            temp_path,
            "version_save",
            draft
        )

        next_draft = manager.create_next_version(
            BASELINE_ID,
            copy.deepcopy(draft["rules"]),
            "test-operator",
            storage
        )

        payload = control / "next_draft.json"

        payload.write_text(
            json.dumps(next_draft),
            encoding="utf-8"
        )

        results = run_workers(
            "save",
            storage,
            control,
            "version_save",
            2,
            payload
        )

        check(
            "Exactly one version save succeeded",
            sum(
                r["status"] == "SAVED"
                for r in results
            ) == 1
        )

        check(
            "Duplicate version save rejected",
            sum(
                r["status"] == "BASELINE_ERROR"
                for r in results
            ) == 1
        )

        check(
            "Latest version remains two",
            manager.get_latest_version(
                BASELINE_ID,
                storage
            ) == 2
        )

        check(
            "Saved version content preserved",
            manager.load_baseline(
                BASELINE_ID,
                2,
                storage
            ) == next_draft
        )

        check(
            "Version chain remains valid",
            manager.validate_version_chain(
                BASELINE_ID,
                storage
            ) is not False
        )

    except Exception as exc:

        print("[ERROR]", repr(exc))

        RESULTS.append({
            "name": "Integration execution",
            "passed": False,
            "error": repr(exc)
        })

    finally:

        group("GROUP 9: FINAL SAFETY VALIDATION")

        try:

            cleanup_workers()

            check(
                "All worker processes completed",
                all(
                    p.poll() is not None
                    for p in PROCESSES
                )
            )

            temp.cleanup()

            check(
                "Temporary environment removed",
                not temp_path.exists()
            )

            check(
                "Protected sources unchanged",
                source_snapshot() == sources_before
            )

            check(
                "Official repository unchanged",
                repository_snapshot()
                == repository_before
            )

            check(
                "Official lock state unchanged",
                official_lock_snapshot()
                == lock_before
            )

        except Exception as exc:

            RESULTS.append({
                "name": "Final safety validation",
                "passed": False,
                "error": repr(exc)
            })

            print("[ERROR]", repr(exc))

    passed = sum(
        item["passed"]
        for item in RESULTS
    )

    failed = len(RESULTS) - passed

    expected = 41

    final_result = (
        "PASS"
        if (
            failed == 0
            and len(RESULTS) == expected
        )
        else "FAIL"
    )

    duration = round(
        time.monotonic() - started,
        6
    )

    report = {
        "final_result": final_result,
        "expected_checks": expected,
        "executed_checks": len(RESULTS),
        "passed": passed,
        "failed": failed,
        "worker_processes": len(PROCESSES),
        "authentication_mode": "SYNTHETIC_MOCKED",
        "test_storage": "TEMPORARY_REPOSITORIES",
        "cross_process_integration_tested":
            final_result == "PASS",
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
    print("BASELINE CROSS PROCESS INTEGRATION SUMMARY")
    print("=" * 70)

    print("EXPECTED CHECKS:", expected)
    print("EXECUTED CHECKS:", len(RESULTS))
    print("PASSED:", passed)
    print("FAILED:", failed)
    print("WORKER PROCESSES:", len(PROCESSES))

    print("AUTHENTICATION MODE: SYNTHETIC_MOCKED")
    print("TEST STORAGE: TEMPORARY_REPOSITORIES")

    print(
        "CROSS PROCESS INTEGRATION TESTED:",
        "YES" if final_result == "PASS" else "NO"
    )

    print("DURATION SECONDS:", duration)
    print("OUTPUT:", output)
    print("FINAL RESULT:", final_result)

    print("=" * 70)

    return 0 if final_result == "PASS" else 1


if __name__ == "__main__":

    if (
        len(sys.argv) > 1
        and sys.argv[1] == "--worker"
    ):

        raise SystemExit(worker())

    raise SystemExit(main())
