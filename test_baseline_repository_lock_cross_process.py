
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

from datetime import datetime
from pathlib import Path

from baseline.baseline_repository_lock import (
    RepositoryLockTimeout,
    get_repository_lock_path,
    repository_lock,
)


ROOT = Path(__file__).resolve().parent
LOG_DIR = ROOT / "logs"

PROTECTED_FILES = [
    "baseline/baseline_manager.py",
    "baseline/baseline_approval_service.py",
    "baseline/baseline_schema.json",
    "baseline/baseline_repository_lock.py",
    "tests/test_baseline_approval_service.py",
    "test_baseline_repository_lock_runtime.py",
]

RESULTS = []


def snapshot_sources():

    return {
        name: hashlib.sha256(
            (ROOT / name).read_bytes()
        ).hexdigest()
        for name in PROTECTED_FILES
    }


def check(name, condition):

    passed = bool(condition)

    RESULTS.append({
        "name": name,
        "passed": passed
    })

    status = "PASS" if passed else "FAIL"

    print(f"[{status}] {name}")


def group(name):

    print("-" * 70)
    print(name)
    print("-" * 70)


def worker():

    repository = Path(sys.argv[2])
    timeout = float(sys.argv[3])
    hold = float(sys.argv[4])

    started_file = Path(sys.argv[5])
    acquired_file = Path(sys.argv[6])

    started_file.write_text(
        str(os.getpid()),
        encoding="utf-8"
    )

    started = time.monotonic()

    try:

        with repository_lock(
            repository,
            timeout=timeout
        ):

            acquired_file.write_text(
                str(os.getpid()),
                encoding="utf-8"
            )

            time.sleep(hold)

        result = "ACQUIRED"

    except RepositoryLockTimeout:

        result = "TIMEOUT"

    except Exception as exc:

        result = "ERROR: " + repr(exc)

    print(
        json.dumps({
            "pid": os.getpid(),
            "result": result,
            "elapsed": time.monotonic() - started
        }),
        flush=True
    )


def wait_for_file(path, process, timeout=10):

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:

        if path.exists():
            return True

        if process.poll() is not None:
            return path.exists()

        time.sleep(0.02)

    return path.exists()


def launch_worker(
    repository,
    temp_root,
    name,
    timeout=3,
    hold=0
):

    started_file = temp_root / (
        name + ".started"
    )

    acquired_file = temp_root / (
        name + ".acquired"
    )

    process = subprocess.Popen(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker",
            str(repository),
            str(timeout),
            str(hold),
            str(started_file),
            str(acquired_file)
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )

    return process, started_file, acquired_file


def collect_worker(process, timeout=15):

    stdout, stderr = process.communicate(
        timeout=timeout
    )

    if process.returncode != 0:

        raise RuntimeError(
            f"Worker failed: {stderr}"
        )

    return json.loads(stdout.strip())


def stop_worker(process):

    if process.poll() is None:

        process.kill()

    process.communicate(timeout=10)


def main():

    start_time = time.monotonic()
    before = snapshot_sources()

    print("=" * 70)
    print("BASELINE REPOSITORY CROSS PROCESS LOCK TESTING")
    print("=" * 70)

    processes = []

    try:

        with tempfile.TemporaryDirectory(
            prefix="baseline_cross_process_"
        ) as temp:

            temp_root = Path(temp)

            try:

                repository = temp_root / "repository"
                repository.mkdir()

                second_repository = (
                    temp_root / "repository_2"
                )

                second_repository.mkdir()

                sample = repository / "sample.json"

                sample.write_text(
                    '{"status": "DRAFT"}',
                    encoding="utf-8"
                )

                original_data = sample.read_bytes()

                lock_path = get_repository_lock_path(
                    repository
                )

                group("GROUP 1: TEST ENVIRONMENT")

                check(
                    "Temporary repository exists",
                    repository.is_dir()
                )

                check(
                    "Second repository exists",
                    second_repository.is_dir()
                )

                check(
                    "Lock file initially absent",
                    not lock_path.exists()
                )

                group("GROUP 2: INDEPENDENT PROCESS")

                process, started, acquired = launch_worker(
                    repository,
                    temp_root,
                    "basic"
                )

                processes.append(process)

                result = collect_worker(process)

                check(
                    "Independent process acquired lock",
                    result["result"] == "ACQUIRED"
                )

                check(
                    "Worker has independent PID",
                    result["pid"] != os.getpid()
                )

                check(
                    "Worker acquisition confirmed",
                    acquired.exists()
                )

                check(
                    "Native lock file preserved",
                    lock_path.is_file()
                )

                group("GROUP 3: CROSS PROCESS CONTENTION")

                with repository_lock(
                    repository,
                    timeout=3
                ):

                    process, started, acquired = (
                        launch_worker(
                            repository,
                            temp_root,
                            "contention",
                            timeout=0.7
                        )
                    )

                    processes.append(process)

                    check(
                        "Competing process started",
                        wait_for_file(started, process)
                    )

                    result = collect_worker(process)

                    check(
                        "Competing process blocked",
                        not acquired.exists()
                    )

                    check(
                        "Cross process timeout returned",
                        result["result"] == "TIMEOUT"
                    )

                    check(
                        "Native timeout duration valid",
                        0.6 <= result["elapsed"] <= 3
                    )

                group("GROUP 4: WAIT AND ACQUIRE")

                with repository_lock(
                    repository,
                    timeout=3
                ):

                    process, started, acquired = (
                        launch_worker(
                            repository,
                            temp_root,
                            "waiting",
                            timeout=8
                        )
                    )

                    processes.append(process)

                    check(
                        "Waiting process started",
                        wait_for_file(started, process)
                    )

                    time.sleep(0.3)

                    check(
                        "Waiting process remains blocked",
                        not acquired.exists()
                        and process.poll() is None
                    )

                result = collect_worker(process)

                check(
                    "Process acquired after release",
                    result["result"] == "ACQUIRED"
                )

                check(
                    "Waiting acquisition confirmed",
                    acquired.exists()
                )

                group("GROUP 5: CHILD PROCESS OWNERSHIP")

                process, started, acquired = launch_worker(
                    repository,
                    temp_root,
                    "owner",
                    timeout=3,
                    hold=60
                )

                processes.append(process)

                owner_ready = wait_for_file(
                    acquired,
                    process
                )

                check(
                    "Child process owns native lock",
                    owner_ready
                    and process.poll() is None
                )

                timed_out = False

                try:

                    with repository_lock(
                        repository,
                        timeout=0.5
                    ):
                        pass

                except RepositoryLockTimeout:

                    timed_out = True

                check(
                    "Parent blocked by child process",
                    timed_out
                )

                group("GROUP 6: PROCESS TERMINATION RECOVERY")

                stop_worker(process)

                check(
                    "Lock owner process terminated",
                    process.poll() is not None
                )

                recovered = False

                with repository_lock(
                    repository,
                    timeout=3
                ):

                    recovered = True

                check(
                    "Native lock recovered after termination",
                    recovered
                )

                check(
                    "Lock file preserved after termination",
                    lock_path.is_file()
                )

                group("GROUP 7: REPOSITORY ISOLATION")

                with repository_lock(
                    repository,
                    timeout=3
                ):

                    process, started, acquired = (
                        launch_worker(
                            second_repository,
                            temp_root,
                            "isolated",
                            timeout=3
                        )
                    )

                    processes.append(process)

                    result = collect_worker(process)

                    check(
                        "Independent repository accessible",
                        result["result"] == "ACQUIRED"
                    )

                    check(
                        "Independent lock file created",
                        get_repository_lock_path(
                            second_repository
                        ).is_file()
                    )

                group("GROUP 8: SAFETY VALIDATION")

                check(
                    "Temporary repository data unchanged",
                    sample.read_bytes() == original_data
                )

                check(
                    "No lock file inside repository",
                    sorted(
                        p.name
                        for p in repository.iterdir()
                    ) == ["sample.json"]
                )

                check(
                    "All worker processes completed",
                    all(
                        p.poll() is not None
                        for p in processes
                    )
                )

            finally:

                for process in processes:

                    stop_worker(process)

        check(
            "Temporary test environment removed",
            not temp_root.exists()
        )

    except Exception as exc:

        check(
            "Unexpected cross process error: "
            + repr(exc),
            False
        )

    source_unchanged = (
        before == snapshot_sources()
    )

    check(
        "Protected source files unchanged",
        source_unchanged
    )

    passed = sum(
        item["passed"]
        for item in RESULTS
    )

    failed = len(RESULTS) - passed

    duration = round(
        time.monotonic() - start_time,
        6
    )

    final_result = (
        "PASS"
        if failed == 0 and len(RESULTS) == 27
        else "FAIL"
    )

    LOG_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    output_path = LOG_DIR / (
        "baseline_repository_lock_cross_process_"
        + timestamp
        + ".json"
    )

    report = {
        "executed_checks": len(RESULTS),
        "expected_checks": 27,
        "passed": passed,
        "failed": failed,
        "source_unchanged": source_unchanged,
        "test_environment": "TEMPORARY_REPOSITORY",
        "cross_process_tested": final_result == "PASS",
        "manager_integration_completed": False,
        "sql_connections": 0,
        "aws_connections": 0,
        "duration_seconds": duration,
        "final_result": final_result,
        "checks": RESULTS
    }

    output_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    print("=" * 70)
    print("BASELINE CROSS PROCESS LOCK SUMMARY")
    print("=" * 70)

    print(f"EXECUTED CHECKS: {len(RESULTS)}")
    print("EXPECTED CHECKS: 27")
    print(f"PASSED: {passed}")
    print(f"FAILED: {failed}")
    print(f"SOURCE UNCHANGED: {source_unchanged}")

    print("TEST ENVIRONMENT: TEMPORARY_REPOSITORY")

    cross_process = (
        "YES" if final_result == "PASS" else "NO"
    )

    print(f"CROSS PROCESS LOCK TESTED: {cross_process}")
    print("MANAGER INTEGRATION COMPLETED: NO")
    print("SQL CONNECTIONS PERFORMED: 0")
    print("AWS CONNECTIONS PERFORMED: 0")
    print(f"DURATION SECONDS: {duration}")
    print(f"OUTPUT: {output_path}")
    print(f"FINAL RESULT: {final_result}")

    print("=" * 70)

    return 0 if final_result == "PASS" else 1


if __name__ == "__main__":

    if len(sys.argv) > 1 and sys.argv[1] == "--worker":

        worker()

    else:

        raise SystemExit(main())
