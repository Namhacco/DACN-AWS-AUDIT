
import hashlib
import json
import queue
import tempfile
import threading
import time

from datetime import datetime
from pathlib import Path

from baseline.baseline_repository_lock import (
    RepositoryLockError,
    RepositoryLockTimeout,
    get_repository_lock_path,
    repository_lock,
)


ROOT = Path(__file__).resolve().parent
LOG_DIR = ROOT / "logs"

RESULTS = []
START_TIME = time.monotonic()

PROTECTED_FILES = [
    "baseline/baseline_manager.py",
    "baseline/baseline_approval_service.py",
    "baseline/baseline_schema.json",
    "baseline/baseline_repository_lock.py",
    "tests/test_baseline_approval_service.py",
]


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


def expect_error(function, error_type):

    try:
        function()

    except error_type:
        return True

    return False


def acquire_once(repository, timeout):

    with repository_lock(repository, timeout):
        pass


def worker(repository, timeout, output, entered):

    started = time.monotonic()

    try:

        with repository_lock(repository, timeout):

            entered.set()

        output.put((
            "ACQUIRED",
            time.monotonic() - started
        ))

    except RepositoryLockTimeout:

        output.put((
            "TIMEOUT",
            time.monotonic() - started
        ))

    except Exception as exc:

        output.put((
            "ERROR: " + repr(exc),
            time.monotonic() - started
        ))


print("=" * 70)
print("BASELINE REPOSITORY LOCK RUNTIME TESTING")
print("=" * 70)

before = snapshot_sources()

try:

    with tempfile.TemporaryDirectory(
        prefix="baseline_lock_runtime_"
    ) as temp:

        temp_root = Path(temp)

        repository = temp_root / "repository"
        repository.mkdir()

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
            "Lock file outside repository",
            lock_path.parent == repository.parent
        )

        check(
            "Lock file initially absent",
            not lock_path.exists()
        )

        group("GROUP 2: BASIC LOCK OPERATION")

        with repository_lock(
            repository,
            timeout=2
        ) as locked_repository:

            check(
                "Repository lock acquired",
                locked_repository == repository.resolve()
            )

            check(
                "Native lock file created",
                lock_path.is_file()
            )

        check(
            "Lock file preserved after release",
            lock_path.is_file()
        )

        with repository_lock(repository, timeout=2):

            check(
                "Repository lock reacquired",
                True
            )

        group("GROUP 3: REENTRANT LOCK")

        with repository_lock(repository, timeout=2):

            with repository_lock(
                repository,
                timeout=2
            ) as nested:

                check(
                    "Nested lock acquired",
                    nested == repository.resolve()
                )

            output = queue.Queue()
            entered = threading.Event()

            thread = threading.Thread(
                target=worker,
                args=(
                    repository,
                    0.3,
                    output,
                    entered
                ),
                daemon=True
            )

            thread.start()
            thread.join(3)

            check(
                "Nested contention worker completed",
                not thread.is_alive()
            )

            result = output.get(timeout=1)

            check(
                "Outer lock preserved after nested release",
                result[0] == "TIMEOUT"
                and not entered.is_set()
            )

        with repository_lock(repository, timeout=2):

            check(
                "Reentrant lock fully released",
                True
            )

        group("GROUP 4: THREAD CONTENTION")

        output = queue.Queue()
        entered = threading.Event()

        with repository_lock(repository, timeout=2):

            thread = threading.Thread(
                target=worker,
                args=(
                    repository,
                    0.5,
                    output,
                    entered
                ),
                daemon=True
            )

            thread.start()
            thread.join(3)

            check(
                "Timeout worker completed",
                not thread.is_alive()
            )

            result = output.get(timeout=1)

            check(
                "Concurrent thread blocked",
                not entered.is_set()
            )

            check(
                "Correct timeout exception",
                result[0] == "TIMEOUT"
            )

            check(
                "Timeout duration within bounds",
                0.4 <= result[1] <= 2.0
            )

        group("GROUP 5: WAIT AND ACQUIRE")

        output = queue.Queue()
        entered = threading.Event()
        started = threading.Event()

        def waiting_worker():

            started.set()

            worker(
                repository,
                3,
                output,
                entered
            )

        with repository_lock(repository, timeout=2):

            thread = threading.Thread(
                target=waiting_worker,
                daemon=True
            )

            thread.start()

            check(
                "Waiting worker started",
                started.wait(1)
            )

            check(
                "Waiting worker cannot enter",
                not entered.wait(0.2)
            )

        thread.join(4)

        check(
            "Waiting worker completed",
            not thread.is_alive()
        )

        result = output.get(timeout=1)

        check(
            "Waiting worker acquired after release",
            result[0] == "ACQUIRED"
            and entered.is_set()
        )

        group("GROUP 6: EXCEPTION CLEANUP")

        class TestException(Exception):
            pass

        propagated = False

        try:

            with repository_lock(
                repository,
                timeout=2
            ):

                raise TestException(
                    "Intentional test exception"
                )

        except TestException:

            propagated = True

        check(
            "Original exception propagated",
            propagated
        )

        output = queue.Queue()
        entered = threading.Event()

        thread = threading.Thread(
            target=worker,
            args=(
                repository,
                2,
                output,
                entered
            ),
            daemon=True
        )

        thread.start()
        thread.join(3)

        check(
            "Cleanup worker completed",
            not thread.is_alive()
        )

        result = output.get(timeout=1)

        check(
            "Lock released after exception",
            result[0] == "ACQUIRED"
            and entered.is_set()
        )

        group("GROUP 7: INPUT VALIDATION")

        invalid_timeouts = [
            0,
            -1,
            301,
            True,
            None,
            "30",
            float("nan"),
            float("inf")
        ]

        for value in invalid_timeouts:

            check(
                f"Invalid timeout rejected: {value!r}",
                expect_error(
                    lambda: acquire_once(
                        repository,
                        value
                    ),
                    RepositoryLockError
                )
            )

        check(
            "Missing repository rejected",
            expect_error(
                lambda: acquire_once(
                    temp_root / "missing",
                    2
                ),
                RepositoryLockError
            )
        )

        check(
            "File as repository rejected",
            expect_error(
                lambda: acquire_once(sample, 2),
                RepositoryLockError
            )
        )

        check(
            "Empty repository path rejected",
            expect_error(
                lambda: acquire_once("", 2),
                RepositoryLockError
            )
        )

        group("GROUP 8: REPOSITORY ISOLATION")

        second_repository = temp_root / "repository_2"
        second_repository.mkdir()

        output = queue.Queue()
        entered = threading.Event()

        with repository_lock(repository, timeout=2):

            thread = threading.Thread(
                target=worker,
                args=(
                    second_repository,
                    2,
                    output,
                    entered
                ),
                daemon=True
            )

            thread.start()
            thread.join(3)

            check(
                "Independent repository worker completed",
                not thread.is_alive()
            )

            result = output.get(timeout=1)

            check(
                "Independent repositories do not block",
                result[0] == "ACQUIRED"
            )

        group("GROUP 9: SAFETY VALIDATION")

        check(
            "Temporary repository data unchanged",
            sample.read_bytes() == original_data
        )

        check(
            "Temporary repository contains no lock file",
            sorted(p.name for p in repository.iterdir())
            == ["sample.json"]
        )

    check(
        "Temporary test environment removed",
        not temp_root.exists()
    )

except Exception as exc:

    check(
        "Unexpected runtime error: " + repr(exc),
        False
    )


source_unchanged = before == snapshot_sources()

check(
    "Protected source files unchanged",
    source_unchanged
)

passed = sum(
    item["passed"] for item in RESULTS
)

failed = len(RESULTS) - passed

duration = round(
    time.monotonic() - START_TIME,
    6
)

final_result = "PASS" if failed == 0 else "FAIL"

LOG_DIR.mkdir(exist_ok=True)

timestamp = datetime.now().strftime(
    "%Y%m%d_%H%M%S_%f"
)

output_path = LOG_DIR / (
    f"baseline_repository_lock_runtime_{timestamp}.json"
)

report = {
    "executed_checks": len(RESULTS),
    "passed": passed,
    "failed": failed,
    "source_unchanged": source_unchanged,
    "test_environment": "TEMPORARY_REPOSITORY",
    "cross_process_tested": False,
    "manager_integration_completed": False,
    "duration_seconds": duration,
    "final_result": final_result,
    "checks": RESULTS
}

output_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("=" * 70)
print("BASELINE REPOSITORY LOCK RUNTIME SUMMARY")
print("=" * 70)

print(f"EXECUTED CHECKS: {len(RESULTS)}")
print(f"PASSED: {passed}")
print(f"FAILED: {failed}")
print(f"SOURCE UNCHANGED: {source_unchanged}")
print("TEST ENVIRONMENT: TEMPORARY_REPOSITORY")
print("CROSS PROCESS LOCK TESTED: NO")
print("MANAGER INTEGRATION COMPLETED: NO")
print("SQL CONNECTIONS PERFORMED: 0")
print("AWS CONNECTIONS PERFORMED: 0")
print(f"DURATION SECONDS: {duration}")
print(f"OUTPUT: {output_path}")
print(f"FINAL RESULT: {final_result}")

print("=" * 70)

raise SystemExit(0 if failed == 0 else 1)
