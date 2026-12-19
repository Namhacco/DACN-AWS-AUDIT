
import hashlib
import json
import io
import os
import sys
import time
import unittest

from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent

LOG_DIR = ROOT / "logs"

REPOSITORY = ROOT / "data" / "baselines"

OFFICIAL_LOCK = (
    ROOT / "data"
    / ".baselines.repository.lock"
)

TEST_FILE = (
    "tests/test_baseline_approval_service.py"
)

EXPECTED_TESTS = 130

EXPECTED_TEST_HASH = (
    "e50533bb2b81870c25e6071b478f2d31b"
    "ed15982352fedb3053fc677ec78ad86"
)

EXPECTED_LOCK_HASH = (
    "c1a69639dbcd29e83a61d17a2eb9fc7d"
    "290532e96304341583a1bcf1649ff088"
)

PROTECTED_FILES = [
    "baseline/baseline_manager.py",
    "baseline/baseline_approval_service.py",
    "baseline/baseline_repository_lock.py",
    "baseline/baseline_schema.json",
    TEST_FILE,
    "web/web_auth.py",
    "database/database.py",
    "web_app.py"
]

RESULTS = []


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

    status = "PASS" if passed else "FAIL"

    print(f"[{status}] {name}")

    return passed


def snapshot_sources():

    snapshot = {}

    for name in PROTECTED_FILES:

        path = ROOT / name

        if not path.is_file():

            raise RuntimeError(
                "Protected source missing: " + name
            )

        snapshot[name] = digest(
            path.read_bytes()
        )

    return snapshot


def snapshot_repository():

    if not REPOSITORY.is_dir():

        raise RuntimeError(
            "Official repository not found"
        )

    snapshot = {}

    for path in sorted(REPOSITORY.rglob("*")):

        relative = path.relative_to(
            REPOSITORY
        ).as_posix()

        if path.is_symlink():

            raise RuntimeError(
                "Unexpected repository symlink"
            )

        if path.is_file():

            snapshot[relative] = {
                "type": "file",
                "sha256": digest(
                    path.read_bytes()
                )
            }

        elif path.is_dir():

            snapshot[relative] = {
                "type": "directory"
            }

    return snapshot


def snapshot_official_lock():

    if not OFFICIAL_LOCK.exists():

        return {
            "exists": False
        }

    return {
        "exists": True,
        "sha256": digest(
            OFFICIAL_LOCK.read_bytes()
        )
    }


def main():

    os.chdir(ROOT)

    started = time.monotonic()

    stamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    LOG_DIR.mkdir(exist_ok=True)

    report_path = LOG_DIR / (
        "baseline_repository_lock_regression_"
        + stamp
        + ".json"
    )

    unittest_log = LOG_DIR / (
        "baseline_repository_lock_unittest_"
        + stamp
        + ".txt"
    )

    sources_before = None
    repository_before = None
    lock_before = None

    sources_unchanged = False
    repository_unchanged = False
    lock_unchanged = False

    discovered = 0
    executed = 0
    failures = 0
    errors = 0
    skipped = 0
    expected_failures = 0
    unexpected_successes = 0
    successful = 0

    test_details = []
    test_output = io.StringIO()

    print("=" * 70)
    print("BASELINE REPOSITORY LOCK REGRESSION TESTING")
    print("=" * 70)

    try:

        group("GROUP 1: SOURCE PREFLIGHT")

        sources_before = snapshot_sources()

        check(
            "Protected sources captured",
            len(sources_before)
            == len(PROTECTED_FILES)
        )

        check(
            "Original regression test hash verified",
            sources_before[TEST_FILE]
            == EXPECTED_TEST_HASH
        )

        check(
            "Repository lock hash verified",
            sources_before[
                "baseline/baseline_repository_lock.py"
            ] == EXPECTED_LOCK_HASH
        )

        for name in PROTECTED_FILES:

            if name.endswith(".py"):

                compile(
                    (ROOT / name).read_bytes(),
                    name,
                    "exec"
                )

        check(
            "Protected Python source syntax valid",
            True
        )

        group("GROUP 2: REPOSITORY PREFLIGHT")

        repository_before = snapshot_repository()

        check(
            "Official repository snapshot captured",
            bool(repository_before)
        )

        lock_before = snapshot_official_lock()

        check(
            "Official lock state captured",
            True
        )

        if not all(
            item["passed"]
            for item in RESULTS
        ):

            raise RuntimeError(
                "Preflight failed; tests not started"
            )

        group("GROUP 3: TEST DISCOVERY")

        loader = unittest.TestLoader()

        suite = loader.discover(
            start_dir=str(ROOT / "tests"),
            pattern="test_baseline_approval_service.py"
        )

        discovered = suite.countTestCases()

        check(
            "Regression test discovery successful",
            not loader.errors
        )

        check(
            "Exactly 130 regression tests discovered",
            discovered == EXPECTED_TESTS
        )

        if loader.errors:

            for error in loader.errors:

                test_output.write(error + "\n")

        if (
            loader.errors
            or discovered != EXPECTED_TESTS
        ):

            raise RuntimeError(
                "Unexpected regression test suite"
            )

        group("GROUP 4: EXECUTE REGRESSION TESTS")

        runner = unittest.TextTestRunner(
            stream=test_output,
            verbosity=2
        )

        result = runner.run(suite)

        print(test_output.getvalue())

        executed = result.testsRun
        failures = len(result.failures)
        errors = len(result.errors)
        skipped = len(result.skipped)

        expected_failures = len(
            result.expectedFailures
        )

        unexpected_successes = len(
            result.unexpectedSuccesses
        )

        successful = (
            executed
            - failures
            - errors
            - skipped
            - expected_failures
            - unexpected_successes
        )

        for status, entries in (
            ("FAIL", result.failures),
            ("ERROR", result.errors),
            ("SKIPPED", result.skipped),
            ("EXPECTED_FAILURE", result.expectedFailures)
        ):

            for test, detail in entries:

                test_details.append({
                    "test": str(test),
                    "status": status,
                    "detail": detail
                })

        for test in result.unexpectedSuccesses:

            test_details.append({
                "test": str(test),
                "status": "UNEXPECTED_SUCCESS"
            })

        group("GROUP 5: REGRESSION VALIDATION")

        check(
            "All 130 regression tests executed",
            executed == EXPECTED_TESTS
        )

        check(
            "No regression failures",
            failures == 0
        )

        check(
            "No regression errors",
            errors == 0
        )

        check(
            "No skipped regression tests",
            skipped == 0
        )

        check(
            "No expected failures",
            expected_failures == 0
        )

        check(
            "No unexpected successes",
            unexpected_successes == 0
        )

        check(
            "All regression tests passed",
            successful == EXPECTED_TESTS
            and result.wasSuccessful()
        )

    except Exception as exc:

        check(
            "Regression execution completed",
            False
        )

        print("[ERROR]", repr(exc))

        test_output.write(
            "\nExecution error: "
            + repr(exc)
            + "\n"
        )

    finally:

        group("GROUP 6: FINAL SAFETY VALIDATION")

        try:

            sources_unchanged = (
                sources_before is not None
                and snapshot_sources()
                == sources_before
            )

            check(
                "Protected sources unchanged",
                sources_unchanged
            )

        except Exception as exc:

            check(
                "Source snapshot verification failed",
                False
            )

            print("[ERROR]", repr(exc))

        try:

            repository_unchanged = (
                repository_before is not None
                and snapshot_repository()
                == repository_before
            )

            check(
                "Official repository unchanged",
                repository_unchanged
            )

        except Exception as exc:

            check(
                "Repository snapshot verification failed",
                False
            )

            print("[ERROR]", repr(exc))

        try:

            lock_unchanged = (
                lock_before is not None
                and snapshot_official_lock()
                == lock_before
            )

            check(
                "Official lock state unchanged",
                lock_unchanged
            )

        except Exception as exc:

            check(
                "Official lock verification failed",
                False
            )

            print("[ERROR]", repr(exc))

    passed_checks = sum(
        item["passed"]
        for item in RESULTS
    )

    failed_checks = (
        len(RESULTS) - passed_checks
    )

    final_result = (
        "PASS"
        if (
            failed_checks == 0
            and len(RESULTS) == 18
            and executed == EXPECTED_TESTS
            and successful == EXPECTED_TESTS
            and sources_unchanged
            and repository_unchanged
            and lock_unchanged
        )
        else "FAIL"
    )

    duration = round(
        time.monotonic() - started,
        6
    )

    unittest_log.write_text(
        test_output.getvalue(),
        encoding="utf-8"
    )

    report = {
        "final_result": final_result,
        "expected_tests": EXPECTED_TESTS,
        "discovered_tests": discovered,
        "executed_tests": executed,
        "passed_tests": successful,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "expected_failures": expected_failures,
        "unexpected_successes": unexpected_successes,
        "validation_checks": len(RESULTS),
        "passed_checks": passed_checks,
        "failed_checks": failed_checks,
        "sources_unchanged": sources_unchanged,
        "repository_unchanged": repository_unchanged,
        "official_lock_unchanged": lock_unchanged,
        "authentication_mode": "SYNTHETIC_MOCKED",
        "test_storage": "TEMPORARY_REPOSITORIES",
        "cross_process_integration_tested": False,
        "duration_seconds": duration,
        "unittest_log": str(unittest_log),
        "checks": RESULTS,
        "test_details": test_details
    }

    report_path.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("=" * 70)
    print("BASELINE REGRESSION TESTING SUMMARY")
    print("=" * 70)

    print("EXPECTED TESTS:", EXPECTED_TESTS)
    print("DISCOVERED TESTS:", discovered)
    print("EXECUTED TESTS:", executed)
    print("PASSED TESTS:", successful)
    print("FAILURES:", failures)
    print("ERRORS:", errors)
    print("SKIPPED:", skipped)

    print("VALIDATION CHECKS:", len(RESULTS))
    print("PASSED CHECKS:", passed_checks)
    print("FAILED CHECKS:", failed_checks)

    print(
        "SOURCES UNCHANGED:",
        sources_unchanged
    )

    print(
        "OFFICIAL REPOSITORY UNCHANGED:",
        repository_unchanged
    )

    print(
        "OFFICIAL LOCK UNCHANGED:",
        lock_unchanged
    )

    print("AUTHENTICATION MODE: SYNTHETIC_MOCKED")
    print("TEST STORAGE: TEMPORARY_REPOSITORIES")

    print("CROSS PROCESS INTEGRATION TESTED: NO")

    print("DURATION SECONDS:", duration)
    print("UNITTEST LOG:", unittest_log)
    print("OUTPUT:", report_path)
    print("FINAL RESULT:", final_result)

    print("=" * 70)

    return 0 if final_result == "PASS" else 1


if __name__ == "__main__":

    raise SystemExit(main())
