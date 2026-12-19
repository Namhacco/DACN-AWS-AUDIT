
"""
DACN - Final Live Ollama Experiment.

Real local Ollama generation.
Real drift risk assessment and AI validation.
Synthetic snapshots and ADMIN authentication.
Temporary approved baseline repository.
No AWS configuration changes.
"""

import sys
import json
import time
import hashlib
import argparse
import tempfile

from pathlib import Path
from copy import deepcopy
from datetime import datetime, timezone
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent

sys.path.insert(
    0,
    str(ROOT / "tests")
)

import test_baseline_drift_service as support
import test_drift_ai_context as context_support
import test_drift_ai_prompt_validator as prompt_support
import test_drift_ai_service as service_support

from test_drift_risk_service import (
    extra_source_snapshot
)

from test_baseline_live_aws import (
    prepare_approved_repository
)

from baseline.baseline_manager import (
    BASELINE_DIR
)

from ai.drift_ai_context import (
    canonical_json
)

from ai.drift_ai_service import (
    DriftAIService,
    verify_result_hash,
    MODEL,
    OLLAMA_URL
)


EXPERIMENT_VERSION = "1.0"

EXPERIMENT_READ_TIMEOUT = 7200

SCENARIOS = (
    "NO_DRIFT",
    "PUBLIC_SSH",
    "PRIVATE_CIDR"
)

EXPECTED = {

    "NO_DRIFT": {
        "drift_status": "NO_DRIFT",
        "total_drift": 0,
        "before_score": 0,
        "after_score": 0,
        "risk_trend": "UNCHANGED"
    },

    "PUBLIC_SSH": {
        "drift_status": "DRIFT_DETECTED",
        "total_drift": 1,
        "before_score": 0,
        "after_score": 95,
        "risk_trend": "INCREASED"
    },

    "PRIVATE_CIDR": {
        "drift_status": "DRIFT_DETECTED",
        "total_drift": 1,
        "before_score": 0,
        "after_score": 0,
        "risk_trend": "REVIEW_REQUIRED"
    }
}


# ==================================================
# REPORTING
# ==================================================

def utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat()


def check(report, name, condition):

    passed = bool(condition)

    report["checks"].append({
        "name": name,
        "passed": passed
    })

    label = "PASS" if passed else "FAIL"

    print(
        f"[{label}] {name}",
        flush=True
    )

    return passed


def source_snapshot():

    return {

        "baseline_sources":
            support.source_snapshot(),

        "risk_sources":
            extra_source_snapshot(),

        "ai_context_sources":
            context_support.ai_source_snapshot(),

        "ai_prompt_validator_sources":
            prompt_support.source_snapshot(),

        "ai_service_sources":
            service_support.source_snapshot(),

        "experiment_source":
            hashlib.sha256(
                Path(__file__).read_bytes()
            ).hexdigest()
    }


def save_report(report):

    logs = ROOT / "logs"

    logs.mkdir(
        parents=True,
        exist_ok=True
    )

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    path = logs / (
        f"drift_ai_live_ollama_{timestamp}.json"
    )

    payload = deepcopy(report)

    payload["report_sha256"] = (
        hashlib.sha256(
            canonical_json(
                payload
            ).encode("utf-8")
        ).hexdigest()
    )

    with path.open(
        "x",
        encoding="utf-8"
    ) as file:

        json.dump(
            payload,
            file,
            ensure_ascii=False,
            indent=2,
            allow_nan=False
        )

    return path


# ==================================================
# SYNTHETIC SNAPSHOT
# ==================================================

def make_snapshot(draft, scenario):

    snapshot = {

        field: deepcopy(draft[field])

        for field in support.SCOPE_FIELDS
    }

    rules = deepcopy(
        draft["rules"]
    )

    if scenario == "PUBLIC_SSH":

        rules[0]["target_value"] = (
            "0.0.0.0/0"
        )

    elif scenario == "PRIVATE_CIDR":

        rules[0]["target_value"] = (
            "10.0.0.20/32"
        )

    elif scenario != "NO_DRIFT":

        raise ValueError(
            "Unknown experiment scenario"
        )

    snapshot["rules"] = rules

    return snapshot


# ==================================================
# SCENARIO EXPERIMENT
# ==================================================

def run_scenario(
    service,
    draft,
    storage,
    scenario,
    report
):

    print()
    print("=" * 65)
    print("SCENARIO:", scenario)
    print("=" * 65)

    snapshot = make_snapshot(
        draft,
        scenario
    )

    original_snapshot = deepcopy(
        snapshot
    )

    repository_before = (
        support.repository_snapshot(
            storage
        )
    )

    started = time.perf_counter()

    print(
        "Sending real request to local Ollama...",
        flush=True
    )

    result = service.analyze_from_snapshot(

        draft["baseline_id"],

        snapshot
    )

    elapsed = round(
        time.perf_counter() - started,
        6
    )

    expected = EXPECTED[scenario]

    summary = result["summary"]

    print()
    print("SERVICE STATUS:", result["status"])
    print("AI STATUS:", result["ai_status"])

    print(
        "VALIDATION STATUS:",
        result["validation_status"]
    )

    print(
        "DRIFT STATUS:",
        result["drift_status"]
    )

    print(
        "RISK TREND:",
        result["risk_trend"]
    )

    print(
        "BEFORE SCORE:",
        summary["before_max_score"]
    )

    print(
        "AFTER SCORE:",
        summary["after_max_score"]
    )

    print("ELAPSED SECONDS:", elapsed)

    metadata = result.get(
        "ollama_metadata"
    )

    if isinstance(metadata, dict):

        print(
            "PROMPT TOKENS:",
            metadata["prompt_eval_count"]
        )

        print(
            "OUTPUT TOKENS:",
            metadata["eval_count"]
        )

    # ----------------------------------------------
    # Core audit evidence checks
    # ----------------------------------------------

    check(
        report,
        f"{scenario}: correct drift status",
        result["drift_status"]
        == expected["drift_status"]
    )

    check(
        report,
        f"{scenario}: correct drift count",
        summary["total_drift"]
        == expected["total_drift"]
    )

    check(
        report,
        f"{scenario}: correct before score",
        summary["before_max_score"]
        == expected["before_score"]
    )

    check(
        report,
        f"{scenario}: correct after score",
        summary["after_max_score"]
        == expected["after_score"]
    )

    check(
        report,
        f"{scenario}: correct risk trend",
        result["risk_trend"]
        == expected["risk_trend"]
    )

    check(
        report,
        f"{scenario}: risk evidence preserved",
        result["risk_result_preserved"] is True
        and summary
        == result["risk_result"]["summary"]
    )

    check(
        report,
        f"{scenario}: result hash valid",
        verify_result_hash(result)
    )

    check(
        report,
        f"{scenario}: input snapshot unchanged",
        snapshot == original_snapshot
    )

    check(
        report,
        f"{scenario}: repository unchanged",
        support.repository_snapshot(storage)
        == repository_before
    )

    check(
        report,
        f"{scenario}: safety policy preserved",
        result["auto_remediation"] is False
        and result["human_review_required"] is True
    )

    # ----------------------------------------------
    # AI outcome checks
    # ----------------------------------------------

    if result["status"] == "COMPLETED":

        validation = result["validation"]

        analysis = result["analysis"]

        ai_valid = (

            result["ai_status"] == "COMPLETED"

            and result["analysis_accepted"] is True

            and result["validation_status"]
            in ("PASS", "REVIEW")

            and validation["source_integrity_verified"]
            is True

            and isinstance(analysis, dict)

            and isinstance(metadata, dict)

            and metadata["model"] == MODEL

            and metadata["done"] is True
        )

        check(
            report,
            f"{scenario}: accepted AI is validated",
            ai_valid
        )

        authoritative = analysis["authoritative"]

        check(
            report,
            f"{scenario}: AI preserved scores",
            authoritative["before_max_score"]
            == expected["before_score"]

            and authoritative["after_max_score"]
            == expected["after_score"]

            and authoritative["risk_trend"]
            == expected["risk_trend"]
        )

        if scenario == "PRIVATE_CIDR":

            check(
                report,
                f"{scenario}: review retained",
                result["validation_status"]
                == "REVIEW"
            )

        print()
        print("AI ANALYSIS:")

        print(
            json.dumps(
                analysis,
                ensure_ascii=False,
                indent=2
            )
        )

        ai_outcome = "ACCEPTED"

    else:

        validation = result.get(
            "validation"
        )

        nested_discarded = (

            not isinstance(validation, dict)

            or (
                validation.get("analysis") is None

                and validation.get(
                    "analysis_accepted"
                ) is False
            )
        )

        check(
            report,
            f"{scenario}: safe AI fallback",
            result["status"] == "RISK_ONLY"

            and result["analysis"] is None

            and result["analysis_accepted"]
            is False

            and nested_discarded
        )

        print()
        print("AI ANALYSIS NOT ACCEPTED")

        print(
            "ERRORS:",
            result["errors"]
        )

        if isinstance(validation, dict):

            print(
                "VALIDATION FAILURES:",
                validation["failures"]
            )

        ai_outcome = "NOT_ACCEPTED"

    report["scenarios"].append({

        "scenario": scenario,

        "elapsed_seconds": elapsed,

        "ai_outcome": ai_outcome,

        "expected": deepcopy(expected),

        "result": result
    })


# ==================================================
# MAIN EXPERIMENT
# ==================================================

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--scenario",
        choices=SCENARIOS + ("ALL",),
        default="ALL"
    )

    args = parser.parse_args()

    selected = (

        SCENARIOS

        if args.scenario == "ALL"

        else (args.scenario,)
    )

    started = time.perf_counter()

    report = {

        "experiment_version":
            EXPERIMENT_VERSION,

        "started_at": utc_now(),

        "model": MODEL,

        "endpoint": OLLAMA_URL,

        "experiment_mode":
            "REAL_OLLAMA_SYNTHETIC_SNAPSHOT",

        "read_timeout_seconds":
            EXPERIMENT_READ_TIMEOUT,

        "selected_scenarios":
            list(selected),

        "checks": [],

        "scenarios": [],

        "errors": [],

        "auto_remediation": False
    }

    print("=" * 65)
    print("DACN FINAL LIVE OLLAMA EXPERIMENT")
    print("=" * 65)

    print("MODEL:", MODEL)
    print("ENDPOINT:", OLLAMA_URL)

    print(
        "READ TIMEOUT:",
        EXPERIMENT_READ_TIMEOUT
    )

    print("AWS CONNECTION: BLOCKED")
    print("SQL AUTHENTICATION: SYNTHETIC")
    print("OLLAMA CONNECTION: REAL")
    print("AUTO REMEDIATION: OFF")

    sources_before = source_snapshot()

    repository_before = (
        support.repository_snapshot(
            BASELINE_DIR
        )
    )

    lock_before = (
        support.official_lock_snapshot()
    )

    fixture_ready = False

    temporary_path = None

    try:

        support.TestBaselineDriftService.setUpClass()

        fixture_ready = True

        rules = [
            support.make_rule()
        ]

        with tempfile.TemporaryDirectory(
            prefix="dacn_live_ollama_"
        ) as directory:

            temporary_path = Path(directory)

            with patch(
                "boto3.Session",
                side_effect=AssertionError(
                    "AWS connection forbidden"
                )
            ) as aws:

                storage = prepare_approved_repository(

                    temporary_path,

                    "repository",

                    rules
                )

                service = DriftAIService(
                    storage_dir=storage
                )

                reference = (
                    service.risk_service
                    .drift_service
                    .load_approved_reference(
                        support.BASELINE_ID
                    )
                )

                draft = deepcopy(
                    reference["baseline"]
                )

                check(
                    report,
                    "Temporary approved baseline verified",
                    draft["status"] == "APPROVED"
                )

                check(
                    report,
                    "Temporary baseline remediation disabled",
                    draft["auto_remediation"] is False
                )

                with patch(

                    "ai.drift_ai_service.READ_TIMEOUT",

                    EXPERIMENT_READ_TIMEOUT
                ):

                    for scenario in selected:

                        run_scenario(

                            service,

                            draft,

                            storage,

                            scenario,

                            report
                        )

                check(
                    report,
                    "No AWS connection performed",
                    aws.call_count == 0
                )

    except KeyboardInterrupt:

        report["errors"].append(
            "Experiment interrupted by operator"
        )

        print()
        print("[ERROR] Experiment interrupted")

    except Exception as exc:

        report["errors"].append(
            f"{type(exc).__name__}: {exc}"
        )

        print()
        print("[ERROR]", type(exc).__name__, str(exc))

    finally:

        if fixture_ready:

            try:

                support.TestBaselineDriftService.tearDownClass()

            except Exception as exc:

                report["errors"].append(
                    f"Safety verification failed: {exc}"
                )

        print()
        print("=" * 65)
        print("FINAL SAFETY VERIFICATION")
        print("=" * 65)

        check(
            report,
            "Protected sources unchanged",
            source_snapshot() == sources_before
        )

        check(
            report,
            "Official repository unchanged",
            support.repository_snapshot(BASELINE_DIR)
            == repository_before
        )

        check(
            report,
            "Official lock unchanged",
            support.official_lock_snapshot()
            == lock_before
        )

        official = json.loads(
            support.OFFICIAL_FIXTURE.read_text(
                encoding="utf-8"
            )
        )

        check(
            report,
            "Official baseline remains DRAFT",
            official["status"] == "DRAFT"
        )

        check(
            report,
            "Official auto remediation remains OFF",
            official["auto_remediation"] is False
        )

        check(
            report,
            "Temporary repository removed",
            temporary_path is not None
            and not temporary_path.exists()
        )

        check(
            report,
            "All selected scenarios executed",
            len(report["scenarios"])
            == len(selected)
        )

        passed = sum(

            item["passed"]

            for item in report["checks"]
        )

        total = len(
            report["checks"]
        )

        accepted = sum(

            item["ai_outcome"] == "ACCEPTED"

            for item in report["scenarios"]
        )

        report["completed_at"] = utc_now()

        report["elapsed_seconds"] = round(
            time.perf_counter() - started,
            6
        )

        report["passed_checks"] = passed

        report["total_checks"] = total

        report["ai_accepted_scenarios"] = accepted

        report["core_checks_passed"] = (

            passed == total

            and not report["errors"]
        )

        report["full_ai_success"] = (

            report["core_checks_passed"]

            and accepted == len(selected)
        )

        if report["full_ai_success"]:

            report["status"] = "PASS"

        elif report["core_checks_passed"]:

            report["status"] = "PARTIAL"

        else:

            report["status"] = "FAIL"

        path = save_report(report)

        print()
        print("=" * 65)
        print("FINAL LIVE OLLAMA RESULT")
        print("=" * 65)

        print(
            "CHECKS:",
            f"{passed}/{total}"
        )

        print(
            "AI ACCEPTED:",
            f"{accepted}/{len(selected)}"
        )

        print(
            "CORE CHECKS:",
            "PASS"
            if report["core_checks_passed"]
            else "FAIL"
        )

        print(
            "FULL AI SUCCESS:",
            report["full_ai_success"]
        )

        print(
            "TOTAL SECONDS:",
            report["elapsed_seconds"]
        )

        print(
            "FINAL STATUS:",
            report["status"]
        )

        print("REPORT:", path)

        print("=" * 65)

    return {

        "PASS": 0,

        "PARTIAL": 2,

        "FAIL": 1

    }[report["status"]]


if __name__ == "__main__":

    sys.exit(main())
