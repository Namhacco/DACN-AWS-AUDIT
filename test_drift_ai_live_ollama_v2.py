
"""
DACN - Final Live Ollama V2 Experiment.

Reuse the original experiment conditions.
Preserve V1 source and reports.
"""

import sys

from unittest.mock import patch

import test_drift_ai_live_ollama as experiment

from ai.drift_ai_service_v2 import (
    DriftAIServiceV2
)


def main():

    original_save_report = experiment.save_report

    def save_v2_report(report):

        report["experiment_version"] = "2.0"

        report["ai_service_version"] = "2.0"

        report["ai_analysis_mode"] = (
            "DETERMINISTIC_EVIDENCE_ASSEMBLY"
        )

        report["structured_output_mode"] = (
            "JSON_SCHEMA"
        )

        report["read_timeout_seconds"] = 180

        return original_save_report(report)

    print("=" * 65)
    print("DACN LIVE OLLAMA V2 EXPERIMENT")
    print("=" * 65)

    print("AI SERVICE VERSION: 2.0")
    print("STRUCTURED OUTPUT: JSON SCHEMA")
    print("EVIDENCE ASSEMBLY: ENABLED")
    print("READ TIMEOUT: 180")
    print("SERVICE V1: PRESERVED")
    print("AUTO REMEDIATION: OFF")

    with patch.object(

        experiment,

        "DriftAIService",

        DriftAIServiceV2

    ):

        with patch.object(

            experiment,

            "EXPERIMENT_VERSION",

            "2.0"

        ):

            with patch.object(

                experiment,

                "EXPERIMENT_READ_TIMEOUT",

                180

            ):

                with patch.object(

                    experiment,

                    "save_report",

                    side_effect=save_v2_report

                ):

                    with patch(

                        "ai.drift_ai_service_v2.READ_TIMEOUT",

                        180

                    ):

                        return experiment.main()


if __name__ == "__main__":

    sys.exit(main())
