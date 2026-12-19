
"""
DACN - Drift Risk Integration Service.

Integrate verified approved baseline drift detection
with configuration risk assessment.

No AWS configuration changes.
No automatic remediation.
"""

from copy import deepcopy
from datetime import datetime, timezone
from uuid import uuid4

from baseline.baseline_drift_service import (
    BaselineDriftService
)

from baseline.baseline_live_drift import (
    BaselineLiveDrift
)

from audit.drift_risk_assessment import (
    DriftRiskAssessment
)


RISK_SERVICE_VERSION = "1.0"


class DriftRiskServiceError(Exception):
    pass


class DriftRiskService:

    def __init__(self, storage_dir=None):

        self.drift_service = BaselineDriftService(
            storage_dir=storage_dir
        )

        self.live_drift = BaselineLiveDrift(
            storage_dir=storage_dir
        )

        self.risk_engine = DriftRiskAssessment()

    # Verify that the drift result belongs to
    # the latest approved reference.

    def verify_reference(self, drift):

        reference = (
            self.drift_service
            .load_approved_reference(
                drift["baseline_id"]
            )
        )

        approved = reference["baseline"]

        if drift["baseline_status"] != "APPROVED":

            raise DriftRiskServiceError(
                "Approved baseline required"
            )

        if drift["baseline_version"] != approved["version"]:

            raise DriftRiskServiceError(
                "Approved baseline version changed"
            )

        if drift["auto_remediation"] is not False:

            raise DriftRiskServiceError(
                "Auto remediation must be disabled"
            )

        for field in (
            "approval_id",
            "draft_sha256",
            "approved_sha256",
            "evidence_sha256"
        ):

            if drift[field] != reference[field]:

                raise DriftRiskServiceError(
                    "Approval evidence mismatch: "
                    + field
                )

        for field in (
            "account_id",
            "region",
            "resource_type",
            "resource_id",
            "resource_name",
            "vpc_id"
        ):

            if drift["resource"][field] != approved[field]:

                raise DriftRiskServiceError(
                    "Resource scope mismatch: "
                    + field
                )

        return reference

    # Assess an internally generated drift result.

    def _assess_verified_drift(self, drift):

        drift = deepcopy(drift)

        reference = self.verify_reference(drift)

        approved = reference["baseline"]

        before_rules, after_rules = (
            self.risk_engine.reconstruct_rules(
                drift
            )
        )

        # Validate reconstructed baseline rules
        # against the verified approved baseline.

        comparison = (
            self.drift_service.detector.compare_rules(
                approved["rules"],
                before_rules
            )
        )

        if comparison["status"] != "NO_DRIFT":

            raise DriftRiskServiceError(
                "Reconstructed baseline mismatch"
            )

        risk = self.risk_engine.assess_drift(
            drift
        )

        if risk["auto_remediation"] is not False:

            raise DriftRiskServiceError(
                "Invalid risk assessment safety state"
            )

        if risk["detection_id"] != drift["detection_id"]:

            raise DriftRiskServiceError(
                "Detection identity mismatch"
            )

        if (
            risk["summary"]["total_drift"]
            != drift["summary"]["total_drift"]
        ):

            raise DriftRiskServiceError(
                "Drift count mismatch"
            )

        latest_reference = self.verify_reference(
            drift
        )

        if latest_reference != reference:

            raise DriftRiskServiceError(
                "Approved reference changed during assessment"
            )

        return {
            "risk_service_version": (
                RISK_SERVICE_VERSION
            ),

            "assessment_id": str(uuid4()),

            "completed_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "status": "COMPLETED",

            "assessment_status": "PROVISIONAL",

            "detection_id": drift["detection_id"],

            "detection_mode": drift["detection_mode"],

            "baseline_id": drift["baseline_id"],

            "baseline_version": drift[
                "baseline_version"
            ],

            "approval_id": drift["approval_id"],

            "approved_sha256": drift[
                "approved_sha256"
            ],

            "evidence_sha256": drift[
                "evidence_sha256"
            ],

            "snapshot_sha256": drift.get(
                "snapshot_sha256"
            ),

            "resource": deepcopy(
                drift["resource"]
            ),

            "approval_reference_verified": True,

            "drift_status": drift["status"],

            "risk_trend": risk["risk_trend"],

            "modeled_risk_trend": risk[
                "modeled_risk_trend"
            ],

            "requires_context_review": risk[
                "requires_context_review"
            ],

            "summary": deepcopy(
                risk["summary"]
            ),

            "drift_result": drift,

            "risk_assessment": risk,

            "auto_remediation": False,

            "limitations": [
                "Configuration risk assessment only",
                "Risk model remains provisional",
                "Snapshot comparison does not prove AWS provenance",
                "Approval verification is point in time",
                "No automatic remediation"
            ]
        }

    # Snapshot-based assessment.

    def assess_from_snapshot(
        self,
        baseline_id,
        current_snapshot
    ):

        try:

            drift = (
                self.drift_service.detect_from_snapshot(
                    baseline_id,
                    current_snapshot
                )
            )

            return self._assess_verified_drift(
                drift
            )

        except DriftRiskServiceError:

            raise

        except Exception as exc:

            raise DriftRiskServiceError(
                "Snapshot risk assessment failed"
            ) from exc

    # Real AWS read-only assessment.

    def assess_live(self, baseline_id):

        try:

            drift = self.live_drift.detect_live(
                baseline_id
            )

            return self._assess_verified_drift(
                drift
            )

        except DriftRiskServiceError:

            raise

        except Exception as exc:

            raise DriftRiskServiceError(
                "Live AWS risk assessment failed"
            ) from exc


if __name__ == "__main__":

    print("=" * 65)
    print("DACN DRIFT RISK INTEGRATION SERVICE")
    print("=" * 65)

    service = DriftRiskService()

    print("SERVICE VERSION:", RISK_SERVICE_VERSION)
    print("APPROVED BASELINE REQUIRED: YES")
    print("APPROVAL EVIDENCE VERIFICATION: SUPPORTED")
    print("RESOURCE SCOPE VERIFICATION: SUPPORTED")
    print("SNAPSHOT RISK ASSESSMENT: SUPPORTED")
    print("LIVE AWS RISK ASSESSMENT: SUPPORTED")
    print("APPROVAL CHANGE DETECTION: SUPPORTED")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("SQL CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
