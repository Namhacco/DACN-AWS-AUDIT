
"""
DACN - Approved Baseline Drift Detection Service.

Read-only comparison against verified approval evidence.
No automatic remediation or AWS configuration changes.
"""

from copy import deepcopy
from datetime import datetime, timezone
from uuid import uuid4

from baseline.baseline_manager import (
    BASELINE_DIR,
    BaselineManager,
    BaselineError
)

from baseline.baseline_repository_lock import (
    repository_lock,
    RepositoryLockError
)

from baseline.baseline_drift_detector import (
    BaselineDriftDetector,
    DriftDetectionError
)


DRIFT_SERVICE_VERSION = "1.0"


class DriftServiceError(BaselineError):
    pass


class BaselineDriftService:

    def __init__(self, storage_dir=None):

        self.manager = BaselineManager()

        self.detector = BaselineDriftDetector()

        self.storage_dir = (
            BASELINE_DIR
            if storage_dir is None
            else storage_dir
        )

    def load_approved_reference(
        self,
        baseline_id
    ):

        try:

            with repository_lock(
                self.storage_dir,
                timeout=30.0
            ) as repository:

                version = (
                    self.manager
                    .get_latest_approved_version(
                        baseline_id,
                        storage_dir=repository
                    )
                )

                if version is None:

                    raise DriftServiceError(
                        "No approved baseline available"
                    )

                evidence = (
                    self.manager.load_approval(
                        baseline_id,
                        version,
                        storage_dir=repository
                    )
                )

                approved = deepcopy(
                    evidence["approved_baseline"]
                )

                if approved["status"] != "APPROVED":

                    raise DriftServiceError(
                        "Approved baseline required"
                    )

                if (
                    approved["auto_remediation"]
                    is not False
                ):

                    raise DriftServiceError(
                        "Auto remediation must be disabled"
                    )

                if not self.manager.verify_content_hash(
                    approved
                ):

                    raise DriftServiceError(
                        "Approved baseline hash mismatch"
                    )

                if (
                    approved["content_sha256"]
                    != evidence["approved_sha256"]
                ):

                    raise DriftServiceError(
                        "Approval evidence hash mismatch"
                    )

                self.detector.validate_rules(
                    approved["rules"]
                )

                return {
                    "baseline": approved,
                    "approval_id": evidence[
                        "approval_id"
                    ],
                    "draft_sha256": evidence[
                        "draft_sha256"
                    ],
                    "approved_sha256": evidence[
                        "approved_sha256"
                    ],
                    "evidence_sha256": evidence[
                        "evidence_sha256"
                    ]
                }

        except DriftServiceError:
            raise

        except (
            BaselineError,
            RepositoryLockError,
            DriftDetectionError
        ) as exc:

            raise DriftServiceError(
                "Cannot load verified approved baseline: "
                + str(exc)
            ) from exc

    def validate_current_snapshot(
        self,
        snapshot,
        approved
    ):

        if not isinstance(snapshot, dict):

            raise DriftServiceError(
                "Current snapshot must be a dictionary"
            )

        scope_fields = (
            "account_id",
            "region",
            "resource_type",
            "resource_id",
            "resource_name",
            "vpc_id"
        )

        for field in scope_fields:

            if snapshot.get(field) != approved[field]:

                raise DriftServiceError(
                    "Current snapshot scope mismatch: "
                    + field
                )

        if "rules" not in snapshot:

            raise DriftServiceError(
                "Current snapshot rules are required"
            )

        try:

            self.detector.validate_rules(
                snapshot["rules"]
            )

        except DriftDetectionError as exc:

            raise DriftServiceError(
                "Invalid current snapshot rules"
            ) from exc

        return True

    def detect_from_snapshot(
        self,
        baseline_id,
        current_snapshot
    ):

        # Protect caller data from modification.

        snapshot = deepcopy(current_snapshot)

        # Load verified approval evidence.

        reference = self.load_approved_reference(
            baseline_id
        )

        approved = reference["baseline"]

        # Reject snapshots outside approved scope.

        self.validate_current_snapshot(
            snapshot,
            approved
        )

        # Compare normalized security rules.

        try:

            comparison = (
                self.detector.compare_rules(
                    approved["rules"],
                    snapshot["rules"]
                )
            )

        except DriftDetectionError as exc:

            raise DriftServiceError(
                "Drift comparison failed"
            ) from exc

        # Recheck approved reference before returning.

        latest_reference = (
            self.load_approved_reference(
                baseline_id
            )
        )

        if latest_reference != reference:

            raise DriftServiceError(
                "Approved reference changed during detection"
            )

        return {
            "service_version": DRIFT_SERVICE_VERSION,

            "detection_id": str(uuid4()),

            "detected_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "detection_mode": "SNAPSHOT_COMPARISON",

            "baseline_id": approved["baseline_id"],

            "baseline_name": approved[
                "baseline_name"
            ],

            "baseline_version": approved["version"],

            "baseline_status": approved["status"],

            "approval_id": reference["approval_id"],

            "approved_by": approved["approved_by"],

            "approved_at": approved["approved_at"],

            "draft_sha256": reference[
                "draft_sha256"
            ],

            "approved_sha256": reference[
                "approved_sha256"
            ],

            "evidence_sha256": reference[
                "evidence_sha256"
            ],

            "resource": {
                "account_id": approved["account_id"],
                "region": approved["region"],
                "resource_type": approved[
                    "resource_type"
                ],
                "resource_id": approved["resource_id"],
                "resource_name": approved[
                    "resource_name"
                ],
                "vpc_id": approved["vpc_id"]
            },

            "status": comparison["status"],

            "auto_remediation": False,

            "summary": comparison["summary"],

            "unchanged": comparison["unchanged"],

            "added": comparison["added"],

            "removed": comparison["removed"],

            "modified": comparison["modified"]
        }


if __name__ == "__main__":

    print("=" * 65)
    print("DACN APPROVED BASELINE DRIFT SERVICE")
    print("=" * 65)

    service = BaselineDriftService()

    print("SERVICE VERSION:", DRIFT_SERVICE_VERSION)
    print("APPROVED BASELINE REQUIRED: YES")
    print("APPROVAL EVIDENCE VALIDATION: SUPPORTED")
    print("SHA256 VERIFICATION: SUPPORTED")
    print("REPOSITORY LOCK: SUPPORTED")
    print("RESOURCE SCOPE VALIDATION: SUPPORTED")
    print("SNAPSHOT COMPARISON: SUPPORTED")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
