
"""
DACN - Live AWS Security Group Drift Detection.

Read-only AWS collection.
Verified approved baseline comparison.
No automatic remediation.
"""

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json

from baseline.baseline_manager import (
    BaselineManager,
    BaselineError
)

from baseline.baseline_drift_service import (
    BaselineDriftService,
    DriftServiceError
)


LIVE_DRIFT_VERSION = "1.0"

SCOPE_FIELDS = (
    "account_id",
    "region",
    "resource_type",
    "resource_id",
    "resource_name",
    "vpc_id"
)


class LiveDriftError(BaselineError):
    pass


class BaselineLiveDrift:

    def __init__(self, storage_dir=None):

        self.manager = BaselineManager()

        self.service = BaselineDriftService(
            storage_dir=storage_dir
        )

    @staticmethod
    def calculate_snapshot_hash(snapshot):

        payload = json.dumps(
            snapshot,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False
        ).encode("utf-8")

        return hashlib.sha256(
            payload
        ).hexdigest()

    def collect_current_snapshot(self, approved):

        # Collect only the approved Lab Security Group.

        try:

            collected = (
                self.manager.collect_security_group(
                    approved["resource_id"]
                )
            )

            # Reuse existing collection validation.
            # The temporary draft exists only in memory.
            # It is never saved or approved.

            validated = self.manager.create_draft(
                collected_data=collected,
                baseline_name="Live Drift Snapshot",
                created_by="drift-collector"
            )

        except Exception as exc:

            raise LiveDriftError(
                "AWS collection or validation failed"
            ) from exc

        snapshot = {
            field: validated[field]
            for field in SCOPE_FIELDS
        }

        snapshot["rules"] = deepcopy(
            validated["rules"]
        )

        for field in SCOPE_FIELDS:

            if snapshot[field] != approved[field]:

                raise LiveDriftError(
                    "Collected resource scope mismatch: "
                    + field
                )

        try:

            self.service.validate_current_snapshot(
                snapshot,
                approved
            )

        except DriftServiceError as exc:

            raise LiveDriftError(
                "Invalid live snapshot"
            ) from exc

        collection = {
            "collection_mode": collected[
                "collection_mode"
            ],
            "identity_arn": collected[
                "identity_arn"
            ],
            "profile": collected["profile"],
            "collection_started_at": collected[
                "collection_started_at"
            ],
            "collection_completed_at": collected[
                "collection_completed_at"
            ],
            "inbound_count": collected[
                "inbound_count"
            ],
            "outbound_count": collected[
                "outbound_count"
            ],
            "total_rules": collected[
                "total_rules"
            ],
            "attached_interface_count": collected[
                "attached_interface_count"
            ]
        }

        return {
            "snapshot": snapshot,
            "collection": collection
        }

    def detect_live(self, baseline_id):

        # Verify approval before connecting to AWS.

        try:

            reference = (
                self.service.load_approved_reference(
                    baseline_id
                )
            )

        except DriftServiceError as exc:

            raise LiveDriftError(
                "Verified approved baseline required"
            ) from exc

        approved = reference["baseline"]

        # Read current AWS configuration.

        collected = self.collect_current_snapshot(
            approved
        )

        snapshot = collected["snapshot"]

        collection = collected["collection"]

        snapshot_sha256 = (
            self.calculate_snapshot_hash(
                snapshot
            )
        )

        # Compare with the verified approved baseline.

        try:

            result = (
                self.service.detect_from_snapshot(
                    baseline_id,
                    snapshot
                )
            )

        except DriftServiceError as exc:

            raise LiveDriftError(
                "Live drift comparison failed"
            ) from exc

        # Reject approval changes during collection.

        if (
            result["baseline_version"]
            != approved["version"]
        ):

            raise LiveDriftError(
                "Approved version changed during collection"
            )

        for field in (
            "approval_id",
            "draft_sha256",
            "approved_sha256",
            "evidence_sha256"
        ):

            if result[field] != reference[field]:

                raise LiveDriftError(
                    "Approved reference changed during collection"
                )

        # Verify snapshot integrity.

        if (
            self.calculate_snapshot_hash(snapshot)
            != snapshot_sha256
        ):

            raise LiveDriftError(
                "Snapshot integrity verification failed"
            )

        # Enrich the existing drift result.

        result["live_drift_version"] = (
            LIVE_DRIFT_VERSION
        )

        result["detection_mode"] = "LIVE_AWS"

        result["collection"] = collection

        result["snapshot_sha256"] = (
            snapshot_sha256
        )

        result["completed_at"] = datetime.now(
            timezone.utc
        ).isoformat()

        result["auto_remediation"] = False

        return result


if __name__ == "__main__":

    print("=" * 65)
    print("DACN LIVE AWS DRIFT DETECTION")
    print("=" * 65)

    detector = BaselineLiveDrift()

    print("MODULE VERSION:", LIVE_DRIFT_VERSION)
    print("APPROVED BASELINE REQUIRED: YES")
    print("LIVE AWS COLLECTION: SUPPORTED")
    print("AWS RESOURCE SCOPE VALIDATION: SUPPORTED")
    print("SNAPSHOT SHA256: SUPPORTED")
    print("APPROVAL CHANGE DETECTION: SUPPORTED")
    print("AWS ACCESS MODE: READ ONLY")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
