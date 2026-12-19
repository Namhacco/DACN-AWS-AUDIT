
"""
DACN - Baseline Web Management API.

Read-only repository access.
ADMIN authentication required.
No AWS configuration changes.
"""

import re

from pathlib import Path
from uuid import UUID

from flask import (
    Blueprint,
    jsonify,
    session,
    current_app
)

from baseline.baseline_manager import (
    BaselineManager,
    BASELINE_DIR
)

from baseline.baseline_repository_lock import (
    repository_lock
)


WEB_BASELINE_VERSION = "1.0"

baseline_bp = Blueprint(
    "baseline_web",
    __name__
)

BASELINE_FILE_PATTERN = re.compile(
    r"^([0-9a-f-]{36})_v([1-9][0-9]*)\.json$"
)


# ==================================================
# RESPONSE HELPERS
# ==================================================

def success_response(data):

    return jsonify({
        "status": "SUCCESS",
        "data": data
    })


def error_response(message, status_code):

    return jsonify({
        "status": "ERROR",
        "message": message
    }), status_code


# ==================================================
# ACCESS CONTROL
# ==================================================

@baseline_bp.before_request
def require_baseline_admin():

    if not session.get("user_id"):

        return error_response(
            "Bạn chưa đăng nhập.",
            401
        )

    if session.get("role") != "ADMIN":

        return error_response(
            "Bạn không có quyền quản lý Baseline.",
            403
        )


# ==================================================
# REPOSITORY CONFIGURATION
# ==================================================

def get_storage_dir():

    return Path(
        current_app.config.get(
            "BASELINE_STORAGE_DIR",
            BASELINE_DIR
        )
    )


def validate_baseline_id(baseline_id):

    if not isinstance(baseline_id, str):

        raise ValueError(
            "Invalid Baseline ID"
        )

    try:

        parsed = UUID(baseline_id)

    except ValueError as exc:

        raise ValueError(
            "Invalid Baseline ID"
        ) from exc

    if str(parsed) != baseline_id:

        raise ValueError(
            "Non-canonical Baseline ID"
        )

    return baseline_id


# ==================================================
# BASELINE INVENTORY
# ==================================================

def discover_baseline_ids(storage_dir):

    baseline_ids = set()

    for path in storage_dir.iterdir():

        if path.is_symlink():

            raise ValueError(
                "Repository contains symbolic link"
            )

        if path.suffix.lower() != ".json":

            continue

        if not path.is_file():

            raise ValueError(
                "Invalid repository entry"
            )

        match = BASELINE_FILE_PATTERN.fullmatch(
            path.name
        )

        if match is None:

            raise ValueError(
                "Invalid Baseline filename"
            )

        baseline_id = validate_baseline_id(
            match.group(1)
        )

        baseline_ids.add(baseline_id)

    return sorted(baseline_ids)


# ==================================================
# VERIFIED BASELINE DETAILS
# ==================================================

def load_baseline_details(
    manager,
    baseline_id,
    storage_dir
):

    validate_baseline_id(baseline_id)

    versions = manager.list_baseline_versions(

        baseline_id,

        storage_dir=storage_dir
    )

    if not versions:

        return None

    manager.validate_version_chain(

        baseline_id,

        storage_dir=storage_dir
    )

    approved_versions = set(

        manager.list_approved_versions(

            baseline_id,

            storage_dir=storage_dir
        )
    )

    if not approved_versions.issubset(
        set(versions)
    ):

        raise ValueError(
            "Invalid approval version inventory"
        )

    records = []

    for version in versions:

        baseline = manager.load_baseline(

            baseline_id,

            version,

            storage_dir=storage_dir
        )

        if not manager.verify_content_hash(
            baseline
        ):

            raise ValueError(
                "Baseline content hash mismatch"
            )

        if baseline["auto_remediation"] is not False:

            raise ValueError(
                "Unsafe remediation state"
            )

        approval = None

        if version in approved_versions:

            approval = manager.load_approval(

                baseline_id,

                version,

                storage_dir=storage_dir
            )

            approved_baseline = approval[
                "approved_baseline"
            ]

            if approved_baseline["status"] != "APPROVED":

                raise ValueError(
                    "Invalid approved status"
                )

            if approved_baseline["auto_remediation"] is not False:

                raise ValueError(
                    "Unsafe approved remediation state"
                )

            if not manager.verify_content_hash(
                approved_baseline
            ):

                raise ValueError(
                    "Approved content hash mismatch"
                )

            effective_baseline = approved_baseline

        else:

            if baseline["status"] == "APPROVED":

                raise ValueError(
                    "Missing approval evidence"
                )

            effective_baseline = baseline

        record = {

            "baseline_id":
                baseline["baseline_id"],

            "baseline_name":
                baseline["baseline_name"],

            "version":
                baseline["version"],

            "previous_version":
                baseline["previous_version"],

            "stored_status":
                baseline["status"],

            "status":
                effective_baseline["status"],

            "account_id":
                baseline["account_id"],

            "region":
                baseline["region"],

            "resource_type":
                baseline["resource_type"],

            "resource_id":
                baseline["resource_id"],

            "resource_name":
                baseline["resource_name"],

            "vpc_id":
                baseline["vpc_id"],

            "created_by":
                baseline["created_by"],

            "created_at":
                baseline["created_at"],

            "approved_by":
                effective_baseline["approved_by"],

            "approved_at":
                effective_baseline["approved_at"],

            "rule_count":
                len(baseline["rules"]),

            "rules":
                baseline["rules"],

            "content_sha256":
                baseline["content_sha256"],

            "approval_verified":
                approval is not None,

            "approval_id":
                approval["approval_id"]
                if approval else None,

            "approved_sha256":
                approval["approved_sha256"]
                if approval else None,

            "evidence_sha256":
                approval["evidence_sha256"]
                if approval else None,

            "integrity":
                "PASS",

            "auto_remediation":
                False
        }

        records.append(record)

    records.sort(
        key=lambda item: item["version"]
    )

    latest = records[-1]

    latest_approved_version = (

        max(approved_versions)

        if approved_versions

        else None
    )

    return {

        "baseline_id": baseline_id,

        "baseline_name":
            latest["baseline_name"],

        "resource_id":
            latest["resource_id"],

        "resource_name":
            latest["resource_name"],

        "region":
            latest["region"],

        "latest_version":
            latest["version"],

        "latest_status":
            latest["status"],

        "latest_approved_version":
            latest_approved_version,

        "version_count":
            len(records),

        "drift_detection_available":
            latest_approved_version is not None,

        "integrity":
            "PASS",

        "versions":
            records,

        "auto_remediation":
            False
    }


# ==================================================
# BASELINE LIST API
# ==================================================

@baseline_bp.route(
    "/api/baselines",
    methods=["GET"]
)
def baselines_api():

    try:

        manager = BaselineManager()

        storage_dir = get_storage_dir()

        items = []

        with repository_lock(
            storage_dir,
            timeout=30.0
        ) as locked_dir:

            baseline_ids = discover_baseline_ids(
                locked_dir
            )

            for baseline_id in baseline_ids:

                details = load_baseline_details(

                    manager,

                    baseline_id,

                    locked_dir
                )

                if details is None:

                    raise ValueError(
                        "Baseline inventory changed"
                    )

                summary = {

                    key: value

                    for key, value in details.items()

                    if key != "versions"
                }

                items.append(summary)

        return success_response({

            "web_baseline_version":
                WEB_BASELINE_VERSION,

            "source":
                "BASELINE_REPOSITORY",

            "total_baselines":
                len(items),

            "total_versions":
                sum(
                    item["version_count"]
                    for item in items
                ),

            "draft_count":
                sum(
                    item["latest_status"] == "DRAFT"
                    for item in items
                ),

            "approved_count":
                sum(
                    item["latest_approved_version"]
                    is not None
                    for item in items
                ),

            "drift_ready_count":
                sum(
                    item["drift_detection_available"]
                    for item in items
                ),

            "repository_integrity":
                "PASS",

            "baselines":
                items,

            "auto_remediation":
                False
        })

    except Exception:

        current_app.logger.exception(
            "Baseline inventory verification failed"
        )

        return error_response(
            "Không thể đọc hoặc kiểm chứng Baseline.",
            500
        )


# ==================================================
# BASELINE DETAIL API
# ==================================================

@baseline_bp.route(
    "/api/baselines/<baseline_id>",
    methods=["GET"]
)
def baseline_detail_api(baseline_id):

    try:

        validate_baseline_id(
            baseline_id
        )

    except ValueError:

        return error_response(
            "Baseline ID không hợp lệ.",
            400
        )

    try:

        manager = BaselineManager()

        storage_dir = get_storage_dir()

        with repository_lock(

            storage_dir,

            timeout=30.0

        ) as locked_dir:

            details = load_baseline_details(

                manager,

                baseline_id,

                locked_dir
            )

        if details is None:

            return error_response(
                "Không tìm thấy Baseline.",
                404
            )

        return success_response(details)

    except Exception:

        current_app.logger.exception(
            "Baseline detail verification failed"
        )

        return error_response(
            "Không thể kiểm chứng chi tiết Baseline.",
            500
        )


# ==================================================
# MODULE INITIALIZATION
# ==================================================

if __name__ == "__main__":

    print("=" * 65)
    print("DACN BASELINE WEB MANAGEMENT API")
    print("=" * 65)

    print("WEB BASELINE VERSION:", WEB_BASELINE_VERSION)
    print("FLASK BLUEPRINT: SUPPORTED")
    print("ADMIN AUTHENTICATION: REQUIRED")
    print("BASELINE INVENTORY: SUPPORTED")
    print("VERSION HISTORY: SUPPORTED")
    print("APPROVAL EVIDENCE: SUPPORTED")
    print("CONTENT HASH VERIFICATION: SUPPORTED")
    print("REPOSITORY LOCK: SUPPORTED")
    print("DATA ACCESS: READ-ONLY")
    print("AUTO REMEDIATION: OFF")
    print("AWS CONNECTION: NOT PERFORMED")
    print("SQL CONNECTION: NOT PERFORMED")
    print("MODULE INITIALIZATION: PASS")

    print("=" * 65)
