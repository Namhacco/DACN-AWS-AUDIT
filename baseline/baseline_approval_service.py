"""
Authenticated Security Baseline approval service.

This module coordinates application authentication,
authorization and Baseline Manager approval.

No AWS resource modifications are performed here.
"""

import hmac
import re
import uuid

from pathlib import Path

from baseline.baseline_manager import (
    BaselineManager,
    BaselineError
)

from web.web_auth import authenticate_user



from contextlib import contextmanager

from baseline.baseline_repository_lock import (
    RepositoryLockError,
    RepositoryLockTimeout,
    repository_lock
)


@contextmanager
def _approval_repository_guard(storage_dir):

    try:

        with repository_lock(
            storage_dir,
            timeout=30.0
        ) as repository:

            yield repository

    except RepositoryLockTimeout as exc:

        raise ApprovalServiceError(
            "Approval repository lock timed out"
        ) from exc

    except RepositoryLockError as exc:

        raise ApprovalServiceError(
            "Approval repository lock failed"
        ) from exc





class ApprovalServiceError(BaselineError):
    """Base approval service error."""


class ApprovalAuthenticationError(ApprovalServiceError):
    """Authentication failed."""


class ApprovalAuthorizationError(ApprovalServiceError):
    """Administrator authorization failed."""


class ApprovalRequestError(ApprovalServiceError):
    """Invalid approval request."""


class BaselineApprovalService:

    SERVICE_VERSION = "1.0"

    EXPECTED_ACCOUNT = "326204937233"
    EXPECTED_REGION = "ap-southeast-2"

    EXPECTED_RESOURCE = "sg-087e28661b6edf339"
    EXPECTED_RESOURCE_NAME = "dacn-drift-lab-sg"
    EXPECTED_VPC = "vpc-006ac5dce705ddc3e"

    def __init__(self, storage_dir=None):

        # Khoi tao dich vu, khong ket noi AWS hoac SQL.

        self.manager = BaselineManager()

        if storage_dir is None:

            storage_dir = (
                Path(__file__).resolve().parent.parent
                / "data"
                / "baselines"
            )

        self.storage_dir = Path(storage_dir)

    def validate_request(
        self,
        baseline_id,
        version,
        expected_draft_hash,
        username,
        password
    ):

        # Kiem tra dau vao truoc khi xac thuc.

        if not isinstance(baseline_id, str):

            raise ApprovalRequestError(
                "Invalid Baseline ID"
            )

        try:

            parsed_id = uuid.UUID(baseline_id)

        except (ValueError, AttributeError):

            raise ApprovalRequestError(
                "Invalid Baseline ID"
            ) from None

        if str(parsed_id) != baseline_id:

            raise ApprovalRequestError(
                "Baseline ID must be canonical"
            )

        if type(version) is not int or version < 1:

            raise ApprovalRequestError(
                "Invalid Baseline version"
            )

        if (
            not isinstance(expected_draft_hash, str)
            or re.fullmatch(
                r"[0-9a-f]{64}",
                expected_draft_hash
            ) is None
            or expected_draft_hash == "0" * 64
        ):

            raise ApprovalRequestError(
                "Invalid reviewed SHA256"
            )

        if (
            not isinstance(username, str)
            or not username.strip()
            or len(username) > 256
        ):

            raise ApprovalRequestError(
                "Invalid authentication input"
            )

        if (
            not isinstance(password, str)
            or not password
            or len(password) > 4096
        ):

            raise ApprovalRequestError(
                "Invalid authentication input"
            )

        return True

    def authenticate_admin(self, username, password):

        # Tai su dung he thong xac thuc hien tai.
        # Khong chap nhan role tu nguoi gui yeu cau.

        try:

            user = authenticate_user(
                username,
                password
            )

        except Exception:

            raise ApprovalAuthenticationError(
                "Authentication service unavailable"
            ) from None

        if user is None:

            raise ApprovalAuthenticationError(
                "Authentication failed"
            )

        if not isinstance(user, dict):

            raise ApprovalAuthenticationError(
                "Invalid authentication response"
            )

        required_fields = {
            "user_id",
            "username",
            "full_name",
            "role"
        }

        if not required_fields.issubset(user):

            raise ApprovalAuthenticationError(
                "Incomplete authentication response"
            )

        if user["role"] != "ADMIN":

            raise ApprovalAuthorizationError(
                "Administrator role required"
            )

        if (
            type(user["user_id"]) is not int
            or user["user_id"] < 1
        ):

            raise ApprovalAuthenticationError(
                "Invalid authenticated user ID"
            )

        if (
            not isinstance(user["username"], str)
            or not user["username"].strip()
            or len(user["username"]) > 256
        ):

            raise ApprovalAuthenticationError(
                "Invalid authenticated username"
            )

        if (
            user["username"].strip().casefold()
            != username.strip().casefold()
        ):

            raise ApprovalAuthenticationError(
                "Authenticated identity mismatch"
            )

        # Chi tra ve cac truong can thiet.
        # Khong luu password hoac PasswordHash.

        return {
            "user_id": user["user_id"],
            "username": user["username"],
            "role": user["role"]
        }

    def validate_draft(
        self,
        baseline_id,
        version,
        expected_draft_hash
    ):

        # Chi cho phep Baseline thuoc Lab da xac dinh.

        draft = self.manager.load_baseline(
            baseline_id,
            version,
            self.storage_dir
        )

        self.manager.validate_storage_baseline(draft)

        if draft["status"] != "DRAFT":

            raise ApprovalRequestError(
                "Baseline must be DRAFT"
            )

        if (
            draft["baseline_id"] != baseline_id
            or draft["version"] != version
        ):

            raise ApprovalRequestError(
                "Baseline identity mismatch"
            )

        if (
            draft["account_id"] != self.EXPECTED_ACCOUNT
            or draft["region"] != self.EXPECTED_REGION
            or draft["resource_type"] != "SECURITY_GROUP"
            or draft["resource_id"] != self.EXPECTED_RESOURCE
            or draft["resource_name"] != self.EXPECTED_RESOURCE_NAME
            or draft["vpc_id"] != self.EXPECTED_VPC
        ):

            raise ApprovalRequestError(
                "Baseline outside approved Lab scope"
            )

        if draft["auto_remediation"] is not False:

            raise ApprovalRequestError(
                "Auto remediation must remain disabled"
            )

        if (
            draft["approved_by"] is not None
            or draft["approved_at"] is not None
        ):

            raise ApprovalRequestError(
                "Unexpected approval metadata"
            )

        if not self.manager.verify_content_hash(draft):

            raise ApprovalRequestError(
                "Baseline integrity verification failed"
            )

        if not hmac.compare_digest(
            draft["content_sha256"],
            expected_draft_hash
        ):

            raise ApprovalRequestError(
                "Reviewed Baseline SHA256 mismatch"
            )

        self.manager.validate_version_chain(
            baseline_id,
            self.storage_dir
        )

        latest = self.manager.get_latest_version(
            baseline_id,
            self.storage_dir
        )

        if latest != version:

            raise ApprovalRequestError(
                "Only latest Baseline version can be approved"
            )

        approved_versions = (
            self.manager.list_approved_versions(
                baseline_id,
                self.storage_dir
            )
        )

        if version in approved_versions:

            raise ApprovalRequestError(
                "Baseline version already approved"
            )

        return draft

    def approve(
        self,
        baseline_id,
        version,
        expected_draft_hash,
        username,
        password
    ):

        # Xac thuc va phe duyet qua cung mot dich vu.

        self.validate_request(
            baseline_id,
            version,
            expected_draft_hash,
            username,
            password
        )

        with _approval_repository_guard(self.storage_dir) as repository:

            user = self.authenticate_admin(
                username,
                password
            )

            draft = self.validate_draft(
                baseline_id,
                version,
                expected_draft_hash
            )

            approval_path = self.manager.save_approval(
                baseline_id=baseline_id,
                version=version,
                approved_by=user["username"],
                approver_role=user["role"],
                expected_draft_hash=expected_draft_hash,
                storage_dir=repository
            )

            # Doc lai bang chung sau khi luu.

            evidence = self.manager.load_approval(
                baseline_id,
                version,
                repository
            )

            approved = self.manager.get_approved_baseline(
                baseline_id,
                version,
                repository
            )

            if (
                evidence["approved_by"] != user["username"]
                or evidence["draft_sha256"] != expected_draft_hash
                or approved["status"] != "APPROVED"
                or approved["rules"] != draft["rules"]
                or approved["auto_remediation"] is not False
            ):

                raise ApprovalServiceError(
                    "Post-approval verification failed"
                )

            if self.manager.load_baseline(
                baseline_id,
                version,
                repository
            ) != draft:

                raise ApprovalServiceError(
                    "Original draft changed unexpectedly"
                )

            return {
                "baseline_id": baseline_id,
                "version": version,
                "status": "APPROVED",
                "approval_id": evidence["approval_id"],
                "approved_by": user["username"],
                "approved_by_user_id": user["user_id"],
                "approved_at": evidence["approved_at"],
                "draft_sha256": evidence["draft_sha256"],
                "approved_sha256": evidence["approved_sha256"],
                "evidence_sha256": evidence["evidence_sha256"],
                "approval_path": str(approval_path),
                "auto_remediation": False
            }
