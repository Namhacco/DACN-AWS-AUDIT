"""
Unit tests for authenticated Security Baseline approval.

Group A-G: Input validation and rejection safety.
All authentication credentials in this file are synthetic.
"""

import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from baseline.baseline_approval_service import (
    BaselineApprovalService,
    ApprovalRequestError
)


from baseline.baseline_approval_service import (
    ApprovalAuthenticationError,
    ApprovalAuthorizationError
)

AUTH_TARGET = (
    "baseline.baseline_approval_service.authenticate_user"
)


class TestBaselineApprovalService(unittest.TestCase):

    BASELINE_ID = "6cc3b08b-f7f3-4ff1-a27e-49a10bbd2056"

    DRAFT_HASH = (
        "9ab593fc5a33de723958ba9570dc733a"
        "45221500107c95ff2933690f1ae03659"
    )

    def setUp(self):

        # Moi test su dung kho luu tru rieng.

        self.temp = tempfile.TemporaryDirectory(
            prefix="baseline_approval_unit_"
        )

        self.addCleanup(self.temp.cleanup)

        self.storage = Path(self.temp.name)

        self.service = BaselineApprovalService(
            storage_dir=self.storage
        )

        self.request = {
            "baseline_id": self.BASELINE_ID,
            "version": 1,
            "expected_draft_hash": self.DRAFT_HASH,
            "username": "test-admin",
            "password": "synthetic-test-password"
        }

    def assert_valid(self, **changes):

        request = dict(self.request)
        request.update(changes)

        self.assertIs(
            self.service.validate_request(**request),
            True
        )

    def assert_invalid(self, **changes):

        request = dict(self.request)
        request.update(changes)

        with self.assertRaises(ApprovalRequestError):

            self.service.validate_request(**request)

    # GROUP A: VALID REQUESTS

    def test_01_valid_default_request(self):
        self.assert_valid()

    def test_02_valid_version_two(self):
        self.assert_valid(version=2)

    def test_03_valid_alternative_hash(self):
        self.assert_valid(
            expected_draft_hash="a" * 64
        )

    def test_04_valid_username_max_length(self):
        self.assert_valid(username="a" * 256)

    def test_05_valid_password_max_length(self):
        self.assert_valid(password="a" * 4096)

    # GROUP B: BASELINE ID

    def test_06_baseline_id_none(self):
        self.assert_invalid(baseline_id=None)

    def test_07_baseline_id_integer(self):
        self.assert_invalid(baseline_id=123)

    def test_08_baseline_id_empty(self):
        self.assert_invalid(baseline_id="")

    def test_09_baseline_id_invalid_uuid(self):
        self.assert_invalid(
            baseline_id="invalid-uuid"
        )

    def test_10_baseline_id_uppercase(self):
        self.assert_invalid(
            baseline_id=self.BASELINE_ID.upper()
        )

    def test_11_baseline_id_without_hyphens(self):
        self.assert_invalid(
            baseline_id=self.BASELINE_ID.replace("-", "")
        )

    def test_12_baseline_id_braces(self):
        self.assert_invalid(
            baseline_id="{" + self.BASELINE_ID + "}"
        )

    def test_13_baseline_id_path_traversal(self):
        self.assert_invalid(
            baseline_id="../../baseline.json"
        )

    # GROUP C: VERSION

    def test_14_version_none(self):
        self.assert_invalid(version=None)

    def test_15_version_zero(self):
        self.assert_invalid(version=0)

    def test_16_version_negative(self):
        self.assert_invalid(version=-1)

    def test_17_version_string(self):
        self.assert_invalid(version="1")

    def test_18_version_float(self):
        self.assert_invalid(version=1.0)

    def test_19_version_boolean(self):
        self.assert_invalid(version=True)

    # GROUP D: REVIEWED SHA256

    def test_20_hash_none(self):
        self.assert_invalid(
            expected_draft_hash=None
        )

    def test_21_hash_integer(self):
        self.assert_invalid(
            expected_draft_hash=123
        )

    def test_22_hash_empty(self):
        self.assert_invalid(
            expected_draft_hash=""
        )

    def test_23_hash_too_short(self):
        self.assert_invalid(
            expected_draft_hash="a" * 63
        )

    def test_24_hash_too_long(self):
        self.assert_invalid(
            expected_draft_hash="a" * 65
        )

    def test_25_hash_non_hexadecimal(self):
        self.assert_invalid(
            expected_draft_hash="g" * 64
        )

    def test_26_hash_uppercase(self):
        self.assert_invalid(
            expected_draft_hash=self.DRAFT_HASH.upper()
        )

    def test_27_hash_zero(self):
        self.assert_invalid(
            expected_draft_hash="0" * 64
        )

    # GROUP E: USERNAME

    def test_28_username_none(self):
        self.assert_invalid(username=None)

    def test_29_username_integer(self):
        self.assert_invalid(username=123)

    def test_30_username_empty(self):
        self.assert_invalid(username="")

    def test_31_username_whitespace(self):
        self.assert_invalid(username="   ")

    def test_32_username_too_long(self):
        self.assert_invalid(username="a" * 257)

    def test_33_username_boolean(self):
        self.assert_invalid(username=True)

    # GROUP F: PASSWORD

    def test_34_password_none(self):
        self.assert_invalid(password=None)

    def test_35_password_integer(self):
        self.assert_invalid(password=123)

    def test_36_password_empty(self):
        self.assert_invalid(password="")

    def test_37_password_too_long(self):
        self.assert_invalid(password="a" * 4097)

    def test_38_password_boolean(self):
        self.assert_invalid(password=True)

    # GROUP G: REJECTION SAFETY

    def test_39_invalid_request_never_authenticates(self):

        request = dict(self.request)
        request["version"] = 0

        with patch.object(
            self.service,
            "authenticate_admin"
        ) as auth:

            with self.assertRaises(ApprovalRequestError):

                self.service.approve(**request)

            auth.assert_not_called()

        self.assertEqual(
            list(self.storage.rglob("*")),
            []
        )

    def test_40_invalid_request_never_saves_approval(self):

        request = dict(self.request)
        request["expected_draft_hash"] = "invalid"

        with patch.object(
            self.service.manager,
            "save_approval"
        ) as save:

            with patch.object(
                self.service,
                "authenticate_admin"
            ) as auth:

                with self.assertRaises(ApprovalRequestError):

                    self.service.approve(**request)

                auth.assert_not_called()
                save.assert_not_called()

        self.assertEqual(
            list(self.storage.rglob("*")),
            []
        )



    # GROUP H: SUCCESSFUL AUTHENTICATION

    def make_admin(self, **changes):

        user = {
            "user_id": 1,
            "username": "test-admin",
            "full_name": "Synthetic Administrator",
            "role": "ADMIN"
        }

        user.update(changes)

        return user

    def assert_auth_rejected(
        self,
        response,
        expected_error=None
    ):

        if expected_error is None:
            expected_error = ApprovalAuthenticationError

        with patch(
            AUTH_TARGET,
            return_value=response
        ) as auth:

            with self.assertRaises(expected_error):

                self.service.authenticate_admin(
                    self.request["username"],
                    self.request["password"]
                )

            auth.assert_called_once_with(
                self.request["username"],
                self.request["password"]
            )

        self.assertEqual(
            list(self.storage.rglob("*")),
            []
        )

    def test_41_valid_admin(self):

        with patch(
            AUTH_TARGET,
            return_value=self.make_admin()
        ):

            user = self.service.authenticate_admin(
                "test-admin",
                "synthetic-test-password"
            )

        self.assertEqual(user["role"], "ADMIN")
        self.assertEqual(user["user_id"], 1)
        self.assertEqual(user["username"], "test-admin")

    def test_42_authentication_called_once(self):

        with patch(
            AUTH_TARGET,
            return_value=self.make_admin()
        ) as auth:

            self.service.authenticate_admin(
                "test-admin",
                "synthetic-test-password"
            )

            auth.assert_called_once_with(
                "test-admin",
                "synthetic-test-password"
            )

    def test_43_authentication_result_minimal(self):

        with patch(
            AUTH_TARGET,
            return_value=self.make_admin()
        ):

            user = self.service.authenticate_admin(
                "test-admin",
                "synthetic-test-password"
            )

        self.assertEqual(
            set(user),
            {"user_id", "username", "role"}
        )

    def test_44_sensitive_fields_not_returned(self):

        response = self.make_admin(
            password="synthetic-secret",
            password_hash="synthetic-hash"
        )

        with patch(
            AUTH_TARGET,
            return_value=response
        ):

            user = self.service.authenticate_admin(
                "test-admin",
                "synthetic-test-password"
            )

        self.assertNotIn("password", user)
        self.assertNotIn("password_hash", user)
        self.assertNotIn("synthetic-secret", str(user))
        self.assertNotIn("synthetic-hash", str(user))

    def test_45_authentication_response_unchanged(self):

        response = self.make_admin()
        original = dict(response)

        with patch(
            AUTH_TARGET,
            return_value=response
        ):

            self.service.authenticate_admin(
                "test-admin",
                "synthetic-test-password"
            )

        self.assertEqual(response, original)

    # GROUP I: AUTHENTICATION FAILURES

    def test_46_invalid_credentials(self):
        self.assert_auth_rejected(None)

    def test_47_authentication_runtime_error(self):

        with patch(
            AUTH_TARGET,
            side_effect=RuntimeError("Synthetic error")
        ):

            with self.assertRaises(
                ApprovalAuthenticationError
            ):

                self.service.authenticate_admin(
                    "test-admin",
                    "synthetic-test-password"
                )

    def test_48_authentication_connection_error(self):

        with patch(
            AUTH_TARGET,
            side_effect=ConnectionError("Unavailable")
        ):

            with self.assertRaises(
                ApprovalAuthenticationError
            ):

                self.service.authenticate_admin(
                    "test-admin",
                    "synthetic-test-password"
                )

    def test_49_authentication_timeout(self):

        with patch(
            AUTH_TARGET,
            side_effect=TimeoutError("Timeout")
        ):

            with self.assertRaises(
                ApprovalAuthenticationError
            ):

                self.service.authenticate_admin(
                    "test-admin",
                    "synthetic-test-password"
                )

    def test_50_authentication_error_redaction(self):

        with patch(
            AUTH_TARGET,
            side_effect=RuntimeError(
                "synthetic-sensitive-value"
            )
        ):

            with self.assertRaises(
                ApprovalAuthenticationError
            ) as context:

                self.service.authenticate_admin(
                    "test-admin",
                    "synthetic-test-password"
                )

        self.assertNotIn(
            "synthetic-sensitive-value",
            str(context.exception)
        )

    # GROUP J: MALFORMED AUTHENTICATION RESPONSES

    def test_51_response_boolean(self):
        self.assert_auth_rejected(True)

    def test_52_response_string(self):
        self.assert_auth_rejected("ADMIN")

    def test_53_response_list(self):
        self.assert_auth_rejected(["ADMIN"])

    def test_54_response_empty_dictionary(self):
        self.assert_auth_rejected({})

    def test_55_response_missing_user_id(self):

        response = self.make_admin()
        del response["user_id"]

        self.assert_auth_rejected(response)

    def test_56_response_missing_username(self):

        response = self.make_admin()
        del response["username"]

        self.assert_auth_rejected(response)

    def test_57_response_missing_full_name(self):

        response = self.make_admin()
        del response["full_name"]

        self.assert_auth_rejected(response)

    def test_58_response_missing_role(self):

        response = self.make_admin()
        del response["role"]

        self.assert_auth_rejected(response)

    # GROUP K: ROLE AUTHORIZATION

    def test_59_limited_role_rejected(self):

        self.assert_auth_rejected(
            self.make_admin(role="LIMITED"),
            ApprovalAuthorizationError
        )

    def test_60_auditor_role_rejected(self):

        self.assert_auth_rejected(
            self.make_admin(role="AUDITOR"),
            ApprovalAuthorizationError
        )

    def test_61_user_role_rejected(self):

        self.assert_auth_rejected(
            self.make_admin(role="USER"),
            ApprovalAuthorizationError
        )

    def test_62_empty_role_rejected(self):

        self.assert_auth_rejected(
            self.make_admin(role=""),
            ApprovalAuthorizationError
        )

    def test_63_null_role_rejected(self):

        self.assert_auth_rejected(
            self.make_admin(role=None),
            ApprovalAuthorizationError
        )

    def test_64_lowercase_admin_rejected(self):

        self.assert_auth_rejected(
            self.make_admin(role="admin"),
            ApprovalAuthorizationError
        )

    def test_65_whitespace_admin_rejected(self):

        self.assert_auth_rejected(
            self.make_admin(role=" ADMIN "),
            ApprovalAuthorizationError
        )

    # GROUP L: USER ID VALIDATION

    def test_66_user_id_none(self):

        self.assert_auth_rejected(
            self.make_admin(user_id=None)
        )

    def test_67_user_id_zero(self):

        self.assert_auth_rejected(
            self.make_admin(user_id=0)
        )

    def test_68_user_id_negative(self):

        self.assert_auth_rejected(
            self.make_admin(user_id=-1)
        )

    def test_69_user_id_boolean(self):

        self.assert_auth_rejected(
            self.make_admin(user_id=True)
        )

    def test_70_user_id_string(self):

        self.assert_auth_rejected(
            self.make_admin(user_id="1")
        )

    def test_71_user_id_float(self):

        self.assert_auth_rejected(
            self.make_admin(user_id=1.0)
        )

    # GROUP M: AUTHENTICATED USERNAME

    def test_72_authenticated_username_none(self):

        self.assert_auth_rejected(
            self.make_admin(username=None)
        )

    def test_73_authenticated_username_integer(self):

        self.assert_auth_rejected(
            self.make_admin(username=123)
        )

    def test_74_authenticated_username_empty(self):

        self.assert_auth_rejected(
            self.make_admin(username="")
        )

    def test_75_authenticated_username_too_long(self):

        self.assert_auth_rejected(
            self.make_admin(username="a" * 257)
        )

    def test_76_authenticated_identity_mismatch(self):

        self.assert_auth_rejected(
            self.make_admin(username="other-admin")
        )

    def test_77_authenticated_identity_casefold(self):

        with patch(
            AUTH_TARGET,
            return_value=self.make_admin(
                username="TEST-ADMIN"
            )
        ):

            user = self.service.authenticate_admin(
                " test-admin ",
                "synthetic-test-password"
            )

        self.assertEqual(
            user["username"],
            "TEST-ADMIN"
        )

    # GROUP N: APPROVAL SAFETY

    def test_78_failed_auth_never_validates_draft(self):

        with patch(
            AUTH_TARGET,
            return_value=None
        ), patch.object(
            self.service,
            "validate_draft"
        ) as validate, patch.object(
            self.service.manager,
            "save_approval"
        ) as save:

            with self.assertRaises(
                ApprovalAuthenticationError
            ):

                self.service.approve(**self.request)

            validate.assert_not_called()
            save.assert_not_called()

        self.assertEqual(
            list(self.storage.rglob("*")),
            []
        )

    def test_79_limited_user_never_saves_approval(self):

        with patch(
            AUTH_TARGET,
            return_value=self.make_admin(
                role="LIMITED"
            )
        ), patch.object(
            self.service,
            "validate_draft"
        ) as validate, patch.object(
            self.service.manager,
            "save_approval"
        ) as save:

            with self.assertRaises(
                ApprovalAuthorizationError
            ):

                self.service.approve(**self.request)

            validate.assert_not_called()
            save.assert_not_called()

        self.assertEqual(
            list(self.storage.rglob("*")),
            []
        )

    def test_80_auth_error_never_saves_approval(self):

        with patch(
            AUTH_TARGET,
            side_effect=RuntimeError("Unavailable")
        ), patch.object(
            self.service,
            "validate_draft"
        ) as validate, patch.object(
            self.service.manager,
            "save_approval"
        ) as save:

            with self.assertRaises(
                ApprovalAuthenticationError
            ):

                self.service.approve(**self.request)

            validate.assert_not_called()
            save.assert_not_called()

        self.assertEqual(
            list(self.storage.rglob("*")),
            []
        )




# Integration tests use real Baseline Manager storage
# with synthetic authentication and temporary repositories.

import copy
import hashlib
import json
import threading
import time

from concurrent.futures import ThreadPoolExecutor

from baseline.baseline_manager import (
    BaselineManager,
    BaselineError
)

from baseline.baseline_approval_service import (
    ApprovalServiceError
)


class TestBaselineApprovalIntegration(unittest.TestCase):

    BASELINE_ID = "6cc3b08b-f7f3-4ff1-a27e-49a10bbd2056"

    DRAFT_HASH = (
        "9ab593fc5a33de723958ba9570dc733a"
        "45221500107c95ff2933690f1ae03659"
    )

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory(
            prefix="approval_integration_"
        )

        self.addCleanup(self.temp.cleanup)

        self.storage = Path(self.temp.name)

        self.service = BaselineApprovalService(
            storage_dir=self.storage
        )

        self.manager = self.service.manager

        root = Path(__file__).resolve().parent.parent

        fixture = (
            root / "data" / "baselines"
            / (self.BASELINE_ID + "_v1.json")
        )

        raw = fixture.read_bytes()

        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "772b9d87b14c1ddd56595ed9957ee7a"
            "208904b2e6b8f4735089b715add8fba2c"
        )

        self.draft = json.loads(raw)

        self.assertEqual(
            self.draft["content_sha256"],
            self.DRAFT_HASH
        )

        self.draft_path = self.manager.save_baseline(
            self.draft,
            self.storage
        )

        self.original_bytes = (
            Path(self.draft_path).read_bytes()
        )

        self.request = {
            "baseline_id": self.BASELINE_ID,
            "version": 1,
            "expected_draft_hash": self.DRAFT_HASH,
            "username": "test-admin",
            "password": "synthetic-test-password"
        }

        self.admin = {
            "user_id": 1,
            "username": "test-admin",
            "full_name": "Synthetic Administrator",
            "role": "ADMIN"
        }

    def approval_files(self):

        return sorted(
            self.storage.rglob("*_approval.json")
        )

    def assert_draft_preserved(self):

        self.assertEqual(
            Path(self.draft_path).read_bytes(),
            self.original_bytes
        )

    def validate(self, **changes):

        request = {
            "baseline_id": self.BASELINE_ID,
            "version": 1,
            "expected_draft_hash": self.DRAFT_HASH
        }

        request.update(changes)

        return self.service.validate_draft(**request)

    def approve(self, **changes):

        request = dict(self.request)
        request.update(changes)

        with patch(
            AUTH_TARGET,
            return_value=dict(self.admin)
        ):

            return self.service.approve(**request)

    def assert_scope_rejected(self, **changes):

        draft = copy.deepcopy(self.draft)
        draft.update(changes)

        # Isolate the service-level scope validation.

        with patch.object(
            self.manager,
            "load_baseline",
            return_value=draft
        ), patch.object(
            self.manager,
            "validate_storage_baseline",
            return_value=True
        ):

            with self.assertRaises(
                ApprovalRequestError
            ):

                self.validate()

        self.assertEqual(self.approval_files(), [])
        self.assert_draft_preserved()

    def read_approval(self):

        return self.manager.load_approval(
            self.BASELINE_ID,
            1,
            self.storage
        )

    # GROUP O: DRAFT AND LAB SCOPE

    def test_81_valid_draft(self):

        self.assertEqual(
            self.validate(),
            self.draft
        )

    def test_82_wrong_account(self):

        self.assert_scope_rejected(
            account_id="000000000000"
        )

    def test_83_wrong_region(self):

        self.assert_scope_rejected(
            region="us-east-1"
        )

    def test_84_wrong_resource_type(self):

        self.assert_scope_rejected(
            resource_type="VPC"
        )

    def test_85_wrong_resource_id(self):

        self.assert_scope_rejected(
            resource_id="sg-00000000000000000"
        )

    def test_86_wrong_resource_name(self):

        self.assert_scope_rejected(
            resource_name="other-security-group"
        )

    def test_87_wrong_vpc(self):

        self.assert_scope_rejected(
            vpc_id="vpc-00000000000000000"
        )

    def test_88_wrong_status(self):

        self.assert_scope_rejected(
            status="APPROVED"
        )

    def test_89_auto_remediation_enabled(self):

        self.assert_scope_rejected(
            auto_remediation=True
        )

    def test_90_unexpected_approval_metadata(self):

        self.assert_scope_rejected(
            approved_by="unexpected-admin"
        )

        self.assert_scope_rejected(
            approved_at="2026-12-18T07:00:00+00:00"
        )

    # GROUP P: VERSION AND CONTENT INTEGRITY

    def test_91_wrong_reviewed_hash(self):

        with self.assertRaises(ApprovalRequestError):

            self.validate(
                expected_draft_hash="a" * 64
            )

    def test_92_missing_version(self):

        with self.assertRaises(BaselineError):

            self.validate(version=2)

    def test_93_missing_baseline(self):

        with self.assertRaises(BaselineError):

            self.validate(
                baseline_id=(
                    "11111111-1111-4111-8111-111111111111"
                )
            )

    def test_94_identity_mismatch(self):

        self.assert_scope_rejected(
            baseline_id=(
                "11111111-1111-4111-8111-111111111111"
            )
        )

    def test_95_version_mismatch(self):

        self.assert_scope_rejected(version=2)

    def test_96_invalid_content_hash(self):

        with patch.object(
            self.manager,
            "verify_content_hash",
            return_value=False
        ):

            with self.assertRaises(BaselineError):

                self.validate()

    def test_97_modified_draft_content(self):

        draft = copy.deepcopy(self.draft)

        draft["baseline_name"] = "Tampered Baseline"

        Path(self.draft_path).write_text(
            json.dumps(draft),
            encoding="utf-8"
        )

        with self.assertRaises(BaselineError):

            self.validate()

        self.assertEqual(self.approval_files(), [])

    def test_98_invalid_version_chain(self):

        with patch.object(
            self.manager,
            "validate_version_chain",
            side_effect=BaselineError(
                "Synthetic invalid chain"
            )
        ):

            with self.assertRaises(BaselineError):

                self.validate()

    def test_99_old_version_rejected(self):

        # Tao phien ban V2 trong bo nho.
        next_draft = self.manager.create_next_version(
            self.BASELINE_ID,
            copy.deepcopy(self.draft["rules"]),
            "test-operator",
            self.storage
        )

        self.assertEqual(next_draft["version"], 2)
        self.assertEqual(next_draft["previous_version"], 1)
        self.assertEqual(next_draft["status"], "DRAFT")

        # Kiem tra tao phien ban khong tu dong luu.
        self.assertEqual(
            self.manager.get_latest_version(
                self.BASELINE_ID,
                self.storage
            ),
            1
        )

        # Luu V2 vao repository kiem thu tam thoi.
        next_path = self.manager.save_baseline(
            next_draft,
            self.storage
        )

        self.assertTrue(Path(next_path).is_file())

        self.assertEqual(
            self.manager.load_baseline(
                self.BASELINE_ID,
                2,
                self.storage
            ),
            next_draft
        )

        self.assertEqual(
            self.manager.get_latest_version(
                self.BASELINE_ID,
                self.storage
            ),
            2
        )

        # Tu choi phe duyet phien ban V1 da cu.
        with self.assertRaises(ApprovalRequestError) as context:

            self.validate()

        self.assertIn(
            "Only latest Baseline version",
            str(context.exception)
        )

        self.assertEqual(self.approval_files(), [])
        self.assert_draft_preserved()

    def test_100_already_approved_version(self):

        self.approve()

        with self.assertRaises(ApprovalRequestError):

            self.validate()

        self.assertEqual(len(self.approval_files()), 1)

    # GROUP Q: COMPLETE APPROVAL WORKFLOW

    def test_101_successful_approval(self):

        result = self.approve()

        self.assertEqual(result["status"], "APPROVED")
        self.assertEqual(result["version"], 1)

    def test_102_authenticated_approver(self):

        result = self.approve()

        self.assertEqual(
            result["approved_by"],
            self.admin["username"]
        )

        self.assertEqual(
            result["approved_by_user_id"],
            self.admin["user_id"]
        )

    def test_103_correct_baseline_identity(self):

        result = self.approve()

        self.assertEqual(
            result["baseline_id"],
            self.BASELINE_ID
        )

    def test_104_approval_file_created(self):

        result = self.approve()

        files = self.approval_files()

        self.assertEqual(len(files), 1)

        self.assertEqual(
            Path(result["approval_path"]).resolve(),
            files[0].resolve()
        )

    def test_105_draft_hash_linked(self):

        result = self.approve()
        evidence = self.read_approval()

        self.assertEqual(
            result["draft_sha256"],
            self.DRAFT_HASH
        )

        self.assertEqual(
            evidence["draft_sha256"],
            self.DRAFT_HASH
        )

    def test_106_evidence_hash_verified(self):

        result = self.approve()
        evidence = self.read_approval()

        self.assertTrue(
            self.manager.validate_approval_evidence(
                evidence,
                self.storage
            )
        )

        self.assertEqual(
            result["evidence_sha256"],
            evidence["evidence_sha256"]
        )

    def test_107_independent_retrieval(self):

        result = self.approve()

        manager = BaselineManager()

        approved = manager.get_approved_baseline(
            self.BASELINE_ID,
            1,
            self.storage
        )

        self.assertEqual(
            approved["status"],
            "APPROVED"
        )

        self.assertTrue(
            manager.verify_content_hash(approved)
        )

        self.assertEqual(
            approved["content_sha256"],
            result["approved_sha256"]
        )

    def test_108_original_rules_preserved(self):

        self.approve()

        approved = self.manager.get_approved_baseline(
            self.BASELINE_ID,
            1,
            self.storage
        )

        self.assertEqual(
            approved["rules"],
            self.draft["rules"]
        )

        self.assert_draft_preserved()

    def test_109_remediation_remains_disabled(self):

        result = self.approve()

        evidence = self.read_approval()

        self.assertIs(
            result["auto_remediation"],
            False
        )

        self.assertIs(
            evidence["approved_baseline"][
                "auto_remediation"
            ],
            False
        )

    def test_110_credentials_not_persisted(self):

        result = self.approve()

        evidence = self.approval_files()[0].read_text(
            encoding="utf-8"
        )

        self.assertNotIn(
            self.request["password"],
            evidence
        )

        self.assertNotIn(
            self.request["password"],
            str(result)
        )

        self.assertNotIn(
            "password_hash",
            evidence.lower()
        )

    # GROUP R: FAILURE HANDLING

    def test_111_invalid_hash_never_saves(self):

        with patch.object(
            self.manager,
            "save_approval"
        ) as save:

            with self.assertRaises(
                ApprovalRequestError
            ):

                self.approve(
                    expected_draft_hash="a" * 64
                )

            save.assert_not_called()

        self.assertEqual(self.approval_files(), [])

    def test_112_storage_failure(self):

        with patch.object(
            self.manager,
            "save_approval",
            side_effect=BaselineError(
                "Synthetic storage failure"
            )
        ):

            with self.assertRaises(BaselineError):

                self.approve()

        self.assertEqual(self.approval_files(), [])
        self.assert_draft_preserved()

    def test_113_evidence_read_failure_after_save(self):

        with patch.object(
            self.manager,
            "load_approval",
            side_effect=BaselineError(
                "Synthetic read failure"
            )
        ):

            with self.assertRaises(BaselineError):

                self.approve()

        # A committed approval must not be silently deleted.

        self.assertEqual(len(self.approval_files()), 1)
        self.assert_draft_preserved()

        self.assertTrue(
            self.manager.validate_approval_evidence(
                self.read_approval(),
                self.storage
            )
        )

    def assert_postcheck_failure(
        self,
        method,
        changes
    ):

        original = getattr(self.manager, method)

        def altered(*args, **kwargs):

            value = copy.deepcopy(
                original(*args, **kwargs)
            )

            value.update(changes)

            return value

        # Inject failure only after the real save completes.

        original_save = self.manager.save_approval

        def save_then_inject(*args, **kwargs):

            path = original_save(*args, **kwargs)

            patcher = patch.object(
                self.manager,
                method,
                side_effect=altered
            )

            patcher.start()
            self.addCleanup(patcher.stop)

            return path

        with patch.object(
            self.manager,
            "save_approval",
            side_effect=save_then_inject
        ):

            with self.assertRaises(BaselineError):

                self.approve()

        self.assertEqual(len(self.approval_files()), 1)
        self.assert_draft_preserved()

    def test_114_postcheck_approver_mismatch(self):

        self.assert_postcheck_failure(
            "load_approval",
            {"approved_by": "other-admin"}
        )

    def test_115_postcheck_draft_hash_mismatch(self):

        self.assert_postcheck_failure(
            "load_approval",
            {"draft_sha256": "a" * 64}
        )

    def test_116_postcheck_status_mismatch(self):

        self.assert_postcheck_failure(
            "get_approved_baseline",
            {"status": "DRAFT"}
        )

    def test_117_postcheck_rules_mismatch(self):

        self.assert_postcheck_failure(
            "get_approved_baseline",
            {"rules": []}
        )

    def test_118_postcheck_remediation_enabled(self):

        self.assert_postcheck_failure(
            "get_approved_baseline",
            {"auto_remediation": True}
        )

    def test_119_duplicate_does_not_overwrite(self):

        self.approve()

        path = self.approval_files()[0]
        original = path.read_bytes()

        with self.assertRaises(BaselineError):

            self.approve()

        self.assertEqual(
            path.read_bytes(),
            original
        )

        self.assertEqual(len(self.approval_files()), 1)

    def test_120_lock_released_after_failure(self):

        with patch.object(
            self.manager,
            "save_approval",
            side_effect=BaselineError(
                "Synthetic failure"
            )
        ):

            with self.assertRaises(BaselineError):

                self.approve()

        result = []
        errors = []

        def retry():

            try:
                result.append(self.approve())
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(
            target=retry,
            daemon=True
        )

        worker.start()
        worker.join(timeout=15)

        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0]["status"],
            "APPROVED"
        )

    # GROUP S: CONCURRENT APPROVALS

    def run_concurrent_approval(
        self,
        workers,
        independent_services=False
    ):

        barrier = threading.Barrier(
            workers,
            timeout=15
        )

        state_lock = threading.Lock()

        active = 0
        maximum_active = 0
        auth_calls = 0

        def mock_auth(username, password):

            nonlocal active
            nonlocal maximum_active
            nonlocal auth_calls

            with state_lock:

                active += 1
                auth_calls += 1

                maximum_active = max(
                    maximum_active,
                    active
                )

            try:

                time.sleep(0.02)

                return dict(self.admin)

            finally:

                with state_lock:
                    active -= 1

        def submit(index):

            service = self.service

            if independent_services:

                service = BaselineApprovalService(
                    storage_dir=self.storage
                )

            barrier.wait()

            try:

                result = service.approve(
                    **self.request
                )

                return ("APPROVED", result)

            except ApprovalRequestError as exc:

                return ("REJECTED", str(exc))

        with patch(
            AUTH_TARGET,
            side_effect=mock_auth
        ):

            with ThreadPoolExecutor(
                max_workers=workers
            ) as executor:

                futures = [
                    executor.submit(submit, index)
                    for index in range(workers)
                ]

                results = [
                    future.result(timeout=30)
                    for future in futures
                ]

        successful = [
            value
            for status, value in results
            if status == "APPROVED"
        ]

        rejected = [
            value
            for status, value in results
            if status == "REJECTED"
        ]

        self.assertEqual(len(successful), 1)

        self.assertEqual(
            len(rejected),
            workers - 1
        )

        self.assertTrue(
            all(
                "already approved" in value.lower()
                for value in rejected
            )
        )

        self.assertEqual(auth_calls, workers)

        self.assertEqual(
            maximum_active,
            1,
            "Authentication overlapped despite lock"
        )

        self.assertEqual(active, 0)

        self.assertEqual(
            len(self.approval_files()),
            1
        )

        evidence = self.read_approval()

        self.assertTrue(
            self.manager.validate_approval_evidence(
                evidence,
                self.storage
            )
        )

        self.assertEqual(
            successful[0]["approval_id"],
            evidence["approval_id"]
        )

        self.assert_draft_preserved()

    def test_121_two_threads_shared_service(self):

        self.run_concurrent_approval(2)

    def test_122_three_threads_shared_service(self):

        self.run_concurrent_approval(3)

    def test_123_four_threads_shared_service(self):

        self.run_concurrent_approval(4)

    def test_124_five_threads_shared_service(self):

        self.run_concurrent_approval(5)

    def test_125_eight_threads_shared_service(self):

        self.run_concurrent_approval(8)

    def test_126_two_independent_services(self):

        self.run_concurrent_approval(
            2,
            independent_services=True
        )

    def test_127_three_independent_services(self):

        self.run_concurrent_approval(
            3,
            independent_services=True
        )

    def test_128_four_independent_services(self):

        self.run_concurrent_approval(
            4,
            independent_services=True
        )

    def test_129_eight_independent_services(self):

        self.run_concurrent_approval(
            8,
            independent_services=True
        )

    def test_130_sixteen_independent_services(self):

        self.run_concurrent_approval(
            16,
            independent_services=True
        )



if __name__ == "__main__":
    unittest.main()
