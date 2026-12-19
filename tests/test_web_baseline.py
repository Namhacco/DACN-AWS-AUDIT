
"""
DACN - Baseline Web API Integration Tests.

Flask Test Client.
Temporary repository.
Synthetic ADMIN authentication.
No AWS or SQL connection.
"""

import json
import hashlib
import unittest

from copy import deepcopy
from uuid import uuid4
from unittest.mock import patch

from flask import Flask

import test_baseline_drift_service as support

from baseline.baseline_manager import (
    BASELINE_DIR
)

from web.web_baseline import (
    baseline_bp
)


ROOT = support.ROOT

PROTECTED_FILES = (

    "web/web_baseline.py",

    "tests/test_web_baseline.py"
)


def source_snapshot():

    return {

        name: hashlib.sha256(
            (ROOT / name).read_bytes()
        ).hexdigest()

        for name in PROTECTED_FILES
    }


class TestWebBaseline(unittest.TestCase):

    # ==============================================
    # TEST ENVIRONMENT
    # ==============================================

    @classmethod
    def setUpClass(cls):

        support.TestBaselineDriftService.setUpClass()

        cls.sources_before = source_snapshot()

        cls.repository_before = (
            support.repository_snapshot(
                BASELINE_DIR
            )
        )

        cls.lock_before = (
            support.official_lock_snapshot()
        )

    @classmethod
    def tearDownClass(cls):

        if source_snapshot() != cls.sources_before:

            raise AssertionError(
                "Web Baseline sources changed"
            )

        if support.repository_snapshot(
            BASELINE_DIR
        ) != cls.repository_before:

            raise AssertionError(
                "Official repository changed"
            )

        if support.official_lock_snapshot() != cls.lock_before:

            raise AssertionError(
                "Official repository lock changed"
            )

        support.TestBaselineDriftService.tearDownClass()

        print()
        print("=" * 65)
        print("BASELINE WEB API SAFETY VERIFICATION")
        print("=" * 65)

        print("WEB BASELINE SOURCE: UNCHANGED")
        print("PROTECTED SOURCES: UNCHANGED")
        print("OFFICIAL REPOSITORY: UNCHANGED")
        print("OFFICIAL LOCK: UNCHANGED")
        print("OFFICIAL BASELINE: DRAFT")
        print("AWS CONNECTION: BLOCKED")
        print("SQL CONNECTION: BLOCKED")
        print("AUTO REMEDIATION: OFF")

        print("=" * 65)

    def setUp(self):

        self.fixture = (
            support.TestBaselineDriftService()
        )

        self.addCleanup(
            self.fixture.doCleanups
        )

        self.fixture.setUp()

        self.storage = self.fixture.storage

        self.draft = deepcopy(
            self.fixture.draft
        )

        self.baseline_id = (
            self.draft["baseline_id"]
        )

        self.detail_url = (
            f"/api/baselines/{self.baseline_id}"
        )

        self.app = Flask(__name__)

        self.app.config.update(

            TESTING=True,

            SECRET_KEY="synthetic-test-key-only",

            BASELINE_STORAGE_DIR=self.storage
        )

        self.app.register_blueprint(
            baseline_bp
        )

        self.client = self.app.test_client()

        self.aws_patch = patch(

            "boto3.Session",

            side_effect=AssertionError(
                "AWS connection is forbidden"
            )
        )

        self.aws = self.aws_patch.start()

        self.addCleanup(
            self.aws_patch.stop
        )

        self.sql_patch = patch(

            "pyodbc.connect",

            side_effect=AssertionError(
                "SQL connection is forbidden"
            )
        )

        self.sql = self.sql_patch.start()

        self.addCleanup(
            self.sql_patch.stop
        )

    # ==============================================
    # HELPERS
    # ==============================================

    def login(self, role="ADMIN"):

        with self.client.session_transaction() as session:

            session.clear()

            session["user_id"] = 1

            session["username"] = "test-admin"

            session["full_name"] = (
                "Synthetic Administrator"
            )

            session["role"] = role

            session["csrf_token"] = (
                "synthetic-csrf-token"
            )

    def assert_success(self, response):

        self.assertEqual(
            response.status_code,
            200
        )

        payload = response.get_json()

        self.assertEqual(
            payload["status"],
            "SUCCESS"
        )

        return payload["data"]

    def assert_error(self, response, code):

        self.assertEqual(
            response.status_code,
            code
        )

        payload = response.get_json()

        self.assertEqual(
            payload["status"],
            "ERROR"
        )

    # ==============================================
    # GROUP 1: AUTHENTICATION
    # ==============================================

    def test_01_anonymous_list_rejected(self):

        response = self.client.get(
            "/api/baselines"
        )

        self.assert_error(
            response,
            401
        )

    def test_02_anonymous_detail_rejected(self):

        response = self.client.get(
            self.detail_url
        )

        self.assert_error(
            response,
            401
        )

    def test_03_non_admin_list_rejected(self):

        self.login("VIEWER")

        response = self.client.get(
            "/api/baselines"
        )

        self.assert_error(
            response,
            403
        )

    def test_04_non_admin_detail_rejected(self):

        self.login("VIEWER")

        response = self.client.get(
            self.detail_url
        )

        self.assert_error(
            response,
            403
        )

    # ==============================================
    # GROUP 2: BASELINE INVENTORY
    # ==============================================

    def test_05_draft_inventory(self):

        self.login()

        data = self.assert_success(

            self.client.get(
                "/api/baselines"
            )
        )

        self.assertEqual(
            data["total_baselines"],
            1
        )

        self.assertEqual(
            data["total_versions"],
            1
        )

        self.assertEqual(
            data["draft_count"],
            1
        )

        self.assertEqual(
            data["approved_count"],
            0
        )

        self.assertEqual(
            data["drift_ready_count"],
            0
        )

        self.assertEqual(
            data["repository_integrity"],
            "PASS"
        )

        self.assertFalse(
            data["auto_remediation"]
        )

    def test_06_approved_inventory(self):

        self.login()

        self.fixture.approve()

        data = self.assert_success(

            self.client.get(
                "/api/baselines"
            )
        )

        self.assertEqual(
            data["approved_count"],
            1
        )

        self.assertEqual(
            data["drift_ready_count"],
            1
        )

        self.assertEqual(
            data["draft_count"],
            0
        )

        self.assertEqual(

            data["baselines"][0]["latest_status"],

            "APPROVED"
        )

    def test_07_empty_repository(self):

        self.login()

        empty_storage = (
            self.storage.parent / "empty_repository"
        )

        empty_storage.mkdir()

        self.app.config[
            "BASELINE_STORAGE_DIR"
        ] = empty_storage

        data = self.assert_success(

            self.client.get(
                "/api/baselines"
            )
        )

        self.assertEqual(
            data["total_baselines"],
            0
        )

        self.assertEqual(
            data["total_versions"],
            0
        )

        self.assertEqual(
            data["baselines"],
            []
        )

    # ==============================================
    # GROUP 3: BASELINE DETAILS
    # ==============================================

    def test_08_draft_details(self):

        self.login()

        data = self.assert_success(

            self.client.get(
                self.detail_url
            )
        )

        self.assertEqual(
            data["baseline_id"],
            self.baseline_id
        )

        self.assertEqual(
            data["latest_version"],
            1
        )

        self.assertEqual(
            data["latest_status"],
            "DRAFT"
        )

        self.assertIsNone(
            data["latest_approved_version"]
        )

        self.assertFalse(
            data["drift_detection_available"]
        )

        record = data["versions"][0]

        self.assertEqual(
            record["rules"],
            self.draft["rules"]
        )

        self.assertEqual(

            record["content_sha256"],

            self.draft["content_sha256"]
        )

        self.assertFalse(
            record["approval_verified"]
        )

    def test_09_approved_details(self):

        self.login()

        self.fixture.approve()

        data = self.assert_success(

            self.client.get(
                self.detail_url
            )
        )

        record = data["versions"][0]

        self.assertEqual(
            record["stored_status"],
            "DRAFT"
        )

        self.assertEqual(
            record["status"],
            "APPROVED"
        )

        self.assertTrue(
            record["approval_verified"]
        )

        self.assertIsNotNone(
            record["approval_id"]
        )

        self.assertEqual(
            len(record["approved_sha256"]),
            64
        )

        self.assertEqual(
            len(record["evidence_sha256"]),
            64
        )

        self.assertTrue(
            data["drift_detection_available"]
        )

    def test_10_version_history(self):

        self.login()

        self.fixture.approve()

        self.fixture.create_version_two()

        data = self.assert_success(

            self.client.get(
                self.detail_url
            )
        )

        self.assertEqual(
            data["version_count"],
            2
        )

        self.assertEqual(
            data["latest_version"],
            2
        )

        self.assertEqual(
            data["latest_status"],
            "DRAFT"
        )

        self.assertEqual(
            data["latest_approved_version"],
            1
        )

        self.assertTrue(
            data["drift_detection_available"]
        )

        self.assertEqual(

            [
                record["version"]
                for record in data["versions"]
            ],

            [1, 2]
        )

    def test_11_invalid_uuid(self):

        self.login()

        response = self.client.get(
            "/api/baselines/invalid-id"
        )

        self.assert_error(
            response,
            400
        )

    def test_12_unknown_baseline(self):

        self.login()

        unknown_id = str(uuid4())

        response = self.client.get(
            f"/api/baselines/{unknown_id}"
        )

        self.assert_error(
            response,
            404
        )

    # ==============================================
    # GROUP 4: INTEGRITY AND SAFETY
    # ==============================================

    def test_13_tampered_baseline_rejected(self):

        self.login()

        path = self.storage / (
            f"{self.baseline_id}_v1.json"
        )

        data = json.loads(
            path.read_text(
                encoding="utf-8"
            )
        )

        data["baseline_name"] = (
            "Tampered Baseline"
        )

        path.write_text(

            json.dumps(
                data,
                ensure_ascii=False
            ),

            encoding="utf-8"
        )

        self.assert_error(

            self.client.get(
                self.detail_url
            ),

            500
        )

        self.assert_error(

            self.client.get(
                "/api/baselines"
            ),

            500
        )

    def test_14_tampered_approval_rejected(self):

        self.login()

        self.fixture.approve()

        approval_files = list(

            (self.storage / "approvals").glob(
                "*.json"
            )
        )

        self.assertEqual(
            len(approval_files),
            1
        )

        path = approval_files[0]

        data = json.loads(
            path.read_text(
                encoding="utf-8"
            )
        )

        data["evidence_sha256"] = "0" * 64

        path.write_text(

            json.dumps(
                data,
                ensure_ascii=False
            ),

            encoding="utf-8"
        )

        self.assert_error(

            self.client.get(
                self.detail_url
            ),

            500
        )

    def test_15_read_only_safety(self):

        self.login()

        self.fixture.approve()

        before = support.repository_snapshot(
            self.storage
        )

        with patch(

            "baseline.baseline_manager."
            "BaselineManager.save_baseline"

        ) as save_baseline:

            with patch(

                "baseline.baseline_manager."
                "BaselineManager.save_approval"

            ) as save_approval:

                inventory = self.assert_success(

                    self.client.get(
                        "/api/baselines"
                    )
                )

                details = self.assert_success(

                    self.client.get(
                        self.detail_url
                    )
                )

                save_baseline.assert_not_called()

                save_approval.assert_not_called()

        after = support.repository_snapshot(
            self.storage
        )

        self.assertEqual(
            before,
            after
        )

        self.aws.assert_not_called()

        self.sql.assert_not_called()

        self.assertFalse(
            inventory["auto_remediation"]
        )

        self.assertFalse(
            details["auto_remediation"]
        )

        response = self.client.post(
            "/api/baselines",
            json={}
        )

        self.assertEqual(
            response.status_code,
            405
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
