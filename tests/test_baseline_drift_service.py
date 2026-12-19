
"""
DACN - Approved Baseline Drift Service Integration Tests.

Temporary repositories and synthetic authentication only.
No live AWS or SQL Server connections.
"""

import hashlib
import json
import tempfile
import unittest

from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from baseline.baseline_manager import (
    BaselineManager,
    BASELINE_DIR
)

from baseline.baseline_approval_service import (
    BaselineApprovalService
)

from baseline.baseline_drift_service import (
    BaselineDriftService,
    DriftServiceError
)

from baseline.baseline_repository_lock import (
    get_repository_lock_path
)


ROOT = Path(__file__).resolve().parents[1]

BASELINE_ID = (
    "6cc3b08b-f7f3-4ff1-a27e-49a10bbd2056"
)

FIXTURE_SHA256 = (
    "772b9d87b14c1ddd56595ed9957ee7a208"
    "904b2e6b8f4735089b715add8fba2c"
)

OFFICIAL_FIXTURE = (
    BASELINE_DIR / f"{BASELINE_ID}_v1.json"
)

AUTH_TARGET = (
    "baseline.baseline_approval_service.authenticate_user"
)

ADMIN = {
    "user_id": 1,
    "username": "test-admin",
    "full_name": "Synthetic Administrator",
    "role": "ADMIN"
}

SCOPE_FIELDS = (
    "account_id",
    "region",
    "resource_type",
    "resource_id",
    "resource_name",
    "vpc_id"
)

PROTECTED_FILES = (
    "baseline/baseline_manager.py",
    "baseline/baseline_schema.json",
    "baseline/baseline_approval_service.py",
    "baseline/baseline_repository_lock.py",
    "baseline/baseline_drift_detector.py",
    "baseline/baseline_drift_service.py",
    "tests/test_baseline_drift_detector.py",
    "tests/test_baseline_approval_service.py",
    "web/web_auth.py",
    "database/database.py",
    "web_app.py"
)


def sha256_file(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def source_snapshot():

    return {
        name: sha256_file(ROOT / name)
        for name in PROTECTED_FILES
    }


def repository_snapshot(directory):

    result = {}

    for path in sorted(directory.rglob("*")):

        relative = str(
            path.relative_to(directory)
        )

        if path.is_symlink():

            raise AssertionError(
                "Unexpected symbolic link"
            )

        if path.is_file():

            result[relative] = sha256_file(path)

        elif path.is_dir():

            result[relative] = "DIRECTORY"

    return result


def official_lock_snapshot():

    path = get_repository_lock_path(
        BASELINE_DIR
    )

    if not path.exists():
        return None

    return sha256_file(path)


def make_rule(number=1):

    return {
        "direction": "INBOUND",
        "protocol": "tcp",
        "from_port": 22,
        "to_port": 22,
        "target_type": "CIDR_IPV4",
        "target_value": "10.0.0.10/32",
        "description": "Synthetic rule",
        "aws_rule_id": f"sgr-{number:017x}"
    }


class TestBaselineDriftService(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.sources_before = source_snapshot()

        cls.repository_before = (
            repository_snapshot(BASELINE_DIR)
        )

        cls.lock_before = official_lock_snapshot()

        actual_hash = sha256_file(
            OFFICIAL_FIXTURE
        )

        if actual_hash != FIXTURE_SHA256:

            raise AssertionError(
                "Official fixture hash mismatch"
            )

        cls.fixture = json.loads(
            OFFICIAL_FIXTURE.read_text(
                encoding="utf-8"
            )
        )

        if cls.fixture["status"] != "DRAFT":

            raise AssertionError(
                "Official fixture must remain DRAFT"
            )

        if cls.fixture["auto_remediation"] is not False:

            raise AssertionError(
                "Official auto remediation must be OFF"
            )

    @classmethod
    def tearDownClass(cls):

        if source_snapshot() != cls.sources_before:

            raise AssertionError(
                "Protected source files changed"
            )

        if (
            repository_snapshot(BASELINE_DIR)
            != cls.repository_before
        ):

            raise AssertionError(
                "Official repository changed"
            )

        if official_lock_snapshot() != cls.lock_before:

            raise AssertionError(
                "Official lock state changed"
            )

        print("\nFINAL SAFETY VALIDATION")

        print("PROTECTED SOURCES: UNCHANGED")
        print("OFFICIAL REPOSITORY: UNCHANGED")
        print("OFFICIAL LOCK STATE: UNCHANGED")
        print("OFFICIAL BASELINE: DRAFT")
        print("AUTO REMEDIATION: OFF")

    def setUp(self):

        self.temporary = tempfile.TemporaryDirectory(
            prefix="dacn_drift_service_"
        )

        self.addCleanup(
            self.temporary.cleanup
        )

        self.storage = (
            Path(self.temporary.name)
            / "repository"
        )

        self.storage.mkdir()

        self.manager = BaselineManager()

        self.service = BaselineDriftService(
            storage_dir=self.storage
        )

        self.approval_service = (
            BaselineApprovalService(
                storage_dir=self.storage
            )
        )

        self.draft = deepcopy(self.fixture)

        # Replace fixture rules only in memory.
        # Official fixture is never modified.

        self.draft["rules"] = [
            make_rule()
        ]

        self.draft["content_sha256"] = (
            self.manager.calculate_content_hash(
                self.draft
            )
        )

        self.manager.save_baseline(
            self.draft,
            storage_dir=self.storage
        )

    def approve(self, draft=None):

        if draft is None:
            draft = self.draft

        with patch(
            AUTH_TARGET,
            return_value=deepcopy(ADMIN)
        ):

            return self.approval_service.approve(
                baseline_id=draft["baseline_id"],
                version=draft["version"],
                expected_draft_hash=draft[
                    "content_sha256"
                ],
                username="test-admin",
                password="synthetic-test-password"
            )

    def snapshot(self, rules=None):

        result = {
            field: self.draft[field]
            for field in SCOPE_FIELDS
        }

        result["rules"] = deepcopy(
            self.draft["rules"]
            if rules is None
            else rules
        )

        return result

    def detect(self, snapshot=None):

        if snapshot is None:
            snapshot = self.snapshot()

        return self.service.detect_from_snapshot(
            BASELINE_ID,
            snapshot
        )

    def create_version_two(self):

        candidate = self.manager.create_next_version(
            BASELINE_ID,
            deepcopy(self.draft["rules"]),
            "test-operator",
            storage_dir=self.storage
        )

        self.manager.save_baseline(
            candidate,
            storage_dir=self.storage
        )

        return candidate

    # ==================================================
    # GROUP 1: APPROVAL CONTROL
    # ==================================================

    def test_01_draft_only_rejected(self):

        with self.assertRaisesRegex(
            DriftServiceError,
            "No approved baseline available"
        ):

            self.detect()

    def test_02_approved_reference_loaded(self):

        self.approve()

        reference = (
            self.service.load_approved_reference(
                BASELINE_ID
            )
        )

        self.assertEqual(
            reference["baseline"]["status"],
            "APPROVED"
        )

        self.assertEqual(
            reference["baseline"]["version"],
            1
        )

    def test_03_unknown_baseline_rejected(self):

        with self.assertRaises(
            DriftServiceError
        ):

            self.service.load_approved_reference(
                "00000000-0000-4000-8000-000000000001"
            )

    def test_04_invalid_baseline_id_rejected(self):

        with self.assertRaises(
            DriftServiceError
        ):

            self.service.load_approved_reference(
                "../invalid-baseline"
            )

    def test_05_approval_metadata_preserved(self):

        self.approve()

        evidence = self.manager.load_approval(
            BASELINE_ID,
            1,
            storage_dir=self.storage
        )

        result = self.detect()

        for field in (
            "approval_id",
            "draft_sha256",
            "approved_sha256",
            "evidence_sha256",
            "approved_by",
            "approved_at"
        ):

            self.assertEqual(
                result[field],
                evidence[field]
            )

    # ==================================================
    # GROUP 2: DRIFT DETECTION
    # ==================================================

    def test_06_no_drift(self):

        self.approve()

        result = self.detect()

        self.assertEqual(
            result["status"],
            "NO_DRIFT"
        )

        self.assertEqual(
            result["summary"]["total_drift"],
            0
        )

    def test_07_added_rule(self):

        self.approve()

        rules = deepcopy(
            self.draft["rules"]
        )

        added = make_rule(number=2)

        added["from_port"] = 443
        added["to_port"] = 443

        rules.append(added)

        result = self.detect(
            self.snapshot(rules)
        )

        self.assertEqual(
            result["status"],
            "DRIFT_DETECTED"
        )

        self.assertEqual(
            result["summary"]["added"],
            1
        )

    def test_08_removed_rule(self):

        self.approve()

        result = self.detect(
            self.snapshot([])
        )

        self.assertEqual(
            result["summary"]["removed"],
            1
        )

    def test_09_modified_rule(self):

        self.approve()

        rules = deepcopy(
            self.draft["rules"]
        )

        rules[0]["target_value"] = (
            "0.0.0.0/0"
        )

        result = self.detect(
            self.snapshot(rules)
        )

        self.assertEqual(
            result["summary"]["modified"],
            1
        )

        self.assertEqual(
            result["modified"][0]
            ["changed_fields"]
            ["target_value"]["after"],
            "0.0.0.0/0"
        )

    def test_10_description_only_change(self):

        self.approve()

        rules = deepcopy(
            self.draft["rules"]
        )

        rules[0]["description"] = (
            "Updated description"
        )

        result = self.detect(
            self.snapshot(rules)
        )

        self.assertEqual(
            result["status"],
            "NO_DRIFT"
        )

    # ==================================================
    # GROUP 3: RESOURCE SCOPE
    # ==================================================

    def assert_scope_rejected(self, field):

        self.approve()

        snapshot = self.snapshot()

        snapshot[field] = "unexpected-value"

        with self.assertRaisesRegex(
            DriftServiceError,
            "Current snapshot scope mismatch: "
            + field
        ):

            self.detect(snapshot)

    def test_11_wrong_account(self):

        self.assert_scope_rejected(
            "account_id"
        )

    def test_12_wrong_region(self):

        self.assert_scope_rejected(
            "region"
        )

    def test_13_wrong_resource_type(self):

        self.assert_scope_rejected(
            "resource_type"
        )

    def test_14_wrong_security_group(self):

        self.assert_scope_rejected(
            "resource_id"
        )

    def test_15_wrong_resource_name(self):

        self.assert_scope_rejected(
            "resource_name"
        )

    def test_16_wrong_vpc(self):

        self.assert_scope_rejected(
            "vpc_id"
        )

    # ==================================================
    # GROUP 4: INTEGRITY AND VERSION CONTROL
    # ==================================================

    def test_17_tampered_approval_rejected(self):

        self.approve()

        path = self.manager.get_approval_path(
            BASELINE_ID,
            1,
            storage_dir=self.storage
        )

        evidence = json.loads(
            path.read_text(encoding="utf-8")
        )

        evidence["approved_by"] = (
            "unauthorized-user"
        )

        path.write_text(
            json.dumps(evidence),
            encoding="utf-8"
        )

        with self.assertRaises(
            DriftServiceError
        ):

            self.detect()

    def test_18_tampered_draft_rejected(self):

        self.approve()

        path = self.manager.get_baseline_path(
            BASELINE_ID,
            1,
            storage_dir=self.storage
        )

        draft = json.loads(
            path.read_text(encoding="utf-8")
        )

        draft["rules"][0]["target_value"] = (
            "0.0.0.0/0"
        )

        path.write_text(
            json.dumps(draft),
            encoding="utf-8"
        )

        with self.assertRaises(
            DriftServiceError
        ):

            self.detect()

    def test_19_new_draft_does_not_replace_approved(self):

        self.approve()

        self.create_version_two()

        result = self.detect()

        self.assertEqual(
            result["baseline_version"],
            1
        )

        self.assertEqual(
            result["baseline_status"],
            "APPROVED"
        )

    def test_20_latest_approved_version_selected(self):

        self.approve()

        version_two = self.create_version_two()

        self.approve(version_two)

        result = self.detect()

        self.assertEqual(
            result["baseline_version"],
            2
        )

    def test_21_reference_change_rejected(self):

        self.approve()

        reference = (
            self.service.load_approved_reference(
                BASELINE_ID
            )
        )

        changed = deepcopy(reference)

        changed["approval_id"] = (
            "00000000-0000-4000-8000-000000000002"
        )

        with patch.object(
            self.service,
            "load_approved_reference",
            side_effect=[
                reference,
                changed
            ]
        ):

            with self.assertRaisesRegex(
                DriftServiceError,
                "Approved reference changed"
            ):

                self.detect()

    # ==================================================
    # GROUP 5: SAFETY
    # ==================================================

    def test_22_missing_rules_rejected(self):

        self.approve()

        snapshot = self.snapshot()

        snapshot.pop("rules")

        with self.assertRaises(
            DriftServiceError
        ):

            self.detect(snapshot)

    def test_23_invalid_rules_rejected(self):

        self.approve()

        snapshot = self.snapshot()

        snapshot["rules"][0]["target_value"] = (
            "invalid-cidr"
        )

        with self.assertRaises(
            DriftServiceError
        ):

            self.detect(snapshot)

    def test_24_snapshot_and_repository_preserved(self):

        self.approve()

        snapshot = self.snapshot()

        original = deepcopy(snapshot)

        before = repository_snapshot(
            self.storage
        )

        result = self.detect(snapshot)

        self.assertEqual(
            snapshot,
            original
        )

        self.assertEqual(
            repository_snapshot(self.storage),
            before
        )

        result["unchanged"][0]["description"] = (
            "Modified output"
        )

        self.assertEqual(
            snapshot,
            original
        )

    def test_25_no_aws_sql_or_remediation(self):

        self.approve()

        with patch(
            "baseline.baseline_manager.boto3.Session",
            side_effect=AssertionError(
                "AWS connection forbidden"
            )
        ) as aws:

            with patch(
                AUTH_TARGET,
                side_effect=AssertionError(
                    "Authentication forbidden"
                )
            ) as auth:

                with patch.object(
                    BaselineManager,
                    "save_baseline",
                    side_effect=AssertionError(
                        "Baseline write forbidden"
                    )
                ) as save:

                    with patch.object(
                        BaselineManager,
                        "save_approval",
                        side_effect=AssertionError(
                            "Approval write forbidden"
                        )
                    ) as approval:

                        result = self.detect()

                        self.assertIs(
                            result["auto_remediation"],
                            False
                        )

                        aws.assert_not_called()
                        auth.assert_not_called()
                        save.assert_not_called()
                        approval.assert_not_called()

        self.assertEqual(
            result["detection_mode"],
            "SNAPSHOT_COMPARISON"
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
