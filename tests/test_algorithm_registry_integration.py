# Kiem thu tich hop Algorithm Registry va Snapshot Integrity

import unittest

from unittest.mock import patch

from audit import algorithm_registry as registry
from audit import audit_snapshot_integrity as integrity


class TestAlgorithmRegistryIntegration(unittest.TestCase):

    def setUp(self):

        self.engine = "2.0"
        self.validator = "2.1"

        self.current = {
            key: "a" * 64
            for key in registry.BASE_KEYS
        }

        self.archived = {
            key: "b" * 64
            for key in registry.BASE_KEYS
        }

        self.summary = {
            "algorithm_fingerprints": dict(
                self.current
            )
        }

        # Gia lap fingerprint hien tai
        patcher = patch.object(
            integrity,
            "get_algorithm_fingerprints",
            return_value=self.current
        )

        self.current_mock = patcher.start()
        self.addCleanup(patcher.stop)

        # Khong truy cap Registry that
        patcher = patch.object(
            registry,
            "resolve_algorithm"
        )

        self.resolve_mock = patcher.start()
        self.addCleanup(patcher.stop)

    def verify(self):

        return integrity.verify_snapshot_algorithm(
            self.summary,
            self.engine,
            self.validator
        )

    def use_archived(self):

        self.summary["algorithm_fingerprints"] = dict(
            self.archived
        )

    def set_resolution(self, status):

        self.resolve_mock.return_value = {
            "status": status,
            "group_id": "c" * 64,
            "missing_files": [],
            "invalid_files": {}
        }

        return self.resolve_mock.return_value

    # Fingerprint hien tai

    def test_01_current_algorithm(self):

        self.assertEqual(
            self.verify(),
            "CURRENT"
        )

    def test_02_current_without_registry(self):

        self.resolve_mock.side_effect = (
            FileNotFoundError("Registry missing")
        )

        self.assertEqual(
            self.verify(),
            "CURRENT"
        )

        self.resolve_mock.assert_not_called()

    # Kiem tra fingerprint khong hop le

    def test_03_missing_fingerprints(self):

        self.summary.pop(
            "algorithm_fingerprints"
        )

        with self.assertRaisesRegex(
            ValueError,
            "LEGACY_NO_FINGERPRINT"
        ):
            self.verify()

        self.resolve_mock.assert_not_called()

    def test_04_invalid_fingerprint_type(self):

        self.summary[
            "algorithm_fingerprints"
        ] = []

        with self.assertRaises(ValueError):
            self.verify()

        self.resolve_mock.assert_not_called()

    def test_05_missing_fingerprint_key(self):

        self.summary[
            "algorithm_fingerprints"
        ].pop("audit_engine")

        with self.assertRaises(ValueError):
            self.verify()

        self.resolve_mock.assert_not_called()

    def test_06_unexpected_fingerprint_key(self):

        self.summary[
            "algorithm_fingerprints"
        ]["unknown"] = "a" * 64

        with self.assertRaises(ValueError):
            self.verify()

        self.resolve_mock.assert_not_called()

    def test_07_invalid_sha256(self):

        self.summary[
            "algorithm_fingerprints"
        ]["audit_engine"] = "invalid"

        with self.assertRaises(ValueError):
            self.verify()

        self.resolve_mock.assert_not_called()

    def test_08_unsupported_versions(self):

        self.engine = "9.0"

        with self.assertRaises(ValueError):
            self.verify()

        self.resolve_mock.assert_not_called()

    # Kiem tra thuat toan lich su

    def test_09_archived_requires_replay(self):

        self.use_archived()

        self.set_resolution("ARCHIVED")

        with self.assertRaisesRegex(
            ValueError,
            "REPLAY_REQUIRED"
        ):
            self.verify()

        self.resolve_mock.assert_called_once_with(
            self.engine,
            self.validator,
            self.archived
        )

    def test_10_unavailable_algorithm(self):

        self.use_archived()

        result = self.set_resolution(
            "UNAVAILABLE"
        )

        result["missing_files"] = [
            "audit_engine"
        ]

        with self.assertRaisesRegex(
            ValueError,
            "UNVERIFIABLE.*audit_engine"
        ):
            self.verify()

    def test_11_invalid_archive(self):

        self.use_archived()

        result = self.set_resolution(
            "ARCHIVE_INVALID"
        )

        result["invalid_files"] = {
            "audit_engine": "SHA-256 mismatch"
        }

        with self.assertRaisesRegex(
            ValueError,
            "ARCHIVE_INVALID.*audit_engine"
        ):
            self.verify()

    # Kiem tra loi Registry

    def test_12_missing_registry(self):

        self.use_archived()

        self.resolve_mock.side_effect = (
            FileNotFoundError("Registry missing")
        )

        with self.assertRaisesRegex(
            ValueError,
            "REGISTRY_ERROR"
        ):
            self.verify()

    def test_13_invalid_registry(self):

        self.use_archived()

        self.resolve_mock.side_effect = (
            ValueError("Invalid registry")
        )

        with self.assertRaisesRegex(
            ValueError,
            "REGISTRY_ERROR"
        ):
            self.verify()

    def test_14_registry_read_error(self):

        self.use_archived()

        self.resolve_mock.side_effect = (
            PermissionError("Access denied")
        )

        with self.assertRaisesRegex(
            ValueError,
            "REGISTRY_ERROR"
        ):
            self.verify()

    # Tu choi neu trang thai thuat toan thay doi

    def test_15_algorithm_state_changed(self):

        self.use_archived()

        self.set_resolution("CURRENT")

        with self.assertRaisesRegex(
            ValueError,
            "ALGORITHM_STATE_CHANGED"
        ):
            self.verify()


if __name__ == "__main__":
    unittest.main(verbosity=2)
