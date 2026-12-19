# Kiem thu Algorithm Registry trong moi truong tam

import copy
import hashlib
import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from audit import algorithm_registry as registry


class TestAlgorithmRegistry(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.store = self.root / "algorithm_registry"
        self.objects = self.store / "objects"
        self.registry_file = self.store / "registry.json"

        self.objects.mkdir(parents=True)

        # Chuyen Registry sang thu muc kiem thu
        patches = {
            "BASE_DIR": self.root,
            "REGISTRY_DIR": self.store,
            "REGISTRY_FILE": self.registry_file,
            "OBJECTS_DIR": self.objects
        }

        for name, value in patches.items():

            patcher = patch.object(
                registry, name, value
            )

            patcher.start()
            self.addCleanup(patcher.stop)

        self.current = {}
        self.archived = {}
        self.object_records = {}

        # Tao ma nguon gia lap hien tai va lich su
        for key, relative in registry.FILE_MAPPING.items():

            path = self.root / relative

            path.parent.mkdir(
                parents=True, exist_ok=True
            )

            current_data = (
                "current:" + key
            ).encode("utf-8")

            archived_data = (
                "archived:" + key
            ).encode("utf-8")

            path.write_bytes(current_data)

            self.current[key] = self.add_object(
                current_data
            )

            self.archived[key] = self.add_object(
                archived_data
            )

        self.fingerprints = {
            key: self.archived[key]
            for key in registry.BASE_KEYS
        }

        self.group_id = registry.get_group_id(
            "2.0", "2.1", self.fingerprints
        )

        self.data = {
            "schema_version": "1.0",
            "file_mapping": dict(
                registry.FILE_MAPPING
            ),
            "current_fingerprints": self.current,
            "objects": self.object_records,
            "historical_groups": {
                self.group_id: {
                    "engine_version": "2.0",
                    "validator_version": "2.1",
                    "fingerprints": self.fingerprints,
                    "snapshots": []
                }
            }
        }

        self.save_registry()

    def add_object(self, data):

        digest = hashlib.sha256(data).hexdigest()

        path = self.objects / digest / "source"

        path.parent.mkdir(
            parents=True, exist_ok=True
        )

        path.write_bytes(data)

        self.object_records[digest] = {
            "sha256": digest,
            "object_path": (
                f"objects/{digest}/source"
            ),
            "size": len(data)
        }

        return digest

    def save_registry(self):

        self.registry_file.write_text(
            json.dumps(self.data),
            encoding="utf-8"
        )

    def object_path(self, digest):

        return self.objects / digest / "source"

    def resolve_archived(self):

        return registry.resolve_algorithm(
            "2.0", "2.1", self.fingerprints
        )

    # Nhom 1: SHA-256

    def test_01_valid_hash(self):

        value = "a" * 64

        self.assertEqual(
            registry.validate_hash(value),
            value
        )

    def test_02_invalid_hash_length(self):

        with self.assertRaises(ValueError):
            registry.validate_hash("a" * 63)

    def test_03_invalid_hash_characters(self):

        with self.assertRaises(ValueError):
            registry.validate_hash("g" * 64)

    def test_04_invalid_hash_type(self):

        with self.assertRaises(ValueError):
            registry.validate_hash(None)

    def test_05_hash_path_traversal(self):

        with self.assertRaises(ValueError):
            registry.validate_hash("../source")

    # Nhom 2: Phien ban va fingerprint

    def test_06_valid_v2_fingerprints(self):

        self.assertTrue(
            registry.validate_fingerprints(
                "2.0", "2.1", self.fingerprints
            )
        )

    def test_07_valid_v3_fingerprints(self):

        for validator in ("2.1", "3.0"):

            keys = registry.SUPPORTED_VERSIONS[
                ("3.0", validator)
            ]

            values = {
                key: self.archived[key]
                for key in keys
            }

            self.assertTrue(
                registry.validate_fingerprints(
                    "3.0", validator, values
                )
            )

    def test_08_unsupported_versions(self):

        with self.assertRaises(ValueError):

            registry.validate_fingerprints(
                "9.0", "9.0", self.fingerprints
            )

    def test_09_missing_fingerprint(self):

        values = dict(self.fingerprints)
        values.pop("audit_engine")

        with self.assertRaises(ValueError):

            registry.validate_fingerprints(
                "2.0", "2.1", values
            )

    def test_10_unexpected_fingerprint(self):

        values = dict(self.fingerprints)
        values["unknown"] = "a" * 64

        with self.assertRaises(ValueError):

            registry.validate_fingerprints(
                "2.0", "2.1", values
            )

    def test_11_invalid_fingerprint_type(self):

        with self.assertRaises(ValueError):

            registry.validate_fingerprints(
                "2.0", "2.1", []
            )

    # Nhom 3: Dinh danh thuat toan

    def test_12_group_id_deterministic(self):

        first = registry.get_group_id(
            "2.0", "2.1", self.fingerprints
        )

        second = registry.get_group_id(
            "2.0", "2.1", self.fingerprints
        )

        self.assertEqual(first, second)

    def test_13_group_id_order_independent(self):

        reversed_values = dict(
            reversed(
                list(self.fingerprints.items())
            )
        )

        result = registry.get_group_id(
            "2.0", "2.1", reversed_values
        )

        self.assertEqual(
            result, self.group_id
        )

    def test_14_group_id_changed_fingerprint(self):

        values = dict(self.fingerprints)

        values["audit_engine"] = (
            self.current["audit_engine"]
        )

        result = registry.get_group_id(
            "2.0", "2.1", values
        )

        self.assertNotEqual(
            result, self.group_id
        )

    # Nhom 4: Cau truc Registry

    def test_15_load_valid_registry(self):

        data = registry.load_registry()

        self.assertEqual(
            data["schema_version"], "1.0"
        )

    def test_16_missing_registry(self):

        self.registry_file.unlink()

        with self.assertRaises(FileNotFoundError):
            registry.load_registry()

    def test_17_invalid_registry_json(self):

        self.registry_file.write_text(
            "{invalid",
            encoding="utf-8"
        )

        with self.assertRaises(
            json.JSONDecodeError
        ):
            registry.load_registry()

    def test_18_unsupported_schema(self):

        self.data["schema_version"] = "9.0"
        self.save_registry()

        with self.assertRaises(ValueError):
            registry.load_registry()

    def test_19_invalid_file_mapping(self):

        self.data["file_mapping"][
            "audit_engine"
        ] = "../unsafe.py"

        self.save_registry()

        with self.assertRaises(ValueError):
            registry.load_registry()

    # Nhom 5: Object luu tru

    def test_20_valid_object(self):

        digest = self.archived["audit_engine"]

        result = registry.verify_object(digest)

        self.assertEqual(
            result, self.object_path(digest)
        )

    def test_21_missing_object(self):

        digest = self.archived["audit_engine"]

        self.object_path(digest).unlink()

        with self.assertRaises(FileNotFoundError):
            registry.verify_object(digest)

    def test_22_modified_object_hash(self):

        digest = self.archived["audit_engine"]
        path = self.object_path(digest)

        # Giu nguyen kich thuoc, chi thay doi noi dung
        data = path.read_bytes()

        path.write_bytes(
            bytes([data[0] ^ 1]) + data[1:]
        )

        with self.assertRaisesRegex(
            ValueError, "SHA-256 mismatch"
        ):
            registry.verify_object(digest)

    def test_23_invalid_object_size(self):

        digest = self.archived["audit_engine"]

        self.object_path(digest).write_bytes(
            b"modified"
        )

        with self.assertRaisesRegex(
            ValueError, "size mismatch"
        ):
            registry.verify_object(digest)

    def test_24_invalid_object_path(self):

        digest = self.archived["audit_engine"]

        self.data["objects"][digest][
            "object_path"
        ] = "../outside/source"

        self.save_registry()

        with self.assertRaisesRegex(
            ValueError, "Invalid object path"
        ):
            registry.verify_object(digest)

    # Nhom 6: Tra cuu phien ban

    def test_25_resolve_current(self):

        values = registry.get_current_fingerprints(
            "2.0", "2.1"
        )

        result = registry.resolve_algorithm(
            "2.0", "2.1", values
        )

        self.assertEqual(
            result["status"], "CURRENT"
        )

        self.assertTrue(
            result["current_match"]
        )

        self.assertFalse(
            result["runtime_verified"]
        )

    def test_26_resolve_archived(self):

        result = self.resolve_archived()

        self.assertEqual(
            result["status"], "ARCHIVED"
        )

        self.assertEqual(
            len(result["archived_files"]), 5
        )

        self.assertFalse(
            result["runtime_verified"]
        )

    def test_27_resolve_unavailable(self):

        digest = self.archived["audit_engine"]

        self.object_path(digest).unlink()

        result = self.resolve_archived()

        self.assertEqual(
            result["status"], "UNAVAILABLE"
        )

        self.assertIn(
            "audit_engine",
            result["missing_files"]
        )

    def test_28_resolve_invalid_archive(self):

        digest = self.archived["audit_engine"]

        self.object_path(digest).write_bytes(
            b"corrupted"
        )

        result = self.resolve_archived()

        self.assertEqual(
            result["status"], "ARCHIVE_INVALID"
        )

        self.assertIn(
            "audit_engine",
            result["invalid_files"]
        )

    # Nhom 7: Kiem chung tong the

    def test_29_verify_complete_registry(self):

        result = registry.verify_registry()

        self.assertEqual(
            result["object_integrity"], "PASS"
        )

        # Moi file thuat toan co 1 ban hien tai + 1 ban luu tru.
        expected_objects = 2 * len(registry.FILE_MAPPING)

        self.assertEqual(
            result["object_count"], expected_objects
        )

        self.assertEqual(
            result["verified_objects"], expected_objects
        )

        self.assertFalse(
            result["runtime_verified"]
        )

    def test_31_archive_is_append_only_and_idempotent(self):

        key = "ai_validator_v31"
        source = self.root / registry.FILE_MAPPING[key]
        new_data = b"new validator release"
        source.write_bytes(new_data)
        digest = hashlib.sha256(new_data).hexdigest()

        before = set(self.data["objects"])

        result = registry.archive_current_sources()

        self.assertEqual(result["added"], [key])
        self.assertEqual(result["current_fingerprints"][key], digest)
        self.assertEqual(
            (self.objects / digest / "source").read_bytes(), new_data
        )

        stored = json.loads(self.registry_file.read_text(encoding="utf-8"))
        self.assertTrue(before <= set(stored["objects"]))
        self.assertEqual(stored["file_mapping"], registry.FILE_MAPPING)

        # Chay lai: khong them, khong ghi de object nao.
        self.assertEqual(registry.archive_current_sources()["added"], [])
        self.assertEqual(registry.verify_registry()["object_integrity"], "PASS")

    def test_32_archive_refuses_unregistered_object(self):

        key = "ai_validator_v31"
        data = b"untracked object"
        (self.root / registry.FILE_MAPPING[key]).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()

        stray = self.objects / digest / "source"
        stray.parent.mkdir(parents=True)
        stray.write_bytes(b"tampered")

        with self.assertRaises(ValueError):
            registry.archive_current_sources()

        self.assertEqual(stray.read_bytes(), b"tampered")

    def test_30_verify_corrupted_registry(self):

        digest = self.current["audit_engine"]

        self.object_path(digest).write_bytes(
            b"corrupted"
        )

        result = registry.verify_registry()

        self.assertEqual(
            result["object_integrity"], "FAIL"
        )

        self.assertIn(
            digest, result["invalid_objects"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
