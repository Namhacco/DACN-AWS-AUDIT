
"""Kiểm thử đơn vị cho mô-đun so sánh lịch sử kiểm toán (`pipeline.compare_audit_history`).

Kiểm tra xác thực mode và `run_id` (bao gồm chống path traversal), khám phá và chọn
cặp snapshot, kiểm chứng toàn vẹn từng snapshot, điều kiện tương thích khi so sánh,
phân loại phát hiện biến mất/tồn tại/mới, thống kê theo mức độ nghiêm trọng, xuất file
atomic và phân tích tham số dòng lệnh.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import copy
import io
import json
import shutil
import sys
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from pipeline import compare_audit_history as compare
from audit import audit_snapshot_integrity as integrity
import security_audit_engine as engine


BASE_DIR = Path(__file__).resolve().parent.parent

SOURCE_DIR = BASE_DIR / "tests" / "fixtures" / "snapshots"

OLD_RUN = "20261208_160134_ea0c5cf4"
NEW_RUN = "20261209_095534_145379f6"

THIRD_RUN = "20261210_100000_12345678"

FINDINGS_FILE = integrity.FINDINGS_FILES["TEST"]


class TestCompareAuditHistoryV2(unittest.TestCase):
    """Bộ kiểm thử toàn diện cho chức năng so sánh hai snapshot kiểm toán theo thời gian."""

    @classmethod
    def setUpClass(cls):
        """Nạp cặp snapshot mẫu cố định từ `tests/fixtures/snapshots` và xác thực sẵn."""

        cls.source_old = SOURCE_DIR / OLD_RUN
        cls.source_new = SOURCE_DIR / NEW_RUN

        cls.old_summary = integrity.verify_snapshot(
            cls.source_old, "TEST"
        )

        cls.new_summary = integrity.verify_snapshot(
            cls.source_new, "TEST"
        )

        cls.old_findings = integrity.read_json(
            cls.source_old / FINDINGS_FILE
        )

        cls.new_findings = integrity.read_json(
            cls.source_new / FINDINGS_FILE
        )

    def setUp(self):
        """Sao chép cặp snapshot fixture vào thư mục tạm độc lập và patch `HISTORY_DIR`."""

        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)

        self.history = Path(self.temporary.name) / "history"
        self.mode_dir = self.history / "TEST"
        self.mode_dir.mkdir(parents=True)

        self.old_folder = self.mode_dir / OLD_RUN
        self.new_folder = self.mode_dir / NEW_RUN

        shutil.copytree(self.source_old, self.old_folder)
        shutil.copytree(self.source_new, self.new_folder)

        self.output = self.mode_dir / "latest_comparison.json"

        patcher = patch.object(
            compare, "HISTORY_DIR", self.history
        )

        patcher.start()
        self.addCleanup(patcher.stop)

        self.old = copy.deepcopy(self.old_findings)
        self.new = copy.deepcopy(self.new_findings)

        self.summary_old = copy.deepcopy(self.old_summary)
        self.summary_new = copy.deepcopy(self.new_summary)

    def run_compare(self):
        """Chạy `compare.compare` giữa `OLD_RUN` và `NEW_RUN` (ẩn stdout)."""

        with redirect_stdout(io.StringIO()):

            return compare.compare(
                "TEST", OLD_RUN, NEW_RUN
            )

    def get_changes(self):
        """Tính kết quả phân loại phát hiện giữa `self.old` và `self.new`."""

        return compare.compare_findings(
            self.old, self.new
        )

    def get_severity_changes(self):
        """Tính bảng biến động số lượng phát hiện theo từng mức độ Severity."""

        changes = self.get_changes()

        return compare.build_severity_comparison(
            self.old,
            self.new,
            changes["disappeared"],
            changes["persistent"],
            changes["new_issues"]
        )

    # ==============================================
    # GROUP 1: MODE AND RUN ID
    # ==============================================

    def test_01_valid_modes(self):

        for mode in ("TEST", "LIVE"):
            integrity.validate_mode(mode)

    def test_02_invalid_mode(self):

        with self.assertRaises(ValueError):
            compare.discover_snapshots("INVALID")

    def test_03_valid_run_id(self):

        compare.validate_run_id(OLD_RUN)
        compare.validate_run_id(NEW_RUN)

    def test_04_invalid_run_id(self):

        for value in ("invalid", "", None, 123):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):
                    compare.validate_run_id(value)

    def test_05_path_traversal_run_id(self):

        with self.assertRaises(ValueError):
            compare.validate_run_id("../snapshot")

    # ==============================================
    # GROUP 2: SNAPSHOT DISCOVERY AND SELECTION
    # ==============================================

    def test_06_discover_valid_snapshots(self):

        result = compare.discover_snapshots("TEST")

        self.assertEqual(
            result,
            [self.old_folder, self.new_folder]
        )

    def test_07_ignore_unrelated_files(self):

        (self.mode_dir / "readme.txt").write_text(
            "test", encoding="utf-8"
        )

        (self.mode_dir / "unrelated").mkdir()

        self.assertEqual(
            len(compare.discover_snapshots("TEST")),
            2
        )

    def test_08_missing_history_directory(self):

        with self.assertRaises(ValueError):
            compare.discover_snapshots("LIVE")

    def test_09_insufficient_snapshots(self):

        shutil.rmtree(self.new_folder)

        with self.assertRaisesRegex(
            ValueError, "ít nhất 2 Snapshot"
        ):
            compare.select_runs("TEST")

    def test_10_select_latest_two(self):

        third = self.mode_dir / THIRD_RUN

        shutil.copytree(self.new_folder, third)

        result = compare.select_runs("TEST")

        self.assertEqual(
            result, (self.new_folder, third)
        )

    def test_11_select_explicit_runs(self):

        result = compare.select_runs(
            "TEST", OLD_RUN, NEW_RUN
        )

        self.assertEqual(
            result,
            (self.old_folder, self.new_folder)
        )

    def test_12_incomplete_run_arguments(self):

        with self.assertRaises(ValueError):

            compare.select_runs(
                "TEST", OLD_RUN, None
            )

    def test_13_missing_or_identical_run(self):

        for old_id, new_id in (
            (OLD_RUN, THIRD_RUN),
            (OLD_RUN, OLD_RUN)
        ):

            with self.subTest(
                old_id=old_id, new_id=new_id
            ):

                with self.assertRaises(ValueError):

                    compare.select_runs(
                        "TEST", old_id, new_id
                    )

    # ==============================================
    # GROUP 3: SNAPSHOT INTEGRITY
    # ==============================================

    def test_14_load_verified_snapshot(self):

        result = compare.load_verified_snapshot(
            self.old_folder, "TEST"
        )

        self.assertEqual(
            result["summary"]["integrity_check"],
            "PASS"
        )

        self.assertEqual(len(result["findings"]), 4)
        self.assertEqual(len(result["manifest"]), 6)

    def test_15_missing_manifest(self):

        (self.old_folder / integrity.MANIFEST_NAME).unlink()

        self.assertIn(
            self.old_folder,
            compare.discover_snapshots("TEST")
        )

        with self.assertRaises(ValueError):

            compare.load_verified_snapshot(
                self.old_folder, "TEST"
            )

    def test_16_modified_findings(self):

        path = self.old_folder / FINDINGS_FILE

        path.write_text("[]", encoding="utf-8")

        with self.assertRaisesRegex(
            ValueError, "SHA-256"
        ):

            compare.load_verified_snapshot(
                self.old_folder, "TEST"
            )

    def test_17_modified_summary(self):

        path = self.old_folder / "summary.json"

        summary = integrity.read_json(path)
        summary["total_findings"] = 999

        compare.write_json_atomic(path, summary)

        integrity.create_manifest(
            self.old_folder, "TEST"
        )

        with self.assertRaises(ValueError):

            compare.load_verified_snapshot(
                self.old_folder, "TEST"
            )

    def test_18_unexpected_snapshot_file(self):

        (self.old_folder / "unexpected.txt").write_text(
            "test", encoding="utf-8"
        )

        with self.assertRaises(ValueError):

            compare.load_verified_snapshot(
                self.old_folder, "TEST"
            )

    def test_19_missing_snapshot_file(self):

        (self.old_folder / "ai_structured.json").unlink()

        with self.assertRaises(ValueError):

            compare.load_verified_snapshot(
                self.old_folder, "TEST"
            )

    def test_20_invalid_findings_type(self):

        path = self.old_folder / FINDINGS_FILE

        path.write_text("{}", encoding="utf-8")

        with self.assertRaises(ValueError):

            compare.load_findings(
                self.old_folder, FINDINGS_FILE
            )

    def test_21_manifest_changed_during_read(self):

        hashes = integrity.verify_manifest(
            self.old_folder, "TEST"
        )

        changed = dict(hashes)
        changed[FINDINGS_FILE] = "0" * 64

        with patch.object(
            integrity,
            "verify_snapshot",
            return_value=self.summary_old
        ):

            with patch.object(
                integrity,
                "verify_manifest",
                side_effect=[hashes, changed]
            ):

                with self.assertRaisesRegex(
                    ValueError, "thay đổi trong lúc đọc"
                ):

                    compare.load_verified_snapshot(
                        self.old_folder, "TEST"
                    )

    # ==============================================
    # GROUP 4: COMPARABILITY
    # ==============================================

    def test_22_valid_comparability(self):

        self.assertTrue(

            integrity.verify_comparable(
                self.summary_old,
                self.summary_new
            )
        )

    def test_23_different_modes(self):

        self.summary_new["mode"] = "LIVE"

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                self.summary_old,
                self.summary_new
            )

    def test_24_incompatible_schema(self):

        self.summary_new["schema_version"] = "1.0"

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                self.summary_old,
                self.summary_new
            )

    def test_25_incomplete_snapshot(self):

        self.summary_new["snapshot_status"] = "FAILED"

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                self.summary_old,
                self.summary_new
            )

    def test_26_failed_integrity(self):

        self.summary_new["integrity_check"] = "FAIL"

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                self.summary_old,
                self.summary_new
            )

    def test_27_invalid_time_order(self):

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                self.summary_new,
                self.summary_old
            )

    def test_28_different_scope(self):

        for field, value in (
            ("region", "us-east-1"),
            ("account_id", "123456789012"),
            ("directions", ["inbound", "outbound"])
        ):

            with self.subTest(field=field):

                modified = copy.deepcopy(
                    self.summary_new
                )

                modified["scope"][field] = value

                with self.assertRaises(ValueError):

                    integrity.verify_comparable(
                        self.summary_old, modified
                    )

    def test_29_different_algorithm(self):

        self.summary_new[
            "algorithm_fingerprints"
        ]["audit_engine"] = "0" * 64

        with self.assertRaises(ValueError):

            integrity.verify_comparable(
                self.summary_old,
                self.summary_new
            )

    # ==============================================
    # GROUP 5: FINDING ID AND CLASSIFICATION
    # ==============================================

    def test_30_valid_finding_id(self):

        finding = self.old[0]

        self.assertEqual(
            compare.finding_key(finding),
            finding["FindingId"]
        )

    def test_31_invalid_finding_id_format(self):

        self.old[0]["FindingId"] = "invalid"

        with self.assertRaises(ValueError):
            compare.finding_key(self.old[0])

    def test_32_finding_id_content_mismatch(self):

        self.old[0]["GroupId"] = "sg-modified"

        with self.assertRaises(ValueError):
            compare.finding_key(self.old[0])

    def test_33_duplicate_finding_id(self):

        self.old.append(
            copy.deepcopy(self.old[0])
        )

        with self.assertRaises(ValueError):
            compare.make_index(self.old)

    def test_34_invalid_finding_item(self):

        with self.assertRaises(ValueError):
            compare.finding_key("invalid")

    def test_35_expected_classification_counts(self):

        result = self.get_changes()

        self.assertEqual(result["old_total"], 4)
        self.assertEqual(result["new_total"], 3)

        self.assertEqual(
            result["disappeared_count"], 2
        )

        self.assertEqual(
            result["persistent_count"], 2
        )

        self.assertEqual(result["new_count"], 1)

    def test_36_disappeared_services(self):

        result = self.get_changes()

        self.assertEqual(

            {
                item["RuleId"]
                for item in result["disappeared"]
            },

            {"SG-001", "SG-002"}
        )

    def test_37_persistent_services(self):

        result = self.get_changes()

        self.assertEqual(

            {
                item["RuleId"]
                for item in result["persistent"]
            },

            {"SG-004", "SG-008"}
        )

    def test_38_new_services(self):

        result = self.get_changes()

        self.assertEqual(

            {
                item["RuleId"]
                for item in result["new_issues"]
            },

            {"SG-005"}
        )

    def test_39_empty_and_unchanged_findings(self):

        cases = [
            ([], [], (0, 0, 0)),
            (self.old, [], (4, 0, 0)),
            ([], self.new, (0, 0, 3)),
            (self.old, self.old, (0, 4, 0))
        ]

        for old, new, expected in cases:

            with self.subTest(
                old=len(old), new=len(new)
            ):

                result = compare.compare_findings(
                    old, new
                )

                actual = (
                    result["disappeared_count"],
                    result["persistent_count"],
                    result["new_count"]
                )

                self.assertEqual(actual, expected)

    # ==============================================
    # GROUP 6: SEVERITY STATISTICS
    # ==============================================

    def test_40_old_severity_counts(self):

        self.assertEqual(

            compare.count_severities(self.old),

            {
                "CRITICAL": 2,
                "HIGH": 1,
                "REVIEW": 0,
                "INFO": 1
            }
        )

    def test_41_new_severity_counts(self):

        self.assertEqual(

            compare.count_severities(self.new),

            {
                "CRITICAL": 0,
                "HIGH": 2,
                "REVIEW": 0,
                "INFO": 1
            }
        )

    def test_42_invalid_severity(self):

        self.old[0]["Severity"] = "UNKNOWN"

        with self.assertRaises(ValueError):
            compare.count_severities(self.old)

    def test_43_severity_changes(self):

        result = self.get_severity_changes()

        self.assertEqual(
            result["CRITICAL"]["change"], -2
        )

        self.assertEqual(
            result["HIGH"]["change"], 1
        )

        self.assertEqual(
            result["REVIEW"]["change"], 0
        )

        self.assertEqual(
            result["INFO"]["change"], 0
        )

    def test_44_severity_count_consistency(self):

        result = self.get_severity_changes()

        for severity, data in result.items():

            with self.subTest(severity=severity):

                self.assertEqual(

                    data["old"],

                    data["disappeared"]
                    + data["persistent"]
                )

                self.assertEqual(

                    data["new"],

                    data["persistent"]
                    + data["new_issues"]
                )

    # ==============================================
    # GROUP 7: OUTPUT AND ERROR HANDLING
    # ==============================================

    def test_45_complete_comparison_output(self):

        result = self.run_compare()

        self.assertTrue(self.output.is_file())

        saved = integrity.read_json(self.output)

        self.assertEqual(saved, result)

        self.assertEqual(
            saved["schema_version"], "2.0"
        )

        self.assertEqual(
            saved["comparison_status"], "SUCCESS"
        )

        self.assertEqual(
            saved["integrity_check"], "PASS"
        )

        self.assertEqual(
            saved["comparability_check"], "PASS"
        )

        self.assertEqual(saved["old_run"], OLD_RUN)
        self.assertEqual(saved["new_run"], NEW_RUN)

        self.assertEqual(
            saved["finding_count_change"], -1
        )

        self.assertFalse(saved["outbound_complete"])

        self.assertTrue(

            any(
                "outbound" in text
                for text in saved["limitations"]
            )
        )

        self.assertTrue(

            any(
                "mô phỏng" in text
                for text in saved["limitations"]
            )
        )

    def test_46_atomic_json_utf8(self):

        data = {
            "message": "Kiểm toán thành công"
        }

        compare.write_json_atomic(
            self.output, data
        )

        self.assertEqual(
            integrity.read_json(self.output),
            data
        )

        self.assertEqual(
            list(self.mode_dir.glob("*.tmp")),
            []
        )

    def test_47_atomic_write_failure(self):

        self.output.write_text(
            "previous", encoding="utf-8"
        )

        with patch.object(
            Path,
            "replace",
            side_effect=OSError("Write failure")
        ):

            with self.assertRaises(OSError):

                compare.write_json_atomic(
                    self.output, {"new": True}
                )

        self.assertEqual(

            self.output.read_text(encoding="utf-8"),

            "previous"
        )

        self.assertEqual(
            list(self.mode_dir.glob("*.tmp")),
            []
        )

    def test_48_failed_comparison_preserves_output(self):

        self.output.write_text(
            "previous", encoding="utf-8"
        )

        (
            self.new_folder / integrity.MANIFEST_NAME
        ).unlink()

        with self.assertRaises(ValueError):
            self.run_compare()

        self.assertEqual(

            self.output.read_text(encoding="utf-8"),

            "previous"
        )

    def test_49_algorithm_changed_before_publish(self):

        changed = copy.deepcopy(
            self.summary_old["algorithm_fingerprints"]
        )

        changed["audit_engine"] = "0" * 64

        old_snapshot = compare.load_verified_snapshot(
            self.old_folder, "TEST"
        )

        new_snapshot = compare.load_verified_snapshot(
            self.new_folder, "TEST"
        )

        with patch.object(
            compare,
            "load_verified_snapshot",
            side_effect=[old_snapshot, new_snapshot]
        ):

            with patch.object(
                integrity,
                "get_algorithm_fingerprints",
                return_value=changed
            ):

                with self.assertRaisesRegex(
                    ValueError,
                    "Thuật toán đã thay đổi"
                ):

                    self.run_compare()

        self.assertFalse(self.output.exists())

    def test_50_cli_arguments(self):

        cases = [
            ([], ("TEST", None, None)),
            (["live"], ("LIVE", None, None)),
            (
                ["TEST", OLD_RUN, NEW_RUN],
                ("TEST", OLD_RUN, NEW_RUN)
            )
        ]

        for args, expected in cases:

            with self.subTest(args=args):

                with patch.object(
                    sys,
                    "argv",
                    ["pipeline/compare_audit_history.py"] + args
                ):

                    with patch.object(
                        compare, "compare"
                    ) as mocked:

                        compare.main()

                        mocked.assert_called_once_with(
                            *expected
                        )

        with patch.object(
            sys,
            "argv",
            ["pipeline/compare_audit_history.py", "TEST", OLD_RUN]
        ):

            with self.assertRaises(ValueError):
                compare.main()


if __name__ == "__main__":

    unittest.main(verbosity=2)
