"""Kiểm thử đơn vị cho mô-đun lưu lịch sử snapshot kiểm toán (`pipeline.save_audit_history`).

Kiểm tra chọn file nguồn theo chế độ TEST/LIVE, định dạng `run_id` và dấu thời gian UTC,
sao chép kèm kiểm chứng SHA-256, sinh báo cáo HTML snapshot, tạo `summary.json`, xuất bản
atomic từ thư mục staging, dọn dẹp khi có lỗi và xử lý dữ liệu LIVE mô phỏng.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import copy
import json
import shutil
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack, redirect_stdout
from io import StringIO

from pipeline import save_audit_history as history
from audit import audit_snapshot_integrity as integrity

from test_snapshot_integrity_v2 import (
    TestSnapshotIntegrityV2
)


class TestAuditHistoryV2(unittest.TestCase):
    """Bộ kiểm thử quy trình tạo, kiểm chứng và xuất bản snapshot lịch sử kiểm toán."""

    def setUp(self):
        """Tạo thư mục tạm mô phỏng cấu trúc results/history và chuyển hướng đường dẫn module."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.base = Path(self.temp_dir.name)

        self.results = self.base / "results"

        self.history_dir = self.results / "history"

        self.test_dir = self.results / "test"

        self.live_dir = self.results / "live"

        self.test_dir.mkdir(parents=True)
        self.live_dir.mkdir(parents=True)

        self.fixture = TestSnapshotIntegrityV2(
            "test_01_valid_mode"
        )

        self.fixture.setUp()

        self.addCleanup(
            self.fixture.tearDown
        )

        self.raw_data = copy.deepcopy(
            self.fixture.raw_data
        )

        self.ai_data = copy.deepcopy(
            self.fixture.ai_data
        )

        self.validation_data = copy.deepcopy(
            self.fixture.validation_data
        )

        self.write_json(
            self.base / "aws_network_pipeline_input.json",
            self.raw_data
        )

        (
            self.base
            / "network_audit_test_results.json"
        ).write_bytes(
            self.fixture.findings_bytes
        )

        self.write_json(
            self.test_dir / "ai_structured.json",
            self.ai_data
        )

        self.write_json(
            self.test_dir
            / "ai_structured_validation.json",
            self.validation_data
        )

        self.stack = ExitStack()

        self.addCleanup(
            self.stack.close
        )

        self.stack.enter_context(
            patch.object(
                history,
                "BASE_DIR",
                self.base
            )
        )

        self.stack.enter_context(
            patch.object(
                history,
                "RESULTS_DIR",
                self.results
            )
        )

        self.stack.enter_context(
            patch.object(
                history,
                "HISTORY_DIR",
                self.history_dir
            )
        )

        self.stack.enter_context(
            redirect_stdout(StringIO())
        )

    # ==============================================
    # CAC HAM HO TRO
    # ==============================================

    def write_json(self, path, data):
        """Ghi dữ liệu Python ra file JSON UTF-8 định dạng thụt lề."""

        path = Path(path)

        path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        path.write_text(
            json.dumps(
                data,
                ensure_ascii=False,
                indent=4
            ),
            encoding="utf-8"
        )

        return path

    def read_json(self, path):
        """Đọc file JSON thông qua hàm kiểm tra nghiêm ngặt của `audit_snapshot_integrity`."""

        return integrity.read_json(path)

    def source_files(self):
        """Lấy ánh xạ tên-đường dẫn các file nguồn cho chế độ TEST."""

        return history.get_source_files(
            "TEST"
        )

    def make_staging(self):
        """Tạo thư mục staging tạm và sao chép đủ các file nguồn TEST vào đó."""

        folder = self.base / "staging"

        folder.mkdir(
            exist_ok=True
        )

        history.copy_snapshot_files(
            self.source_files(),
            folder
        )

        return folder

    def assert_no_staging(self, mode="TEST"):
        """Khẳng định không còn thư mục `.staging_*` sót lại sau khi chạy xong."""

        folder = self.history_dir / mode

        if folder.exists():

            self.assertEqual(
                list(folder.glob(".staging_*")),
                []
            )

    def assert_no_published_snapshot(
        self,
        mode="TEST"
    ):
        """Khẳng định chưa có snapshot nào được xuất bản vào thư mục history khi gặp lỗi."""

        folder = self.history_dir / mode

        if folder.exists():

            self.assertEqual(
                list(folder.iterdir()),
                []
            )

    def prepare_live_files(self):
        """Chuẩn bị bộ 4 file đầu vào mô phỏng chế độ LIVE trong `results/live`."""

        raw = self.fixture.make_live_data()

        ai = copy.deepcopy(
            self.ai_data
        )

        validation = copy.deepcopy(
            self.validation_data
        )

        ai["mode"] = "LIVE"

        validation["mode"] = "LIVE"

        self.write_json(
            self.live_dir / "aws_network_data.json",
            raw
        )

        (
            self.live_dir
            / "network_audit_results.json"
        ).write_bytes(
            self.fixture.findings_bytes
        )

        self.write_json(
            self.live_dir / "ai_structured.json",
            ai
        )

        self.write_json(
            self.live_dir
            / "ai_structured_validation.json",
            validation
        )

    # ==============================================
    # NHOM 1: FILE DAU VAO
    # ==============================================

    def test_01_test_source_files(self):

        files = history.get_source_files(
            "TEST"
        )

        self.assertEqual(
            set(files),
            {
                "aws_network_pipeline_input.json",
                "network_audit_test_results.json",
                "ai_structured.json",
                "ai_structured_validation.json"
            }
        )

        self.assertEqual(
            files["network_audit_test_results.json"],
            self.base
            / "network_audit_test_results.json"
        )

    def test_02_live_source_files(self):

        files = history.get_source_files(
            "LIVE"
        )

        self.assertEqual(
            set(files),
            {
                "aws_network_data.json",
                "network_audit_results.json",
                "ai_structured.json",
                "ai_structured_validation.json"
            }
        )

        for path in files.values():

            self.assertEqual(
                path.parent,
                self.live_dir
            )

    def test_03_invalid_mode(self):

        with self.assertRaises(ValueError):

            history.get_source_files(
                "INVALID"
            )

    def test_04_valid_source_files(self):

        history.validate_source_files(
            self.source_files()
        )

    def test_05_missing_raw_file(self):

        (
            self.base
            / "aws_network_pipeline_input.json"
        ).unlink()

        with self.assertRaises(ValueError):

            history.validate_source_files(
                self.source_files()
            )

    def test_06_missing_findings_file(self):

        (
            self.base
            / "network_audit_test_results.json"
        ).unlink()

        with self.assertRaises(ValueError):

            history.validate_source_files(
                self.source_files()
            )

    def test_07_missing_ai_file(self):

        (
            self.test_dir
            / "ai_structured.json"
        ).unlink()

        with self.assertRaises(ValueError):

            history.validate_source_files(
                self.source_files()
            )

    def test_08_empty_validation_file(self):

        (
            self.test_dir
            / "ai_structured_validation.json"
        ).write_bytes(b"")

        with self.assertRaises(ValueError):

            history.validate_source_files(
                self.source_files()
            )

    # ==============================================
    # NHOM 2: RUN ID VA THOI GIAN
    # ==============================================

    def test_09_run_id_format(self):

        run_id = history.create_run_id()

        self.assertRegex(
            run_id,
            r"^[0-9]{8}_[0-9]{6}_[0-9a-f]{8}$"
        )

    def test_10_run_id_unique(self):

        run_ids = {
            history.create_run_id()
            for _ in range(100)
        }

        self.assertEqual(
            len(run_ids),
            100
        )

    def test_11_utc_timestamp(self):

        timestamp = history.utc_now()

        parsed = integrity.parse_utc(
            timestamp
        )

        self.assertIsNotNone(
            parsed.tzinfo
        )

    # ==============================================
    # NHOM 3: SAO CHEP VA SHA256
    # ==============================================

    def test_12_source_hashes(self):

        files = self.source_files()

        hashes = history.get_source_hashes(
            files
        )

        self.assertEqual(
            len(hashes),
            4
        )

        for name, path in files.items():

            self.assertEqual(
                hashes[name],
                integrity.sha256_file(path)
            )

    def test_13_copy_snapshot_files(self):

        folder = self.make_staging()

        self.assertEqual(
            {p.name for p in folder.iterdir()},
            set(self.source_files())
        )

    def test_14_copy_preserves_hashes(self):

        folder = self.make_staging()

        for name, source in (
            self.source_files().items()
        ):

            self.assertEqual(
                integrity.sha256_file(source),
                integrity.sha256_file(
                    folder / name
                )
            )

    def test_15_detect_corrupted_copy(self):

        folder = self.base / "copy_test"

        folder.mkdir()

        original_copy = shutil.copy2

        def corrupt_copy(source, target):

            result = original_copy(
                source,
                target
            )

            with Path(target).open("ab") as file:

                file.write(b"corrupted")

            return result

        with patch.object(
            history.shutil,
            "copy2",
            side_effect=corrupt_copy
        ):

            with self.assertRaises(ValueError):

                history.copy_snapshot_files(
                    self.source_files(),
                    folder
                )

    def test_16_detect_source_change(self):

        folder = self.base / "copy_test"

        folder.mkdir()

        original_copy = shutil.copy2

        def change_source(source, target):

            result = original_copy(
                source,
                target
            )

            with Path(source).open("ab") as file:

                file.write(b"\n")

            return result

        with patch.object(
            history.shutil,
            "copy2",
            side_effect=change_source
        ):

            with self.assertRaises(ValueError):

                history.copy_snapshot_files(
                    self.source_files(),
                    folder
                )

    # ==============================================
    # NHOM 4: BAO CAO HTML
    # ==============================================

    def test_17_generate_snapshot_report(self):

        folder = self.make_staging()

        report_path = (
            history.generate_snapshot_report(
                folder,
                "TEST"
            )
        )

        self.assertTrue(
            report_path.is_file()
        )

        self.assertGreater(
            report_path.stat().st_size,
            0
        )

    def test_18_report_contains_findings_hash(self):

        folder = self.make_staging()

        report_path = (
            history.generate_snapshot_report(
                folder,
                "TEST"
            )
        )

        expected_hash = integrity.sha256_file(
            folder
            / "network_audit_test_results.json"
        )

        content = report_path.read_text(
            encoding="utf-8"
        )

        self.assertIn(
            expected_hash,
            content
        )

    def test_19_report_does_not_modify_sources(self):

        folder = self.make_staging()

        before = history.get_source_hashes(
            self.source_files()
        )

        history.generate_snapshot_report(
            folder,
            "TEST"
        )

        after = history.get_source_hashes(
            self.source_files()
        )

        self.assertEqual(
            before,
            after
        )

    def test_20_invalid_report_path(self):

        folder = self.make_staging()

        with patch.object(
            history.report,
            "generate_report",
            return_value=self.base / "invalid.html"
        ):

            with self.assertRaises(ValueError):

                history.generate_snapshot_report(
                    folder,
                    "TEST"
                )

    def test_21_report_generation_failure(self):

        folder = self.make_staging()

        with patch.object(
            history.report,
            "generate_report",
            side_effect=OSError(
                "Simulated report failure"
            )
        ):

            with self.assertRaises(OSError):

                history.generate_snapshot_report(
                    folder,
                    "TEST"
                )

    # ==============================================
    # NHOM 5: SUMMARY
    # ==============================================

    def test_22_create_summary(self):

        folder = self.make_staging()

        inspected = (
            integrity.inspect_snapshot_data(
                folder,
                "TEST"
            )
        )

        summary = history.create_summary(
            folder,
            "TEST",
            "run_test_001",
            inspected
        )

        self.assertEqual(
            summary["snapshot_status"],
            "COMPLETE"
        )

        self.assertEqual(
            summary["run_id"],
            "run_test_001"
        )

        self.assertEqual(
            self.read_json(
                folder / "summary.json"
            ),
            summary
        )

    def test_23_summary_severity_counts(self):

        folder = self.make_staging()

        inspected = (
            integrity.inspect_snapshot_data(
                folder,
                "TEST"
            )
        )

        summary = history.create_summary(
            folder,
            "TEST",
            "run_test_001",
            inspected
        )

        self.assertEqual(
            summary["severity_counts"],
            {
                "CRITICAL": 1,
                "HIGH": 0,
                "REVIEW": 0,
                "INFO": 0
            }
        )

    def test_24_summary_file_list(self):

        folder = self.make_staging()

        inspected = (
            integrity.inspect_snapshot_data(
                folder,
                "TEST"
            )
        )

        summary = history.create_summary(
            folder,
            "TEST",
            "run_test_001",
            inspected
        )

        expected = (
            integrity.expected_snapshot_files(
                "TEST"
            )
            | {integrity.MANIFEST_NAME}
        )

        self.assertEqual(
            set(summary["files"]),
            expected
        )

        self.assertEqual(
            len(summary["files"]),
            7
        )

    def test_25_summary_test_limitation(self):

        folder = self.make_staging()

        inspected = (
            integrity.inspect_snapshot_data(
                folder,
                "TEST"
            )
        )

        summary = history.create_summary(
            folder,
            "TEST",
            "run_test_001",
            inspected
        )

        self.assertTrue(
            any(
                "mô phỏng" in item
                for item in summary["limitations"]
            )
        )

    def test_26_summary_outbound_limitation(self):

        del self.raw_data["security_groups"][0][
            "IpPermissionsEgress"
        ]

        self.write_json(
            self.base
            / "aws_network_pipeline_input.json",
            self.raw_data
        )

        folder = self.make_staging()

        inspected = (
            integrity.inspect_snapshot_data(
                folder,
                "TEST"
            )
        )

        summary = history.create_summary(
            folder,
            "TEST",
            "run_test_001",
            inspected
        )

        self.assertFalse(
            summary["outbound_complete"]
        )

        self.assertTrue(
            any(
                "outbound chưa đầy đủ" in item
                for item in summary["limitations"]
            )
        )

    # ==============================================
    # NHOM 6: LUU SNAPSHOT HOAN CHINH
    # ==============================================

    def test_27_save_test_snapshot(self):

        destination = history.save_history(
            "TEST"
        )

        self.assertTrue(
            destination.is_dir()
        )

        self.assertEqual(
            destination.parent,
            self.history_dir / "TEST"
        )

        self.assertEqual(
            len(list(destination.iterdir())),
            7
        )

    def test_28_verify_saved_snapshot(self):

        destination = history.save_history(
            "TEST"
        )

        summary = integrity.verify_snapshot(
            destination,
            "TEST"
        )

        self.assertEqual(
            summary["integrity_check"],
            "PASS"
        )

        self.assertEqual(
            summary["total_findings"],
            1
        )

    def test_29_success_cleans_staging(self):

        history.save_history(
            "TEST"
        )

        self.assert_no_staging()

    def test_30_preserve_previous_history(self):

        old_folder = (
            self.history_dir
            / "TEST"
            / "old_run"
        )

        old_folder.mkdir(
            parents=True
        )

        old_file = old_folder / "summary.json"

        old_file.write_bytes(
            b'{"legacy":true}'
        )

        old_hash = integrity.sha256_file(
            old_file
        )

        history.save_history(
            "TEST"
        )

        self.assertTrue(
            old_folder.exists()
        )

        self.assertEqual(
            integrity.sha256_file(old_file),
            old_hash
        )

    def test_31_multiple_snapshots(self):

        first = history.save_history(
            "TEST"
        )

        second = history.save_history(
            "TEST"
        )

        self.assertNotEqual(
            first,
            second
        )

        self.assertTrue(first.is_dir())

        self.assertTrue(second.is_dir())

        integrity.verify_snapshot(
            first,
            "TEST"
        )

        integrity.verify_snapshot(
            second,
            "TEST"
        )

    # ==============================================
    # NHOM 7: XU LY LOI VA DON DEP
    # ==============================================

    def test_32_invalid_raw_data(self):

        self.raw_data["data_type"] = "INVALID"

        self.write_json(
            self.base
            / "aws_network_pipeline_input.json",
            self.raw_data
        )

        with self.assertRaises(ValueError):

            history.save_history(
                "TEST"
            )

        self.assert_no_published_snapshot()

    def test_33_inspection_failure_cleanup(self):

        with patch.object(
            integrity,
            "inspect_snapshot_data",
            side_effect=ValueError(
                "Simulated inspection failure"
            )
        ):

            with self.assertRaises(ValueError):

                history.save_history(
                    "TEST"
                )

        self.assert_no_published_snapshot()

    def test_34_report_failure_cleanup(self):

        with patch.object(
            history,
            "generate_snapshot_report",
            side_effect=OSError(
                "Simulated report failure"
            )
        ):

            with self.assertRaises(OSError):

                history.save_history(
                    "TEST"
                )

        self.assert_no_published_snapshot()

    def test_35_manifest_failure_cleanup(self):

        with patch.object(
            integrity,
            "create_manifest",
            side_effect=OSError(
                "Simulated manifest failure"
            )
        ):

            with self.assertRaises(OSError):

                history.save_history(
                    "TEST"
                )

        self.assert_no_published_snapshot()

    def test_36_verification_failure_cleanup(self):

        with patch.object(
            integrity,
            "verify_snapshot",
            side_effect=ValueError(
                "Simulated verification failure"
            )
        ):

            with self.assertRaises(ValueError):

                history.save_history(
                    "TEST"
                )

        self.assert_no_published_snapshot()

    def test_37_publish_failure_cleanup(self):

        with patch.object(
            Path,
            "rename",
            side_effect=OSError(
                "Simulated publish failure"
            )
        ):

            with self.assertRaises(OSError):

                history.save_history(
                    "TEST"
                )

        self.assert_no_published_snapshot()

    def test_38_duplicate_run_id(self):

        first = history.save_history(
            "TEST"
        )

        before = integrity.verify_manifest(
            first,
            "TEST"
        )

        with patch.object(
            history,
            "create_run_id",
            return_value=first.name
        ):

            with self.assertRaises(ValueError):

                history.save_history(
                    "TEST"
                )

        after = integrity.verify_manifest(
            first,
            "TEST"
        )

        self.assertEqual(
            before,
            after
        )

        self.assert_no_staging()

    # ==============================================
    # NHOM 8: LIVE MO PHONG
    # ==============================================

    def test_39_save_live_snapshot(self):

        self.prepare_live_files()

        destination = history.save_history(
            "LIVE"
        )

        summary = integrity.verify_snapshot(
            destination,
            "LIVE"
        )

        self.assertEqual(
            summary["mode"],
            "LIVE"
        )

        self.assertEqual(
            summary["scope"]["account_id"],
            "123456789012"
        )

        self.assertEqual(
            summary["collection_status"],
            "SUCCESS"
        )

        self.assertEqual(
            summary["integrity_check"],
            "PASS"
        )

        self.assertTrue(
            summary["outbound_complete"]
        )

        self.assertEqual(
            len(list(destination.iterdir())),
            7
        )

        self.assert_no_staging(
            "LIVE"
        )

    def test_40_reject_failed_live_collection(self):

        self.prepare_live_files()

        path = (
            self.live_dir
            / "aws_network_data.json"
        )

        raw = self.read_json(path)

        raw["collection_status"] = "FAILED"

        self.write_json(
            path,
            raw
        )

        with self.assertRaises(ValueError):

            history.save_history(
                "LIVE"
            )

        self.assert_no_published_snapshot(
            "LIVE"
        )


def load_tests(loader, tests, pattern):
    """Hook chuẩn của unittest để nạp các test case từ `TestAuditHistoryV2`."""

    return loader.loadTestsFromTestCase(
        TestAuditHistoryV2
    )


if __name__ == "__main__":

    unittest.main(verbosity=2)