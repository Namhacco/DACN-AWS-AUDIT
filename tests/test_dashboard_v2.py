"""Kiểm thử đơn vị cho trình tạo Dashboard HTML v2 (`reporting.generate_dashboard`).

Kiểm tra đọc và xác thực dữ liệu đầu vào, xử lý dữ liệu so sánh lịch sử (hợp lệ/thiếu/lỗi),
hiển thị đủ 7 khu vực và thẻ thống kê, cảnh báo trạng thái REVIEW/FAIL, chống XSS (HTML escape),
cùng cơ chế ghi file atomic không làm hỏng file cũ khi lỗi.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import copy
import io
import json
import shutil
import tempfile
import unittest

from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch

import reporting.generate_dashboard as dashboard
import reporting.generate_structured_report as report


BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURE_DIR = BASE_DIR / "tests" / "fixtures" / "baseline"


class TestDashboardV2(unittest.TestCase):
    """Bộ kiểm thử cho `generate_dashboard` và `load_comparison_data` trên môi trường tạm."""

    def setUp(self):
        """Thiết lập thư mục tạm với dữ liệu fixture TEST và patch đường dẫn của report/dashboard."""

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)

        self.test_dir = self.root / "results" / "test"
        self.history_dir = self.root / "results" / "history"
        self.mode_dir = self.history_dir / "TEST"

        self.test_dir.mkdir(parents=True)
        self.mode_dir.mkdir(parents=True)

        self.findings_file = (
            self.root / "network_audit_test_results.json"
        )

        self.ai_file = (
            self.test_dir / "ai_structured.json"
        )

        self.validation_file = (
            self.test_dir / "ai_structured_validation.json"
        )

        self.comparison_file = (
            self.mode_dir / "latest_comparison.json"
        )

        shutil.copy2(
            FIXTURE_DIR / "network_audit_test_results.json",
            self.findings_file
        )

        for name in (
            "ai_structured.json",
            "ai_structured_validation.json"
        ):

            shutil.copy2(
                FIXTURE_DIR / name,
                self.test_dir / name
            )

        patches = [
            patch.object(
                report, "BASE_DIR", self.root
            ),
            patch.object(
                dashboard, "BASE_DIR", self.root
            ),
            patch.object(
                dashboard, "HISTORY_DIR", self.history_dir
            )
        ]

        for item in patches:

            item.start()
            self.addCleanup(item.stop)

        self.valid_comparison = {
            "mode": "TEST",
            "old_run": "run_001",
            "new_run": "run_002",
            "compared_at_utc": "2026-12-08T10:00:00+00:00",
            "old_total": 2,
            "new_total": 2,
            "disappeared_count": 1,
            "persistent_count": 1,
            "new_count": 1,
            "disappeared": [
                {"FindingId": "old_finding"}
            ],
            "persistent": [
                {"FindingId": "persistent_finding"}
            ],
            "new_issues": [
                {"FindingId": "new_finding"}
            ]
        }

    # ==================================================
    # HAM HO TRO
    # ==================================================

    def write_json(self, path, data):
        """Ghi dict/list ra file JSON UTF-8 phục vụ thay đổi dữ liệu test."""

        path.write_text(
            json.dumps(
                data,
                ensure_ascii=False,
                indent=4
            ),
            encoding="utf-8"
        )

    def write_comparison(self, **changes):
        """Ghi file `latest_comparison.json` dựa trên mẫu hợp lệ kèm các trường ghi đè."""

        data = copy.deepcopy(
            self.valid_comparison
        )

        data.update(changes)

        self.write_json(
            self.comparison_file,
            data
        )

    def generate(self):
        """Gọi `dashboard.generate_dashboard('TEST')` (ẩn stdout) và trả về Path đầu ra."""

        with redirect_stdout(io.StringIO()):

            return dashboard.generate_dashboard(
                "TEST"
            )

    def read_dashboard(self):
        """Sinh dashboard và đọc toàn bộ nội dung HTML kết quả dưới dạng chuỗi UTF-8."""

        return self.generate().read_text(
            encoding="utf-8"
        )

    # ==================================================
    # NHOM 1 - DU LIEU DAU VAO
    # ==================================================

    def test_01_valid_dashboard(self):

        output = self.generate()

        self.assertTrue(output.is_file())

    def test_02_invalid_mode(self):

        with self.assertRaises(ValueError):

            dashboard.generate_dashboard(
                "INVALID"
            )

    def test_03_missing_findings(self):

        self.findings_file.unlink()

        with self.assertRaisesRegex(
            ValueError,
            "Không tìm thấy file:.*network_audit_test_results"
        ):

            self.generate()

    def test_04_missing_ai_data(self):

        self.ai_file.unlink()

        with self.assertRaisesRegex(
            ValueError,
            "Không tìm thấy file:.*ai_structured"
        ):

            self.generate()

    def test_05_missing_validation(self):

        self.validation_file.unlink()

        with self.assertRaisesRegex(
            ValueError,
            "Không tìm thấy file:.*ai_structured_validation"
        ):

            self.generate()

    def test_06_invalid_findings_json(self):

        self.findings_file.write_text(
            "{invalid json",
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):

            self.generate()

    def test_07_modified_findings_hash(self):

        with self.findings_file.open(
            "ab"
        ) as file:

            file.write(b"\n")

        with self.assertRaises(ValueError):

            self.generate()

    # ==================================================
    # NHOM 2 - DU LIEU LICH SU
    # ==================================================

    def test_08_missing_history(self):

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

        self.assertIn(
            "Chưa có dữ liệu so sánh",
            result["message"]
        )

    def test_09_valid_history(self):

        self.write_comparison()

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertTrue(
            result["available"]
        )

        self.assertFalse(
            result["verified"]
        )

    def test_10_invalid_history_json(self):

        self.comparison_file.write_text(
            "{invalid json",
            encoding="utf-8"
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_11_invalid_history_type(self):

        self.write_json(
            self.comparison_file,
            []
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_12_history_mode_mismatch(self):

        self.write_comparison(
            mode="LIVE"
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_13_negative_count(self):

        self.write_comparison(
            disappeared_count=-1
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_14_invalid_count_type(self):

        self.write_comparison(
            persistent_count="1"
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_15_boolean_count(self):

        self.write_comparison(
            new_count=True
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_16_history_list_count_mismatch(self):

        self.write_comparison(
            disappeared=[]
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_17_invalid_history_item(self):

        self.write_comparison(
            persistent=["invalid"]
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_18_old_total_mismatch(self):

        self.write_comparison(
            old_total=99
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_19_new_total_mismatch(self):

        self.write_comparison(
            new_total=99
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_20_same_run_id(self):

        self.write_comparison(
            old_run="run_002"
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    def test_21_missing_run_information(self):

        self.write_comparison(
            old_run=""
        )

        result = dashboard.load_comparison_data(
            "TEST"
        )

        self.assertFalse(
            result["available"]
        )

    # ==================================================
    # NHOM 3 - NOI DUNG VA THONG KE
    # ==================================================

    def test_22_dashboard_without_history(self):

        content = self.read_dashboard()

        self.assertIn(
            "Chưa có dữ liệu so sánh",
            content
        )

        self.assertIn(
            "Tổng quan kiểm toán",
            content
        )

    def test_23_dashboard_with_history(self):

        self.write_comparison()

        content = self.read_dashboard()

        self.assertIn(
            "run_001",
            content
        )

        self.assertIn(
            "run_002",
            content
        )

        self.assertIn(
            "Chưa xác minh đầy đủ",
            content
        )

    def test_24_all_dashboard_sections(self):

        content = self.read_dashboard()

        sections = [
            "1. Tổng quan kiểm toán",
            "2. Phân bố mức độ rủi ro",
            "3. Kết quả kiểm chứng AI",
            "4. Danh sách phát hiện bảo mật",
            "5. So sánh và tái kiểm toán",
            "6. Kiểm tra tính nhất quán dữ liệu",
            "7. Giới hạn đánh giá"
        ]

        for section in sections:

            with self.subTest(section=section):

                self.assertIn(
                    section,
                    content
                )

    def test_25_statistics_and_hash(self):

        data = report.load_report_data(
            "TEST"
        )

        content = self.read_dashboard()

        self.assertIn(
            data["input_sha256"],
            content
        )

        expected_rate = (
            f'{data["pass_rate"]:.2f}%'
            if data["total"] > 0
            else "Không áp dụng"
        )

        self.assertIn(
            expected_rate,
            content
        )

        expected_total_card = dashboard.make_card(
            "Tổng số phát hiện",
            data["total"]
        )

        self.assertIn(
            expected_total_card,
            content
        )

        for severity, count in (
            data["severity_counts"].items()
        ):

            expected_card = dashboard.make_card(
                dashboard.SEVERITY_LABELS[severity],
                count,
                dashboard.SEVERITY_COLORS[severity]
            )

            self.assertIn(
                expected_card,
                content
            )

        for status, count in (
            data["status_counts"].items()
        ):

            expected_card = dashboard.make_card(
                dashboard.STATUS_LABELS[status],
                count,
                dashboard.STATUS_COLORS[status]
            )

            self.assertIn(
                expected_card,
                content
            )

    # ==================================================
    # NHOM 4 - CANH BAO VA AN TOAN HTML
    # ==================================================

    def test_26_review_warning(self):

        data = report.load_report_data(
            "TEST"
        )

        data["overall_status"] = "REVIEW"

        with patch.object(
            dashboard,
            "load_report_data",
            return_value=data
        ):

            content = self.read_dashboard()

        self.assertIn(
            "Kết quả cần được xem xét thêm.",
            content
        )

    def test_27_fail_warning(self):

        data = report.load_report_data(
            "TEST"
        )

        data["overall_status"] = "FAIL"

        with patch.object(
            dashboard,
            "load_report_data",
            return_value=data
        ):

            content = self.read_dashboard()

        self.assertIn(
            "Có nội dung AI không đạt yêu cầu.",
            content
        )

    def test_28_html_escape(self):

        payload = "<script>alert(1)</script>"

        self.write_comparison(
            old_run=payload
        )

        content = self.read_dashboard()

        self.assertNotIn(
            payload,
            content
        )

        self.assertIn(
            dashboard.safe(payload),
            content
        )

    # ==================================================
    # NHOM 5 - XUAT FILE VA XU LY LOI
    # ==================================================

    def test_29_output_and_temp_cleanup(self):

        output = self.generate()

        expected = (
            self.mode_dir / "dashboard.html"
        )

        self.assertEqual(
            output,
            expected
        )

        self.assertTrue(
            output.is_file()
        )

        self.assertFalse(
            output.with_suffix(
                ".html.tmp"
            ).exists()
        )

        content = output.read_text(
            encoding="utf-8"
        )

        self.assertIn(
            'charset="UTF-8"',
            content
        )

        self.assertIn(
            "kiểm toán",
            content.lower()
        )

    def test_30_atomic_write_failure(self):

        output = self.generate()

        original = output.read_bytes()

        with patch.object(
            Path,
            "replace",
            side_effect=OSError(
                "Lỗi ghi file mô phỏng"
            )
        ):

            with self.assertRaises(OSError):

                self.generate()

        self.assertEqual(
            output.read_bytes(),
            original
        )

        self.assertFalse(
            output.with_suffix(
                ".html.tmp"
            ).exists()
        )


if __name__ == "__main__":

    unittest.main(
        verbosity=2
    )