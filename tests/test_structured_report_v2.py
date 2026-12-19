"""Kiểm thử đơn vị cho trình tạo báo cáo HTML có cấu trúc v2 (`reporting.generate_structured_report`).

Kiểm tra 8 nhóm kịch bản: thiếu file đầu vào, cấu trúc JSON/trùng khóa, schema version/mode,
toàn vẹn SHA-256, định danh FindingId, metadata/nội dung AI, trạng thái/thống kê validator,
xuất HTML an toàn (HTML escape), cảnh báo FAIL và trường hợp 0 phát hiện.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import copy
import hashlib
import io
import json
import shutil
import tempfile
import unittest

from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch

import reporting.generate_structured_report as report

BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURE_DIR = BASE_DIR / "tests" / "fixtures" / "baseline"

class TestStructuredReportV2(unittest.TestCase):
    """Bộ kiểm thử nạp dữ liệu và xuất báo cáo HTML có cấu trúc cho chế độ TEST."""

    # ========================================================
    # CHUAN BI MOI TRUONG KIEM THU
    # ========================================================

    def setUp(self):
        """Sao chép fixture baseline vào thư mục tạm và patch `report.BASE_DIR`."""

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.base = Path(self.temp.name)

        self.folder = self.base / "results" / "test"

        self.folder.mkdir(
            parents=True,
            exist_ok=True
        )

        self.findings_file = (
            self.base / "network_audit_test_results.json"
        )

        self.ai_file = (
            self.folder / "ai_structured.json"
        )

        self.validation_file = (
            self.folder / "ai_structured_validation.json"
        )

        shutil.copyfile(
            FIXTURE_DIR / "network_audit_test_results.json",
            self.findings_file
        )

        shutil.copyfile(
            FIXTURE_DIR / "ai_structured.json",
            self.ai_file
        )

        shutil.copyfile(
            FIXTURE_DIR / "ai_structured_validation.json",
            self.validation_file
        )

        self.findings = self.read_json(
            self.findings_file
        )

        self.ai = self.read_json(
            self.ai_file
        )

        self.validation = self.read_json(
            self.validation_file
        )

        self.patcher = patch.object(
            report,
            "BASE_DIR",
            self.base
        )

        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def read_json(self, path):
        """Đọc file JSON hỗ trợ UTF-8 BOM."""

        return json.loads(
            path.read_text(encoding="utf-8-sig")
        )

    def write_json(self, path, data):
        """Ghi đối tượng Python ra file JSON UTF-8."""

        path.write_text(
            json.dumps(
                data,
                ensure_ascii=False,
                indent=4
            ),
            encoding="utf-8"
        )

    def save_ai(self):
        """Lưu lại `self.ai` sau khi test case chỉnh sửa dữ liệu AI."""

        self.write_json(
            self.ai_file,
            self.ai
        )

    def save_validation(self):
        """Lưu lại `self.validation` sau khi test case chỉnh sửa dữ liệu kiểm chứng."""

        self.write_json(
            self.validation_file,
            self.validation
        )

    def load(self):
        """Nạp và xác thực dữ liệu báo cáo ở chế độ TEST."""

        return report.load_report_data("TEST")

    def generate(self):
        """Sinh file báo cáo HTML cho chế độ TEST (ẩn stdout)."""

        with redirect_stdout(io.StringIO()):

            return report.generate_report("TEST")

    def assert_invalid(self):
        """Khẳng định `load_report_data` ném ValueError với dữ liệu đầu vào bị lỗi hiện tại."""

        with self.assertRaises(ValueError):

            self.load()

    def update_hashes(self):
        """Cập nhật lại `input_sha256` trong file AI và validation khớp với findings hiện tại."""

        sha256 = hashlib.sha256(
            self.findings_file.read_bytes()
        ).hexdigest()

        self.ai["input_sha256"] = sha256
        self.validation["input_sha256"] = sha256

        self.save_ai()
        self.save_validation()

    # ========================================================
    # NHOM 1: DU LIEU HOP LE VA THIEU FILE
    # ========================================================

    def test_01_valid_data(self):

        data = self.load()

        self.assertEqual(data["total"], 4)
        self.assertEqual(data["integrity_check"], "PASS")

        self.assertEqual(
            data["severity_counts"]["CRITICAL"],
            2
        )

        self.assertEqual(
            data["status_counts"]["PASS"],
            3
        )

        self.assertEqual(data["pass_rate"], 75.0)

    def test_02_missing_findings_file(self):

        self.findings_file.unlink()

        self.assert_invalid()

    def test_03_missing_ai_file(self):

        self.ai_file.unlink()

        self.assert_invalid()

    def test_04_missing_validation_file(self):

        self.validation_file.unlink()

        self.assert_invalid()

    # ========================================================
    # NHOM 2: CAU TRUC JSON
    # ========================================================

    def test_05_invalid_json(self):

        self.ai_file.write_text(
            "{invalid json",
            encoding="utf-8"
        )

        self.assert_invalid()

    def test_06_duplicate_json_keys(self):

        self.ai_file.write_text(
            '{"mode":"TEST","mode":"LIVE"}',
            encoding="utf-8"
        )

        self.assert_invalid()

    def test_07_invalid_findings_type(self):

        self.write_json(
            self.findings_file,
            {"invalid": True}
        )

        self.assert_invalid()

    # ========================================================
    # NHOM 3: PHIEN BAN VA CHE DO
    # ========================================================

    def test_08_invalid_ai_schema(self):

        self.ai["schema_version"] = "1.0"

        self.save_ai()

        self.assert_invalid()

    def test_09_invalid_validation_schema(self):

        self.validation["schema_version"] = "1.0"

        self.save_validation()

        self.assert_invalid()

    def test_10_invalid_ground_truth_version(self):

        self.validation["ground_truth_version"] = "1.0"

        self.save_validation()

        self.assert_invalid()

    def test_11_invalid_mode(self):

        self.ai["mode"] = "LIVE"

        self.save_ai()

        self.assert_invalid()

    # ========================================================
    # NHOM 4: SHA-256
    # ========================================================

    def test_12_modified_findings_hash(self):

        with self.findings_file.open(
            "ab"
        ) as file:

            file.write(b"\n")

        self.assert_invalid()

    def test_13_invalid_ai_hash(self):

        self.ai["input_sha256"] = "0" * 64

        self.save_ai()

        self.assert_invalid()

    def test_14_invalid_validation_hash(self):

        self.validation["input_sha256"] = "0" * 64

        self.save_validation()

        self.assert_invalid()

    # ========================================================
    # NHOM 5: FINDING ID
    # ========================================================

    def test_15_duplicate_finding_id(self):

        self.findings.append(
            copy.deepcopy(self.findings[0])
        )

        self.write_json(
            self.findings_file,
            self.findings
        )

        self.update_hashes()

        self.assert_invalid()

    def test_16_duplicate_ai_finding_id(self):

        self.ai["analyses"][1]["finding_id"] = (
            self.ai["analyses"][0]["finding_id"]
        )

        self.save_ai()

        self.assert_invalid()

    def test_17_duplicate_validation_finding_id(self):

        self.validation["results"][1]["finding_id"] = (
            self.validation["results"][0]["finding_id"]
        )

        self.save_validation()

        self.assert_invalid()

    def test_18_unexpected_ai_finding_id(self):

        self.ai["analyses"][0]["finding_id"] = "f" * 64

        self.save_ai()

        self.assert_invalid()

    # ========================================================
    # NHOM 6: METADATA VA NOI DUNG AI
    # ========================================================

    def test_19_modified_ai_risk_score(self):

        self.ai["analyses"][0]["risk_score"] = 1

        self.save_ai()

        self.assert_invalid()

    def test_20_modified_validation_severity(self):

        self.validation["results"][0]["severity"] = "INFO"

        self.save_validation()

        self.assert_invalid()

    def test_21_missing_ai_metadata(self):

        del self.ai["analyses"][0]["direction"]

        self.save_ai()

        self.assert_invalid()

    def test_22_empty_ai_recommendation(self):

        self.ai["analyses"][0]["recommendation"] = " "

        self.save_ai()

        self.assert_invalid()

    # ========================================================
    # NHOM 7: TRANG THAI VA THONG KE
    # ========================================================

    def test_23_invalid_validation_status(self):

        self.validation["results"][0]["status"] = "UNKNOWN"

        self.save_validation()

        self.assert_invalid()

    def test_24_status_reason_mismatch(self):

        self.validation["results"][0]["status"] = "FAIL"

        self.validation["results"][0]["failures"] = []
        self.validation["results"][0]["reviews"] = []

        self.save_validation()

        self.assert_invalid()

    def test_25_invalid_statistics(self):

        self.validation["pass"] = 999

        self.save_validation()

        self.assert_invalid()

    def test_26_invalid_pass_rate(self):

        self.validation["pass_rate"] = 100.0

        self.save_validation()

        self.assert_invalid()

    # ========================================================
    # NHOM 8: XUAT HTML VA AN TOAN NOI DUNG
    # ========================================================

    def test_27_generate_valid_html(self):

        output = self.generate()

        self.assertTrue(output.is_file())

        self.assertEqual(
            output.name,
            "structured_security_report.html"
        )

        html = output.read_text(
            encoding="utf-8"
        )

        required_contents = [
            "BÁO CÁO KIỂM TOÁN BẢO MẬT AWS",
            "Nguyên nhân do AI phân tích",
            "Đánh giá rủi ro của AI",
            "Khuyến nghị khắc phục của AI",
            "Kết quả kiểm chứng AI",
            "SHA-256",
            "75.00%"
        ]

        for content in required_contents:

            self.assertIn(content, html)

        for finding in self.findings:

            self.assertIn(
                finding["FindingId"],
                html
            )

        self.assertFalse(
            output.with_suffix(".html.tmp").exists()
        )

    def test_28_html_escape(self):

        payload = "<script>alert('test')</script>"

        self.ai["analyses"][0]["cause"] = payload

        self.save_ai()

        output = self.generate()

        html = output.read_text(
            encoding="utf-8"
        )

        self.assertNotIn(payload, html)

        self.assertIn(
            "&lt;script&gt;",
            html
        )

    def test_29_fail_warning(self):

        check = next(
            item
            for item in self.validation["results"]
            if item["status"] == "PASS"
        )

        check["status"] = "FAIL"

        check["failures"] = [
            "Lỗi kiểm chứng mô phỏng."
        ]

        check["reviews"] = []

        check["reasons"] = [
            "Lỗi kiểm chứng mô phỏng."
        ]

        self.validation["pass"] -= 1
        self.validation["fail"] += 1

        self.validation["pass_rate"] = round(
            self.validation["pass"]
            / len(self.findings) * 100,
            2
        )

        self.validation["overall_status"] = "FAIL"

        self.save_validation()

        output = self.generate()

        html = output.read_text(
            encoding="utf-8"
        )

        self.assertIn(
            "Nội dung AI không đạt yêu cầu.",
            html
        )

        self.assertIn(
            "Lỗi kiểm chứng mô phỏng.",
            html
        )

    def test_30_empty_findings(self):

        self.findings = []

        self.ai["analyses"] = []
        self.ai["total_findings"] = 0
        self.ai["total_analyses"] = 0

        self.validation["results"] = []

        self.validation["total_findings"] = 0
        self.validation["total_analyses"] = 0

        self.validation["pass"] = 0
        self.validation["review"] = 0
        self.validation["fail"] = 0

        self.validation["pass_rate"] = 0.0
        self.validation["overall_status"] = "REVIEW"

        self.write_json(
            self.findings_file,
            self.findings
        )

        self.update_hashes()

        data = self.load()

        self.assertEqual(data["total"], 0)

        self.assertEqual(
            data["overall_status"],
            "REVIEW"
        )

        output = self.generate()

        html = output.read_text(
            encoding="utf-8"
        )

        self.assertIn(
            "Không có phát hiện để phân tích AI.",
            html
        )

        self.assertIn(
            "Không áp dụng",
            html
        )


# ============================================================
# CHAY UNIT TEST
# ============================================================

if __name__ == "__main__":

    import sys

    print("=" * 60)
    print("KIỂM THỬ STRUCTURED REPORT 2.0")
    print("=" * 60)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        TestStructuredReportV2
    )

    runner = unittest.TextTestRunner(
        stream=sys.stdout,
        verbosity=2
    )

    result = runner.run(suite)

    print("=" * 60)
    print("Tổng số kiểm thử:", result.testsRun)

    print(
        "Thành công:",
        result.testsRun
        - len(result.failures)
        - len(result.errors)
    )

    print("Thất bại:", len(result.failures))
    print("Lỗi thực thi:", len(result.errors))

    print(
        "Kết quả:",
        "PASS" if result.wasSuccessful() else "FAIL"
    )

    print("=" * 60)

    sys.exit(
        0 if result.wasSuccessful() else 1
    )
