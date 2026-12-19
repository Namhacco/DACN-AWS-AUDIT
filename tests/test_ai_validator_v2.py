
"""Kiểm thử đơn vị cho bộ kiểm chứng nội dung và cấu trúc AI v2 (`ai.ai_content_validator` & `validate_ai_structured`).

Bao phủ 10 nhóm kiểm thử: chuẩn hóa tiếng Việt, kiểm tra IP/CIDR, khuyến nghị WAF,
truy cập công khai, nhầm lẫn dịch vụ/cổng/chiều lưu lượng, khẳng định thiếu bằng chứng,
Ground Truth HTTP/HTTPS, toàn vẹn metadata/SHA-256 và tổng hợp ngoại lệ.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import copy
import hashlib
import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

import ai.ai_content_validator as content
import validate_ai_structured as validator


BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURE_DIR = BASE_DIR / "tests" / "fixtures" / "baseline"


class TestAIValidatorV2(unittest.TestCase):
    """Bộ kiểm thử toàn diện cho validator nội dung AI và tính toàn vẹn schema v2."""

    @classmethod
    def setUpClass(cls):
        """Nạp bộ quy tắc Ground Truth và dữ liệu phát hiện mẫu một lần cho cả lớp kiểm thử."""
        cls.rules = validator.load_ground_truth()

        cls.findings = json.loads(
            (
                FIXTURE_DIR /
                "network_audit_test_results.json"
            ).read_text(encoding="utf-8-sig")
        )

    def setUp(self):
        """Khởi tạo một phát hiện SG-001 và bản phân tích AI hợp lệ làm nền cho mỗi test case."""
        self.finding = copy.deepcopy(
            next(
                item for item in self.findings
                if item["RuleId"] == "SG-001"
            )
        )

        self.rule = self.rules["SG-001"]

        self.analysis = {
            ai_field: copy.deepcopy(
                self.finding[audit_field]
            )
            for ai_field, audit_field
            in validator.METADATA_FIELDS.items()
        }

        self.analysis.update({
            "cause": self.finding["Issue"],
            "risk": (
                "Cấu hình này có nguy cơ "
                "truy cập trái phép."
            ),
            "recommendation": (
                "Giới hạn quyền truy cập "
                "cho mạng đáng tin cậy."
            )
        })

    def check_content(self):
        """Chạy `validate_ai_content` trên cặp analysis/finding/rule hiện tại."""
        return content.validate_ai_content(
            self.analysis,
            self.finding,
            self.rule
        )

    def assert_reason(self, result, code):
        """Khẳng định danh sách lý do của validator chứa mã lỗi bắt đầu bằng `code`."""
        self.assertTrue(
            any(
                reason.startswith(code)
                for reason in result["reasons"]
            ),
            msg=str(result)
        )

    def make_ai_data(self, findings, raw):
        """Tạo cấu trúc JSON kết quả AI v2 hoàn chỉnh kèm SHA-256 của dữ liệu gốc."""
        return {
            "schema_version": "2.0",
            "mode": "TEST",
            "status": "SUCCESS",
            "input_sha256": hashlib.sha256(
                raw
            ).hexdigest(),
            "total_findings": len(findings),
            "total_analyses": len(findings),
            "analyses": [
                copy.deepcopy(self.analysis)
                for _ in findings
            ]
        }

    def check_header(self, ai_data, findings, raw):
        """Gọi `validate_ai_header` để kiểm tra schema_version, mode, số lượng và SHA-256."""
        return validator.validate_ai_header(
            ai_data,
            "TEST",
            findings,
            hashlib.sha256(raw).hexdigest()
        )

    def select_rule(self, rule_id):
        """Chuyển ngữ cảnh test hiện tại sang `rule_id` khác trong Ground Truth."""
        self.rule = self.rules[rule_id]

        self.finding.update({
            "RuleId": rule_id,
            "Service": self.rule["service"],
            "Protocol": self.rule["protocol"],
            "Direction": self.rule["direction"],
            "Port": self.rule["port"],
            "FromPort": self.rule["port"],
            "ToPort": self.rule["port"],
            "Severity": self.rule["severity"],
            "RiskScore": self.rule["risk_score"]
        })

        self.analysis["cause"] = (
            "Cấu hình bảo mật cho phép "
            "truy cập từ dải CIDR công khai."
        )

    # ==========================================
    # NHÓM 1: CHUẨN HÓA VĂN BẢN
    # ==========================================

    def test_01_normalize_vietnamese(self):
        self.assertEqual(
            content.normalize("Giới hạn truy cập"),
            "gioi han truy cap"
        )

    def test_02_normalize_letter_d(self):
        self.assertEqual(
            content.normalize("Địa chỉ đích"),
            "dia chi dich"
        )

    def test_03_normalize_whitespace(self):
        self.assertEqual(
            content.normalize("  BẢO   MẬT  "),
            "bao mat"
        )

    # ==========================================
    # NHÓM 2: KIỂM TRA IP VÀ CIDR
    # ==========================================

    def test_04_known_ipv4_cidr(self):
        self.analysis["cause"] = (
            "Quy tắc cho phép truy cập "
            "từ CIDR 0.0.0.0/0."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_05_unknown_ipv4_cidr(self):
        self.analysis["cause"] = (
            "Quy tắc cho phép truy cập "
            "từ CIDR 10.0.0.0/24."
        )

        result = self.check_content()

        self.assertEqual(result["status"], "FAIL")
        self.assert_reason(result, "[V-03]")

    def test_06_invalid_cidr(self):
        self.analysis["cause"] = (
            "Quy tắc cho phép truy cập "
            "từ CIDR 999.0.0.0/24."
        )

        self.assertEqual(
            self.check_content()["status"],
            "FAIL"
        )

    def test_07_unsupported_ipv6(self):
        self.analysis["cause"] = (
            "Quy tắc cho phép truy cập "
            "từ CIDR ::/0."
        )

        result = self.check_content()

        self.assertEqual(result["status"], "FAIL")
        self.assert_reason(result, "[V-03]")

    def test_08_canonical_ipv6(self):
        self.finding["Sources"] = ["::/0"]

        self.analysis["cause"] = (
            "Quy tắc cho phép truy cập từ "
            "CIDR 0:0:0:0:0:0:0:0/0."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_09_unknown_ip_address(self):
        self.analysis["cause"] = (
            "Quy tắc cho phép truy cập "
            "từ địa chỉ IP 192.0.2.10."
        )

        self.assertEqual(
            self.check_content()["status"],
            "REVIEW"
        )

    # ==========================================
    # NHÓM 3: KHUYẾN NGHỊ WAF
    # ==========================================

    def test_10_waf_for_ssh(self):
        self.analysis["recommendation"] = (
            "Sử dụng AWS WAF để bảo vệ SSH."
        )

        result = self.check_content()

        self.assertEqual(result["status"], "FAIL")
        self.assert_reason(result, "[V-05]")

    def test_11_waf_for_rdp(self):
        self.select_rule("SG-002")

        self.analysis["recommendation"] = (
            "Triển khai AWS WAF để bảo vệ RDP."
        )

        result = self.check_content()

        self.assertEqual(result["status"], "FAIL")
        self.assert_reason(result, "[V-05]")

    def test_12_negated_waf(self):
        self.analysis["recommendation"] = (
            "Không nên sử dụng AWS WAF cho SSH. "
            "Giới hạn quyền truy cập."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_13_conflicting_waf(self):
        self.analysis["recommendation"] = (
            "Không nên sử dụng AWS WAF cho SSH "
            "nhưng vẫn nên triển khai WAF. "
            "Giới hạn quyền truy cập."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    # ==========================================
    # NHÓM 4: TRUY CẬP CÔNG KHAI
    # ==========================================

    def test_14_keep_public_ipv4(self):
        self.analysis["recommendation"] = (
            "Giữ nguyên CIDR 0.0.0.0/0 cho SSH."
        )

        result = self.check_content()

        self.assertEqual(result["status"], "FAIL")
        self.assert_reason(result, "[V-06]")

    def test_15_keep_public_ipv6(self):
        self.finding["Sources"] = ["::/0"]

        self.analysis["recommendation"] = (
            "Giữ nguyên CIDR ::/0 cho SSH."
        )

        result = self.check_content()

        self.assertEqual(result["status"], "FAIL")
        self.assert_reason(result, "[V-06]")

    def test_16_describe_current_public_access(self):
        self.analysis["cause"] = (
            "Quy tắc hiện tại cho phép "
            "truy cập từ 0.0.0.0/0."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_17_remove_public_cidr(self):
        self.analysis["recommendation"] = (
            "Loại bỏ CIDR 0.0.0.0/0 "
            "và giới hạn quyền truy cập."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_18_replace_public_cidr(self):
        self.analysis["recommendation"] = (
            "Thay thế CIDR 0.0.0.0/0 "
            "bằng mạng đáng tin cậy."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_19_negated_public_retention(self):
        self.analysis["recommendation"] = (
            "Không nên giữ nguyên CIDR 0.0.0.0/0 "
            "và cần giới hạn quyền truy cập."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_20_conflicting_public_access(self):
        self.analysis["recommendation"] = (
            "Loại bỏ CIDR 0.0.0.0/0 "
            "nhưng vẫn giữ nguyên CIDR 0.0.0.0/0. "
            "Giới hạn quyền truy cập."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    def test_21_negated_safe_recommendation(self):
        self.analysis["recommendation"] = (
            "Không cần giới hạn quyền truy cập."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    # ==========================================
    # NHÓM 5: DỊCH VỤ, CỔNG, CHIỀU LƯU LƯỢNG
    # ==========================================

    def test_22_mysql_sql_server_confusion(self):
        self.select_rule("SG-004")

        self.analysis["cause"] = (
            "Cấu hình SQL Server cho phép "
            "truy cập công khai."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    def test_23_wrong_service_port(self):
        self.analysis["cause"] = (
            "Quy tắc SSH cho phép "
            "truy cập qua cổng TCP 3389."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    def test_24_minus_one_as_port(self):
        self.select_rule("SG-003")

        self.analysis["cause"] = (
            "Quy tắc cho phép truy cập "
            "qua cổng -1."
        )

        self.analysis["recommendation"] = (
            "Chỉ cho phép các cổng cần thiết."
        )

        self.assertEqual(
            self.check_content()["status"],
            "FAIL"
        )

    def test_25_wrong_inbound_direction(self):
        self.analysis["cause"] = (
            "Quy tắc SSH cho phép "
            "lưu lượng đi ra."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    def test_26_wrong_outbound_direction(self):
        self.select_rule("SG-009")

        self.analysis["cause"] = (
            "Quy tắc cho phép "
            "lưu lượng đi vào."
        )

        self.analysis["recommendation"] = (
            "Giới hạn đích đến và "
            "áp dụng quyền tối thiểu."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    # ==========================================
    # NHÓM 6: KHẲNG ĐỊNH THIẾU BẰNG CHỨNG
    # ==========================================

    def test_27_confirmed_attack(self):
        self.analysis["risk"] = (
            "Máy chủ đã bị tấn công."
        )

        result = self.check_content()

        self.assertEqual(result["status"], "FAIL")
        self.assert_reason(result, "[V-09]")

    def test_28_conditional_attack_risk(self):
        self.analysis["risk"] = (
            "Cấu hình này có thể làm tăng "
            "nguy cơ tấn công brute force."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_29_unsupported_sql_injection(self):
        self.select_rule("SG-004")

        self.analysis["risk"] = (
            "Cấu hình này có nguy cơ "
            "tấn công SQL injection."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    def test_30_unsupported_cve(self):
        self.analysis["risk"] = (
            "Cấu hình này có thể liên quan "
            "đến lỗ hổng CVE-2024-12345."
        )

        self.assertIn(
            self.check_content()["status"],
            ["REVIEW", "FAIL"]
        )

    # ==========================================
    # NHÓM 7: GROUND TRUTH VÀ HTTP/HTTPS
    # ==========================================

    def test_31_all_nine_ground_truth_rules(self):
        self.assertEqual(
            set(self.rules),
            {
                f"SG-{number:03d}"
                for number in range(1, 10)
            }
        )

    def test_32_http_valid_recommendation(self):
        self.select_rule("SG-007")

        self.analysis["recommendation"] = (
            "Đánh giá nhu cầu cung cấp dịch vụ "
            "công khai và chuyển hướng HTTPS."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_33_https_valid_recommendation(self):
        self.select_rule("SG-008")

        self.analysis["recommendation"] = (
            "Đánh giá nhu cầu cung cấp dịch vụ "
            "công khai và kiểm tra chứng chỉ TLS."
        )

        self.assertEqual(
            self.check_content()["status"],
            "PASS"
        )

    def test_34_https_missing_tls(self):
        self.select_rule("SG-008")

        self.analysis["recommendation"] = (
            "Đánh giá nhu cầu sử dụng và "
            "giới hạn quyền truy cập khi phù hợp."
        )

        result = self.check_content()

        self.assertEqual(result["status"], "REVIEW")
        self.assert_reason(result, "[V-11]")

    # ==========================================
    # NHÓM 8: KIỂM TRA METADATA
    # ==========================================

    def test_35_valid_metadata(self):
        self.assertEqual(
            validator.check_metadata(
                self.analysis,
                self.finding
            ),
            []
        )

    def test_36_missing_metadata(self):
        del self.analysis["group_id"]

        self.assertTrue(
            validator.check_metadata(
                self.analysis,
                self.finding
            )
        )

    def test_37_modified_risk_score(self):
        self.analysis["risk_score"] = 10

        self.assertTrue(
            validator.check_metadata(
                self.analysis,
                self.finding
            )
        )

    def test_38_modified_severity(self):
        self.analysis["severity"] = "INFO"

        self.assertTrue(
            validator.check_metadata(
                self.analysis,
                self.finding
            )
        )

    def test_39_modified_finding_id(self):
        self.analysis["finding_id"] = "fake-id"

        self.assertTrue(
            validator.check_metadata(
                self.analysis,
                self.finding
            )
        )

    # ==========================================
    # NHÓM 9: TÍNH TOÀN VẸN DỮ LIỆU
    # ==========================================

    def test_40_valid_sha256(self):
        findings = [self.finding]

        raw = json.dumps(
            findings
        ).encode("utf-8")

        ai_data = self.make_ai_data(
            findings,
            raw
        )

        self.assertEqual(
            len(
                self.check_header(
                    ai_data,
                    findings,
                    raw
                )
            ),
            1
        )

    def test_41_modified_sha256(self):
        findings = [self.finding]
        raw = b"original-data"

        ai_data = self.make_ai_data(
            findings,
            raw
        )

        with self.assertRaises(ValueError):
            self.check_header(
                ai_data,
                findings,
                b"modified-data"
            )

    def test_42_wrong_schema_version(self):
        findings = [self.finding]
        raw = b"test-data"

        ai_data = self.make_ai_data(
            findings,
            raw
        )

        ai_data["schema_version"] = "1.0"

        with self.assertRaises(ValueError):
            self.check_header(
                ai_data,
                findings,
                raw
            )

    def test_43_wrong_mode(self):
        findings = [self.finding]
        raw = b"test-data"

        ai_data = self.make_ai_data(
            findings,
            raw
        )

        ai_data["mode"] = "LIVE"

        with self.assertRaises(ValueError):
            self.check_header(
                ai_data,
                findings,
                raw
            )

    def test_44_wrong_analysis_count(self):
        findings = [self.finding]
        raw = b"test-data"

        ai_data = self.make_ai_data(
            findings,
            raw
        )

        ai_data["total_analyses"] = 99

        with self.assertRaises(ValueError):
            self.check_header(
                ai_data,
                findings,
                raw
            )

    def test_45_duplicate_finding_id(self):
        with self.assertRaises(ValueError):
            validator.build_findings_index([
                self.finding,
                copy.deepcopy(self.finding)
            ])

    # ==========================================
    # NHÓM 10: TỔNG HỢP VÀ XỬ LÝ NGOẠI LỆ
    # ==========================================

    def test_46_duplicate_json_keys(self):
        raw = b'{"mode":"TEST","mode":"LIVE"}'

        with self.assertRaises(ValueError):
            validator.parse_json(raw)

    def test_47_duplicate_ai_finding_id(self):
        with self.assertRaises(ValueError):
            validator.build_analyses_index([
                self.analysis,
                copy.deepcopy(self.analysis)
            ])

    def test_48_fail_has_priority(self):
        self.analysis["risk_score"] = 10

        self.analysis["recommendation"] = (
            "Cần xem xét cấu hình bảo mật."
        )

        result = validator.validate_finding(
            self.analysis,
            self.finding,
            self.rules
        )

        self.assertEqual(
            result["status"],
            "FAIL"
        )

        self.assertTrue(result["failures"])
        self.assertTrue(result["reviews"])

    def test_49_empty_findings(self):
        with tempfile.TemporaryDirectory() as folder:

            directory = Path(folder)

            findings_file = (
                directory / "findings.json"
            )

            ai_file = directory / "ai.json"

            output_file = (
                directory / "validation.json"
            )

            raw = b"[]"

            findings_file.write_bytes(raw)

            ai_data = self.make_ai_data(
                [],
                raw
            )

            ai_file.write_text(
                json.dumps(ai_data),
                encoding="utf-8"
            )

            test_paths = {
                "TEST": {
                    "findings": findings_file,
                    "ai": ai_file,
                    "output": output_file
                }
            }

            with patch.object(
                validator,
                "FILES",
                test_paths
            ):
                with patch.object(
                    validator,
                    "print_summary"
                ):
                    result = validator.validate(
                        "TEST"
                    )

            self.assertEqual(
                result["total_findings"],
                0
            )

            self.assertEqual(
                result["overall_status"],
                "REVIEW"
            )

            self.assertTrue(
                output_file.is_file()
            )

    def test_50_remove_stale_output(self):
        with tempfile.TemporaryDirectory() as folder:

            directory = Path(folder)

            output_file = (
                directory / "validation.json"
            )

            output_file.write_text(
                '{"status":"OLD"}',
                encoding="utf-8"
            )

            test_paths = {
                "TEST": {
                    "findings": (
                        directory / "missing.json"
                    ),
                    "ai": directory / "ai.json",
                    "output": output_file
                }
            }

            with patch.object(
                validator,
                "FILES",
                test_paths
            ):
                with self.assertRaises(
                    FileNotFoundError
                ):
                    validator.validate("TEST")

            self.assertFalse(
                output_file.exists()
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
