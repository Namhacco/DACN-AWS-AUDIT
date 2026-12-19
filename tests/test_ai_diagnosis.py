
"""Kiểm thử đơn vị cho mô-đun phân tích AI có cấu trúc (`ai.ai_structured_analysis`).

Kiểm tra việc phân tích cú pháp JSON đầu ra từ Ollama, bảo toàn metadata phát hiện,
xử lý lỗi mạng/HTTP/phản hồi chưa hoàn tất, tính toán SHA-256 đầu vào, phát hiện trùng
`FindingId`, dọn file kết quả cũ khi lỗi và ghi file atomic.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import hashlib
import json
import tempfile
import unittest
import requests

from copy import deepcopy
from pathlib import Path
from unittest.mock import patch, Mock

import ai.ai_structured_analysis as ai


BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURE_DIR = BASE_DIR / "tests" / "fixtures" / "baseline"

class TestAIDiagnosis(unittest.TestCase):
    """Bộ kiểm thử cho quy trình phân tích và lưu kết quả AI trên một phát hiện mẫu."""

    def setUp(self):
        """Nạp phát hiện SG-001 từ fixture và chuẩn bị payload phân tích AI hợp lệ."""
        # Unit test không phụ thuộc Ollama thật: preflight được kiểm thử riêng.
        preflight = patch.object(ai, "check_ollama")
        preflight.start()
        self.addCleanup(preflight.stop)

        findings = json.loads(
            (FIXTURE_DIR / "network_audit_test_results.json")
            .read_text(encoding="utf-8-sig")
        )

        self.finding = deepcopy(
            next(
                f for f in findings
                if f["RuleId"] == "SG-001"
            )
        )

        self.valid_analysis = {
            "cause": (
                "SSH inbound allows unrestricted CIDR access."
            ),
            "risk": (
                "Unauthorized access may occur "
                "if the service is reachable."
            ),
            "recommendation": (
                "Restrict SSH to approved source IPs."
            )
        }

    def mock_response(self, analysis=None):
        """Tạo đối tượng phản hồi HTTP giả lập định dạng API của Ollama."""
        if analysis is None:
            analysis = self.valid_analysis

        response = Mock()

        response.json.return_value = {
            "done": True,
            "done_reason": "stop",
            "response": json.dumps(analysis)
        }

        return response

    # --- Nhóm kiểm tra phân tích cú pháp và schema phản hồi JSON ---

    def test_01_valid_json(self):
        """Kiểm tra JSON hợp lệ trả về đúng dict phân tích."""
        result = ai.parse_ai_response(
            json.dumps(self.valid_analysis)
        )

        self.assertEqual(
            result, self.valid_analysis
        )

    def test_02_invalid_json(self):
        with self.assertRaises(ValueError):
            ai.parse_ai_response("invalid JSON")

    def test_03_json_not_object(self):
        with self.assertRaises(ValueError):
            ai.parse_ai_response("[]")

    def test_04_missing_cause(self):
        data = deepcopy(self.valid_analysis)
        del data["cause"]

        with self.assertRaises(ValueError):
            ai.parse_ai_response(json.dumps(data))

    def test_05_missing_risk(self):
        data = deepcopy(self.valid_analysis)
        del data["risk"]

        with self.assertRaises(ValueError):
            ai.parse_ai_response(json.dumps(data))

    def test_06_missing_recommendation(self):
        data = deepcopy(self.valid_analysis)
        del data["recommendation"]

        with self.assertRaises(ValueError):
            ai.parse_ai_response(json.dumps(data))

    def test_07_empty_field(self):
        data = deepcopy(self.valid_analysis)
        data["risk"] = "   "

        with self.assertRaises(ValueError):
            ai.parse_ai_response(json.dumps(data))

    def test_08_invalid_field_type(self):
        data = deepcopy(self.valid_analysis)
        data["risk"] = 95

        with self.assertRaises(ValueError):
            ai.parse_ai_response(json.dumps(data))

    def test_09_extra_metadata(self):
        data = deepcopy(self.valid_analysis)
        data["risk_score"] = 10

        with self.assertRaises(ValueError):
            ai.parse_ai_response(json.dumps(data))

    # --- Nhóm kiểm tra gọi API Ollama, bảo toàn metadata và xử lý lỗi ---

    @patch("ai.ai_structured_analysis.requests.post")
    def test_10_successful_analysis(self, mock_post):
        """Kiểm tra phân tích thành công một phát hiện qua lời gọi POST giả lập."""
        mock_post.return_value = self.mock_response()

        result = ai.analyze_finding(self.finding)

        self.assertEqual(
            result["cause"],
            self.valid_analysis["cause"]
        )

        self.assertEqual(
            result["risk"],
            self.valid_analysis["risk"]
        )

        self.assertEqual(
            result["recommendation"],
            self.valid_analysis["recommendation"]
        )

        mock_post.assert_called_once()

    @patch("ai.ai_structured_analysis.requests.post")
    def test_11_metadata_preserved(self, mock_post):
        mock_post.return_value = self.mock_response()

        result = ai.analyze_finding(self.finding)

        fields = {
            "finding_id": "FindingId",
            "rule_id": "RuleId",
            "group_id": "GroupId",
            "direction": "Direction",
            "protocol": "Protocol",
            "from_port": "FromPort",
            "to_port": "ToPort",
            "port": "Port",
            "service": "Service",
            "severity": "Severity",
            "risk_score": "RiskScore",
            "sources": "Sources",
            "issue": "Issue"
        }

        for ai_field, audit_field in fields.items():
            self.assertEqual(
                result[ai_field],
                self.finding[audit_field]
            )

    @patch("ai.ai_structured_analysis.requests.post")
    def test_12_connection_error(self, mock_post):
        mock_post.side_effect = (
            requests.exceptions.ConnectionError(
                "Ollama unavailable"
            )
        )

        with self.assertRaises(
            requests.exceptions.ConnectionError
        ):
            ai.analyze_finding(self.finding)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_13_timeout(self, mock_post):
        mock_post.side_effect = (
            requests.exceptions.Timeout(
                "Ollama timeout"
            )
        )

        with self.assertRaises(
            requests.exceptions.Timeout
        ):
            ai.analyze_finding(self.finding)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_14_http_error(self, mock_post):
        response = self.mock_response()

        response.raise_for_status.side_effect = (
            requests.exceptions.HTTPError(
                "HTTP error"
            )
        )

        mock_post.return_value = response

        with self.assertRaises(
            requests.exceptions.HTTPError
        ):
            ai.analyze_finding(self.finding)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_15_incomplete_response(self, mock_post):
        response = self.mock_response()

        response.json.return_value["done"] = False

        mock_post.return_value = response

        with self.assertRaises(ValueError):
            ai.analyze_finding(self.finding)

    @patch("ai.ai_structured_analysis.requests.post")
    def test_16_truncated_response(self, mock_post):
        response = self.mock_response()

        response.json.return_value[
            "done_reason"
        ] = "length"

        mock_post.return_value = response

        with self.assertRaises(ValueError):
            ai.analyze_finding(self.finding)

    # --- Nhóm kiểm tra hàm main: băm SHA-256, chống trùng lặp, ghi atomic và danh sách rỗng ---

    @patch("ai.ai_structured_analysis.requests.post")
    def test_17_input_hash(self, mock_post):
        """Kiểm tra file đầu ra ghi đúng `input_sha256`, `schema_version` và trạng thái SUCCESS."""
        mock_post.return_value = self.mock_response()

        with tempfile.TemporaryDirectory() as temp:
            input_file = Path(temp) / "input.json"
            output_file = Path(temp) / "output.json"

            input_file.write_text(
                json.dumps([self.finding]),
                encoding="utf-8"
            )

            expected_hash = hashlib.sha256(
                input_file.read_bytes()
            ).hexdigest()

            files = {
                "TEST": {
                    "input": input_file,
                    "output": output_file
                }
            }

            with patch.object(ai, "FILES", files):
                ai.main("TEST")

            result = json.loads(
                output_file.read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(
                result["input_sha256"],
                expected_hash
            )

            self.assertEqual(
                result["schema_version"], "2.0"
            )

            self.assertEqual(
                result["total_analyses"], 1
            )

            self.assertEqual(
                result["status"], "SUCCESS"
            )

    @patch("ai.ai_structured_analysis.requests.post")
    def test_18_duplicate_finding_id(self, mock_post):
        with tempfile.TemporaryDirectory() as temp:
            input_file = Path(temp) / "input.json"
            output_file = Path(temp) / "output.json"

            input_file.write_text(
                json.dumps([
                    self.finding,
                    self.finding
                ]),
                encoding="utf-8"
            )

            files = {
                "TEST": {
                    "input": input_file,
                    "output": output_file
                }
            }

            with patch.object(ai, "FILES", files):
                with self.assertRaises(ValueError):
                    ai.main("TEST")

            self.assertFalse(output_file.exists())
            mock_post.assert_not_called()

    @patch("ai.ai_structured_analysis.requests.post")
    def test_19_stale_output_removed(self, mock_post):
        mock_post.side_effect = (
            requests.exceptions.Timeout(
                "Simulated timeout"
            )
        )

        with tempfile.TemporaryDirectory() as temp:
            input_file = Path(temp) / "input.json"
            output_file = Path(temp) / "output.json"

            input_file.write_text(
                json.dumps([self.finding]),
                encoding="utf-8"
            )

            output_file.write_text(
                '{"status": "OLD_RESULT"}',
                encoding="utf-8"
            )

            files = {
                "TEST": {
                    "input": input_file,
                    "output": output_file
                }
            }

            with patch.object(ai, "FILES", files):
                with self.assertRaises(
                    requests.exceptions.Timeout
                ):
                    ai.main("TEST")

            self.assertFalse(output_file.exists())

    def test_20_atomic_write(self):
        with tempfile.TemporaryDirectory() as temp:
            output_file = Path(temp) / "output.json"

            data = {"status": "SUCCESS"}

            ai.write_json_atomic(
                output_file, data
            )

            result = json.loads(
                output_file.read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(result, data)

            self.assertFalse(
                output_file.with_suffix(
                    ".json.tmp"
                ).exists()
            )

    @patch("ai.ai_structured_analysis.requests.post")
    def test_21_empty_findings(self, mock_post):
        with tempfile.TemporaryDirectory() as temp:
            input_file = Path(temp) / "input.json"
            output_file = Path(temp) / "output.json"

            input_file.write_text(
                "[]", encoding="utf-8"
            )

            files = {
                "TEST": {
                    "input": input_file,
                    "output": output_file
                }
            }

            with patch.object(ai, "FILES", files):
                ai.main("TEST")

            result = json.loads(
                output_file.read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(
                result["total_findings"], 0
            )

            self.assertEqual(
                result["total_analyses"], 0
            )

            self.assertEqual(
                result["analyses"], []
            )

            mock_post.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
