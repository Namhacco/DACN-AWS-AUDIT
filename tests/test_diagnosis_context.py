
"""Kiểm thử đơn vị cho bộ dựng ngữ cảnh chẩn đoán AI (`ai.ai_diagnosis_context.build_diagnosis_context`).

Đảm bảo ngữ cảnh giữ nguyên đủ 13 trường metadata, hỗ trợ IPv6/dual-stack/all-traffic,
tách biệt bản sao `Sources` và từ chối mọi dữ liệu đầu vào thiếu hoặc sai định dạng.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import json
import unittest
from copy import deepcopy
from pathlib import Path

from ai.ai_diagnosis_context import (
    build_diagnosis_context
)

BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURE_DIR = BASE_DIR / "tests" / "fixtures" / "baseline"

class TestDiagnosisContext(unittest.TestCase):
    """Kiểm thử ràng buộc dữ liệu và bảo toàn ngữ cảnh của `build_diagnosis_context`."""

    def setUp(self):
        """Nạp phát hiện mẫu SG-001 từ fixture baseline."""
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

    # --- Nhóm tình huống hợp lệ: bảo toàn metadata, IPv6, dual-stack, all inbound/outbound ---

    def test_01_valid_context(self):
        """Ngữ cảnh hợp lệ phải chứa đúng 13 trường chuẩn."""
        context = build_diagnosis_context(self.finding)
        self.assertEqual(len(context), 13)

    def test_02_metadata_preserved(self):
        context = build_diagnosis_context(self.finding)

        for field, value in context.items():
            self.assertEqual(value, self.finding[field])

    def test_03_ipv6(self):
        self.finding["Sources"] = ["::/0"]
        context = build_diagnosis_context(self.finding)
        self.assertEqual(context["Sources"], ["::/0"])

    def test_04_dual_stack(self):
        self.finding["Sources"] = [
            "0.0.0.0/0", "::/0"
        ]

        context = build_diagnosis_context(self.finding)
        self.assertEqual(len(context["Sources"]), 2)

    def test_05_all_inbound(self):
        self.finding.update({
            "RuleId": "SG-003",
            "Direction": "inbound",
            "Protocol": "-1",
            "FromPort": None,
            "ToPort": None,
            "Port": None,
            "Service": "ALL",
            "Severity": "CRITICAL",
            "RiskScore": 95,
            "Issue": "Unrestricted inbound access"
        })

        context = build_diagnosis_context(self.finding)
        self.assertIsNone(context["Port"])
        self.assertEqual(context["Direction"], "inbound")

    def test_06_all_outbound(self):
        self.finding.update({
            "RuleId": "SG-009",
            "Direction": "outbound",
            "Protocol": "-1",
            "FromPort": None,
            "ToPort": None,
            "Port": None,
            "Service": "ALL",
            "Severity": "REVIEW",
            "RiskScore": 50,
            "Issue": "Unrestricted outbound access"
        })

        context = build_diagnosis_context(self.finding)
        self.assertIsNone(context["Port"])
        self.assertEqual(context["Direction"], "outbound")

    # --- Nhóm tình huống dữ liệu lỗi: thiếu trường, sai RuleId/FindingId/CIDR/port ---

    def test_07_missing_field(self):
        """Thiếu trường bắt buộc (`RuleId`) phải ném ValueError."""
        del self.finding["RuleId"]

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_08_invalid_rule_id(self):
        self.finding["RuleId"] = "SG-999"

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_09_invalid_finding_id(self):
        self.finding["FindingId"] = "invalid"

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_10_invalid_direction(self):
        self.finding["Direction"] = "unknown"

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_11_invalid_severity(self):
        self.finding["Severity"] = "UNKNOWN"

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_12_invalid_risk_score(self):
        self.finding["RiskScore"] = 150

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_13_invalid_port(self):
        self.finding["Port"] = 70000

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_14_invalid_port_range(self):
        self.finding["FromPort"] = 100
        self.finding["ToPort"] = 200

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_15_invalid_cidr(self):
        self.finding["Sources"] = [
            "999.999.999.999/0"
        ]

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_16_empty_sources(self):
        self.finding["Sources"] = []

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_17_all_protocol_with_ports(self):
        self.finding["Protocol"] = "-1"

        with self.assertRaises(ValueError):
            build_diagnosis_context(self.finding)

    def test_18_invalid_input_type(self):
        with self.assertRaises(ValueError):
            build_diagnosis_context("invalid")

    def test_19_sources_independent(self):
        context = build_diagnosis_context(self.finding)
        context["Sources"].append("::/0")

        self.assertEqual(
            self.finding["Sources"],
            ["0.0.0.0/0"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
