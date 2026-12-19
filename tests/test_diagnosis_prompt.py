
"""Kiểm thử đơn vị cho bộ sinh prompt chẩn đoán AI (`ai.ai_diagnosis_prompt.generate_diagnosis_prompt`).

Xác minh độ bao phủ toàn bộ 9 quy tắc SG-001..SG-009, bảo toàn dữ liệu ngữ cảnh trong prompt,
ràng buộc chống suy diễn (hallucination), yêu cầu tiếng Việt có dấu và xử lý đầu vào sai.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import json
import unittest
from copy import deepcopy

from security_audit_engine import audit_security_groups

from ai.ai_diagnosis_context import (
    build_diagnosis_context
)

from ai.ai_diagnosis_prompt import (
    generate_diagnosis_prompt,
    RULE_GUIDANCE
)


class TestDiagnosisPrompt(unittest.TestCase):
    """Kiểm thử cấu trúc, hướng dẫn theo quy tắc và ràng buộc an toàn của prompt chẩn đoán."""

    def setUp(self):
        """Tạo tập phát hiện đại diện cho cả 9 quy tắc (SG-001..SG-009) qua audit engine."""
        ports = [22, 3389, 3306, 5432, 1433, 80, 443]

        permissions = [
            {
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port,
                "IpRanges": [
                    {"CidrIp": "0.0.0.0/0"}
                ],
                "Ipv6Ranges": [
                    {"CidrIpv6": "::/0"}
                ]
            }
            for port in ports
        ]

        all_protocol = {
            "IpProtocol": "-1",
            "IpRanges": [
                {"CidrIp": "0.0.0.0/0"}
            ],
            "Ipv6Ranges": [
                {"CidrIpv6": "::/0"}
            ]
        }

        permissions.append(deepcopy(all_protocol))

        security_groups = [
            {
                "GroupId": "sg-prompt-test",
                "GroupName": "prompt-test",
                "VpcId": "vpc-prompt-test",
                "IpPermissions": permissions,
                "IpPermissionsEgress": [
                    deepcopy(all_protocol)
                ]
            }
        ]

        findings = audit_security_groups(
            security_groups
        )

        self.findings = {
            f["RuleId"]: f for f in findings
        }

    def check_rule(self, rule_id):
        """Kiểm tra prompt sinh ra cho `rule_id` chứa đủ hướng dẫn quy tắc, FindingId và khóa JSON."""
        finding = self.findings[rule_id]

        prompt = generate_diagnosis_prompt(finding)

        self.assertIn(
            RULE_GUIDANCE[rule_id], prompt
        )

        self.assertIn(
            finding["FindingId"], prompt
        )

        self.assertIn(
            '"cause"', prompt
        )

        self.assertIn(
            '"risk"', prompt
        )

        self.assertIn(
            '"recommendation"', prompt
        )

        return prompt

    # --- Nhóm kiểm tra sinh prompt cho từng quy tắc SG-001 đến SG-009 ---

    def test_01_ssh(self):
        self.check_rule("SG-001")

    def test_02_rdp(self):
        self.check_rule("SG-002")

    def test_03_all_inbound(self):
        prompt = self.check_rule("SG-003")

        self.assertIn('"Port": null', prompt)
        self.assertIn(
            '"Direction": "inbound"', prompt
        )

    def test_04_mysql(self):
        self.check_rule("SG-004")

    def test_05_postgresql(self):
        self.check_rule("SG-005")

    def test_06_sqlserver(self):
        self.check_rule("SG-006")

    def test_07_http(self):
        self.check_rule("SG-007")

    def test_08_https(self):
        self.check_rule("SG-008")

    def test_09_all_outbound(self):
        prompt = self.check_rule("SG-009")

        self.assertIn('"Port": null', prompt)
        self.assertIn(
            '"Direction": "outbound"', prompt
        )

    # --- Nhóm kiểm tra bao phủ quy tắc, bảo toàn ngữ cảnh, đầu vào lỗi và ràng buộc tiếng Việt ---

    def test_10_rule_coverage(self):
        """Đảm bảo `RULE_GUIDANCE` và tập phát hiện mẫu bao phủ đủ SG-001..SG-009."""
        expected = {
            f"SG-{i:03d}"
            for i in range(1, 10)
        }

        self.assertEqual(
            set(RULE_GUIDANCE), expected
        )

        self.assertEqual(
            set(self.findings), expected
        )

    def test_11_metadata_preserved(self):
        for finding in self.findings.values():
            with self.subTest(
                rule=finding["RuleId"]
            ):
                prompt = generate_diagnosis_prompt(
                    finding
                )

                data = prompt.split(
                    "FINDING DATA:", 1
                )[1].split(
                    "RULE-SPECIFIC GUIDANCE:", 1
                )[0]

                actual = json.loads(data.strip())

                expected = build_diagnosis_context(
                    finding
                )

                self.assertEqual(actual, expected)

    def test_12_ipv6_and_ipv4(self):
        prompt = self.check_rule("SG-001")

        self.assertIn("0.0.0.0/0", prompt)
        self.assertIn("::/0", prompt)

    def test_13_invalid_finding(self):
        finding = deepcopy(
            self.findings["SG-001"]
        )

        del finding["FindingId"]

        with self.assertRaises(ValueError):
            generate_diagnosis_prompt(finding)

    def test_14_unsupported_rule(self):
        finding = deepcopy(
            self.findings["SG-001"]
        )

        finding["RuleId"] = "SG-999"

        with self.assertRaises(ValueError):
            generate_diagnosis_prompt(finding)

   
    def test_15_hallucination_constraints(self):
        prompt = self.check_rule("SG-001")

        self.assertIn(
            "Không tự tạo tài nguyên AWS",
            prompt
        )

        self.assertIn(
            "Không tự tạo CIDR thay thế cụ thể",
            prompt
        )

        self.assertIn(
            "Không tự thay đổi mức độ hoặc điểm rủi ro",
            prompt
        )

        self.assertIn(
            "Không khẳng định biện pháp khắc phục",
            prompt
        )

    def test_16_vietnamese_language(self):
        for rule_id in RULE_GUIDANCE:
            with self.subTest(rule=rule_id):
                prompt = self.check_rule(rule_id)

                self.assertIn(
                    "Chỉ trả lời bằng tiếng Việt có dấu",
                    prompt
                )

                self.assertIn(
                    "Không sử dụng tiếng Việt không dấu",
                    prompt
                )

    def test_17_vietnamese_example(self):
        prompt = self.check_rule("SG-001")

        self.assertIn(
            "VÍ DỤ ĐỊNH DẠNG VÀ NGÔN NGỮ:",
            prompt
        )

        self.assertIn(
            "Quy tắc bảo mật đang cho phép",
            prompt
        )

        self.assertIn(
            "truy cập không giới hạn",
            prompt
        )

    def test_18_https_public_access(self):
        prompt = self.check_rule("SG-008")

        self.assertIn(
            "Truy cập HTTPS công khai có thể hợp lệ",
            prompt
        )

        self.assertIn(
            "Không mặc định HTTPS công khai là lỗ hổng",
            prompt
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

