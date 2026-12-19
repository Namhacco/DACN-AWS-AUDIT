
"""Kiểm thử đơn vị cho bộ máy kiểm toán bảo mật v2 (`security_audit_engine.audit_security_groups`).

Xác minh toàn bộ 9 quy tắc Security Group (SG-001 đến SG-009), xử lý IPv4/IPv6/dual-stack,
giao thức dạng số (`"6"`), dải cổng, hướng lưu lượng inbound/outbound, điểm rủi ro (RiskScore),
tính ổn định/duy nhất của `FindingId` (SHA-256) và loại bỏ phát hiện trùng lặp.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import unittest

from security_audit_engine import audit_security_groups


def make_permission(
    protocol="tcp",
    start=None,
    end=None,
    ipv4=None,
    ipv6=None
):
    """Tạo dictionary IpPermission giả lập với giao thức, dải cổng và CIDR IPv4/IPv6."""
    permission = {
        "IpProtocol": protocol,
        "IpRanges": [],
        "Ipv6Ranges": []
    }

    if start is not None:
        permission["FromPort"] = start

    if end is not None:
        permission["ToPort"] = end

    if ipv4:
        permission["IpRanges"].append({
            "CidrIp": ipv4
        })

    if ipv6:
        permission["Ipv6Ranges"].append({
            "CidrIpv6": ipv6
        })

    return permission


def make_group(
    inbound=None,
    outbound=None,
    group_id="sg-test-v2"
):
    """Tạo đối tượng Security Group giả lập gồm danh sách rule inbound và outbound."""
    return {
        "GroupId": group_id,
        "GroupName": "test-security-group",
        "VpcId": "vpc-test001",
        "IpPermissions": inbound or [],
        "IpPermissionsEgress": outbound or []
    }


class TestAuditEngineV2(unittest.TestCase):
    """Bộ kiểm thử toàn diện cho `audit_security_groups` trên các tình huống quy tắc mạng AWS."""

    def audit_port(self, port):
        """Chạy kiểm toán nhanh cho một cổng TCP mở công khai 0.0.0.0/0 theo chiều inbound."""
        permission = make_permission(
            "tcp", port, port, "0.0.0.0/0"
        )

        return audit_security_groups([
            make_group(inbound=[permission])
        ])

    def assert_rule(
        self, findings, rule_id, severity, score
    ):
        """Khẳng định kết quả trả về đúng 1 phát hiện với `RuleId`, `Severity` và `RiskScore` kỳ vọng."""
        self.assertEqual(len(findings), 1)

        finding = findings[0]

        self.assertEqual(
            finding["RuleId"], rule_id
        )
        self.assertEqual(
            finding["Severity"], severity
        )
        self.assertEqual(
            finding["RiskScore"], score
        )

    # --- Nhóm kiểm tra từng quy tắc SG-001 đến SG-009 ---

    def test_01_public_ssh(self):
        """SG-001: SSH (cổng 22) mở công khai mức CRITICAL (95 điểm)."""
        self.assert_rule(
            self.audit_port(22),
            "SG-001", "CRITICAL", 95
        )

    def test_02_public_rdp(self):
        self.assert_rule(
            self.audit_port(3389),
            "SG-002", "CRITICAL", 95
        )

    def test_03_all_protocol_inbound(self):
        permission = make_permission(
            "-1", ipv4="0.0.0.0/0"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assert_rule(
            findings,
            "SG-003", "CRITICAL", 95
        )

        self.assertEqual(
            findings[0]["Direction"], "inbound"
        )

        self.assertIsNone(findings[0]["Port"])

    def test_04_public_mysql(self):
        self.assert_rule(
            self.audit_port(3306),
            "SG-004", "HIGH", 80
        )

    def test_05_public_postgresql(self):
        self.assert_rule(
            self.audit_port(5432),
            "SG-005", "HIGH", 80
        )

    def test_06_public_sqlserver(self):
        self.assert_rule(
            self.audit_port(1433),
            "SG-006", "HIGH", 80
        )

    def test_07_public_http(self):
        self.assert_rule(
            self.audit_port(80),
            "SG-007", "INFO", 20
        )

    def test_08_public_https(self):
        self.assert_rule(
            self.audit_port(443),
            "SG-008", "INFO", 10
        )

    def test_09_all_protocol_outbound(self):
        permission = make_permission(
            "-1", ipv4="0.0.0.0/0"
        )

        findings = audit_security_groups([
            make_group(outbound=[permission])
        ])

        self.assert_rule(
            findings,
            "SG-009", "REVIEW", 50
        )

        self.assertEqual(
            findings[0]["Direction"], "outbound"
        )

    # --- Nhóm kiểm tra nguồn CIDR, giao thức, dải cổng và trường hợp biên ---

    def test_10_public_ipv6(self):
        """Kiểm tra phát hiện nguồn công khai IPv6 `::/0`."""
        permission = make_permission(
            "tcp", 22, 22, ipv6="::/0"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assert_rule(
            findings,
            "SG-001", "CRITICAL", 95
        )

        self.assertEqual(
            findings[0]["Sources"], ["::/0"]
        )

    def test_11_dual_stack(self):
        permission = make_permission(
            "tcp", 22, 22,
            "0.0.0.0/0", "::/0"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assertEqual(len(findings), 1)

        self.assertEqual(
            set(findings[0]["Sources"]),
            {"0.0.0.0/0", "::/0"}
        )

    def test_12_private_ssh(self):
        permission = make_permission(
            "tcp", 22, 22, "10.0.0.0/8"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assertEqual(findings, [])

    def test_13_single_ip(self):
        permission = make_permission(
            "tcp", 22, 22, "203.0.113.10/32"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assertEqual(findings, [])

    def test_14_udp_ssh(self):
        permission = make_permission(
            "udp", 22, 22, "0.0.0.0/0"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assertEqual(findings, [])

    def test_15_port_range(self):
        permission = make_permission(
            "tcp", 20, 25, "0.0.0.0/0"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assert_rule(
            findings,
            "SG-001", "CRITICAL", 95
        )

        self.assertEqual(findings[0]["Port"], 22)
        self.assertEqual(findings[0]["FromPort"], 20)
        self.assertEqual(findings[0]["ToPort"], 25)

    def test_16_non_matching_port_range(self):
        permission = make_permission(
            "tcp", 23, 25, "0.0.0.0/0"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assertEqual(findings, [])

    def test_17_no_inbound_rules(self):
        findings = audit_security_groups([
            make_group()
        ])

        self.assertEqual(findings, [])

    def test_18_empty_security_groups(self):
        findings = audit_security_groups([])

        self.assertEqual(findings, [])

    def test_19_numeric_tcp_protocol(self):
        permission = make_permission(
            "6", 22, 22, "0.0.0.0/0"
        )

        findings = audit_security_groups([
            make_group(inbound=[permission])
        ])

        self.assert_rule(
            findings,
            "SG-001", "CRITICAL", 95
        )

        self.assertEqual(
            findings[0]["Protocol"], "tcp"
        )

    # --- Nhóm kiểm tra RiskScore, định danh FindingId, chống trùng và đa hướng ---

    def test_20_risk_score(self):
        """Xác minh bảng ánh xạ RiskScore cho các cổng dịch vụ phổ biến."""
        expected = {
            22: 95,
            3389: 95,
            3306: 80,
            5432: 80,
            1433: 80,
            80: 20,
            443: 10
        }

        for port, score in expected.items():
            with self.subTest(port=port):
                findings = self.audit_port(port)

                self.assertEqual(len(findings), 1)

                self.assertEqual(
                    findings[0]["RiskScore"],
                    score
                )

    def test_21_finding_id_length(self):
        findings = self.audit_port(22)

        self.assertEqual(len(findings), 1)

        self.assertRegex(
            findings[0]["FindingId"],
            r"^[0-9a-f]{64}$"
        )

    def test_22_finding_id_stability(self):
        first = self.audit_port(22)
        second = self.audit_port(22)

        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)

        self.assertEqual(
            first[0]["FindingId"],
            second[0]["FindingId"]
        )

    def test_23_finding_id_change(self):
        first = self.audit_port(22)
        second = self.audit_port(3389)

        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)

        self.assertNotEqual(
            first[0]["FindingId"],
            second[0]["FindingId"]
        )

    def test_24_duplicate_finding(self):
        permission = make_permission(
            "tcp", 22, 22, "0.0.0.0/0"
        )

        findings = audit_security_groups([
            make_group(
                inbound=[permission, permission]
            )
        ])

        self.assertEqual(len(findings), 1)

    def test_25_inbound_and_outbound(self):
        permission = make_permission(
            "-1", ipv4="0.0.0.0/0"
        )

        findings = audit_security_groups([
            make_group(
                inbound=[permission],
                outbound=[permission]
            )
        ])

        self.assertEqual(len(findings), 2)

        actual = {
            (f["RuleId"], f["Direction"])
            for f in findings
        }

        self.assertEqual(
            actual,
            {
                ("SG-003", "inbound"),
                ("SG-009", "outbound")
            }
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
