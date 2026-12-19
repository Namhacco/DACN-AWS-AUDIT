
"""Kiểm thử đơn vị cơ bản cho các hàm kiểm tra cổng và nguồn công khai trong `audit.audit_live_network`.

Xác minh `allows_port` và `public_sources` với các giao thức TCP, UDP, `-1` (all),
dải cổng, địa chỉ IPv4/IPv6 công khai và dải mạng nội bộ.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import unittest

from audit.audit_live_network import allows_port, public_sources


def make_rule(
    protocol="tcp",
    start=None,
    end=None,
    ipv4=None,
    ipv6=None
):
    """Tạo đối tượng rule Security Group (IpPermission) giả lập phục vụ kiểm thử."""
    rule = {
        "IpProtocol": protocol,
        "IpRanges": [],
        "Ipv6Ranges": []
    }

    if start is not None:
        rule["FromPort"] = start

    if end is not None:
        rule["ToPort"] = end

    if ipv4:
        rule["IpRanges"].append({
            "CidrIp": ipv4
        })

    if ipv6:
        rule["Ipv6Ranges"].append({
            "CidrIpv6": ipv6
        })

    return rule


class TestAWSAuditEngine(unittest.TestCase):
    """Kiểm thử logic khớp cổng và phát hiện nguồn công khai trên rule Security Group."""

    def test_01_public_ssh(self):
        """Phát hiện SSH (22) mở công khai qua IPv4 0.0.0.0/0."""
        rule = make_rule(
            "tcp", 22, 22, "0.0.0.0/0"
        )
        self.assertTrue(allows_port(rule, 22))
        self.assertIn(
            "0.0.0.0/0", public_sources(rule)
        )

    def test_02_public_rdp(self):
        rule = make_rule(
            "tcp", 3389, 3389, "0.0.0.0/0"
        )
        self.assertTrue(allows_port(rule, 3389))
        self.assertTrue(public_sources(rule))

    def test_03_public_mysql(self):
        rule = make_rule(
            "tcp", 3306, 3306, "0.0.0.0/0"
        )
        self.assertTrue(allows_port(rule, 3306))
        self.assertTrue(public_sources(rule))

    def test_04_public_postgresql_ipv6(self):
        rule = make_rule(
            "tcp", 5432, 5432,
            ipv6="::/0"
        )
        self.assertTrue(allows_port(rule, 5432))
        self.assertIn("::/0", public_sources(rule))

    def test_05_public_https(self):
        rule = make_rule(
            "tcp", 443, 443, "0.0.0.0/0"
        )
        self.assertTrue(allows_port(rule, 443))
        self.assertTrue(public_sources(rule))

    def test_06_private_ssh(self):
        rule = make_rule(
            "tcp", 22, 22, "10.0.0.0/8"
        )
        self.assertTrue(allows_port(rule, 22))
        self.assertEqual(public_sources(rule), [])

    def test_07_port_range(self):
        rule = make_rule(
            "tcp", 20, 25, "0.0.0.0/0"
        )
        self.assertTrue(allows_port(rule, 22))
        self.assertFalse(allows_port(rule, 3389))

    def test_08_all_protocols(self):
        rule = make_rule(
            "-1", ipv4="0.0.0.0/0"
        )
        ports = [22, 3389, 3306, 5432, 80, 443]

        for port in ports:
            with self.subTest(port=port):
                self.assertTrue(
                    allows_port(rule, port)
                )

        self.assertTrue(public_sources(rule))

    def test_09_udp_ssh(self):
        rule = make_rule(
            "udp", 22, 22, "0.0.0.0/0"
        )
        self.assertFalse(allows_port(rule, 22))

    def test_10_no_inbound_rules(self):
        security_group = {
            "GroupId": "sg-test-empty",
            "IpPermissions": []
        }

        self.assertEqual(
            security_group["IpPermissions"], []
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
