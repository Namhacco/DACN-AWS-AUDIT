"""Test case kiem toan Security Group voi Audit Engine 3.0 (du lieu gia lap, khong goi AWS).

Bao ve ket luan da xac minh: Engine KHONG doi TCP 3306 / 10.250.0.0/16 thanh
"tat ca giao thuc" / 0.0.0.0/0. Phat hien "tat ca giao thuc, 0.0.0.0/0" chi
den tu rule outbound mac dinh cua AWS (SG-009).
"""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit.security_audit_engine_v3 import audit_security_groups  # noqa: E402

AWS_DEFAULT_EGRESS = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                      "Ipv6Ranges": [], "PrefixListIds": [], "UserIdGroupPairs": []}


def permission(protocol, port, cidrs=(), cidrs_v6=()):
    return {
        "IpProtocol": protocol, "FromPort": port, "ToPort": port,
        "IpRanges": [{"CidrIp": c} for c in cidrs],
        "Ipv6Ranges": [{"CidrIpv6": c} for c in cidrs_v6],
        "PrefixListIds": [], "UserIdGroupPairs": []
    }


def security_group(inbound, egress=()):
    return {
        "GroupId": "sg-0test000000000001", "GroupName": "test-sg", "VpcId": "vpc-0test",
        "OwnerId": "000000000000", "Description": "synthetic",
        "IpPermissions": list(inbound), "IpPermissionsEgress": list(egress)
    }


def audit(inbound, egress=()):
    return audit_security_groups(copy.deepcopy([security_group(inbound, egress)]))


class EngineV3SecurityGroupCases(unittest.TestCase):

    def test_01_public_ssh_is_critical(self):
        findings = audit([permission("tcp", 22, ["0.0.0.0/0"])])

        self.assertEqual([f["RuleId"] for f in findings], ["SG-001"])
        self.assertEqual(findings[0]["RiskClassification"]["score_severity"], "CRITICAL")

    def test_02_internal_mysql_has_no_finding(self):
        self.assertEqual(audit([permission("tcp", 3306, ["10.250.0.0/16"])]), [])

    def test_02b_internal_mysql_with_aws_default_egress_only_flags_egress(self):
        findings = audit([permission("tcp", 3306, ["10.250.0.0/16"])], [AWS_DEFAULT_EGRESS])

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["RuleId"], "SG-009")
        self.assertEqual(finding["Direction"], "outbound")
        self.assertEqual(finding["Protocol"], "-1")
        self.assertEqual(finding["Sources"], ["0.0.0.0/0"])
        self.assertEqual(finding["RiskAssessment"]["score"], 50)
        self.assertEqual(finding["RiskClassification"]["score_severity"], "MEDIUM")
        # Khong co phat hien nao mang du lieu cua rule inbound 3306.
        self.assertFalse(any(f["Direction"] == "inbound" for f in findings))
        self.assertNotIn("10.250.0.0/16", str(findings))

    def test_03_public_https_is_info(self):
        findings = audit([permission("tcp", 443, ["0.0.0.0/0"])])

        self.assertEqual([f["RuleId"] for f in findings], ["SG-008"])
        self.assertEqual(findings[0]["RiskClassification"]["score_severity"], "INFO")

    def test_04_mysql_from_one_host_has_no_finding(self):
        self.assertEqual(audit([permission("tcp", 3306, ["10.250.1.10/32"])]), [])

    def test_06_history_public_then_fixed(self):
        before = audit([permission("tcp", 3306, ["0.0.0.0/0"])])
        after = audit([permission("tcp", 3306, ["10.250.0.0/16"])])

        self.assertEqual([f["RuleId"] for f in before], ["SG-004"])
        self.assertEqual(before[0]["Sources"], ["0.0.0.0/0"])
        self.assertEqual(before[0]["Protocol"], "tcp")
        self.assertEqual(after, [])

    def test_public_mysql_ipv6_is_flagged(self):
        findings = audit([permission("tcp", 3306, cidrs_v6=["::/0"])])

        self.assertEqual([f["RuleId"] for f in findings], ["SG-004"])
        self.assertEqual(findings[0]["Sources"], ["::/0"])

    def test_same_input_same_result(self):
        rules = [permission("tcp", 22, ["0.0.0.0/0"]), permission("tcp", 3306, ["10.250.0.0/16"])]

        first = audit(rules, [AWS_DEFAULT_EGRESS])
        second = audit(rules, [AWS_DEFAULT_EGRESS])

        self.assertEqual(
            [(f["FindingId"], f["RiskAssessment"]["score"]) for f in first],
            [(f["FindingId"], f["RiskAssessment"]["score"]) for f in second]
        )


if __name__ == "__main__":
    unittest.main()
