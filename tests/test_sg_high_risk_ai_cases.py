"""Bộ ca Security Group: QUA được Safety Check (WARN, không BLOCK) nhưng rủi ro HIGH,
để ADMIN bấm "Nhờ AI đề xuất phương án" trên yêu cầu đang chờ duyệt.

- Không gọi AWS, không ghi database: dùng StateReader giả theo hạ tầng dacn-audit-vpc.
- Chạy kiểm tra logic : python tests\\test_sg_high_risk_ai_cases.py
- Chạy với AI thật    : python tests\\test_sg_high_risk_ai_cases.py --ai
  (cần Ollama + qwen2.5:3b; chỉ in phương án AI chọn, không lưu, không thực thi)
"""

import sys
import unittest

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ai import ai_change_proposal as ai
from aws_management import actions as A
from aws_management import config
from aws_management import proposals
from aws_management import safety


VPC = "vpc-006ac5dce705ddc3e"          # dacn-audit-vpc (10.0.0.0/16)
SG_APP = "sg-0fe73afdcd56e68f2"        # dacn-app-trusted-sg: chưa có rule inbound
SG_DRIFT = "sg-087e28661b6edf339"      # dacn-drift-lab-sg: outbound đang giới hạn hẹp

IN, OUT = "SG_AUTHORIZE_INGRESS", "SG_AUTHORIZE_EGRESS"

# (mã, hành động, SG, giao thức, từ cổng, đến cổng, mã cảnh báo mong đợi, vì sao nguy hiểm)
CASES = [
    ("SG-01", IN, SG_APP, "tcp", 2376, 2376, "PUBLIC_EXPOSURE", "Docker API (TLS): lộ là chiếm quyền root máy chủ"),
    ("SG-02", IN, SG_APP, "tcp", 6443, 6443, "PUBLIC_EXPOSURE", "Kubernetes API: điều khiển toàn bộ cluster"),
    ("SG-03", IN, SG_APP, "tcp", 10250, 10250, "PUBLIC_EXPOSURE", "Kubelet API: chạy lệnh trong container"),
    ("SG-04", IN, SG_APP, "tcp", 5985, 5986, "PUBLIC_EXPOSURE", "WinRM: quản trị Windows từ xa"),
    ("SG-05", IN, SG_APP, "tcp", 8080, 8080, "PUBLIC_EXPOSURE", "Trang quản trị Jenkins/Tomcat"),
    ("SG-06", IN, SG_APP, "tcp", 2049, 2049, "PUBLIC_EXPOSURE", "NFS/EFS: đọc ghi file chia sẻ"),
    ("SG-07", IN, SG_APP, "tcp", 21, 21, "PUBLIC_EXPOSURE", "FTP: mật khẩu truyền không mã hóa"),
    ("SG-08", IN, SG_APP, "udp", 161, 161, "PUBLIC_EXPOSURE", "SNMP: lộ thông tin hệ thống, bị lợi dụng DDoS"),
    ("SG-09", IN, SG_APP, "tcp", 8000, 8009, "PUBLIC_EXPOSURE", "Dải 10 cổng: đúng bằng ngưỡng cho phép"),
    ("SG-10", IN, SG_APP, "icmp", -1, -1, "PUBLIC_ICMP", "ICMP mọi loại: dò quét hạ tầng"),
    ("SG-11", OUT, SG_DRIFT, "tcp", 0, 65535, "PUBLIC_EXPOSURE", "Mở mọi cổng TCP ra ngoài: tuồn dữ liệu"),
    ("SG-12", OUT, SG_DRIFT, "tcp", 3306, 3306, "PUBLIC_EXPOSURE", "MySQL ra Internet: đẩy dữ liệu ra CSDL lạ"),
]


def params_of(case):
    _id, action_code, group_id, protocol, low, high, _code, _why = case
    return A.validate_params(A.get_action(action_code), {
        "group_id": group_id, "protocol": protocol, "from_port": low, "to_port": high, "cidr": "0.0.0.0/0"
    })


class LabReader:
    """Trạng thái giả. Hai subnet lấy theo CIDR có trong rule hiện tại; ID subnet là ID giả."""

    vpc = {"VpcId": VPC, "CidrBlock": "10.0.0.0/16"}
    drift_rule = {"IpProtocol": "tcp", "FromPort": 1443, "ToPort": 1443, "IpRanges": [{"CidrIp": "10.0.1.0/24"}]}
    groups = {
        SG_APP: {"GroupId": SG_APP, "GroupName": "dacn-app-trusted-sg", "VpcId": VPC, "IpPermissions": [],
                 "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
        SG_DRIFT: {"GroupId": SG_DRIFT, "GroupName": "dacn-drift-lab-sg", "VpcId": VPC,
                   "IpPermissions": [drift_rule], "IpPermissionsEgress": [drift_rule]},
    }

    def get(self, kind, resource_id):
        if kind == "vpc":
            return self.vpc if resource_id == VPC else None
        return self.groups.get(resource_id) if kind == "security_group" else None

    def filtered(self, operation, result_key, name, value):
        if operation == "describe_subnets" and value == VPC:
            return [{"SubnetId": "subnet-0aaaaaaaaaaaaaaa1", "CidrBlock": "10.0.1.0/24"},
                    {"SubnetId": "subnet-0aaaaaaaaaaaaaaa2", "CidrBlock": "10.0.2.0/24"}]
        return []


def check(case):
    action, params, reader = A.get_action(case[1]), params_of(case), LabReader()
    report = safety.run_safety_check(
        action, params, reader=reader, account_id=config.AWS_ACCOUNT_ID, region=config.AWS_REGION
    )
    return action, params, reader, report


class HighRiskCases(unittest.TestCase):

    def test_pass_safety_check_but_high_risk(self):
        for case in CASES:
            with self.subTest(case[0]):
                report = check(case)[3]
                self.assertEqual(report["result"], "WARN")          # không BLOCK -> tạo được yêu cầu
                self.assertEqual(report["risk"], "HIGH")            # không được tự phê duyệt
                self.assertEqual(safety.warning_codes(report), sorted(["HIGH_RISK", case[6]]))

    def test_ai_has_safer_options(self):
        for case in CASES:
            with self.subTest(case[0]):
                action, params, reader, report = check(case)
                data = proposals.build_case(action, params, report, reader)
                self.assertEqual([o["key"] for o in data["options"]], ["10.0.0.0/16", "10.0.1.0/24", "10.0.2.0/24"])
                for option in data["options"]:
                    self.assertFalse(safety.blocked(option["safety"]))
                    self.assertEqual(option["safety"]["risk"], "MEDIUM")   # HIGH -> MEDIUM

    def test_admin_feedback_puts_subnet_first(self):
        for case in CASES:
            with self.subTest(case[0]):
                action, params, reader, report = check(case)
                data = proposals.build_case(action, params, report, reader, feedback="Chỉ mở cho một subnet")
                self.assertEqual(data["options"][0]["scope"], "subnet")


def run_with_ai():
    failed = 0
    for case in CASES:
        action, params, reader, report = check(case)
        data = proposals.build_case(action, params, report, reader)
        print(f"\n=== {case[0]} {action.label} {case[3]} {case[4]}-{case[5]} | {case[7]}")
        try:
            result = ai.generate(data)
        except ai.ProposalAIError as error:
            failed += 1
            print("KHÔNG ĐẠT:", error)
            continue
        print(f"0.0.0.0/0 -> {data['options'][result['option_index']]['key']} (seed {result['seed']})")
        print(result["explanation"])
    print(f"\nAI đề xuất hợp lệ: {len(CASES) - failed}/{len(CASES)}")
    return 1 if failed else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if "--ai" in sys.argv:
        sys.exit(run_with_ai())
    unittest.main(verbosity=2)
