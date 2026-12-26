"""AI đề xuất phương án sửa Subnet / rule Inbound-Outbound, ADMIN duyệt hoặc yêu cầu phương án khác.

- AWS: StateReader giả (không gọi AWS thật). AI: hàm giả hoặc call giả (không gọi Ollama).
- SQL Server thật trong MỘT transaction, rollback sau mỗi test.
"""

import ipaddress
import json
import sys
import unittest

from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import web_app  # noqa: F401  (đăng ký blueprint, cấu hình như khi chạy thật)

from ai import ai_change_proposal as ai
from aws_management import actions as A
from aws_management import config
from aws_management import execution_engine as engine
from aws_management import proposals
from aws_management import safety
from web import web_access
from web.web_permissions import EffectivePermissions

from botocore.stub import ANY, Stubber

from test_execution_engine import FakeReader, client_error, ec2_client, employee_perms, sg_state
from test_phase2_admin import SharedConnection


VPC = "vpc-0123456789abcdef0"
SG = "sg-0123456789abcdef0"
SUBNET_A = "subnet-0aaaaaaaaaaaaaaa1"
ADMIN_PERMS = EffectivePermissions(role="ADMIN")


def vpc_state(cidr="10.0.0.0/16"):
    return {"VpcId": VPC, "CidrBlock": cidr,
            "CidrBlockAssociationSet": [{"CidrBlock": cidr, "CidrBlockState": {"State": "associated"}}]}


def make_reader():
    return FakeReader(
        resources={
            ("vpc", VPC): vpc_state(),
            ("security_group", SG): sg_state(group_id=SG, vpc=VPC),
        },
        filtered={("describe_subnets", VPC): [{"SubnetId": SUBNET_A, "CidrBlock": "10.0.1.0/24"}]},
    )


def fake_ai(choice=0):
    """AI giả: chọn phương án thứ `choice` và giải thích có nêu đúng CIDR."""
    def generate(case):
        option = case["options"][min(choice, len(case["options"]) - 1)]
        sections = {
            "cause": "Yêu cầu gốc bị Safety Check chặn.",
            "solution": f"Dùng {option['key']} để nằm trong VPC và không trùng.",
            "impact": "ADMIN kiểm tra lại tài nguyên liên quan.",
        }
        return {
            "option_index": case["options"].index(option),
            "sections": sections,
            "explanation": ai.compose(sections),
            "model": ai.MODEL, "prompt_sha256": "0" * 64, "seed": 42,
        }
    return generate


SUBNET_BAD = {"vpc_id": VPC, "cidr": "10.99.0.0/24"}
MYSQL_PUBLIC = {"group_id": SG, "protocol": "tcp", "from_port": 3306, "to_port": 3306, "cidr": "0.0.0.0/0"}


# ==================================================
# A. KIỂM TRA CIDR SUBNET (Safety Check)
# ==================================================

class SubnetSafetyTests(unittest.TestCase):

    def check(self, cidr):
        action = A.get_action("SUBNET_CREATE")
        params = A.validate_params(action, {"vpc_id": VPC, "cidr": cidr})
        return safety.run_safety_check(action, params, reader=make_reader())

    def codes(self, report):
        return {item["code"] for item in report["items"] if item["level"] == "BLOCK"}

    def test_01_outside_vpc_blocked(self):
        self.assertIn("SUBNET_OUTSIDE_VPC", self.codes(self.check("10.99.0.0/24")))
        self.assertIn("SUBNET_OUTSIDE_VPC", self.codes(self.check("8.8.8.0/24")))

    def test_02_overlap_blocked(self):
        self.assertIn("SUBNET_OVERLAP", self.codes(self.check("10.0.1.0/24")))
        self.assertIn("SUBNET_OVERLAP", self.codes(self.check("10.0.0.0/23")))

    def test_03_size_blocked_even_without_aws_state(self):
        self.assertIn("SUBNET_SIZE", self.codes(self.check("10.0.3.0/29")))
        action = A.get_action("SUBNET_CREATE")
        report = safety.run_safety_check(action, {"vpc_id": VPC, "cidr": "10.0.3.0/30"}, reader=None)
        self.assertTrue(safety.blocked(report))

    def test_04_valid_subnet_passes(self):
        self.assertEqual(self.check("10.0.2.0/24")["result"], "PASS")


# ==================================================
# B. PHƯƠNG ÁN DO BACKEND TÍNH
# ==================================================

class OptionTests(unittest.TestCase):

    def test_10_subnet_options_inside_vpc_and_free(self):
        action = A.get_action("SUBNET_CREATE")
        options, context = proposals.build_options(action, dict(SUBNET_BAD), make_reader())
        self.assertTrue(options)
        vpc = ipaddress.ip_network("10.0.0.0/16")
        used = ipaddress.ip_network("10.0.1.0/24")
        for option in options:
            network = ipaddress.ip_network(option["params"]["cidr"])
            self.assertTrue(network.subnet_of(vpc))
            self.assertFalse(network.overlaps(used))
            self.assertEqual(option["safety"]["result"], "PASS")
        self.assertEqual(options[0]["params"]["cidr"], "10.0.0.0/24")   # cùng kích thước /24
        self.assertIn("10.0.0.0/16", " ".join(context))

    def test_11_subnet_too_small_is_clamped_to_28(self):
        action = A.get_action("SUBNET_CREATE")
        options, _ = proposals.build_options(action, {"vpc_id": VPC, "cidr": "10.0.5.0/30"}, make_reader())
        self.assertTrue(all(ipaddress.ip_network(o["params"]["cidr"]).prefixlen <= 28 for o in options))

    def test_12_public_mysql_options_never_wider(self):
        action = A.get_action("SG_AUTHORIZE_INGRESS")
        options, _ = proposals.build_options(action, dict(MYSQL_PUBLIC), make_reader())
        self.assertEqual([o["params"]["cidr"] for o in options], ["10.0.0.0/16", "10.0.1.0/24"])
        for option in options:
            self.assertEqual(option["params"]["from_port"], 3306)
            self.assertNotIn(option["params"]["cidr"], A.PUBLIC_CIDRS)
            self.assertFalse(safety.blocked(option["safety"]))

    def test_13_excluded_options_are_skipped(self):
        action = A.get_action("SG_AUTHORIZE_INGRESS")
        first = dict(MYSQL_PUBLIC, cidr="10.0.0.0/16")
        options, _ = proposals.build_options(
            action, dict(MYSQL_PUBLIC), make_reader(), exclude=[engine.canonical(first)]
        )
        self.assertEqual([o["params"]["cidr"] for o in options], ["10.0.1.0/24"])


# ==================================================
# C. KIỂM TRA ĐẦU RA AI
# ==================================================

class AiOutputTests(unittest.TestCase):

    def setUp(self):
        self.case = {
            "action_label": "Tạo Subnet", "action_type": "SUBNET_CREATE",
            "original": SUBNET_BAD, "problems": ["CIDR 10.99.0.0/24 nằm ngoài dải của VPC (10.0.0.0/16)."],
            "context": ["Subnet đang có: 10.0.1.0/24."],
            "options": [{"key": "10.0.0.0/24", "summary": "Tạo subnet 10.0.0.0/24"},
                        {"key": "10.0.2.0/24", "summary": "Tạo subnet 10.0.2.0/24"}],
            "rejected": [], "feedback": None,
        }
        self.prompt = ai.build_prompt(self.case)

    def errors(self, option, text):
        output = {"option": option, "cause": "Yêu cầu gốc bị Safety Check chặn.", "solution": text,
                  "impact": "ADMIN kiểm tra lại tài nguyên liên quan."}
        return ai.validate_output(output, self.case, self.prompt)

    def test_20_valid_output(self):
        self.assertEqual(self.errors(2, "CIDR 10.99.0.0/24 nằm ngoài VPC 10.0.0.0/16. Chọn 10.0.2.0/24 vì còn trống."), [])

    def test_21_option_out_of_range(self):
        self.assertTrue(self.errors(5, "CIDR 10.99.0.0/24 nằm ngoài VPC nên chọn 10.0.2.0/24 thay thế."))

    def test_22_invented_address_rejected(self):
        self.assertTrue(self.errors(2, "Chọn 10.0.2.0/24, hoặc có thể dùng 172.16.0.0/24 cũng được nhé."))

    def test_23_explanation_must_match_chosen_option(self):
        self.assertTrue(self.errors(2, "Chọn 10.0.0.0/24 trong VPC 10.0.0.0/16 vì không trùng subnet nào cả."))
        # Mục 'Phương án cụ thể' bắt buộc ghi đúng CIDR đã chọn.
        self.assertTrue(self.errors(2, "CIDR gốc nằm ngoài VPC; phương án đã chọn nằm trong VPC và còn trống."))

    def test_24_commands_rejected(self):
        self.assertTrue(self.errors(2, "Chọn 10.0.2.0/24. Chạy aws ec2 create-subnet --cidr-block 10.0.2.0/24"))

    def test_25_retry_then_error(self):
        calls = []

        def bad(prompt, seed):
            calls.append(prompt)
            return {"option": 9, "cause": "x", "solution": "x", "impact": "x"}

        with self.assertRaises(ai.ProposalAIError):
            ai.generate(self.case, call=bad)
        self.assertEqual(len(calls), len(ai.SEEDS))
        self.assertIn("Câu trả lời trước bị loại vì", calls[1])   # lần sau AI được biết lỗi để sửa

        good = lambda prompt, seed: {"option": 1, "cause": "CIDR 10.99.0.0/24 nằm ngoài VPC 10.0.0.0/16.",
                                     "solution": "Tạo subnet 10.0.0.0/24 còn trống trong VPC.",
                                     "impact": "Subnet mới chưa có route table riêng."}
        result = ai.generate(self.case, call=good)
        self.assertEqual(result["option_index"], 0)
        self.assertEqual(result["sections"]["solution"], "Tạo subnet 10.0.0.0/24 còn trống trong VPC.")
        self.assertTrue(result["explanation"].startswith("Nguyên nhân: CIDR 10.99.0.0/24"))
        self.assertEqual(len(result["prompt_sha256"]), 64)


# ==================================================
# C2. TỪNG LUẬT PA (đúng đồ án, đúng mô hình mạng)
# ==================================================

def real_case(code, params, feedback=None):
    action = A.get_action(code)
    params = A.validate_params(action, dict(params))
    reader = make_reader()
    report = safety.run_safety_check(action, params, reader=reader)
    case = proposals.build_case(action, params, report, reader, feedback=feedback)
    return case, ai.build_prompt(case)


def option_no(case, cidr):
    return next(i for i, o in enumerate(case["options"], 1) if o["key"] == cidr)


CAUSE = "Yêu cầu gốc bị Safety Check chặn vì không hợp lệ hoặc không an toàn."
IMPACT = "ADMIN cần kiểm tra lại các tài nguyên liên quan sau khi áp dụng."


class PaRuleTests(unittest.TestCase):

    def codes(self, case, prompt, option, text, cause=CAUSE, impact=IMPACT):
        output = {"option": option, "cause": cause, "solution": text, "impact": impact}
        return {e[1:6] for e in ai.validate_output(output, case, prompt)}

    def setUp(self):
        self.subnet, self.subnet_prompt = real_case("SUBNET_CREATE", SUBNET_BAD)
        self.inbound, self.inbound_prompt = real_case("SG_AUTHORIZE_INGRESS", MYSQL_PUBLIC)
        self.outbound, self.outbound_prompt = real_case("SG_AUTHORIZE_EGRESS", dict(MYSQL_PUBLIC, protocol="-1"))

    def sub(self, text, cidr="10.0.0.0/24", **sections):
        return self.codes(self.subnet, self.subnet_prompt, option_no(self.subnet, cidr), text, **sections)

    def inb(self, text, cidr="10.0.0.0/16", **sections):
        return self.codes(self.inbound, self.inbound_prompt, option_no(self.inbound, cidr), text, **sections)

    def outb(self, text, cidr="10.0.0.0/16", **sections):
        return self.codes(self.outbound, self.outbound_prompt, option_no(self.outbound, cidr), text, **sections)

    def test_pa01_schema(self):
        self.assertEqual({e[1:6] for e in ai.validate_output([], self.subnet, self.subnet_prompt)}, {"PA-01"})
        self.assertEqual({e[1:6] for e in ai.validate_output({"option": 1}, self.subnet, self.subnet_prompt)}, {"PA-01"})
        # Thiếu một mục (impact) cũng là sai mẫu.
        partial = {"option": 1, "cause": CAUSE, "explanation": "x" * 60}
        self.assertEqual({e[1:6] for e in ai.validate_output(partial, self.subnet, self.subnet_prompt)}, {"PA-01"})

    def test_pa03_each_section_length(self):
        good = "CIDR 10.99.0.0/24 nằm ngoài VPC 10.0.0.0/16, chọn 10.0.0.0/24 còn trống trong VPC."
        self.assertEqual(self.sub(good, cause="Sai."), {"PA-03"})
        self.assertEqual(self.sub(good, impact="Không."), {"PA-03"})
        self.assertEqual(self.sub(good), set())

    def test_rules_apply_to_every_section(self):
        good = "Chỉ mở TCP cổng 3306 cho 10.0.0.0/16 thay vì 0.0.0.0/0."
        self.assertEqual(self.inb(good, cause="Yêu cầu gốc mở UDP cổng 3306 cho mọi IP."), {"PA-08"})
        self.assertEqual(self.inb(good, impact="Rule outbound này cần theo dõi thêm sau khi áp dụng."), {"PA-07"})

    def test_solution_must_name_chosen_cidr(self):
        text = "Tạo subnet mới nằm trong VPC, không trùng subnet đang có, giữ kích thước /24."
        self.assertEqual(self.sub(text), {"PA-06"})

    def test_plan_is_generated_from_real_parameters(self):
        subnet = proposals.implementation_plan("SUBNET_CREATE", dict(SUBNET_BAD, cidr="10.0.2.0/24"))
        joined = " ".join(subnet["steps"] + subnet["verification"])
        for expected in ("CreateSubnet", "10.0.2.0/24", SUBNET_BAD["vpc_id"], "326204937233",
                         "aws-remediation", "GetCallerIdentity", "--profile aws-audit", "DescribeSubnets"):
            self.assertIn(expected, joined)
        self.assertNotIn("default", joined.replace("không dùng profile default", ""))

        rule = proposals.implementation_plan("SG_AUTHORIZE_EGRESS", dict(MYSQL_PUBLIC, cidr="10.0.0.0/16"))
        joined = " ".join(rule["steps"] + rule["verification"])
        for expected in ("AuthorizeSecurityGroupEgress", "Outbound tới 10.0.0.0/16", "TCP cổng 3306-3306",
                         MYSQL_PUBLIC["group_id"], "describe-security-group-rules"):
            self.assertIn(expected, joined)
        self.assertNotIn("authorize-security-group", joined)   # chỉ lệnh đọc, không lệnh ghi

    def test_compose_parse_roundtrip(self):
        sections = {"cause": "A b c.", "solution": "Dùng 10.0.2.0/24\n trong VPC.", "impact": "Ít."}
        text = ai.compose(sections)
        self.assertEqual(ai.parse(text), {"cause": "A b c.", "solution": "Dùng 10.0.2.0/24 trong VPC.", "impact": "Ít."})
        self.assertEqual(ai.parse("Đoạn văn cũ."), {"solution": "Đoạn văn cũ."})

    def test_pa02_to_pa05_basic(self):  # PA-03 ở đây: mục 'Phương án cụ thể' quá ngắn
        good = "CIDR 10.99.0.0/24 nằm ngoài VPC 10.0.0.0/16, chọn 10.0.0.0/24 còn trống trong VPC."
        self.assertEqual(self.codes(self.subnet, self.subnet_prompt, 99, good), {"PA-02"})
        self.assertEqual(self.sub("Chọn 10.0.0.0/24."), {"PA-03"})
        self.assertEqual(self.sub(good + " Chạy aws ec2 create-subnet."), {"PA-04"})
        self.assertEqual(self.sub(good + " Có thể dùng 192.168.1.0/24."), {"PA-05"})

    def test_pa06_other_option(self):
        self.assertEqual(self.sub("Ngoài VPC nên chọn 10.0.2.0/24 vì còn trống và hợp lệ trong VPC."), {"PA-06"})

    def test_pa07_direction(self):
        self.assertEqual(self.outb("Đích 0.0.0.0/0 không an toàn; chỉ cho lưu lượng đi vào từ 10.0.0.0/16 thay vì Internet."),
                         {"PA-07"})
        self.assertEqual(self.inb("Rule outbound tới 10.0.0.0/16 cho MySQL 3306 thay vì 0.0.0.0/0, an toàn hơn."), {"PA-07"})
        self.assertEqual(self.outb("Chỉ cho lưu lượng đi ra tới 10.0.0.0/16 thay vì toàn bộ Internet như yêu cầu gốc."), set())

    def test_pa08_protocol_and_ports(self):
        self.assertEqual(self.inb("Không mở MySQL cho Internet; chỉ mở UDP cổng 3306 cho 10.0.0.0/16 thay vì 0.0.0.0/0."),
                         {"PA-08"})
        self.assertEqual(self.inb("Không mở MySQL cho Internet; chỉ mở cổng 3389 cho 10.0.0.0/16 thay vì 0.0.0.0/0."),
                         {"PA-08"})
        self.assertEqual(self.outb("Không cho ra Internet; chỉ mở cổng 443 tới 10.0.0.0/16 thay vì 0.0.0.0/0."), {"PA-08"})
        self.assertEqual(self.sub("CIDR 10.99.0.0/24 ngoài VPC 10.0.0.0/16; chọn 10.0.0.0/24 và mở cổng 22 TCP."), {"PA-08"})
        self.assertEqual(self.inb("Thay vì 0.0.0.0/0, chỉ mở TCP cổng 3306 cho 10.0.0.0/16 để giảm rủi ro MySQL."), set())

    def test_pa09_subnet_size_and_hosts(self):
        self.assertEqual(self.sub("CIDR 10.99.0.0/24 ngoài VPC 10.0.0.0/16; chọn 10.0.0.0/24, kích thước /26 là đủ."),
                         {"PA-09"})
        self.assertEqual(self.sub("CIDR 10.99.0.0/24 ngoài VPC 10.0.0.0/16; chọn 10.0.0.0/24 có 300 địa chỉ dùng được."),
                         {"PA-09"})
        case, prompt = real_case("SUBNET_CREATE", SUBNET_BAD, feedback="nhỏ hơn")
        text = "CIDR 10.99.0.0/24 ngoài VPC 10.0.0.0/16; chọn 10.0.0.0/25 cùng kích thước yêu cầu."
        self.assertEqual(self.codes(case, prompt, option_no(case, "10.0.0.0/25"), text), {"PA-09"})
        self.assertEqual(self.sub("CIDR 10.99.0.0/24 ngoài VPC 10.0.0.0/16; chọn 10.0.0.0/24 (/24) có 251 địa chỉ dùng được."),
                         set())

    def test_pa10_private_range_is_not_public(self):
        self.assertEqual(self.inb("Phương án mở MySQL cho 10.0.0.0/16 công khai trên Internet, ai cũng truy cập được."),
                         {"PA-10"})
        self.assertEqual(self.outb("Phương án đã chọn là 10.0.0.0/16. Các máy vẫn được phép ra Internet bình thường."),
                         {"PA-10"})
        self.assertEqual(self.inb("Yêu cầu gốc mở cổng 3306 cho mọi IP trên Internet (0.0.0.0/0). "
                                  "Phương án chỉ mở cho 10.0.0.0/16, giảm nguy cơ tấn công từ Internet."), set())

    def test_pa12_scope(self):
        self.assertEqual(self.inb("Không mở cho Internet nữa; chỉ mở cổng 3306 cho subnet cụ thể (10.0.0.0/16)."), {"PA-12"})
        self.assertEqual(self.inb("Không mở cho Internet nữa; chỉ mở cổng 3306 cho toàn bộ VPC 10.0.1.0/24.",
                                  cidr="10.0.1.0/24"), {"PA-12"})
        self.assertEqual(self.inb("Yêu cầu gốc mở cổng 3306 cho toàn bộ VPC (0.0.0.0/0). Chỉ mở cho 10.0.0.0/16 an toàn hơn."),
                         {"PA-12"})

    def test_pa12_vpc_option_described_as_part_of_vpc(self):
        good = "Chỉ mở TCP cổng 3306 cho 10.0.0.0/16 thay vì 0.0.0.0/0."
        self.assertEqual(self.inb(good, impact="Chỉ mở cho một phần của VPC, giảm khả năng bị xâm nhập."), {"PA-12"})
        self.assertEqual(self.inb(good, impact="Chỉ cho subnet ứng dụng truy cập MySQL sau khi áp dụng."), {"PA-12"})

    def test_pa07_outbound_described_from_internet(self):
        self.assertEqual(self.outb("Chỉ cho lưu lượng ra tới 10.0.0.0/16 thay vì 0.0.0.0/0.",
                                   impact="Chỉ máy trong VPC kết nối được tới máy chủ từ Internet."), {"PA-07", "PA-10"})

    def test_pa07_outbound_cidr_is_destination_not_source(self):
        good = "Thêm rule Outbound tới [10.0.0.0/16] (toàn bộ VPC) thay vì 0.0.0.0/0."
        # Câu trả lời sai có thật của model 3B: coi CIDR đích là nơi được phép đi ra.
        for impact in ("Sau khi áp dụng, chỉ có máy trong subnet cụ thể mới được phép kết nối ra ngoài.",
                       "Chỉ các máy chủ trong VPC mới có thể kết nối tới đích này.",
                       "Lưu lượng từ 10.0.0.0/16 được đi qua rule này sau khi áp dụng."):
            self.assertIn("PA-07", self.outb(good, impact=impact), impact)
        self.assertEqual(self.outb(good, impact="Máy trong Security Group chỉ kết nối ra được tới máy đích trong VPC."),
                         set())
        # Với Inbound, CIDR đúng là nguồn nên câu này hợp lệ.
        self.assertEqual(self.inb("Chỉ mở TCP cổng 3306 cho 10.0.0.0/16 thay vì 0.0.0.0/0.",
                                  impact="Chỉ các máy trong VPC mới có thể kết nối tới MySQL."), set())

    def test_pa10_inbound_from_internet_claim(self):
        self.assertEqual(self.inb("Chỉ mở TCP cổng 3306 cho 10.0.0.0/16 thay vì 0.0.0.0/0.",
                                  impact="Chỉ có các máy trong VPC mới có thể kết nối vào cổng 3306 từ Internet."),
                         {"PA-10"})

    def test_prompt_gives_effect_of_each_option(self):
        self.assertIn("CIDR là ĐÍCH", self.outbound_prompt)
        self.assertIn("CIDR là NGUỒN", self.inbound_prompt)
        self.assertEqual(self.outbound_prompt.count("Hiệu lực: máy trong Security Group"), len(self.outbound["options"]))
        self.assertEqual(self.inbound_prompt.count("Hiệu lực: máy nguồn trong"), len(self.inbound["options"]))
        self.assertNotIn("Hiệu lực:", self.subnet_prompt)

    def test_open_egress_is_reported_without_changing_result(self):
        action = A.get_action("SG_AUTHORIZE_EGRESS")

        def check(egress, **changes):
            params = A.validate_params(action, dict(MYSQL_PUBLIC, cidr="10.0.0.0/16", **changes))
            reader = make_reader()
            reader.resources[("security_group", SG)] = sg_state(group_id=SG, vpc=VPC, egress=egress)
            report = safety.run_safety_check(action, params, reader=reader)
            return report["result"], [i["code"] for i in report["items"]]

        everything = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        mysql = {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        https = dict(mysql, FromPort=443, ToPort=443)
        inside = dict(everything, IpRanges=[{"CidrIp": "10.0.1.0/24"}])

        self.assertEqual(check([everything]), ("PASS", ["EGRESS_ALREADY_OPEN"]))
        self.assertEqual(check([mysql]), ("PASS", ["EGRESS_ALREADY_OPEN"]))
        self.assertEqual(check([mysql], protocol="udp"), ("PASS", []))
        self.assertEqual(check([https]), ("PASS", []))
        self.assertEqual(check([inside]), ("PASS", []))
        self.assertEqual(check([]), ("PASS", []))

    def test_pa09_reserved_five_addresses_is_fine(self):
        text = "CIDR 10.99.0.0/24 ngoài VPC 10.0.0.0/16; chọn 10.0.0.0/24, AWS giữ 5 địa chỉ, còn 251 địa chỉ."
        self.assertEqual(self.sub(text), set())

    def test_pa13_follow_admin_feedback(self):
        case, prompt = real_case("SG_AUTHORIZE_INGRESS", MYSQL_PUBLIC, feedback="Chỉ cho subnet ứng dụng truy cập")
        # Backend đưa phương án đáp ứng ý kiến lên đầu và ghi rõ cho AI.
        self.assertEqual(case["options"][0]["scope"], "subnet")
        self.assertIn("đáp ứng ý kiến ADMIN", case["options"][0]["summary"])
        text = "Chỉ mở TCP cổng 3306 cho {} thay vì 0.0.0.0/0."
        self.assertEqual(self.codes(case, prompt, option_no(case, "10.0.0.0/16"), text.format("10.0.0.0/16")), {"PA-13"})
        self.assertEqual(self.codes(case, prompt, option_no(case, "10.0.1.0/24"), text.format("10.0.1.0/24")), set())

        case, prompt = real_case("SUBNET_CREATE", SUBNET_BAD, feedback="Muốn subnet nhỏ hơn, khoảng /25")
        text = "CIDR 10.99.0.0/24 ngoài VPC 10.0.0.0/16; tạo subnet {} còn trống."
        self.assertEqual(self.codes(case, prompt, option_no(case, "10.0.0.0/24"), text.format("10.0.0.0/24")), {"PA-13"})
        self.assertEqual(self.codes(case, prompt, option_no(case, "10.0.0.0/25"), text.format("10.0.0.0/25")), set())

    def test_pa11_network_model_independent_of_ai(self):
        reader = make_reader()
        subnet = A.get_action("SUBNET_CREATE")
        bad = proposals.network_model_errors(subnet, SUBNET_BAD, dict(SUBNET_BAD, cidr="10.0.1.0/25"), reader)
        self.assertTrue(bad and all(e.startswith("[PA-11]") for e in bad))
        self.assertEqual(proposals.network_model_errors(subnet, SUBNET_BAD, dict(SUBNET_BAD, cidr="10.0.2.0/24"), reader), [])

        rule = A.get_action("SG_AUTHORIZE_INGRESS")
        wider = proposals.network_model_errors(rule, MYSQL_PUBLIC, dict(MYSQL_PUBLIC, cidr="0.0.0.0/0"), reader)
        self.assertTrue(any("Internet" in e for e in wider))
        other_port = proposals.network_model_errors(rule, MYSQL_PUBLIC,
                                                    dict(MYSQL_PUBLIC, cidr="10.0.0.0/16", from_port=22, to_port=22), reader)
        self.assertTrue(other_port)

        # AI (giả) chọn đúng số thứ tự nhưng phương án bị đổi -> vẫn bị chặn trước khi lưu.
        def tamper(case):
            case["options"][0]["params"] = dict(case["options"][0]["params"], cidr="10.0.1.0/25")
            return {"option_index": 0, "explanation": "x" * 50, "model": ai.MODEL, "prompt_sha256": "0" * 64}

        report = safety.run_safety_check(subnet, SUBNET_BAD, reader=reader)
        with patch.dict(proposals.DEPENDENCIES, {"ai": tamper}):
            with self.assertRaises(engine.ChangeError) as ctx:
                proposals._generate(subnet, dict(SUBNET_BAD), report, reader)
        self.assertIn("[PA-11]", str(ctx.exception))

    def test_prompt_states_network_rules(self):
        self.assertIn("không nói về cổng", self.subnet_prompt)
        self.assertIn("Outbound", self.outbound_prompt)
        self.assertIn("TCP và cổng 3306-3306", self.inbound_prompt)


# ==================================================
# D. PHÂN QUYỀN ENDPOINT
# ==================================================

class ProposalEndpointPolicyTests(unittest.TestCase):

    def test_30_review_endpoints_admin_only(self):
        employee = employee_perms(*[a.permission for a in A.CATALOG.values()], "VIEW_AWS_RESOURCES")
        for endpoint in ("changes.proposal_retry_api", "changes.proposal_accept_api",
                         "changes.proposal_manual_api", "changes.proposal_for_request_api"):
            self.assertFalse(web_access.is_endpoint_allowed(endpoint, "/api/proposals/1/accept", "EMPLOYEE", employee))
            self.assertTrue(web_access.is_endpoint_allowed(endpoint, "/api/proposals/1/accept", "ADMIN", ADMIN_PERMS))

    def test_32_missing_migration_is_reported_not_crashing(self):
        from contextlib import contextmanager

        @contextmanager
        def broken():
            raise RuntimeError("Invalid object name 'dbo.ChangeProposals'.")
            yield

        admin = {"user_id": 1, "username": "a", "role": "ADMIN"}
        with patch.object(engine, "transaction", broken):
            self.assertEqual(proposals.pending_count(admin), 0)
            with self.assertRaises(engine.ChangeError) as ctx:
                proposals.list_proposals(admin)
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertIn("006_change_proposals.sql", str(ctx.exception))

    def test_31_draft_and_view_open_to_requesters(self):
        employee = employee_perms("VIEW_DASHBOARD")
        for endpoint in ("changes.proposal_draft_api", "changes.proposals_api", "changes.proposal_detail_api"):
            self.assertTrue(web_access.is_endpoint_allowed(endpoint, "/api/proposals", "EMPLOYEE", employee))


# ==================================================
# E. LUỒNG ĐẦY ĐỦ VỚI SQL SERVER (rollback)
# ==================================================

class ProposalDatabaseTests(unittest.TestCase):

    def setUp(self):
        from database.database import get_connection

        try:
            real = get_connection()
        except Exception as error:  # pragma: no cover
            self.skipTest(f"SQL Server unavailable: {error}")

        real.autocommit = False
        self.real = real
        cursor = real.cursor()
        cursor.execute("SELECT COUNT(*) FROM dbo.ChangeProposals")
        self.proposal_count = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM dbo.ChangeRequests")
        self.change_count = cursor.fetchone()[0]

        cursor.execute("SELECT TOP 1 UserID, Username FROM dbo.Users WHERE Role='ADMIN' AND IsActive=1 ORDER BY UserID")
        admin = cursor.fetchone()
        if admin is None:
            self.skipTest("No active ADMIN account.")
        self.admin = {"user_id": admin.UserID, "username": admin.Username, "role": "ADMIN"}
        cursor.execute(
            "INSERT INTO dbo.Users (Username, PasswordHash, FullName, Role, IsActive, MustChangePassword) "
            "OUTPUT INSERTED.UserID VALUES ('proposal.test.emp', 'x', N'Proposal Test', 'EMPLOYEE', 1, 0)"
        )
        self.employee = {"user_id": cursor.fetchone()[0], "username": "proposal.test.emp", "role": "EMPLOYEE"}
        self.emp_perms = employee_perms("MANAGE_SUBNETS", "MANAGE_SECURITY_GROUPS")

        self.logs = []
        self.reader = make_reader()
        shared = SharedConnection(real)
        for patcher in (
            patch.dict(engine.DEPENDENCIES, {
                "connection": lambda: shared,
                "audit_log": lambda cursor, action, details: self.logs.append(action),
                "state_reader": lambda: self.reader,
            }),
            patch.dict(proposals.DEPENDENCIES, {"ai": fake_ai(0)}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        self.real.rollback()
        cursor = self.real.cursor()
        cursor.execute("SELECT COUNT(*) FROM dbo.ChangeProposals")
        proposals_after = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM dbo.ChangeRequests")
        changes_after = cursor.fetchone()[0]
        self.real.close()
        self.assertEqual(proposals_after, self.proposal_count, "Test data leaked into dbo.ChangeProposals")
        self.assertEqual(changes_after, self.change_count, "Test data leaked into dbo.ChangeRequests")

    def draft(self, params=SUBNET_BAD, action="SUBNET_CREATE"):
        return proposals.propose_for_draft(self.employee, self.emp_perms, action, dict(params))

    def test_40_employee_draft_creates_pending_proposal(self):
        item = self.draft()
        self.assertEqual(item["status"], "PROPOSED")
        self.assertEqual(item["attempt"], 1)
        self.assertEqual(item["proposed_parameters"]["cidr"], "10.0.0.0/24")
        self.assertIn("SUBNET_OUTSIDE_VPC", {i["code"] for i in item["original_safety"]["items"]})
        self.assertEqual(item["proposal_safety"]["result"], "PASS")
        # Lưu và đọc lại đủ 5 mục: 3 mục AI + các bước/cách kiểm tra do hệ thống sinh.
        self.assertEqual(set(item["sections"]), {"cause", "solution", "impact"})
        self.assertIn("10.0.0.0/24", item["sections"]["solution"])
        self.assertTrue(any("CreateSubnet" in step for step in item["plan"]["steps"]))
        self.assertTrue(item["plan"]["verification"])
        self.assertIn("PROPOSAL.CREATE", self.logs)
        self.assertGreaterEqual(proposals.pending_count(self.admin), 1)
        self.assertEqual(proposals.pending_count(self.employee), 0)
        # Người khác (không phải ADMIN, không phải người tạo) không xem được.
        other = {"user_id": -1, "username": "x", "role": "EMPLOYEE"}
        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.get_proposal(item["proposal_id"], other)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_41_draft_needs_permission_and_a_real_problem(self):
        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.propose_for_draft(self.employee, employee_perms("VIEW_DASHBOARD"),
                                        "SUBNET_CREATE", dict(SUBNET_BAD))
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(engine.ChangeError) as ctx:
            self.draft({"vpc_id": VPC, "cidr": "10.0.2.0/24"})
        self.assertEqual(ctx.exception.status_code, 409)

        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.propose_for_draft(self.employee, self.emp_perms, "VPC_DELETE", {"vpc_id": VPC})
        self.assertEqual(ctx.exception.status_code, 422)

    def test_42_retry_rejects_and_proposes_different_option_max_three(self):
        first = self.draft(MYSQL_PUBLIC, "SG_AUTHORIZE_INGRESS")
        self.assertEqual(first["proposed_parameters"]["cidr"], "10.0.0.0/16")

        second = proposals.retry(first["proposal_id"], self.admin, "Chỉ mở cho subnet ứng dụng thôi")
        self.assertEqual(second["attempt"], 2)
        self.assertEqual(second["feedback"], "Chỉ mở cho subnet ứng dụng thôi")
        self.assertEqual(second["proposed_parameters"]["cidr"], "10.0.1.0/24")
        statuses = {h["attempt"]: h["status"] for h in second["history"]}
        self.assertEqual(statuses, {1: "REJECTED", 2: "PROPOSED"})

        # Hết phương án an toàn khác -> báo ADMIN tự sửa, không bịa phương án.
        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.retry(second["proposal_id"], self.admin, "Vẫn chưa đúng ý")
        self.assertEqual(ctx.exception.status_code, 422)

        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.retry(second["proposal_id"], self.employee, "Không đồng ý")
        self.assertEqual(ctx.exception.status_code, 403)

    def test_43_third_attempt_is_last(self):
        item = self.draft()
        item = proposals.retry(item["proposal_id"], self.admin, "Muốn subnet khác")
        item = proposals.retry(item["proposal_id"], self.admin, "Muốn subnet khác nữa")
        self.assertEqual(item["attempt"], 3)
        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.retry(item["proposal_id"], self.admin, "Thêm lần nữa")
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertEqual(len({h["proposed_parameters"]["cidr"] for h in item["history"]}), 3)

    def test_44_accept_creates_and_approves_request_without_executing(self):
        item = self.draft()

        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.accept(item["proposal_id"], self.admin, ADMIN_PERMS, "Đồng ý phương án", [])
        self.assertEqual(ctx.exception.status_code, 428)

        result = proposals.accept(item["proposal_id"], self.admin, ADMIN_PERMS,
                                  "Đồng ý phương án", ["SELF_APPROVAL"])
        request = result["request"]
        self.assertEqual(request["status"], "APPROVED")
        self.assertEqual(request["parameters"]["cidr"], "10.0.0.0/24")
        self.assertIn(f"Phương án AI #{item['proposal_id']}", request["justification"])
        self.assertEqual(result["proposal"]["status"], "ACCEPTED")
        self.assertEqual(result["proposal"]["result_request_id"], request["request_id"])
        self.assertIn("PROPOSAL.ACCEPT", self.logs)
        self.assertNotIn("CHANGE.EXECUTE", self.logs)

        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.retry(item["proposal_id"], self.admin, "Đổi ý rồi")
        self.assertEqual(ctx.exception.status_code, 409)

    def stub_aws(self):
        ec2 = ec2_client()
        stub = Stubber(ec2)
        stub.activate()
        self.addCleanup(stub.deactivate)
        deps = patch.dict(engine.DEPENDENCIES, {
            "remediation_client": lambda: (ec2, {"identity_arn": config.expected_arn("remediation")})
        })
        deps.start()
        self.addCleanup(deps.stop)
        sleeper = patch.object(A, "SLEEP", lambda _s: None)
        sleeper.start()
        self.addCleanup(sleeper.stop)
        return stub

    def test_44b_accept_and_execute_verifies_real_state(self):
        stub = self.stub_aws()
        new_id = "subnet-0fffffffffffffff1"
        stub.add_response("create_subnet", {"Subnet": {"SubnetId": new_id}},
                          {"VpcId": VPC, "CidrBlock": "10.0.0.0/24", "TagSpecifications": ANY})
        stub.add_response("describe_subnets", {"Subnets": [
            {"SubnetId": new_id, "State": "available", "VpcId": VPC, "CidrBlock": "10.0.0.0/24"}
        ]}, {"SubnetIds": [new_id]})

        item = self.draft()
        result = proposals.accept(item["proposal_id"], self.admin, ADMIN_PERMS,
                                  "Đồng ý, thực thi luôn", ["SELF_APPROVAL"], execute=True)
        stub.assert_no_pending_responses()
        self.assertTrue(result["executed"])
        self.assertEqual(result["request"]["status"], "SUCCEEDED")
        self.assertTrue(result["request"]["execution_result"]["verified"])
        self.assertIn("CHANGE.EXECUTE", self.logs)

    def test_44c_aws_refusal_is_reported_as_failed_not_success(self):
        stub = self.stub_aws()
        stub.add_client_error("create_subnet", "InvalidSubnet.Conflict")

        item = self.draft()
        result = proposals.accept(item["proposal_id"], self.admin, ADMIN_PERMS,
                                  "Đồng ý, thực thi luôn", ["SELF_APPROVAL"], execute=True)
        self.assertEqual(result["request"]["status"], "FAILED")
        self.assertEqual(result["request"]["error_code"], "InvalidSubnet.Conflict")
        self.assertIn("thất bại", result["message"])

    def test_44d_no_execution_without_admin_approval(self):
        stub = self.stub_aws()   # không có phản hồi nào: mọi lệnh gọi AWS sẽ làm test lỗi
        item = self.draft()
        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.accept(item["proposal_id"], self.admin, ADMIN_PERMS, "Đồng ý", [], execute=True)
        self.assertEqual(ctx.exception.status_code, 428)
        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.accept(item["proposal_id"], self.employee, self.emp_perms,
                             "Đồng ý", ["SELF_APPROVAL"], execute=True)
        self.assertEqual(ctx.exception.status_code, 403)
        stub.assert_no_pending_responses()
        self.assertNotIn("CHANGE.EXECUTE", self.logs)

    def test_45_accept_for_pending_request_rejects_original(self):
        original = engine.create_request(self.employee, self.emp_perms, "SG_AUTHORIZE_INGRESS",
                                         dict(MYSQL_PUBLIC, cidr="0.0.0.0/0", from_port=443, to_port=443),
                                         "Mở HTTPS cho web công khai")
        item = proposals.propose_for_request(original["request_id"], self.admin)
        self.assertEqual(item["original_request_id"], original["request_id"])

        with self.assertRaises(engine.ChangeError) as ctx:
            proposals.propose_for_request(original["request_id"], self.admin)
        self.assertEqual(ctx.exception.status_code, 409)

        proposals.accept(item["proposal_id"], self.admin, ADMIN_PERMS, "Chỉ mở nội bộ", ["SELF_APPROVAL"])
        self.assertEqual(engine.get_request(original["request_id"], self.admin)["status"], "REJECTED")

    def test_46_manual_closes_proposal(self):
        item = self.draft()
        closed = proposals.close_manual(item["proposal_id"], self.admin, "")
        self.assertEqual(closed["status"], "MANUAL")
        self.assertEqual(closed["original_parameters"], SUBNET_BAD)
        with self.assertRaises(engine.ChangeError):
            proposals.accept(item["proposal_id"], self.admin, ADMIN_PERMS, "Đồng ý phương án", ["SELF_APPROVAL"])

    def test_47_ai_failure_stores_nothing(self):
        def broken(case):
            raise ai.ProposalAIError("AI chưa đưa ra được phương án hợp lệ.")

        with patch.dict(proposals.DEPENDENCIES, {"ai": broken}):
            with self.assertRaises(engine.ChangeError) as ctx:
                self.draft()
        self.assertEqual(ctx.exception.status_code, 502)
        cursor = self.real.cursor()
        cursor.execute("SELECT COUNT(*) FROM dbo.ChangeProposals")
        self.assertEqual(cursor.fetchone()[0], self.proposal_count)

    def test_48_no_aws_state_means_no_proposal(self):
        self.reader = None
        with self.assertRaises(engine.ChangeError) as ctx:
            self.draft()
        self.assertEqual(ctx.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
