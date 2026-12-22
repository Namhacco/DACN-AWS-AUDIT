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

from test_execution_engine import FakeReader, employee_perms, sg_state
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
        return {
            "option_index": case["options"].index(option),
            "explanation": f"Yêu cầu gốc không hợp lệ. Dùng {option['key']} để nằm trong VPC và không trùng.",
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
        return ai.validate_output({"option": option, "explanation": text}, self.case, self.prompt)

    def test_20_valid_output(self):
        self.assertEqual(self.errors(2, "CIDR 10.99.0.0/24 nằm ngoài VPC 10.0.0.0/16. Chọn 10.0.2.0/24 vì còn trống."), [])

    def test_21_option_out_of_range(self):
        self.assertTrue(self.errors(5, "CIDR 10.99.0.0/24 nằm ngoài VPC nên chọn 10.0.2.0/24 thay thế."))

    def test_22_invented_address_rejected(self):
        self.assertTrue(self.errors(2, "Chọn 10.0.2.0/24, hoặc có thể dùng 172.16.0.0/24 cũng được nhé."))

    def test_23_explanation_must_match_chosen_option(self):
        self.assertTrue(self.errors(2, "Chọn 10.0.0.0/24 trong VPC 10.0.0.0/16 vì không trùng subnet nào cả."))
        self.assertEqual(self.errors(2, "CIDR gốc nằm ngoài VPC; phương án đã chọn nằm trong VPC và còn trống."), [])

    def test_24_commands_rejected(self):
        self.assertTrue(self.errors(2, "Chọn 10.0.2.0/24. Chạy aws ec2 create-subnet --cidr-block 10.0.2.0/24"))

    def test_25_retry_then_error(self):
        calls = []

        def bad(prompt, seed):
            calls.append(prompt)
            return {"option": 9, "explanation": "x"}

        with self.assertRaises(ai.ProposalAIError):
            ai.generate(self.case, call=bad)
        self.assertEqual(len(calls), len(ai.SEEDS))
        self.assertIn("Câu trả lời trước bị loại vì", calls[1])   # lần sau AI được biết lỗi để sửa

        good = lambda prompt, seed: {"option": 1, "explanation": "Ngoài VPC 10.0.0.0/16, chọn 10.0.0.0/24 còn trống."}
        result = ai.generate(self.case, call=good)
        self.assertEqual(result["option_index"], 0)
        self.assertEqual(len(result["prompt_sha256"]), 64)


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
