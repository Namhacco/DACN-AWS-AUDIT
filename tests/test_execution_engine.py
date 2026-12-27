"""Phase 3-5: Live Inventory, Action Policy, Safety Check, Execution Engine, Approval, AI Remediation.

- AWS được giả lập bằng botocore Stubber (không gọi AWS thật, không cần credential thật).
- SQL Server thật nhưng trong MỘT transaction được rollback sau mỗi test.
"""

import json
import sys
import unittest

from pathlib import Path
from unittest.mock import patch

import boto3

from botocore.exceptions import ClientError
from botocore.stub import ANY, Stubber

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import web_app

from aws_management import actions as A
from aws_management import config
from aws_management import execution_engine as engine
from aws_management import inventory
from aws_management import safety
from aws_management import safety_mode
from web import web_access
from web.web_permissions import EffectivePermissions, PermissionRule

from test_phase2_admin import ORIGIN, SharedConnection


def setUpModule():
    # Không phụ thuộc chế độ demo đang bật thật trên máy: tệp không tồn tại nghĩa là TẮT.
    patcher = patch.object(safety_mode, "STATE_FILE", Path(__file__).with_name("no_safety_demo_mode.json"))
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


SG = "sg-0123456789abcdef0"
VPC = "vpc-0123456789abcdef0"
SUBNET = "subnet-0123456789abcdef0"

ADMIN_PERMS = EffectivePermissions(role="ADMIN")


def ec2_client():
    # Khóa giả chỉ để ký request trong Stubber; không bao giờ gửi tới AWS.
    return boto3.client(
        "ec2", region_name=config.AWS_REGION,
        aws_access_key_id="testing", aws_secret_access_key="testing"
    )


def client_error(code, operation="Op"):
    return ClientError({"Error": {"Code": code, "Message": "test"}}, operation)


class FakeReader:
    """StateReader giả: trạng thái tài nguyên cố định."""

    def __init__(self, resources=None, filtered=None, error=None):
        self.resources = resources or {}
        self.filtered_items = filtered or {}
        self.error = error

    def get(self, kind, resource_id):
        if self.error:
            raise safety.StateUnavailable(self.error)
        return self.resources.get((kind, resource_id))

    def filtered(self, operation, result_key, name, value):
        if self.error:
            raise safety.StateUnavailable(self.error)
        return self.filtered_items.get((operation, value), [])


def sg_state(group_id=SG, name="web", ingress=None, egress=None, vpc=VPC):
    return {
        "GroupId": group_id, "GroupName": name, "VpcId": vpc,
        "IpPermissions": ingress or [], "IpPermissionsEgress": egress or []
    }


def tcp_rule(port, cidr):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}


def employee_perms(*codes, **scope):
    return EffectivePermissions(role="EMPLOYEE", rules=[
        PermissionRule(code=code, effect="ALLOW", **scope) for code in codes
    ])


# ==================================================
# A. ACTION POLICY
# ==================================================

class ActionPolicyTests(unittest.TestCase):

    def setUp(self):
        patcher = patch.object(A, "SLEEP", lambda _s: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_01_catalog_complete_and_consistent(self):
        codes = {
            "MANAGE_VPC", "MANAGE_SUBNETS", "MANAGE_ROUTE_TABLES", "MANAGE_SECURITY_GROUPS",
            "MANAGE_NETWORK_ACL", "MANAGE_GATEWAYS", "MANAGE_ELASTIC_IP", "MANAGE_AWS_TAGS"
        }
        for action in A.CATALOG.values():
            self.assertIn(action.permission, codes, action.code)
            self.assertIn(action.risk, A.RISK_ORDER, action.code)
            self.assertTrue(callable(action.execute) and callable(action.verify), action.code)
            if action.resource_field:
                self.assertIn(action.resource_field, action.field_names(), action.code)
        # Phạm vi DACN: VPC, Subnet, Route Table, SG, NACL, Gateway, EIP.
        categories = {a.category for a in A.CATALOG.values()}
        for needed in ("VPC", "Subnet", "Route Table", "Security Group", "Network ACL", "Gateway", "Elastic IP"):
            self.assertIn(needed, categories)

    def test_02_deletes_detach_release_are_high(self):
        for code in ("VPC_DELETE", "SUBNET_DELETE", "SG_DELETE", "RT_DELETE", "RT_CREATE_ROUTE",
                     "NACL_CREATE_ENTRY", "IGW_DETACH", "EIP_RELEASE", "NAT_CREATE"):
            self.assertEqual(A.CATALOG[code].risk, "HIGH", code)

    def test_03_unknown_action_rejected(self):
        with self.assertRaises(A.ActionValidationError):
            A.get_action("RUN_ARBITRARY_API")

    def test_04_param_validation(self):
        action = A.CATALOG["SG_AUTHORIZE_INGRESS"]
        good = {"group_id": SG, "protocol": "tcp", "from_port": "443", "to_port": 443, "cidr": "10.0.0.0/16"}
        params = A.validate_params(action, good)
        self.assertEqual(params["from_port"], 443)

        bad_cases = [
            dict(good, group_id="sg-zz"),
            dict(good, cidr="10.0.0.1/16"),
            dict(good, protocol="gre"),
            dict(good, from_port=70000),
            dict(good, from_port=True),
            dict(good, extra="x"),
            {k: v for k, v in good.items() if k != "cidr"},
            dict(good, from_port=500, to_port=400),
        ]
        for case in bad_cases:
            with self.assertRaises(A.ActionValidationError, msg=case):
                A.validate_params(action, case)

        with self.assertRaises(A.ActionValidationError):
            A.validate_params(A.CATALOG["TAG_SET"], {"resource_id": VPC, "key": "aws:x", "value": "y"})

    def test_05_risk_escalates_for_public_cidr(self):
        action = A.CATALOG["SG_AUTHORIZE_INGRESS"]
        private = A.validate_params(action, {"group_id": SG, "protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.0.0.0/8"})
        public = dict(private, cidr="0.0.0.0/0")
        self.assertEqual(A.risk_level(action, private), "MEDIUM")
        self.assertEqual(A.risk_level(action, public), "HIGH")

    def test_06_revoke_execute_and_verify(self):
        ec2 = ec2_client()
        action = A.CATALOG["SG_REVOKE_INGRESS"]
        params = A.validate_params(action, {"group_id": SG, "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"})

        with Stubber(ec2) as stub:
            stub.add_response("revoke_security_group_ingress", {"Return": True}, {
                "GroupId": SG,
                "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
            })
            stub.add_response("describe_security_group_rules", {"SecurityGroupRules": [
                {"SecurityGroupRuleId": "sgr-1", "GroupId": SG, "IsEgress": False, "IpProtocol": "tcp",
                 "FromPort": 443, "ToPort": 443, "CidrIpv4": "0.0.0.0/0"}
            ]}, {"Filters": ANY})

            output = action.execute(ec2, params, {"request_uid": "u"})
            ok, _ = action.verify(ec2, params, output)
            stub.assert_no_pending_responses()

        self.assertTrue(ok)

    def test_07_revoke_unknown_rule_is_failure_not_success(self):
        ec2 = ec2_client()
        action = A.CATALOG["SG_REVOKE_INGRESS"]
        params = A.validate_params(action, {"group_id": SG, "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "1.2.3.4/32"})
        with Stubber(ec2) as stub:
            stub.add_response("revoke_security_group_ingress", {
                "Return": True,
                "UnknownIpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}]
            }, {"GroupId": SG, "IpPermissions": ANY})
            with self.assertRaises(A.ExecutionFailure):
                action.execute(ec2, params, {"request_uid": "u"})

    def test_08_verify_detects_mismatch(self):
        ec2 = ec2_client()
        action = A.CATALOG["SG_REVOKE_INGRESS"]
        params = A.validate_params(action, {"group_id": SG, "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"})
        still_there = {"SecurityGroupRules": [{"SecurityGroupRuleId": "sgr-9", "GroupId": SG, "IsEgress": False,
                                               "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0"}]}
        with Stubber(ec2) as stub:
            for _ in range(A.VERIFY_ATTEMPTS):
                stub.add_response("describe_security_group_rules", still_there, {"Filters": ANY})
            ok, observed = action.verify(ec2, params, {})
        self.assertFalse(ok)

    def test_09_create_vpc_tags_and_verify(self):
        ec2 = ec2_client()
        action = A.CATALOG["VPC_CREATE"]
        params = A.validate_params(action, {"cidr": "10.50.0.0/16", "name": "lab"})
        with Stubber(ec2) as stub:
            stub.add_response("create_vpc", {"Vpc": {"VpcId": VPC, "CidrBlock": "10.50.0.0/16", "State": "pending"}},
                              {"CidrBlock": "10.50.0.0/16", "TagSpecifications": ANY})
            stub.add_response("describe_vpcs", {"Vpcs": [{"VpcId": VPC, "CidrBlock": "10.50.0.0/16", "State": "available"}]},
                              {"VpcIds": [VPC]})
            output = action.execute(ec2, params, {"request_uid": "uid-1"})
            ok, _ = action.verify(ec2, params, output)
        self.assertEqual(output, {"vpc_id": VPC})
        self.assertTrue(ok)


# ==================================================
# B. SAFETY CHECK
# ==================================================

class SafetyTests(unittest.TestCase):

    def check(self, code, payload, reader=None, **kwargs):
        action = A.CATALOG[code]
        return safety.run_safety_check(action, A.validate_params(action, payload), reader=reader, **kwargs)

    def codes(self, report, level):
        return {i["code"] for i in report["items"] if i["level"] == level}

    def test_10_public_admin_port_blocked(self):
        report = self.check("SG_AUTHORIZE_INGRESS",
                            {"group_id": SG, "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"},
                            FakeReader({("security_group", SG): sg_state()}))
        self.assertEqual(report["result"], "BLOCK")
        self.assertIn("PUBLIC_SENSITIVE_PORT", self.codes(report, "BLOCK"))

    def test_11_public_all_traffic_and_wide_range_blocked(self):
        reader = FakeReader({("security_group", SG): sg_state()})
        all_traffic = self.check("SG_AUTHORIZE_INGRESS", {"group_id": SG, "protocol": "-1", "cidr": "::/0"}, reader)
        wide = self.check("SG_AUTHORIZE_INGRESS",
                          {"group_id": SG, "protocol": "tcp", "from_port": 8000, "to_port": 8100, "cidr": "0.0.0.0/0"}, reader)
        self.assertIn("PUBLIC_ALL_TRAFFIC", self.codes(all_traffic, "BLOCK"))
        self.assertIn("PUBLIC_WIDE_PORT_RANGE", self.codes(wide, "BLOCK"))

    def test_11b_near_public_ranges_treated_as_internet(self):
        reader = FakeReader({("security_group", SG): sg_state()})
        action = A.CATALOG["SG_AUTHORIZE_INGRESS"]
        mysql = {"group_id": SG, "protocol": "tcp", "from_port": 3306, "to_port": 3306}
        for cidr in ("0.0.0.0/1", "128.0.0.0/1", "8.0.0.0/8", "2000::/3"):
            params = dict(mysql, cidr=cidr)
            report = self.check(action.code, params, reader)
            self.assertIn("PUBLIC_SENSITIVE_PORT", self.codes(report, "BLOCK"), cidr)
            self.assertEqual(report["risk"], "HIGH", cidr)
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "203.0.113.5/32", "14.191.0.0/16", "fd00::/8"):
            report = self.check(action.code, dict(mysql, cidr=cidr), reader)
            self.assertEqual(report["result"], "PASS", cidr)
        unusable = self.check(action.code, dict(mysql, cidr="0.0.0.0/8"), reader)
        self.assertIn("UNUSABLE_CIDR", self.codes(unusable, "WARN"))

    def test_12_unverifiable_state_is_never_pass(self):
        payload = {"group_id": SG, "protocol": "tcp", "from_port": 443, "to_port": 443, "cidr": "10.0.0.0/8"}
        for reader in (None, FakeReader(error="UnauthorizedOperation")):
            report = self.check("SG_AUTHORIZE_INGRESS", payload, reader)
            self.assertIn("STATE_UNVERIFIED", self.codes(report, "WARN"))
            self.assertNotEqual(report["result"], "PASS")

    def test_13_missing_resource_blocked(self):
        report = self.check("SG_DELETE", {"group_id": SG}, FakeReader())
        self.assertIn("RESOURCE_NOT_FOUND", self.codes(report, "BLOCK"))

    def test_14_protected_defaults_blocked(self):
        reader = FakeReader({
            ("security_group", SG): sg_state(name="default"),
            ("vpc", VPC): {"VpcId": VPC, "IsDefault": True},
        })
        self.assertIn("DEFAULT_SECURITY_GROUP", self.codes(self.check("SG_DELETE", {"group_id": SG}, reader), "BLOCK"))
        self.assertIn("DEFAULT_VPC", self.codes(self.check("VPC_DELETE", {"vpc_id": VPC}, reader), "BLOCK"))

    def test_15_account_region_and_self_approval(self):
        reader = FakeReader({("vpc", VPC): {"VpcId": VPC}})
        report = self.check("TAG_SET", {"resource_id": VPC, "key": "Owner", "value": "team"}, reader,
                            account_id="068265220014", region="ap-southeast-1", requester_id=1, approver_id=1)
        self.assertTrue({"WRONG_ACCOUNT", "WRONG_REGION"} <= self.codes(report, "BLOCK"))
        self.assertIn("SELF_APPROVAL", self.codes(report, "WARN"))

    def test_16_revoke_requires_existing_rule(self):
        reader = FakeReader({("security_group", SG): sg_state(ingress=[tcp_rule(22, "0.0.0.0/0")])})
        exists = self.check("SG_REVOKE_INGRESS",
                            {"group_id": SG, "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}, reader)
        missing = self.check("SG_REVOKE_INGRESS",
                             {"group_id": SG, "protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidr": "0.0.0.0/0"}, reader)
        self.assertEqual(exists["result"], "PASS")
        self.assertIn("RULE_NOT_FOUND", self.codes(missing, "BLOCK"))

    def test_17_in_use_and_cost_warnings(self):
        reader = FakeReader(
            {("security_group", SG): sg_state()},
            {("describe_network_interfaces", SG): [{"NetworkInterfaceId": "eni-1"}]}
        )
        report = self.check("SG_DELETE", {"group_id": SG}, reader)
        self.assertTrue({"SG_IN_USE", "HIGH_RISK"} <= self.codes(report, "WARN"))
        self.assertIn("COST", self.codes(self.check("EIP_ALLOCATE", {}, FakeReader()), "WARN"))


# ==================================================
# C. INVENTORY (READ ONLY)
# ==================================================

class InventoryTests(unittest.TestCase):

    def test_18_access_denied_reported_not_zero(self):
        ec2 = ec2_client()
        identity = {"account_id": config.AWS_ACCOUNT_ID, "region": config.AWS_REGION,
                    "identity_arn": config.expected_arn("audit")}

        with Stubber(ec2) as stub:
            stub.add_response("describe_vpcs", {"Vpcs": [{"VpcId": VPC, "CidrBlock": "10.0.0.0/16", "State": "available",
                                                          "Tags": [{"Key": "Name", "Value": "lab"}]}]})
            stub.add_client_error("describe_route_tables", "UnauthorizedOperation")
            with patch.object(inventory.aws_session, "ec2_client", lambda _s: ec2):
                result = inventory.collect_inventory(
                    ["vpcs", "route_tables"], session_provider=lambda purpose: (object(), identity)
                )

        self.assertTrue(result["read_only"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["resources"]["vpcs"]["items"][0]["name"], "lab")
        self.assertEqual(result["resources"]["route_tables"]["status"], "ACCESS_DENIED")
        self.assertIsNone(result["resources"]["route_tables"]["count"])
        self.assertEqual(result["missing_permissions"], ["describe_route_tables"])

    def test_19_inventory_uses_audit_identity_only(self):
        purposes = []

        def provider(purpose):
            purposes.append(purpose)
            raise engine.aws_session.AwsScopeError("wrong account")

        with self.assertRaises(engine.aws_session.AwsScopeError):
            inventory.collect_inventory(session_provider=provider)
        self.assertEqual(purposes, ["audit"])


# ==================================================
# D. EXECUTION ENGINE (SQL SERVER, ROLLED BACK)
# ==================================================

class EngineDatabaseTests(unittest.TestCase):

    def setUp(self):
        from database.database import get_connection

        try:
            real = get_connection()
        except Exception as error:  # pragma: no cover
            self.skipTest(f"SQL Server unavailable: {error}")

        real.autocommit = False
        self.real = real
        self.shared = SharedConnection(real)
        cursor = real.cursor()

        cursor.execute("SELECT COUNT(*) FROM dbo.ChangeRequests")
        self.change_count = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM dbo.UserActivityLogs")
        self.log_count = cursor.fetchone()[0]

        cursor.execute("SELECT TOP 1 UserID, Username FROM dbo.Users WHERE Role='ADMIN' AND IsActive=1 ORDER BY UserID")
        admin = cursor.fetchone()
        if admin is None:
            self.skipTest("No active ADMIN account.")
        self.admin = {"user_id": admin.UserID, "username": admin.Username, "role": "ADMIN"}

        cursor.execute(
            "INSERT INTO dbo.Users (Username, PasswordHash, FullName, Role, IsActive, MustChangePassword) "
            "OUTPUT INSERTED.UserID VALUES ('engine.test.emp', 'x', N'Engine Test', 'EMPLOYEE', 1, 0)"
        )
        self.employee = {"user_id": cursor.fetchone()[0], "username": "engine.test.emp", "role": "EMPLOYEE"}

        self.logs = []
        self.reader = FakeReader({
            ("security_group", SG): sg_state(ingress=[tcp_rule(22, "0.0.0.0/0")]),
            ("vpc", VPC): {"VpcId": VPC},
        })
        self.ec2 = ec2_client()
        self.stub = Stubber(self.ec2)
        self.stub.activate()
        self.addCleanup(self.stub.deactivate)

        deps = {
            "connection": lambda: self.shared,
            "audit_log": lambda cursor, action, details: self.logs.append((action, details)),
            "state_reader": lambda: self.reader,
            "remediation_client": lambda: (self.ec2, {"identity_arn": config.expected_arn("remediation")}),
        }
        patcher = patch.dict(engine.DEPENDENCIES, deps)
        patcher.start()
        self.addCleanup(patcher.stop)

        sleeper = patch.object(A, "SLEEP", lambda _s: None)
        sleeper.start()
        self.addCleanup(sleeper.stop)

    def tearDown(self):
        self.real.rollback()
        cursor = self.real.cursor()
        cursor.execute("SELECT COUNT(*) FROM dbo.ChangeRequests")
        changes = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM dbo.UserActivityLogs")
        logs = cursor.fetchone()[0]
        self.real.close()
        self.assertEqual(changes, self.change_count, "Test data leaked into dbo.ChangeRequests")
        self.assertEqual(logs, self.log_count, "Test data leaked into dbo.UserActivityLogs")

    # ---------- helpers ----------

    REVOKE = {"group_id": SG, "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}

    def create_revoke(self, user=None, perms=ADMIN_PERMS, **kwargs):
        return engine.create_request(user or self.admin, perms, "SG_REVOKE_INGRESS", dict(self.REVOKE),
                                     "Đóng SSH mở ra Internet theo finding SG-001", **kwargs)

    def approve_all(self, item):
        report = item["safety"]
        codes = [i["code"] for i in report["items"] if i["level"] == "WARN"] + ["SELF_APPROVAL"]
        return engine.approve(item["request_id"], self.admin, "Đã kiểm tra, đồng ý.", codes)

    def stub_revoke_success(self):
        self.stub.add_response("revoke_security_group_ingress", {"Return": True}, {"GroupId": SG, "IpPermissions": ANY})
        self.stub.add_response("describe_security_group_rules", {"SecurityGroupRules": []}, {"Filters": ANY})

    # ---------- tests ----------

    def test_20_full_flow_admin_self_approval(self):
        item = self.create_revoke()
        self.assertEqual(item["status"], "PENDING_APPROVAL")
        self.assertEqual(item["risk_level"], "MEDIUM")
        self.assertEqual(item["account_id"], config.AWS_ACCOUNT_ID)

        with self.assertRaises(engine.ChangeError) as ctx:
            engine.approve(item["request_id"], self.admin, "Đồng ý thay đổi", [])
        self.assertEqual(ctx.exception.status_code, 428)
        self.assertIn("SELF_APPROVAL", ctx.exception.details["missing"])

        approved = self.approve_all(item)
        self.assertEqual(approved["status"], "APPROVED")
        self.assertTrue(approved["self_approved"])

        self.stub_revoke_success()
        done = engine.execute(item["request_id"], self.admin, ADMIN_PERMS)
        self.stub.assert_no_pending_responses()

        self.assertEqual(done["status"], "SUCCEEDED")
        self.assertTrue(done["execution_result"]["verified"])
        self.assertEqual(done["execution_result"]["identity_arn"], config.expected_arn("remediation"))

        with self.assertRaises(engine.ChangeError) as ctx:
            engine.execute(item["request_id"], self.admin, ADMIN_PERMS)
        self.assertEqual(ctx.exception.status_code, 409)

        actions = [a for a, _ in self.logs]
        self.assertEqual(actions, ["CHANGE.CREATE", "CHANGE.APPROVE", "CHANGE.EXECUTE", "CHANGE.RESULT"])

    def test_21_employee_scope_enforced(self):
        with self.assertRaises(engine.ChangeError) as ctx:
            self.create_revoke(self.employee, employee_perms("VIEW_AWS_RESOURCES"))
        self.assertEqual(ctx.exception.status_code, 403)

        other_sg = employee_perms("MANAGE_SECURITY_GROUPS", resource_id="sg-0aaaaaaaaaaaaaaaa")
        with self.assertRaises(engine.ChangeError):
            self.create_revoke(self.employee, other_sg)

        scoped = employee_perms("MANAGE_SECURITY_GROUPS", resource_id=SG, action_type="SG_REVOKE_INGRESS")
        item = self.create_revoke(self.employee, scoped)
        self.assertEqual(item["status"], "PENDING_APPROVAL")

        with self.assertRaises(engine.ChangeError) as ctx:
            engine.approve(item["request_id"], self.employee, "Tự duyệt cho nhanh", [])
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(engine.ChangeError):
            engine.execute(item["request_id"], self.employee, scoped)

    def test_22_blocked_request_never_created(self):
        with self.assertRaises(engine.ChangeError) as ctx:
            engine.create_request(self.admin, ADMIN_PERMS, "SG_AUTHORIZE_INGRESS",
                                  {"group_id": SG, "protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidr": "0.0.0.0/0"},
                                  "Mở RDP cho mọi người truy cập")
        self.assertEqual(ctx.exception.status_code, 422)
        self.assertEqual(ctx.exception.details["result"], "BLOCK")

    def test_23_duplicate_open_request_rejected(self):
        self.create_revoke()
        with self.assertRaises(engine.ChangeError) as ctx:
            self.create_revoke()
        self.assertEqual(ctx.exception.status_code, 409)

    # TAG_SET (LOW) da tat tren he thong; bat tam trong test de van kiem tra logic engine.
    @patch.object(config, "ENABLED_ACTIONS", config.ENABLED_ACTIONS | {"TAG_SET"})
    def test_24_low_risk_auto_approved_by_policy(self):
        item = engine.create_request(self.admin, ADMIN_PERMS, "TAG_SET",
                                     {"resource_id": VPC, "key": "Owner", "value": "dacn"}, "Gắn tag chủ sở hữu VPC")
        self.assertEqual(item["status"], "APPROVED")
        self.assertIn("chính sách", item["review_comment"])

    def test_25_access_denied_is_failed_not_success(self):
        item = self.approve_all(self.create_revoke())
        self.stub.add_client_error("revoke_security_group_ingress", "UnauthorizedOperation")
        done = engine.execute(item["request_id"], self.admin, ADMIN_PERMS)
        self.assertEqual(done["status"], "FAILED")
        self.assertEqual(done["error_code"], "UnauthorizedOperation")
        self.assertTrue(done["execution_result"]["permission_denied"])
        self.assertIn(done["request_id"], [a["request"]["request_id"] for a in engine.change_alerts()])

    def test_26_unverified_state_is_verification_failed(self):
        item = self.approve_all(self.create_revoke())
        self.stub.add_response("revoke_security_group_ingress", {"Return": True}, {"GroupId": SG, "IpPermissions": ANY})
        rule = {"SecurityGroupRuleId": "sgr-1", "GroupId": SG, "IsEgress": False, "IpProtocol": "tcp",
                "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0"}
        for _ in range(A.VERIFY_ATTEMPTS):
            self.stub.add_response("describe_security_group_rules", {"SecurityGroupRules": [rule]}, {"Filters": ANY})
        done = engine.execute(item["request_id"], self.admin, ADMIN_PERMS)
        self.assertEqual(done["status"], "VERIFICATION_FAILED")
        self.assertEqual(done["error_code"], "STATE_MISMATCH")
        alerts = engine.change_alerts()
        self.assertEqual(alerts[0]["level"], "CRITICAL")

    def test_27_tampered_parameters_refused(self):
        item = self.approve_all(self.create_revoke())
        cursor = self.real.cursor()
        cursor.execute(
            "UPDATE dbo.ChangeRequests SET Parameters = REPLACE(Parameters, '0.0.0.0/0', '10.0.0.0/8') WHERE RequestID = ?",
            (item["request_id"],)
        )
        with self.assertRaises(engine.ChangeError) as ctx:
            engine.execute(item["request_id"], self.admin, ADMIN_PERMS)
        self.assertIn("hash", str(ctx.exception))

    def test_28_state_drift_after_approval_requires_reapproval(self):
        item = self.approve_all(self.create_revoke())
        self.reader = FakeReader(error="UnauthorizedOperation")  # trạng thái không còn xác minh được
        with self.assertRaises(engine.ChangeError):
            engine.execute(item["request_id"], self.admin, ADMIN_PERMS)
        self.assertEqual(engine.get_request(item["request_id"], self.admin)["status"], "PENDING_APPROVAL")

    def test_29_revoked_permission_blocks_execution(self):
        perms = employee_perms("MANAGE_SECURITY_GROUPS")
        item = self.create_revoke(self.employee, perms)
        engine.approve(item["request_id"], self.admin, "Đồng ý thực hiện",
                       [i["code"] for i in item["safety"]["items"] if i["level"] == "WARN"])
        with self.assertRaises(engine.ChangeError) as ctx:
            engine.execute(item["request_id"], self.employee, employee_perms("VIEW_AWS_RESOURCES"))
        self.assertEqual(ctx.exception.status_code, 403)

    @patch.object(config, "ENABLED_ACTIONS", config.ENABLED_ACTIONS | {"TAG_SET"})
    def test_30_ai_requests_need_finding_permission_and_admin(self):
        with self.assertRaises(engine.ChangeError):
            self.create_revoke(source="AI")
        with self.assertRaises(engine.ChangeError) as ctx:
            self.create_revoke(self.employee, employee_perms("MANAGE_SECURITY_GROUPS"),
                               source="AI", finding_id="a" * 64)
        self.assertEqual(ctx.exception.status_code, 403)

        item = engine.create_request(self.admin, ADMIN_PERMS, "TAG_SET",
                                     {"resource_id": VPC, "key": "Owner", "value": "ai"},
                                     "Đề xuất từ AI cho finding", source="AI", finding_id="b" * 64)
        self.assertEqual(item["status"], "PENDING_APPROVAL")  # LOW nhưng do AI đề xuất
        self.assertIn("AI_SUGGESTED", {i["code"] for i in item["safety"]["items"]})

    def test_30b_menu_badge_counts_work_waiting_for_user(self):
        admin_before = engine.action_needed_count(self.admin)
        self.assertEqual(engine.action_needed_count(self.employee), 0)

        item = self.create_revoke(self.employee, employee_perms("MANAGE_SECURITY_GROUPS"))
        self.assertEqual(item["status"], "PENDING_APPROVAL")
        # ADMIN: them 1 yeu cau cho duyet; nhan vien chua co gi phai lam.
        self.assertEqual(engine.action_needed_count(self.admin), admin_before + 1)
        self.assertEqual(engine.action_needed_count(self.employee), 0)

        self.approve_all(item)
        # Da duyet: het cho ADMIN, nhan vien co 1 yeu cau cho thuc thi.
        self.assertEqual(engine.action_needed_count(self.admin), admin_before)
        self.assertEqual(engine.action_needed_count(self.employee), 1)

    def test_31_cancel_and_reject(self):
        item = self.create_revoke(self.employee, employee_perms("MANAGE_SECURITY_GROUPS"))
        with self.assertRaises(engine.ChangeError):
            engine.cancel(item["request_id"], self.admin)
        self.assertEqual(engine.cancel(item["request_id"], self.employee)["status"], "CANCELLED")

        other = self.create_revoke()
        self.assertEqual(engine.reject(other["request_id"], self.admin, "Không cần thiết")["status"], "REJECTED")
        with self.assertRaises(engine.ChangeError):
            engine.approve(other["request_id"], self.admin, "Đồng ý lại", ["SELF_APPROVAL"])

    def test_32_employee_sees_only_own_requests(self):
        self.create_revoke()
        own = engine.list_requests(self.employee)
        self.assertEqual(own, [])
        admin_item = engine.list_requests(self.admin)[0]
        with self.assertRaises(engine.ChangeError) as ctx:
            engine.get_request(admin_item["request_id"], self.employee)
        self.assertEqual(ctx.exception.status_code, 403)


# ==================================================
# E. WEB / ENDPOINT POLICY
# ==================================================

class ChangeEndpointPolicyTests(unittest.TestCase):

    def test_33_admin_only_review_endpoints(self):
        employee = employee_perms(*[a.permission for a in A.CATALOG.values()], "VIEW_AWS_RESOURCES",
                                  "EXECUTE_AI_REMEDIATION")
        for endpoint in ("changes.approve_api", "changes.reject_api", "changes.alerts_api"):
            self.assertFalse(web_access.is_endpoint_allowed(endpoint, "/api/changes/1/approve", "EMPLOYEE", employee))
            self.assertTrue(web_access.is_endpoint_allowed(endpoint, "/api/changes/1/approve", "ADMIN", ADMIN_PERMS))

    def test_34_permission_gated_endpoints(self):
        none = employee_perms("VIEW_DASHBOARD")
        for endpoint in ("changes.inventory_api", "changes.infrastructure_page", "changes.from_finding_api"):
            self.assertFalse(web_access.is_endpoint_allowed(endpoint, "/api/x", "EMPLOYEE", none))
        self.assertTrue(web_access.is_endpoint_allowed("changes.changes_page", "/changes", "EMPLOYEE", none))

    def test_35_post_without_csrf_is_denied(self):
        web_app.app.config.update(TESTING=True)
        client = web_app.app.test_client()
        response = client.post("/api/changes", json={}, headers={"Origin": ORIGIN})
        self.assertIn(response.status_code, (401, 403))

    def test_35b_menu_badge_endpoint_open_to_all_roles(self):
        self.assertTrue(web_access.is_endpoint_allowed(
            "changes.count_api", "/api/changes/count", "EMPLOYEE", employee_perms("VIEW_DASHBOARD")))
        self.assertTrue(web_access.is_endpoint_allowed(
            "changes.count_api", "/api/changes/count", "ADMIN", ADMIN_PERMS))

    def test_36_ai_remediation_params_from_audit_data(self):
        from types import SimpleNamespace
        from web import web_changes

        finding = SimpleNamespace(Direction="inbound", Sources='["0.0.0.0/0"]', GroupID=SG,
                                  Protocol="tcp", FromPort=22, ToPort=22)
        action, params = web_changes.remediation_parameters(finding, "0.0.0.0/0")
        self.assertEqual(action, "SG_REVOKE_INGRESS")
        self.assertEqual(params, {"group_id": SG, "protocol": "tcp", "cidr": "0.0.0.0/0", "from_port": 22, "to_port": 22})

        with self.assertRaises(engine.ChangeError):
            web_changes.remediation_parameters(finding, "10.0.0.0/8")

        egress = SimpleNamespace(Direction="outbound", Sources='["0.0.0.0/0"]', GroupID=SG,
                                 Protocol="-1", FromPort=None, ToPort=None)
        action, params = web_changes.remediation_parameters(egress, "0.0.0.0/0")
        self.assertEqual(action, "SG_REVOKE_EGRESS")
        self.assertNotIn("from_port", params)



class IamPolicyDocsTests(unittest.TestCase):

    def test_37_remediation_policy_covers_action_policy(self):
        import inspect
        import re

        policy = json.loads((ROOT / "docs" / "iam" / "aws-remediation-least-privilege-policy.json").read_text("utf-8"))
        allowed = {
            action.split(":", 1)[1]
            for statement in policy["Statement"] if statement["Effect"] == "Allow"
            for action in statement["Action"]
        }
        used = set(re.findall(r"ec2\.([a-z_]+)\(", inspect.getsource(A))) - {"get_paginator"}
        camel = lambda name: "".join(part.capitalize() for part in name.split("_"))
        self.assertEqual(sorted(camel(u) for u in used if camel(u) not in allowed), [])

        denied = {a for s in policy["Statement"] if s["Effect"] == "Deny" for a in s.get("Action", [])}
        self.assertIn("iam:*", denied)
        self.assertIn("cloudtrail:StopLogging", denied)

    def test_38_audit_policy_is_read_only(self):
        policy = json.loads((ROOT / "docs" / "iam" / "aws-audit-readonly-policy.json").read_text("utf-8"))
        for statement in policy["Statement"]:
            for action in statement["Action"]:
                self.assertTrue(action.startswith("ec2:Describe"), action)
        needed = {"ec2:" + "".join(p.capitalize() for p in op.split("_")) for op, _ in inventory.RESOURCE_APIS.values()}
        self.assertTrue(needed <= set(policy["Statement"][0]["Action"]))


class AutoReauditTests(unittest.TestCase):
    """Kiểm toán lại tự động sau thay đổi AWS (không chạy pipeline thật)."""

    def setUp(self):
        from web import web_audit_runner as runner
        self.runner = runner
        self.saved = runner.STATE.copy()
        self.addCleanup(lambda: (runner.STATE.clear(), runner.STATE.update(self.saved)))

    def test_39_reaudit_starts_when_idle_and_queues_when_running(self):
        runner = self.runner
        runner.STATE.update(status="IDLE", pending_reaudit=None)
        with patch.object(runner, "start_audit", return_value=True) as start:
            self.assertEqual(runner.request_reaudit("Sau thay đổi #1"), "STARTED")
        self.assertEqual(start.call_args.kwargs["trigger"], "Sau thay đổi #1")
        self.assertEqual(start.call_args.kwargs["engine_version"], runner.registry.LATEST_ENGINE_VERSION)

        runner.STATE.update(status="RUNNING", pending_reaudit=None)
        with patch.object(runner, "start_audit") as start:
            self.assertEqual(runner.request_reaudit("Sau thay đổi #2"), "QUEUED")
            self.assertEqual(runner.request_reaudit("Sau thay đổi #3"), "QUEUED")
        start.assert_not_called()
        # Nhiều thay đổi liên tiếp được gộp thành đúng một lần kiểm toán tiếp theo.
        self.assertEqual(runner.STATE["pending_reaudit"], "Sau thay đổi #2, #3")

    def test_40_queued_reaudit_runs_after_current_audit(self):
        runner = self.runner
        runner.STATE.update(status="RUNNING", pending_reaudit="Sau thay đổi #5")

        def finish(*_args):
            runner.STATE.update(status="SUCCESS", run_id="R1")

        handler_calls = []
        runner.register_success_handler(handler_calls.append)
        self.addCleanup(lambda: runner.SUCCESS_HANDLERS.remove(handler_calls.append))
        with patch.object(runner, "run_audit", side_effect=finish), \
             patch.object(runner, "start_audit", return_value=True) as start:
            runner.run_audit_then_queued("3.0", "3.1")
        self.assertEqual(handler_calls, ["R1"])              # Snapshot mới được kích hoạt
        self.assertEqual(start.call_args.kwargs["trigger"], "Sau thay đổi #5")
        self.assertIsNone(runner.STATE["pending_reaudit"])

    def test_41_execute_endpoint_triggers_reaudit_only_when_aws_changed(self):
        from web import web_changes
        for status, expected in (("SUCCEEDED", "STARTED"), ("VERIFICATION_FAILED", "STARTED"),
                                 ("FAILED", None), ("PENDING_APPROVAL", None)):
            with patch.object(web_changes.web_audit_runner, "request_reaudit", return_value="STARTED") as req:
                self.assertEqual(web_changes.trigger_reaudit({"status": status, "request_id": 7}), expected)
            if expected:
                req.assert_called_once_with("Sau thay đổi #7")
            else:
                req.assert_not_called()

        with patch.object(web_changes.aws_config, "AUTO_REAUDIT_AFTER_CHANGE", False), \
             patch.object(web_changes.web_audit_runner, "request_reaudit") as req:
            self.assertIsNone(web_changes.trigger_reaudit({"status": "SUCCEEDED", "request_id": 7}))
        req.assert_not_called()

        # Lỗi khởi động kiểm toán không làm hỏng kết quả thực thi.
        with web_app.app.app_context(), \
             patch.object(web_changes.web_audit_runner, "request_reaudit", side_effect=RuntimeError("x")):
            self.assertEqual(web_changes.trigger_reaudit({"status": "SUCCEEDED", "request_id": 7}), "ERROR")


if __name__ == "__main__":
    unittest.main()
