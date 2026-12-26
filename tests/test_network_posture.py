"""Bộ quét tài nguyên mạng (audit.network_posture) và API tạo yêu cầu sửa."""

import copy
import sys
import unittest

from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from audit import network_posture as posture
from aws_management import actions as A
from web import web_changes

import test_phase1_access as phase1


H = "0123456789abcdef0"
VPC, EMPTY_VPC = "vpc-" + H, "vpc-1" + H[1:]
SUBNET, RTB, ACL = "subnet-" + H, "rtb-" + H, "acl-" + H
IGW, NAT, EIP, SG = "igw-" + H, "nat-" + H, "eipalloc-" + H, "sg-" + H


def nacl(number, action, low, high, cidr="0.0.0.0/0", protocol="6"):
    return {"rule_number": number, "egress": False, "protocol": protocol, "action": action,
            "cidr": cidr, "ports": None if protocol == "-1" else {"From": low, "To": high}}


def resources(**items):
    kinds = {k for _name, needs in posture.RULES.values() for k in needs}
    return {k: {"status": "OK", "items": copy.deepcopy(items.get(k, []))} for k in kinds}


BAD = dict(
    vpcs=[{"id": VPC, "cidr": "10.0.0.0/16"}, {"id": EMPTY_VPC, "cidr": "10.9.0.0/16"}],
    subnets=[{"id": SUBNET, "vpc_id": VPC, "cidr": "10.0.1.0/24", "map_public_ip": True}],
    route_tables=[{"id": RTB, "vpc_id": VPC, "main": True, "subnets": [], "routes": [
        {"destination": "0.0.0.0/0", "target": "igw-2" + H[1:], "state": "active", "origin": "CreateRoute"},
        {"destination": "172.16.0.0/16", "target": "nat-3" + H[1:], "state": "blackhole", "origin": "CreateRoute"}]}],
    network_acls=[{"id": ACL, "vpc_id": VPC, "is_default": False, "entries": [nacl(100, "allow", 22, 22)]}],
    internet_gateways=[{"id": IGW, "attachments": []}],
    nat_gateways=[{"id": NAT, "vpc_id": VPC, "state": "available"}],
    elastic_ips=[{"id": EIP, "public_ip": "3.3.3.3", "association_id": None}],
    security_groups=[{"id": SG, "name": "old", "vpc_id": VPC, "inbound": [], "outbound": []}],
)


class ScanTests(unittest.TestCase):

    def acl_findings(self, *entries, **extra):
        acl = {"id": ACL, "vpc_id": VPC, "is_default": False, "entries": list(entries), **extra}
        return posture.scan(resources(network_acls=[acl]))["findings"]

    def test_every_rule_detects_and_fix_is_valid_action(self):
        result = posture.scan(resources(**BAD))
        self.assertEqual({f["rule_id"] for f in result["findings"]}, set(posture.RULES))
        self.assertEqual(len({f["finding_id"] for f in result["findings"]}), len(result["findings"]))
        for item in result["findings"]:
            if item["fix"]:
                action = A.get_action(item["fix"]["action_type"])
                self.assertEqual(A.validate_params(action, item["fix"]["parameters"]), item["fix"]["parameters"])
            else:
                self.assertTrue(item["manual"])

    def test_clean_network_has_no_findings(self):
        self.assertEqual(posture.scan(resources())["findings"], [])

    def test_unreadable_type_is_skipped_not_passed(self):
        data = resources(**BAD)
        data["elastic_ips"] = {"status": "ACCESS_DENIED", "items": []}
        result = posture.scan(data)
        self.assertEqual([s["rule_id"] for s in result["skipped"]], ["EIP-001"])
        self.assertNotIn("EIP-001", [c["rule_id"] for c in result["checked"]])

    def test_nacl_first_match_wins(self):
        self.assertEqual(self.acl_findings(nacl(90, "deny", 22, 22), nacl(100, "allow", 22, 22)), [])
        self.assertEqual(len(self.acl_findings(nacl(110, "deny", 22, 22), nacl(100, "allow", 22, 22))), 1)

    def test_nacl_wide_or_default_is_not_auto_fixed(self):
        for entry in (nacl(100, "allow", 1024, 65535), nacl(100, "allow", 0, 0, protocol="-1")):
            self.assertIsNone(self.acl_findings(entry)[0]["fix"])
        self.assertEqual(self.acl_findings(nacl(100, "allow", 22, 22), is_default=True), [])

    def test_referenced_or_default_group_is_used(self):
        rule = {"groups": [SG]}
        groups = [{"id": SG, "name": "a", "inbound": [], "outbound": []},
                  {"id": "sg-9" + H[1:], "name": "default", "inbound": [rule], "outbound": []}]
        self.assertEqual(posture.scan(resources(security_groups=groups))["findings"], [])


def finding(rule_id):
    return next(f for f in posture.scan(resources(**BAD))["findings"] if f["rule_id"] == rule_id)


class ApiTests(unittest.TestCase):

    def setUp(self):
        base = next(c for c in vars(phase1).values() if isinstance(c, type) and hasattr(c, "post_json"))
        self.web = base("post_json")
        self.web.setUp()
        self.addCleanup(self.web.doCleanups)
        data = {"resources": resources(**BAD), "collection_completed_at": "2026-12-26T00:00:00+00:00"}
        self.start(patch.object(web_changes.inventory, "collect_inventory", return_value=data))
        self.create = self.start(patch.object(web_changes.engine, "create_request", return_value={"request_id": 7}))
        self.web.login("admin.test")

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def send(self, item, **extra):
        return self.web.post_json("/api/changes/from-posture",
                                  body={"finding_id": item, "justification": "Sửa theo kết quả quét", **extra})

    def test_scan(self):
        data = self.web.client.get("/api/infrastructure/posture").get_json()["data"]
        self.assertEqual(len(data["checked"]), len(posture.RULES))

    def test_request_uses_backend_fix_only(self):
        item = finding("EIP-001")
        response = self.send(item["finding_id"], action_type="VPC_DELETE", parameters={"vpc_id": VPC})
        self.assertEqual(response.status_code, 201)
        args, kwargs = self.create.call_args
        self.assertEqual(args[2:4], ("EIP_RELEASE", {"allocation_id": EIP}))
        self.assertEqual(kwargs, {"finding_id": item["finding_id"]})

    def test_stale_manual_and_bad_ids_create_nothing(self):
        self.assertEqual(self.send("0" * 64).status_code, 409)
        self.assertEqual(self.send(finding("RT-002")["finding_id"]).status_code, 409)
        self.assertEqual(self.send(None).status_code, 400)
        self.create.assert_not_called()


if __name__ == "__main__":
    unittest.main()
