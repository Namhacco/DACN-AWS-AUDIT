"""Pham vi quyen (Resource Type, Action Type, Resource ID) phai khop dung giua
form cap quyen va Execution Engine."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aws_management import actions as A  # noqa: E402
from aws_management import execution_engine as engine  # noqa: E402
from web.web_permissions import (  # noqa: E402
    EffectivePermissions, PermissionRule, normalize_scope
)

SG = "sg-0a1b2c3d4e5f60718"
VPC_A = "vpc-0aaa1111"
VPC_B = "vpc-0bbb2222"


def employee(*rules):
    return EffectivePermissions("EMPLOYEE", list(rules))


def allowed(perms, code, params):
    try:
        engine.authorize(perms, A.get_action(code), params)
        return True
    except engine.ChangeError:
        return False


class ResourceTypeScopeTests(unittest.TestCase):

    def test_form_value_matches_engine(self):
        perms = employee(PermissionRule("MANAGE_SECURITY_GROUPS", "ALLOW",
                                        resource_type="security_group"))

        self.assertTrue(allowed(perms, "SG_REVOKE_INGRESS", {"group_id": SG}))

    def test_old_stored_value_still_matches(self):
        # Quyen da cap truoc ban sua luu "SecurityGroup".
        perms = employee(PermissionRule("MANAGE_SECURITY_GROUPS", "ALLOW",
                                        resource_type="SecurityGroup"))

        self.assertTrue(allowed(perms, "SG_DELETE", {"group_id": SG}))

    def test_other_resource_type_is_refused(self):
        perms = employee(PermissionRule("MANAGE_VPC", "ALLOW", resource_type="subnet"))

        self.assertFalse(allowed(perms, "VPC_DELETE", {"vpc_id": VPC_A}))

    def test_normalize_scope_canonical_and_rejects_unknown(self):
        self.assertEqual(
            normalize_scope({"resource_type": "SecurityGroup"}, True)["resource_type"],
            "security_group"
        )

        with self.assertRaises(ValueError):
            normalize_scope({"resource_type": "Database"}, True)


class ActionTypeScopeTests(unittest.TestCase):

    def test_every_action_has_a_known_verb(self):
        for action in A.CATALOG.values():
            self.assertIn(A.action_verb(action), A.ACTION_VERBS, action.code)

        self.assertEqual(A.action_verb(A.CATALOG["SG_DELETE"]), "DELETE")
        self.assertEqual(A.action_verb(A.CATALOG["VPC_CREATE"]), "CREATE")
        self.assertEqual(A.action_verb(A.CATALOG["SG_REVOKE_INGRESS"]), "MODIFY")

    def test_verb_scope_allows_only_that_verb(self):
        perms = employee(PermissionRule("MANAGE_SECURITY_GROUPS", "ALLOW", action_type="DELETE"))

        self.assertTrue(allowed(perms, "SG_DELETE", {"group_id": SG}))
        self.assertFalse(allowed(perms, "SG_REVOKE_INGRESS", {"group_id": SG}))

    def test_action_code_scope_still_works(self):
        perms = employee(PermissionRule("MANAGE_SECURITY_GROUPS", "ALLOW",
                                        action_type="SG_REVOKE_INGRESS"))

        self.assertTrue(allowed(perms, "SG_REVOKE_INGRESS", {"group_id": SG}))
        self.assertFalse(allowed(perms, "SG_DELETE", {"group_id": SG}))

    def test_deny_by_verb_wins(self):
        perms = employee(PermissionRule("MANAGE_SECURITY_GROUPS", "ALLOW"),
                         PermissionRule("MANAGE_SECURITY_GROUPS", "DENY", action_type="DELETE"))

        self.assertFalse(allowed(perms, "SG_DELETE", {"group_id": SG}))
        self.assertTrue(allowed(perms, "SG_REVOKE_INGRESS", {"group_id": SG}))

    def test_normalize_scope_rejects_unknown_action_type(self):
        self.assertEqual(normalize_scope({"action_type": "DELETE"}, True)["action_type"], "DELETE")

        with self.assertRaises(ValueError):
            normalize_scope({"action_type": "DROP_TABLE"}, True)


class ResourceIdScopeTests(unittest.TestCase):

    def test_single_vpc_grant_cannot_create_new_vpc(self):
        perms = employee(PermissionRule("MANAGE_VPC", "ALLOW", resource_id=VPC_A))

        self.assertFalse(allowed(perms, "VPC_CREATE", {"cidr": "10.0.0.0/16", "name": "x"}))
        self.assertTrue(allowed(perms, "VPC_SET_DNS",
                                {"vpc_id": VPC_A, "attribute": "support", "enabled": True}))
        self.assertFalse(allowed(perms, "VPC_SET_DNS",
                                 {"vpc_id": VPC_B, "attribute": "support", "enabled": True}))

    def test_unscoped_grant_can_create(self):
        perms = employee(PermissionRule("MANAGE_VPC", "ALLOW"))

        self.assertTrue(allowed(perms, "VPC_CREATE", {"cidr": "10.0.0.0/16", "name": "x"}))

    def test_page_level_check_still_shows_scoped_grant(self):
        # Muc trang/menu (khong neu pham vi) van coi quyen co gioi han la co quyen.
        perms = employee(PermissionRule("MANAGE_VPC", "ALLOW", resource_id=VPC_A))

        self.assertTrue(perms.allows("MANAGE_VPC"))
        self.assertEqual({a["code"] for a in A.catalog_for_ui(lambda a: perms.allows(a.permission))},
                         {"VPC_CREATE", "VPC_SET_DNS", "VPC_DELETE"})


if __name__ == "__main__":
    unittest.main()
