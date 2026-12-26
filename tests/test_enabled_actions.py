"""Chi cac hanh dong trong config.ENABLED_ACTIONS duoc dung: giao dien khong hien,
backend tu choi tao/duyet/thuc thi hanh dong da tat."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aws_management import actions as A  # noqa: E402
from aws_management import config  # noqa: E402


EXPECTED = {
    "VPC_CREATE", "VPC_SET_DNS", "VPC_DELETE",
    "SUBNET_CREATE", "SUBNET_SET_PUBLIC_IP", "SUBNET_DELETE",
    "SG_CREATE", "SG_DELETE", "SG_AUTHORIZE_INGRESS", "SG_REVOKE_INGRESS",
    "SG_AUTHORIZE_EGRESS", "SG_REVOKE_EGRESS",
    "RT_DELETE_ROUTE", "NACL_DELETE_ENTRY", "IGW_DELETE", "NAT_DELETE", "EIP_RELEASE",
}


class EnabledActionsTests(unittest.TestCase):

    def test_enabled_set_is_exactly_expected(self):
        self.assertEqual(set(config.ENABLED_ACTIONS), EXPECTED)
        self.assertTrue(EXPECTED <= set(A.CATALOG))

    def test_ui_catalog_only_lists_enabled_actions(self):
        codes = {item["code"] for item in A.catalog_for_ui()}

        self.assertEqual(codes, EXPECTED)

    def test_disabled_action_is_rejected_by_backend(self):
        for code in set(A.CATALOG) - EXPECTED:
            with self.assertRaises(A.ActionValidationError, msg=code):
                A.get_action(code)

    def test_ai_remediation_actions_stay_enabled(self):
        # Luong "AI de xuat sua loi" tao yeu cau go rule Security Group.
        for code in ("SG_REVOKE_INGRESS", "SG_REVOKE_EGRESS"):
            self.assertEqual(A.get_action(code).code, code)


class StoredDisabledActionTests(unittest.TestCase):

    def test_request_with_disabled_action_gives_clear_409(self):
        from types import SimpleNamespace
        from aws_management import execution_engine as engine

        with self.assertRaises(engine.ChangeError) as caught:
            engine._stored_action(SimpleNamespace(ActionType="TAG_SET"))

        self.assertEqual(caught.exception.status_code, 409)
        self.assertIn("đã tắt", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
