"""Chế độ demo của Safety Check: nới luật mở ra Internet, tự hết hạn, chỉ ADMIN bật được."""

import json
import sys
import tempfile
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from aws_management import actions as A
from aws_management import safety, safety_mode

import test_phase1_access as phase1
from test_execution_engine import SG, FakeReader, sg_state, tcp_rule


SSH = {"group_id": SG, "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}


class TempState:

    def use_temp_state(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patcher = patch.object(safety_mode, "STATE_FILE", Path(folder.name) / "mode.json")
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_until(self, until):
        safety_mode.STATE_FILE.write_text(json.dumps({"until": until.isoformat()}), encoding="utf-8")


class SafetyDemoModeTests(TempState, unittest.TestCase):

    def setUp(self):
        self.use_temp_state()

    def check(self, params, **state):
        action = A.CATALOG["SG_AUTHORIZE_INGRESS"]
        reader = FakeReader({("security_group", SG): sg_state(**state)})
        return safety.run_safety_check(action, A.validate_params(action, params), reader=reader)

    def test_default_is_off_and_blocks(self):
        self.assertFalse(safety_mode.is_active())
        self.assertTrue(safety.blocked(self.check(SSH)))

    def test_active_turns_public_blocks_into_warnings(self):
        safety_mode.enable("admin")
        cases = {
            "PUBLIC_SENSITIVE_PORT": SSH,
            "PUBLIC_WIDE_PORT_RANGE": dict(SSH, from_port=8000, to_port=8100),
            "PUBLIC_ALL_TRAFFIC": {"group_id": SG, "protocol": "-1", "cidr": "0.0.0.0/0"},
        }
        for code, params in cases.items():
            report = self.check(params)
            self.assertEqual(report["result"], "WARN", code)
            self.assertIn(code, safety.warning_codes(report))

    def test_active_keeps_other_blocks(self):
        safety_mode.enable("admin")
        report = self.check(SSH, ingress=[tcp_rule(22, "0.0.0.0/0")])
        self.assertTrue(safety.blocked(report))

    def test_disable_expired_and_bad_file_are_off(self):
        safety_mode.enable("admin")
        self.assertFalse(safety_mode.disable()["active"])
        now = datetime.now(timezone.utc)
        for until in (now - timedelta(seconds=1), now + timedelta(days=30), datetime.now()):
            self.write_until(until)
            self.assertFalse(safety_mode.is_active(), until)
        for text in ("", "[]", "{bad", '{"until": 5}'):
            safety_mode.STATE_FILE.write_text(text, encoding="utf-8")
            self.assertFalse(safety_mode.is_active(), text)


class SafetyDemoModeApiTests(TempState, unittest.TestCase):

    URL = "/api/settings/safety-mode"

    def setUp(self):
        self.use_temp_state()
        base = next(c for c in vars(phase1).values()
                    if isinstance(c, type) and hasattr(c, "post_json"))
        self.web = base("post_json")
        self.web.setUp()
        self.addCleanup(self.web.doCleanups)

    def test_admin_toggles_and_is_logged(self):
        self.web.login("admin.test")
        response = self.web.post_json(self.URL, body={"active": True})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(safety_mode.is_active())
        self.assertIn("SAFETY_DEMO_MODE_ON", [a[0] for a in self.web.directory.activities])
        self.web.post_json(self.URL, body={"active": False})
        self.assertFalse(safety_mode.is_active())
        self.assertEqual(self.web.post_json(self.URL, body={"active": "yes"}).status_code, 400)

    def test_employee_denied(self):
        self.web.login("employee.test")
        self.assertEqual(self.web.post_json(self.URL, body={"active": True}).status_code, 403)
        self.assertFalse(safety_mode.is_active())


if __name__ == "__main__":
    unittest.main()
