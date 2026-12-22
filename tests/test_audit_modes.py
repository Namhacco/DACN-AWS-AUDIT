"""Hai kieu kiem toan tu dong: sau thay doi AWS (bat/tat) va dinh ky (moi N phut hoac hang ngay)."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apscheduler.schedulers.background import BackgroundScheduler  # noqa: E402
from apscheduler.triggers.cron import CronTrigger  # noqa: E402
from apscheduler.triggers.interval import IntervalTrigger  # noqa: E402

from web import web_changes, web_scheduler  # noqa: E402
from web.web_scheduler_config import validate_config  # noqa: E402

BASE = {"enabled": True, "hour": 8, "minute": 0, "timezone": "Asia/Ho_Chi_Minh"}


class ConfigTests(unittest.TestCase):

    def test_old_config_file_keeps_daily_behaviour(self):
        config = validate_config(dict(BASE))

        self.assertEqual(config["mode"], "daily")
        self.assertTrue(config["after_change"])
        self.assertEqual(config["interval_minutes"], 60)

    def test_interval_config(self):
        config = validate_config({**BASE, "mode": "interval", "interval_minutes": 30, "after_change": False})

        self.assertEqual((config["mode"], config["interval_minutes"], config["after_change"]),
                         ("interval", 30, False))

    def test_invalid_values_rejected(self):
        for bad in ({"interval_minutes": 5}, {"interval_minutes": 2000}, {"interval_minutes": True},
                    {"interval_minutes": "30"}, {"mode": "realtime"}, {"after_change": "yes"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_config({**BASE, **bad})


class ScheduleTests(unittest.TestCase):

    def setUp(self):
        self.scheduler = BackgroundScheduler(timezone=web_scheduler.TIMEZONE)
        self.scheduler.start(paused=True)
        patcher = patch.object(web_scheduler, "scheduler", self.scheduler)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.scheduler.shutdown, False)

    def job(self):
        return self.scheduler.get_job(web_scheduler.JOB_ID)

    def test_interval_mode_uses_interval_trigger(self):
        web_scheduler.configure_schedule(True, mode="interval", interval_minutes=30)

        self.assertIsInstance(self.job().trigger, IntervalTrigger)
        self.assertEqual(self.job().trigger.interval.total_seconds(), 30 * 60)

    def test_daily_mode_uses_cron_trigger(self):
        web_scheduler.configure_schedule(True, hour=20, minute=15, mode="daily")

        self.assertIsInstance(self.job().trigger, CronTrigger)

    def test_disable_removes_job(self):
        web_scheduler.configure_schedule(True, mode="interval", interval_minutes=15)
        web_scheduler.configure_schedule(False, mode="interval", interval_minutes=15)

        self.assertIsNone(self.job())

    def test_too_short_interval_rejected(self):
        with self.assertRaises(ValueError):
            web_scheduler.configure_schedule(True, mode="interval", interval_minutes=1)


class AfterChangeTests(unittest.TestCase):

    def run_trigger(self, after_change, status="SUCCEEDED"):
        config = validate_config({**BASE, "after_change": after_change})
        with patch.object(web_changes, "load_scheduler_config", return_value=config), \
             patch.object(web_changes.web_audit_runner, "request_reaudit", return_value="STARTED") as reaudit:
            result = web_changes.trigger_reaudit({"status": status, "request_id": 7})
        return result, reaudit

    def test_after_change_on_runs_audit(self):
        result, reaudit = self.run_trigger(True)

        self.assertEqual(result, "STARTED")
        reaudit.assert_called_once()

    def test_after_change_off_skips_audit(self):
        result, reaudit = self.run_trigger(False)

        self.assertIsNone(result)
        reaudit.assert_not_called()

    def test_failed_change_never_triggers_audit(self):
        result, reaudit = self.run_trigger(True, status="FAILED")

        self.assertIsNone(result)
        reaudit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
