"""Module quản lý bộ lập lịch kiểm toán AWS tự động bằng APScheduler chạy nền."""

import logging
import threading

from zoneinfo import ZoneInfo

from apscheduler.schedulers.background import (
    BackgroundScheduler
)

from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from audit import algorithm_registry as registry
from web.web_audit_runner import start_audit
from web.web_scheduler_config import load_scheduler_config


# Su dung mui gio Viet Nam cho lich kiem toan.
TIMEZONE = ZoneInfo("Asia/Ho_Chi_Minh")

JOB_ID = "aws_automatic_audit"

# Phien ban Engine mac dinh cua lich kiem toan.
SCHEDULED_ENGINE_VERSION = registry.LATEST_ENGINE_VERSION

# Phien ban AI Validator cua lich kiem toan.
SCHEDULED_VALIDATOR_VERSION = registry.LATEST_VALIDATOR_VERSION

LOGGER = logging.getLogger(__name__)

# RLock cho phép các hàm trong module gọi lồng nhau mà không bị deadlock
# Dong bo truy cap bo lap lich giua cac luong.
LOCK = threading.RLock()

scheduler = BackgroundScheduler(
    timezone=TIMEZONE,
    daemon=True
)


# Khoi dong phien kiem toan Engine 3.0 va Validator 3.0 theo lich.
def execute_scheduled_audit():
    """Hàm callback được APScheduler gọi khi đến giờ kiểm toán định kỳ."""
    started = start_audit(
        engine_version=SCHEDULED_ENGINE_VERSION,
        ai_validator_version=SCHEDULED_VALIDATOR_VERSION,
        trigger="Theo lịch"
    )

    if started:

        LOGGER.info(
            "Da khoi dong kiem toan AWS tu dong: "
            "Engine %s / Validator %s.",
            SCHEDULED_ENGINE_VERSION,
            SCHEDULED_VALIDATOR_VERSION
        )

    else:

        # Bỏ qua nếu đang có một phiên kiểm toán khác chạy song song
        LOGGER.warning(
            "Bo qua lich kiem toan: "
            "khong the khoi dong phien moi."
        )


# Khoi tao bo lap lich va nap cau hinh da luu.
def initialize_scheduler():
    """Khởi động BackgroundScheduler và nạp lịch chạy từ tệp cấu hình."""
    with LOCK:

        if scheduler.running:

            return get_scheduler_status()

        config = load_scheduler_config()

        # Khởi động ở trạng thái tạm dừng để thiết lập job xong mới resume
        # Khoi dong bo lap lich o trang thai tam dung.
        scheduler.start(paused=True)

        try:

            configure_schedule(
                enabled=config["enabled"],
                hour=config["hour"],
                minute=config["minute"],
                mode=config["mode"],
                interval_minutes=config["interval_minutes"]
            )

            # Cho phep lich hoat dong sau khi cau hinh thanh cong.
            scheduler.resume()

        except Exception:

            scheduler.shutdown(wait=False)

            raise

        return get_scheduler_status()


# Them, cap nhat hoac xoa lich kiem toan tu dong.
def configure_schedule(
    enabled,
    hour=8,
    minute=0,
    mode="daily",
    interval_minutes=60
):
    """Thêm, cập nhật hoặc gỡ bỏ cron job kiểm toán tự động theo cấu hình."""
    if type(enabled) is not bool:

        raise ValueError(
            "Trang thai enabled khong hop le."
        )

    if type(hour) is not int or not 0 <= hour <= 23:

        raise ValueError(
            "Gio phai nam trong khoang 0-23."
        )

    if type(minute) is not int or not 0 <= minute <= 59:

        raise ValueError(
            "Phut phai nam trong khoang 0-59."
        )

    if mode not in ("interval", "daily"):

        raise ValueError(
            "Che do kiem toan dinh ky khong hop le."
        )

    if type(interval_minutes) is not int or not 15 <= interval_minutes <= 1440:

        raise ValueError(
            "Chu ky phai tu 15 den 1440 phut."
        )

    trigger = (
        IntervalTrigger(minutes=interval_minutes, timezone=TIMEZONE)
        if mode == "interval"
        else CronTrigger(hour=hour, minute=minute, timezone=TIMEZONE)
    )

    with LOCK:

        if not scheduler.running:

            raise RuntimeError(
                "Scheduler chua duoc khoi tao."
            )

        if enabled:

            # Giới hạn max_instances=1 và coalesce=True để tránh chạy chồng chéo hoặc bù nhiều lần nếu trễ lịch
            # Dang ky tac vu kiem toan theo gio va phut da cau hinh.
            scheduler.add_job(
                execute_scheduled_audit,

                trigger=trigger,

                id=JOB_ID,

                name="AWS Automatic Security Audit",

                replace_existing=True,

                max_instances=1,

                coalesce=True,

                misfire_grace_time=60
            )

        else:

            if scheduler.get_job(JOB_ID):

                # Huy tac vu khi nguoi dung tat kiem toan tu dong.
                scheduler.remove_job(JOB_ID)

        return get_scheduler_status()


# Lay trang thai bo lap lich va thoi diem chay tiep theo.
def get_scheduler_status():
    """Trả về trạng thái hiện tại của scheduler, phiên bản thuật toán và thời điểm chạy tiếp theo."""
    with LOCK:

        job = scheduler.get_job(JOB_ID)

        next_run = (
            getattr(job, "next_run_time", None)
            if job else None
        )

        return {

            "scheduler_running": scheduler.running,

            "enabled": job is not None,

            "timezone": "Asia/Ho_Chi_Minh",

            "job_id": JOB_ID,

            "audit_engine_version":
                SCHEDULED_ENGINE_VERSION,

            "ai_validator_version":
                SCHEDULED_VALIDATOR_VERSION,

            "audit_ground_truth_version":
                SCHEDULED_ENGINE_VERSION,

            "ai_ground_truth_version":
                SCHEDULED_VALIDATOR_VERSION,

            "next_run_at": (
                next_run.isoformat()
                if next_run else None
            )
        }


# Dung bo lap lich khi ung dung web ket thuc.
def shutdown_scheduler():
    """Tắt BackgroundScheduler an toàn khi ứng dụng web dừng hoạt động."""
    with LOCK:

        if scheduler.running:

            scheduler.shutdown(wait=False)