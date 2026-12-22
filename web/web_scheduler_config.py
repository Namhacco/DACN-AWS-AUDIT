"""Module quản lý đọc, ghi và kiểm tra tính hợp lệ cấu hình lịch kiểm toán tự động."""

import json
import threading

from pathlib import Path
from uuid import uuid4


BASE_DIR = Path(__file__).resolve().parent.parent

CONFIG_DIR = BASE_DIR / "config"

CONFIG_FILE = CONFIG_DIR / "scheduler_config.json"

# Khóa tái nhập đảm bảo an toàn luồng khi đọc/ghi tệp cấu hình
LOCK = threading.RLock()

# Hai che do kiem toan tu dong, tach rieng:
# 1. after_change: chay kiem toan sau moi lan thuc thi thay doi len AWS.
# 2. enabled + mode: kiem toan dinh ky, "interval" (moi N phut) hoac "daily" (hang ngay luc hour:minute).
SCHEDULE_MODES = ("interval", "daily")
MIN_INTERVAL_MINUTES = 15
MAX_INTERVAL_MINUTES = 1440

DEFAULT_CONFIG = {
    "enabled": False,
    "mode": "interval",
    "interval_minutes": 60,
    "hour": 8,
    "minute": 0,
    "after_change": True,
    "timezone": "Asia/Ho_Chi_Minh"
}


# ==================================================
# KIEM TRA CAU HINH
# ==================================================

def validate_config(config):
    """Kiểm tra kiểu dữ liệu và giá trị hợp lệ của cấu hình lập lịch.

    Args:
        config (dict): Từ điển chứa enabled, hour, minute, timezone.

    Returns:
        dict: Cấu hình đã chuẩn hóa.
    """
    if not isinstance(config, dict):

        raise ValueError(
            "Cau hinh khong hop le."
        )

    enabled = config.get("enabled")

    hour = config.get("hour")

    minute = config.get("minute")

    timezone = config.get("timezone")

    # Tep cau hinh cu chi co enabled/hour/minute -> giu nguyen hanh vi cu (hang ngay).
    mode = config.get("mode", "daily")

    interval_minutes = config.get("interval_minutes", DEFAULT_CONFIG["interval_minutes"])

    after_change = config.get("after_change", True)

    # Dùng `type(...) is not bool/int` để tránh nhầm lẫn bool (là lớp con của int) với số nguyên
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

    if timezone != "Asia/Ho_Chi_Minh":

        raise ValueError(
            "Mui gio khong duoc ho tro."
        )

    if mode not in SCHEDULE_MODES:

        raise ValueError(
            "Che do kiem toan dinh ky khong hop le."
        )

    if (
        type(interval_minutes) is not int
        or not MIN_INTERVAL_MINUTES <= interval_minutes <= MAX_INTERVAL_MINUTES
    ):

        raise ValueError(
            f"Chu ky phai tu {MIN_INTERVAL_MINUTES} den {MAX_INTERVAL_MINUTES} phut."
        )

    if type(after_change) is not bool:

        raise ValueError(
            "Trang thai kiem toan sau thay doi khong hop le."
        )

    return {
        "enabled": enabled,
        "mode": mode,
        "interval_minutes": interval_minutes,
        "hour": hour,
        "minute": minute,
        "after_change": after_change,
        "timezone": timezone
    }


# ==================================================
# LUU CAU HINH
# ==================================================

def save_scheduler_config(config):
    """Kiểm tra và lưu cấu hình lịch kiểm toán ra tệp JSON theo cơ chế ghi nguyên tử (atomic write)."""
    validated = validate_config(config)

    with LOCK:

        CONFIG_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        # Ghi ra tệp tạm rồi replace để tránh hỏng file nếu xảy ra lỗi giữa chừng
        temp_file = CONFIG_DIR / (
            f"scheduler_config_{uuid4().hex}.tmp"
        )

        try:

            temp_file.write_text(
                json.dumps(
                    validated,
                    ensure_ascii=False,
                    indent=4
                ),
                encoding="utf-8"
            )

            temp_file.replace(CONFIG_FILE)

        finally:

            if temp_file.exists():

                temp_file.unlink()

        return validated.copy()


# ==================================================
# DOC CAU HINH
# ==================================================

def load_scheduler_config():
    """Đọc cấu hình lịch từ đĩa; tự động tạo tệp mặc định nếu chưa tồn tại."""
    with LOCK:

        if not CONFIG_FILE.exists():

            return save_scheduler_config(
                DEFAULT_CONFIG.copy()
            )

        try:

            config = json.loads(
                CONFIG_FILE.read_text(
                    encoding="utf-8-sig"
                )
            )

            return validate_config(config)

        except Exception as error:

            raise RuntimeError(
                "Khong the doc cau hinh "
                "lich kiem toan."
            ) from error