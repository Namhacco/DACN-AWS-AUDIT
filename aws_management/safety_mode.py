"""Chế độ demo của Safety Check: tạm nới luật cấm mở rule Security Group ra Internet.

- Mặc định TẮT (Safety Check đầy đủ). ADMIN bật/tắt tại trang Cài đặt.
- Khi bật: các mã trong safety.DEMO_RELAXED_CODES chuyển từ BLOCK sang WARN. Yêu cầu vẫn phải
  được ADMIN phê duyệt và xác nhận cảnh báo; mọi luật khác giữ nguyên.
- Tự tắt sau DURATION_MINUTES. Tệp thiếu/hỏng/thời hạn bất thường -> coi như TẮT.
"""

import json

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4


STATE_FILE = Path(__file__).resolve().parent.parent / "config" / "safety_demo_mode.json"

DURATION_MINUTES = 120


def _now():
    return datetime.now(timezone.utc)


def _status(active, until=None, enabled_by=None):
    return {
        "active": active,
        "until": until.isoformat() if until else None,
        "enabled_by": enabled_by,
        "duration_minutes": DURATION_MINUTES
    }


def status():
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        until = datetime.fromisoformat(data["until"])
        now = _now()
        if now < until <= now + timedelta(minutes=DURATION_MINUTES):
            return _status(True, until, data.get("enabled_by"))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return _status(False)


def is_active():
    return status()["active"]


def enable(username):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    until = _now() + timedelta(minutes=DURATION_MINUTES)
    temp = STATE_FILE.with_name(f"{STATE_FILE.stem}_{uuid4().hex}.tmp")
    try:
        temp.write_text(json.dumps({"until": until.isoformat(), "enabled_by": username}), encoding="utf-8")
        temp.replace(STATE_FILE)
    finally:
        temp.unlink(missing_ok=True)
    return status()


def disable():
    STATE_FILE.unlink(missing_ok=True)
    return status()
