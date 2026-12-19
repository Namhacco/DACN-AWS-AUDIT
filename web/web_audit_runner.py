"""Module điều phối chạy pipeline kiểm toán AWS nền (7 bước) và theo dõi trạng thái tiến trình."""

import logging
import sys
import subprocess
import threading

from pathlib import Path
from datetime import datetime, timezone

from audit import algorithm_registry as registry
from audit.audit_snapshot_integrity import verify_snapshot
from database.import_snapshots import import_snapshot
from web.web_alerts import generate_alerts


BASE_DIR = Path(__file__).resolve().parent.parent
LOGGER = logging.getLogger(__name__)
HISTORY_DIR = BASE_DIR / "results" / "history" / "LIVE"

# 5 bước chạy qua subprocess trước khi import SQL Server (bước 6) và sinh cảnh báo (bước 7)
STEPS = [
    (
        "Thu thập dữ liệu AWS",
        "audit/run_live_audit.py",
        []
    ),
    (
        "Kiểm toán bảo mật",
        "audit/audit_live_network.py",
        []
    ),
    (
        "Phân tích AI",
        "ai/ai_structured_analysis.py",
        ["LIVE"]
    ),
    (
        "Kiểm chứng AI",
        "validate_ai_structured.py",
        ["LIVE"]
    ),
    (
        "Lưu Snapshot",
        "pipeline/save_audit_history.py",
        ["LIVE"]
    )
]


# Xac dinh cap phien ban kiem toan hop le.
def resolve_validator_version(
    engine_version,
    ai_validator_version=None
):
    """Xác định và kiểm tra cặp phiên bản (Audit Engine, AI Validator) được phép kết hợp."""
    if ai_validator_version is None:
        ai_validator_version = (
            registry.LATEST_VALIDATOR_VERSION
            if engine_version == registry.LATEST_ENGINE_VERSION
            else "2.1"
        )

    registry.require_supported(
        engine_version,
        ai_validator_version
    )

    return ai_validator_version


# Xay dung danh sach cac buoc cua pipeline.
def build_steps(
    engine_version="2.0",
    ai_validator_version=None
):
    """Tạo danh sách các bước thực thi kèm tham số dòng lệnh phù hợp với phiên bản engine/validator."""
    ai_validator_version = resolve_validator_version(
        engine_version,
        ai_validator_version
    )

    steps = []

    for name, script, args in STEPS:

        step_args = list(args)

        if script == "audit/audit_live_network.py":

            step_args.extend([
                "--engine-version",
                engine_version
            ])

        elif script == "validate_ai_structured.py":

            # Validator 3.x nằm trong package ai/ và được chạy bằng `python -m`.
            module = registry.VALIDATOR_MODULES[ai_validator_version]
            script = module.replace(".", "/") + ".py"

        elif script == "pipeline/save_audit_history.py":

            step_args.extend([
                engine_version,
                ai_validator_version
            ])

        steps.append((name, script, step_args))

    return steps


TOTAL_STEPS = len(STEPS) + 2

# Khóa bảo vệ biến trạng thái STATE được chia sẻ giữa luồng nền và HTTP polling
LOCK = threading.Lock()

STATE = {
    "status": "IDLE",
    "audit_engine_version": "2.0",
    "ai_validator_version": "2.1",
    "current_step": 0,
    "total_steps": TOTAL_STEPS,
    "progress": 0,
    "message": "Chưa chạy kiểm toán",
    "started_at": None,
    "finished_at": None,
    "run_id": None,
    "error": None,
    "database_status": "PENDING",
    "alert_status": "PENDING",
    "alert_count": 0,
    "alert_created_count": 0,
    # Nguồn kích hoạt phiên hiện tại (Thủ công / Lịch / Sau thay đổi #ID).
    "trigger": None,
    # Kiểm toán lại đang xếp hàng (gộp nhiều thay đổi liên tiếp thành 1 lần chạy).
    "pending_reaudit": None
}


# Lay thoi gian hien tai theo UTC.
def utc_now():
    """Trả về chuỗi thời gian hiện tại theo chuẩn ISO-8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


# Cap nhat trang thai voi khoa dong bo.
def update_state(**kwargs):
    """Cập nhật đồng bộ các trường trạng thái tiến trình kiểm toán dưới LOCK."""
    with LOCK:
        STATE.update(kwargs)


# Lay ban sao trang thai kiem toan.
def get_audit_status():
    """Trả về bản sao trạng thái kiểm toán hiện tại để phục vụ API polling."""
    with LOCK:
        return STATE.copy()


# Lay danh sach ma Snapshot hien co.
def get_snapshot_ids():
    """Liệt kê tập tên thư mục snapshot hiện có trong HISTORY_DIR (bỏ qua symlink)."""
    if not HISTORY_DIR.exists():
        return set()

    return {
        folder.name
        for folder in HISTORY_DIR.iterdir()
        if folder.is_dir() and not folder.is_symlink()
    }


# Thuc thi tuan tu bay buoc kiem toan.
def run_audit(
    engine_version="2.0",
    ai_validator_version=None
):
    """Thực thi tuần tự toàn bộ 7 bước kiểm toán: AWS -> Audit -> AI -> Snapshot -> SQL Server -> Alerts."""
    run_id = None
    database_status = "PENDING"
    alert_status = "PENDING"

    try:

        ai_validator_version = resolve_validator_version(
            engine_version,
            ai_validator_version
        )

        steps = build_steps(
            engine_version,
            ai_validator_version
        )

        update_state(
            audit_engine_version=engine_version,
            ai_validator_version=ai_validator_version
        )

        # Chụp danh sách snapshot trước khi chạy để phát hiện chính xác thư mục mới sinh ra
        old_snapshots = get_snapshot_ids()

        # ==========================================
        # 1 - 5. QUY TRINH KIEM TOAN AWS
        # ==========================================

        for index, (name, script, args) in enumerate(
            steps, start=1
        ):

            update_state(
                current_step=index,
                message=name,
                progress=int(
                    (index - 1) / TOTAL_STEPS * 100
                )
            )

            script_path = BASE_DIR / script

            if not script_path.is_file():
                raise RuntimeError(
                    f"Không tìm thấy module: {script}"
                )

            if script.startswith("ai/validate_ai_structured_v3"):

                # Chạy bằng `-m` để package import trong `ai/` hoạt động đúng
                command = [
                    sys.executable,
                    "-X",
                    "utf8",
                    "-m",
                    script[:-3].replace("/", "."),
                    *args
                ]

            else:

                command = [
                    sys.executable,
                    "-X",
                    "utf8",
                    str(script_path),
                    *args
                ]

            result = subprocess.run(
                command,
                cwd=BASE_DIR,
                timeout=7200
            )

            if result.returncode != 0:
                raise RuntimeError(
                    f"{name} thất bại. "
                    f"Exit code: {result.returncode}"
                )

            update_state(
                progress=int(
                    index / TOTAL_STEPS * 100
                )
            )

        # ==========================================
        # XAC DINH SNAPSHOT MOI
        # ==========================================

        new_snapshots = (
            get_snapshot_ids() - old_snapshots
        )

        if len(new_snapshots) != 1:
            raise RuntimeError(
                "Không xác định được duy nhất "
                "Snapshot mới."
            )

        run_id = next(iter(new_snapshots))

        snapshot_dir = HISTORY_DIR / run_id

        # Kiểm tra tính toàn vẹn snapshot và xác nhận đúng metadata phiên bản đã yêu cầu
        summary = verify_snapshot(
            snapshot_dir, "LIVE"
        )

        if summary.get(
            "audit_engine_version", "2.0"
        ) != engine_version:
            raise RuntimeError(
                "Snapshot audit engine version mismatch"
            )

        if summary.get(
            "ai_validator_version", "2.1"
        ) != ai_validator_version:
            raise RuntimeError(
                "Snapshot AI validator version mismatch"
            )

        # ==========================================
        # 6. LUU DU LIEU VAO SQL SERVER
        # ==========================================

        database_status = "RUNNING"

        update_state(
            current_step=6,
            message="Đang lưu dữ liệu vào SQL Server",
            run_id=run_id,
            database_status=database_status
        )

        try:

            imported = import_snapshot(snapshot_dir)

            if imported is not True:
                raise RuntimeError(
                    "Run ID đã tồn tại trong SQL Server. "
                    "Cần đối chiếu dữ liệu trước khi "
                    "xác nhận hoàn thành."
                )

            database_status = "SUCCESS"

            update_state(
                database_status=database_status,
                progress=int(6 / TOTAL_STEPS * 100)
            )

        except Exception as db_error:

            database_status = "FAILED"

            raise RuntimeError(
                "Snapshot đã được lưu thành công "
                "nhưng không thể xác nhận lưu SQL Server: "
                f"{db_error}"
            ) from db_error

        # ==========================================
        # 7. TAO CANH BAO BAO MAT
        # ==========================================

        alert_status = "RUNNING"

        update_state(
            current_step=7,
            message="Đang tạo cảnh báo bảo mật",
            alert_status=alert_status
        )

        try:

            alert_result = generate_alerts(run_id)

            if alert_result.get("status") != "SUCCESS":

                raise RuntimeError(
                    "Module cảnh báo không trả về SUCCESS."
                )

            if alert_result.get("run_id") != run_id:

                raise RuntimeError(
                    "Run ID cảnh báo không nhất quán."
                )

            eligible = alert_result["eligible_alerts"]
            created = alert_result["created_count"]
            existing = alert_result["existing_count"]

            if any(
                type(value) is not int or value < 0
                for value in (eligible, created, existing)
            ):

                raise RuntimeError(
                    "Số lượng cảnh báo không hợp lệ."
                )

            if created + existing != eligible:

                raise RuntimeError(
                    "Số lượng cảnh báo không nhất quán."
                )

            alert_status = "SUCCESS"

            update_state(
                alert_status=alert_status,
                alert_count=eligible,
                alert_created_count=created
            )

        except Exception as alert_error:

            alert_status = "FAILED"

            raise RuntimeError(
                "Snapshot và SQL Server đã được lưu "
                "thành công nhưng tạo cảnh báo thất bại: "
                f"{alert_error}"
            ) from alert_error

        # ==========================================
        # HOAN THANH KIEM TOAN
        # ==========================================

        update_state(
            status="SUCCESS",
            current_step=TOTAL_STEPS,
            progress=100,
            message=(
                "Kiểm toán hoàn thành. "
                "Đã lưu Snapshot, SQL Server "
                "và xử lý cảnh báo bảo mật."
            ),
            run_id=run_id,
            database_status=database_status,
            alert_status=alert_status,
            finished_at=utc_now()
        )

    except Exception as error:

        # Phân loại thông điệp lỗi theo giai đoạn bị thất bại gần nhất
        if alert_status == "FAILED":

            message = "Tạo cảnh báo bảo mật thất bại"

        elif database_status == "FAILED":

            message = "Lưu SQL Server thất bại"

        else:

            message = "Kiểm toán thất bại"

        update_state(
            status="FAILED",
            message=message,
            run_id=run_id,
            database_status=database_status,
            alert_status=alert_status,
            error=str(error),
            finished_at=utc_now()
        )


# Khoi tao luong nen va ngan chay trung phien.
def start_audit(
    engine_version="2.0",
    ai_validator_version=None,
    trigger="Thủ công"
):
    """Khởi chạy phiên kiểm toán trên luồng nền; trả về False nếu đang có phiên khác chạy."""
    ai_validator_version = resolve_validator_version(
        engine_version,
        ai_validator_version
    )

    with LOCK:

        if STATE["status"] == "RUNNING":
            return False

        STATE.update({
            "status": "RUNNING",
            "audit_engine_version": engine_version,
            "ai_validator_version": ai_validator_version,
            "current_step": 0,
            "total_steps": TOTAL_STEPS,
            "progress": 0,
            "message": "Đang khởi tạo kiểm toán",
            "started_at": utc_now(),
            "finished_at": None,
            "run_id": None,
            "error": None,
            "database_status": "PENDING",
            "alert_status": "PENDING",
            "alert_count": 0,
            "alert_created_count": 0,
            "trigger": trigger
        })

    worker = threading.Thread(
        target=run_audit_then_queued,
        args=(engine_version, ai_validator_version),
        daemon=True
    )

    try:

        worker.start()

    except Exception as error:

        update_state(
            status="FAILED",
            message="Không thể khởi tạo kiểm toán",
            error=str(error),
            finished_at=utc_now()
        )

        return False

    return True


# ==================================================
# KIỂM TOÁN LẠI SAU THAY ĐỔI AWS (GẦN THỜI GIAN THỰC)
# ==================================================

# Hàm gọi lại khi một phiên kiểm toán thành công (web_app đăng ký: kích hoạt Snapshot mới
# sau khi kiểm chứng toàn vẹn), để Findings cập nhật cả khi không ai mở trang theo dõi.
SUCCESS_HANDLERS = []


def register_success_handler(handler):
    if handler not in SUCCESS_HANDLERS:
        SUCCESS_HANDLERS.append(handler)


def notify_success():
    state = get_audit_status()
    if state["status"] != "SUCCESS" or not state.get("run_id"):
        return
    for handler in list(SUCCESS_HANDLERS):
        try:
            handler(state["run_id"])
        except Exception:
            LOGGER.exception("Audit success handler failed")


def run_audit_then_queued(engine_version, ai_validator_version):
    """Chạy phiên kiểm toán; xong thì chạy tiếp phiên kiểm toán lại đang xếp hàng (nếu có)."""
    try:
        run_audit(engine_version, ai_validator_version)
        notify_success()
    finally:
        with LOCK:
            queued = STATE.get("pending_reaudit")
            STATE["pending_reaudit"] = None

        if queued:
            start_audit(
                engine_version=registry.LATEST_ENGINE_VERSION,
                ai_validator_version=registry.LATEST_VALIDATOR_VERSION,
                trigger=queued
            )


def request_reaudit(reason):
    """
    Yêu cầu kiểm toán lại (Engine/Validator mới nhất) sau khi AWS thay đổi.

    Trả về "STARTED" nếu khởi động ngay, "QUEUED" nếu đang có phiên khác chạy
    (khi đó các yêu cầu liên tiếp được gộp thành đúng một lần chạy tiếp theo).
    """
    with LOCK:
        if STATE["status"] == "RUNNING":
            previous = STATE.get("pending_reaudit")
            STATE["pending_reaudit"] = (
                reason if not previous else f"{previous}, {reason.replace('Sau thay đổi ', '')}"
            )
            return "QUEUED"

    started = start_audit(
        engine_version=registry.LATEST_ENGINE_VERSION,
        ai_validator_version=registry.LATEST_VALIDATOR_VERSION,
        trigger=reason
    )

    if started:
        return "STARTED"

    # Một phiên khác vừa giành được khóa: xếp hàng thay vì bỏ qua.
    with LOCK:
        STATE["pending_reaudit"] = STATE.get("pending_reaudit") or reason
    return "QUEUED"
