
import json
import re
import secrets
import os

from pathlib import Path
from datetime import timedelta

from flask import (
    Flask,
    render_template,
    jsonify,
    request,
    session,
    redirect,
    url_for,
    send_from_directory
)

from web.web_auth import (
    authenticate_user,
    change_password
)

from web.web_access import (
    SAFE_METHODS,
    can_view_project_resources,
    PUBLIC_ENDPOINTS,
    ENDPOINT_POLICY,
    PASSWORD_CHANGE_ENDPOINTS,
    profile_endpoint,
    csrf_valid,
    current_user,
    dashboard_endpoint,
    get_csrf_token,
    is_api_request,
    is_endpoint_allowed,
    json_error,
    log_activity,
    login_locked,
    client_ip,
    recent_activities,
    recent_logins,
    record_login,
    resolve_session_user,
    roles_required,
    same_origin_request,
    start_session
)

from flask import g

from web.web_permissions import (
    load_catalog,
    load_permissions
)

from web.web_admin import admin_bp
from audit import algorithm_registry
from audit.audit_snapshot_integrity import verify_snapshot

from database.web_database import (
    get_dashboard_data,
    validate_run_id
)

from datetime import datetime

from web.web_audit_runner import (
    register_success_handler as register_audit_success_handler,
    start_audit,
    get_audit_status
)

from web.web_baseline import baseline_bp

app = Flask(__name__)

app.register_blueprint(baseline_bp)

app.register_blueprint(admin_bp)

from web.web_changes import changes_bp
app.register_blueprint(changes_bp)

from web.web_avatar import avatar_bp
app.register_blueprint(avatar_bp)

# ==================================================
# AUTHENTICATION AND SESSION CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent


# Lay SECRET_KEY on dinh: bien moi truong, neu khong co thi doc/tao file
# instance/secret_key (khong dua vao source control). Tranh mat phien moi
# lan khoi dong lai nhu khi dung khoa ngau nhien.
def load_secret_key():

    key = os.environ.get("AWS_AUDIT_SECRET_KEY")

    if key:
        return key

    key_file = BASE_DIR / "instance" / "secret_key"

    if key_file.is_file():

        key = key_file.read_text(encoding="ascii").strip()

        if len(key) >= 64:
            return key

    key_file.parent.mkdir(exist_ok=True)

    key = secrets.token_hex(32)

    key_file.write_text(key, encoding="ascii")

    return key


app.config.update(

    SECRET_KEY=load_secret_key(),

    SESSION_COOKIE_NAME="aws_audit_session",

    SESSION_COOKIE_HTTPONLY=True,

    SESSION_COOKIE_SAMESITE="Lax",

    SESSION_COOKIE_SECURE=False,

    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),

    # Ung dung chi nhan JSON/form nho: chan request qua lon (1 MB).
    MAX_CONTENT_LENGTH=1024 * 1024,

    SESSION_REFRESH_EACH_REQUEST=False

)

HISTORY_DIR = BASE_DIR / "results" / "history" / "LIVE"

DEFAULT_RUN_ID = "20261209_131159_f702dc24"

ACTIVE_RUN_FILE = HISTORY_DIR / "web_active_run.json"

# ==================================================
# AUTHENTICATION AND ACCESS CONTROL
# ==================================================

# Giu ten ham cu de tuong thich voi template va module khac.
def validate_csrf_token():

    return csrf_valid()


# Chuyen huong ve Dashboard dung voi Role.
def redirect_to_dashboard(role):

    return redirect(url_for(dashboard_endpoint(role)))


# Dua token CSRF vao moi template (dung cho JS fetch).
from aws_management import config as aws_scope_config
from aws_management import safety_mode


@app.context_processor
def inject_security_context():

    permissions = getattr(g, "permissions", None)

    # Chi dung de an/hien menu; quyen thuc su kiem tra o backend.
    def can(code):
        return permissions is not None and permissions.allows(code)

    return {
        "csrf_token": get_csrf_token(),
        "current_user": current_user(),
        "can": can,
        # Pham vi AWS co dinh cua du an (khong phai bi mat) - hien o chan menu.
        "aws_scope": {
            "account_id": aws_scope_config.AWS_ACCOUNT_ID,
            "region": aws_scope_config.AWS_REGION
        }
    }


# ==================================================
# LOGIN
# ==================================================

# Xu ly dang nhap va khoi tao phien nguoi dung.
@app.route("/login", methods=["GET", "POST"])
def login():

    user = current_user()

    if user is not None:

        return redirect_to_dashboard(user["role"])

    error = None
    status_code = 200

    if request.method == "POST":

        if not csrf_valid():

            return render_template(
                "login.html",
                error="Phiên yêu cầu không hợp lệ. Vui lòng thử lại.",
                csrf_token=get_csrf_token()
            ), 400

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        clean_username = (
            username.strip()[:50]
            if isinstance(username, str)
            else ""
        )

        try:

            if login_locked(clean_username, client_ip()):

                record_login(clean_username, False, reason="LOCKED")

                error = (
                    "Đăng nhập sai quá nhiều lần. "
                    "Vui lòng thử lại sau 15 phút."
                )

                status_code = 429

            else:

                user = authenticate_user(username, password)

                if user is None:

                    record_login(
                        clean_username,
                        False,
                        reason="INVALID_CREDENTIALS"
                    )

                    error = "Tên đăng nhập hoặc mật khẩu không chính xác."

                    status_code = 401

                else:

                    start_session(user)

                    record_login(
                        user["username"],
                        True,
                        user_id=user["user_id"]
                    )

                    log_activity("LOGIN_SUCCESS", user=user, status_code=302)

                    if user.get("must_change_password"):
                        return redirect(url_for(profile_endpoint(user["role"])))

                    return redirect_to_dashboard(user["role"])

        except Exception:

            app.logger.exception("Authentication error")

            error = "Không thể đăng nhập. Vui lòng thử lại."

            status_code = 500

    return render_template(
        "login.html",
        error=error,
        csrf_token=get_csrf_token()
    ), status_code


# ==================================================
# LOGOUT
# ==================================================

# Huy phien dang nhap hien tai.
@app.route("/logout", methods=["POST"])
def logout():

    if not csrf_valid():

        return "Yêu cầu đăng xuất không hợp lệ.", 403

    log_activity("LOGOUT", status_code=302)

    session.clear()

    return redirect(url_for("login"))


# ==================================================
# CHANGE PASSWORD
# ==================================================

# Xu ly yeu cau thay doi mat khau.
@app.route("/api/auth/change-password", methods=["POST"])
def change_password_api():

    if not request.is_json:

        return json_error("Yêu cầu phải sử dụng JSON.", 415)

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):

        return json_error("Dữ liệu không hợp lệ.", 400)

    try:

        change_password(
            user_id=session["user_id"],
            current_password=payload.get(
                "current_password"
            ),
            new_password=payload.get(
                "new_password"
            ),
            confirm_password=payload.get(
                "confirm_password"
            )
        )

        log_activity("PASSWORD_CHANGED", status_code=200)

        session.clear()

        return jsonify({
            "status": "SUCCESS",
            "message": (
                "Đổi mật khẩu thành công. "
                "Vui lòng đăng nhập lại."
            ),
            "redirect": url_for("login")
        })

    except ValueError as error:

        log_activity(
            "PASSWORD_CHANGE_FAILED",
            details=str(error),
            status_code=400
        )

        return json_error(str(error), 400)

    except Exception:

        app.logger.exception(
            "Change password error"
        )

        return json_error("Không thể đổi mật khẩu.", 500)


# ==================================================
# PROTECT WEBSITE AND API
# ==================================================

# Tu choi truy cap: API tra JSON, trang Web tra trang loi 403.
def deny_access(reason):

    log_activity(
        "ACCESS_DENIED",
        details={"reason": reason, "endpoint": request.endpoint},
        status_code=403
    )

    if is_api_request():

        # Loi phien/nguon khong phai do thieu quyen: bao ro de nguoi dung tai lai trang.
        if reason in ("CSRF_INVALID", "ORIGIN_MISMATCH"):
            return json_error(
                "Phiên làm việc đã thay đổi (có thể bạn vừa đăng nhập ở tab khác). "
                "Hãy tải lại trang (F5) rồi thử lại.",
                403
            )

        return json_error(
            "Bạn không có quyền thực hiện chức năng này.",
            403
        )

    return render_template("errors/403.html"), 403


# Bieu tuong trang (trinh duyet tu xin /favicon.ico). Tep tinh, cong khai.
@app.route("/favicon.ico")
def favicon():
    return send_from_directory(
        BASE_DIR / "static", "favicon.svg",
        mimetype="image/svg+xml", max_age=86400
    )


# Kiem soat quyen truy cap website va API tren MOI request.
@app.before_request
def require_authentication():

    g.current_user = None

    if request.endpoint in PUBLIC_ENDPOINTS:

        # Form dang nhap van can nap phien hien tai de chuyen huong.
        if request.endpoint == "login" and session.get("user_id"):

            user, _ = resolve_session_user()

            if user is None:
                session.clear()

            g.current_user = user

        return None

    user, revoked_reason = resolve_session_user()

    if user is None:

        if revoked_reason:

            log_activity(
                "SESSION_REVOKED",
                details={"reason": revoked_reason},
                status_code=401,
                user={
                    "user_id": session.get("user_id"),
                    "username": session.get("username"),
                    "role": session.get("role")
                }
            )

        # Chi xoa phien khi phien CO tai khoan (bi thu hoi / het hieu luc).
        # Khach chua dang nhap giu nguyen CSRF token cua trang dang nhap:
        # request phu (vd. /favicon.ico) khong duoc lam hong form dang mo.
        if session.get("user_id") is not None:
            session.clear()

        if is_api_request():

            return json_error("Bạn chưa đăng nhập.", 401)

        return redirect(url_for("login"))

    g.current_user = user

    g.permissions = load_permissions(user["user_id"], user["role"])

    # Request thay doi du lieu: bat buoc dung nguon va co CSRF token.
    if request.method not in SAFE_METHODS:

        if not same_origin_request():

            return deny_access("ORIGIN_MISMATCH")

        if not csrf_valid():

            return deny_access("CSRF_INVALID")

    # Mat khau tam do Admin cap: bat buoc doi truoc khi dung he thong.
    if (
        user["must_change_password"]
        and request.endpoint not in PASSWORD_CHANGE_ENDPOINTS
    ):

        if is_api_request():

            return json_error(
                "Bạn phải đổi mật khẩu tạm trước khi tiếp tục.",
                403
            )

        return redirect(url_for(profile_endpoint(user["role"])))

    # Duong dan khong ton tai: 404, khong ghi nhat ky ACCESS_DENIED.
    if request.endpoint is None:

        if is_api_request():
            return json_error("Không tìm thấy chức năng yêu cầu.", 404)

        return "Không tìm thấy trang.", 404

    if is_endpoint_allowed(
        request.endpoint,
        request.path,
        user["role"],
        g.permissions
    ):
        return None

    # Trang danh rieng cua Role khac: chuyen ve Dashboard cua minh.
    if (
        request.method == "GET"
        and not is_api_request()
        and request.endpoint in ENDPOINT_POLICY
        and request.path.startswith(("/admin/", "/employee/"))
    ):

        log_activity(
            "ACCESS_DENIED",
            details={"reason": "ROLE_AREA", "endpoint": request.endpoint},
            status_code=302
        )

        return redirect_to_dashboard(user["role"])

    return deny_access("ENDPOINT_NOT_ALLOWED")


# Ghi nhat ky moi request thay doi du lieu da xu ly.
@app.after_request
def log_state_changing_request(response):

    if (
        request.method not in SAFE_METHODS
        and request.endpoint not in ("login", "logout", "change_password_api")
        and current_user() is not None
        and response.status_code != 403
        # API quan tri tu ghi nhat ky trong transaction khi thanh cong.
        and not (
            (request.endpoint or "").startswith("admin.")
            and response.status_code < 400
        )
    ):

        log_activity(
            "API_" + (request.endpoint or "unknown").upper(),
            status_code=response.status_code
        )

    return response


@app.errorhandler(401)
def handle_unauthorized(_error):

    if is_api_request():
        return json_error("Bạn chưa đăng nhập.", 401)

    return redirect(url_for("login"))


@app.errorhandler(403)
def handle_forbidden(_error):

    if is_api_request():
        return json_error("Bạn không có quyền thực hiện chức năng này.", 403)

    return render_template("errors/403.html"), 403

# ==================================================
# PREVENT CACHING OF PROTECTED DATA
# ==================================================

# Ngan trinh duyet luu cache du lieu bao mat.
@app.after_request
def protect_response_cache(response):

    if request.endpoint != "static":

        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, private"
        )

        response.headers["Pragma"] = "no-cache"

        response.headers["Expires"] = "0"

    # Header bao mat chung (Phase 7). setdefault: endpoint co CSP rieng
    # (vd. xem bao cao trong sandbox) giu nguyen chinh sach cua no.
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'"
    )

    return response

# Doi chieu phien ban Engine va AI Validator.
def verify_version_metadata(summary, data):

    expected = (
        summary.get("audit_engine_version", "2.0"),
        summary.get("ai_validator_version", "2.1")
    )

    if expected not in algorithm_registry.SUPPORTED_COMBINATIONS:
        raise ValueError(
            "Unsupported engine and validator combination"
        )

    actual = (
        data.get("audit_engine_version"),
        data.get("ai_validator_version")
    )

    if actual != expected:
        raise ValueError(
            "SQL and Snapshot version mismatch"
        )


# Doc du lieu tu file JSON.
def read_json(path):
    with open(path, "r", encoding="utf-8-sig") as file:
        return json.load(file)


# Lay ma phien kiem toan dang duoc su dung.
def get_active_run_id():

    if ACTIVE_RUN_FILE.exists():
        data = read_json(ACTIVE_RUN_FILE)
        return data["run_id"]

    return DEFAULT_RUN_ID


import threading as _threading
from uuid import uuid4 as _uuid4

# Worker kiem toan va cac request /api/audit/status co the cung kich hoat Snapshot moi:
# khoa + ten tep tam rieng de khong ghi de / bao loi PermissionError tren Windows.
ACTIVE_RUN_LOCK = _threading.Lock()


# Kiem chung va luu phien kiem toan hien tai.
def save_active_run_id(run_id):

    verify_snapshot(HISTORY_DIR / run_id, "LIVE")

    with ACTIVE_RUN_LOCK:

        temp_file = ACTIVE_RUN_FILE.with_name(
            f"web_active_run_{_uuid4().hex}.tmp"
        )

        try:

            temp_file.write_text(
                json.dumps({"run_id": run_id}, indent=4),
                encoding="utf-8"
            )

            temp_file.replace(ACTIVE_RUN_FILE)

        finally:

            if temp_file.exists():
                temp_file.unlink()


# Kiem toan nen (vd. tu dong sau thay doi AWS) xong -> kich hoat Snapshot moi
# (save_active_run_id van kiem chung toan ven Snapshot truoc khi kich hoat).
def activate_finished_run(run_id):
    if get_active_run_id() != run_id:
        save_active_run_id(run_id)


register_audit_success_handler(activate_finished_run)



# Doi chieu Snapshot va SQL Server cho Dashboard.
def load_dashboard_data():

    run_id = get_active_run_id()

    validate_run_id(run_id)

    snapshot_dir = HISTORY_DIR / run_id

    # Kiem chung Snapshot goc
    verify_snapshot(snapshot_dir, "LIVE")

    summary = read_json(
        snapshot_dir / "summary.json"
    )

    # Doc du lieu tu SQL Server
    data = get_dashboard_data(run_id)

    verify_version_metadata(summary, data)

    # Doi chieu SQL Server voi Snapshot
    expected = {
        "mode": summary["mode"],

        "run_id": summary["run_id"],

        "region": summary["scope"]["region"],

        "integrity": summary["integrity_check"],

        "resources": {
            "vpcs": summary["resource_counts"]["vpcs"],
            "security_groups":
                summary["resource_counts"]["security_groups"]
        },

        "audit": {
            "total_findings": summary["total_findings"],
            "severity": summary["severity_counts"]
        },

        "ai": {
            "pass": summary["ai_status_counts"]["PASS"],
            "review": summary["ai_status_counts"]["REVIEW"],
            "fail": summary["ai_status_counts"]["FAIL"],
            "pass_rate": summary["ai_pass_rate"],
            "overall_status": summary["ai_overall_status"]
        }
    }

    for key, value in expected.items():

        actual = data.get(key)

        if key == "audit":

            if not isinstance(actual, dict):
                raise ValueError("Invalid audit statistics")

            actual = {
                "total_findings": actual.get("total_findings"),
                "severity": actual.get("severity")
            }

        if actual != value:

            raise ValueError(
                f"Dữ liệu SQL Server không khớp "
                f"Snapshot tại trường: {key}"
            )

    engine_version = summary.get(
        "audit_engine_version", "2.0"
    )

    if engine_version not in ("2.0", "3.0"):
        raise ValueError("Unsupported audit engine version")

    if data.get("audit_engine_version") != engine_version:
        raise ValueError("Audit engine version mismatch")

    if engine_version == "2.0":

        for field in (
            "calculated_severity",
            "context_review_count",
            "risk_score_average",
            "risk_score_max"
        ):

            if field not in data["audit"]:
                raise ValueError(
                    f"Missing dashboard field: {field}"
                )

            if data["audit"][field] is not None:
                raise ValueError(
                    f"Unexpected legacy risk data: {field}"
                )

    sql_time = datetime.fromisoformat(
        data["collected_at"].replace("Z", "+00:00")
    )

    snapshot_time = datetime.fromisoformat(
        summary["collected_at_utc"]
    )

    if sql_time != snapshot_time:

        raise ValueError(
            "Thời gian thu thập dữ liệu không khớp."
        )

    data["snapshot_verified"] = True

    data["database_consistency"] = "PASS"

    return data




# Trang goc: chuyen huong theo Role cua tai khoan (lay tu SQL Server).
@app.route("/")
def index():
    return redirect_to_dashboard(current_user()["role"])


# Dashboard quan tri.
@app.route("/admin/dashboard")
@roles_required("ADMIN")
def admin_dashboard():
    return render_template("index.html")


# Dashboard nhan vien.
@app.route("/employee/dashboard")
@roles_required("EMPLOYEE")
def employee_dashboard():
    return render_template("employee/dashboard.html")


# Ho so ca nhan cua nhan vien.
@app.route("/employee/profile")
@roles_required("EMPLOYEE")
def employee_profile():
    return render_template("profile.html")


# Ho so ca nhan cua quan tri vien.
@app.route("/admin/profile")
@roles_required("ADMIN")
def admin_profile():
    return render_template("profile.html")


# Thong tin tai khoan hien tai, quyen duoc cap va lich su gan day.
@app.route("/api/me")
def me_api():

    user = current_user()

    try:

        return jsonify({
            "status": "SUCCESS",
            "data": {
                "user_id": user["user_id"],
                "username": user["username"],
                "full_name": user["full_name"],
                "role": user["role"],
                "must_change_password": user["must_change_password"],
                "features": [
                    item["name"]
                    for item in load_catalog()
                    if g.permissions.allows(item["code"])
                ],
                "recent_logins": recent_logins(user["user_id"]),
                "recent_activities": (
                    recent_activities(user["user_id"])
                    if g.permissions.allows("VIEW_AUDIT_LOGS")
                    else []
                )
            }
        })

    except Exception:

        app.logger.exception("Current user API error")

        return json_error("Không thể tải thông tin tài khoản.", 500)


# Cung cap du lieu thong ke tong quan.
@app.route("/api/dashboard")
def dashboard_api():

    try:
        data = load_dashboard_data()

        return jsonify({
            "status": "SUCCESS",
            "data": data
        })

    except Exception:
        app.logger.exception("Dashboard data error")

        return jsonify({
            "status": "ERROR",
            "message": "Không thể đọc hoặc kiểm chứng dữ liệu."
        }), 500


# Khoi dong quy trinh kiem toan AWS.
@app.route("/api/audit/start", methods=["POST"])
def audit_start_api():

    if not same_origin_request():
        return jsonify({
            "status": "ERROR",
            "message": "Nguồn yêu cầu không hợp lệ."
        }), 403

    if not request.is_json:
        return jsonify({
            "status": "ERROR",
            "message": "Yêu cầu phải sử dụng JSON."
        }), 415

    started = start_audit(
        engine_version=algorithm_registry.LATEST_ENGINE_VERSION,
        ai_validator_version=algorithm_registry.LATEST_VALIDATOR_VERSION
    )

    if not started:
        return jsonify({
            "status": "ERROR",
            "message": "Không thể khởi động phiên kiểm toán."
        }), 409

    return jsonify({
        "status": "SUCCESS",
        "message": "Đã khởi động kiểm toán AWS."
    }), 202


# Theo doi tien do kiem toan.
@app.route("/api/audit/status")
def audit_status_api():

    state = get_audit_status()

    if state["status"] == "SUCCESS":

        try:
            run_id = state["run_id"]

            if get_active_run_id() != run_id:
                save_active_run_id(run_id)

        except Exception:
            app.logger.exception("Snapshot activation error")

            return jsonify({
                "status": "ERROR",
                "message": "Không thể cập nhật Snapshot mới."
            }), 500

    return jsonify({
        "status": "SUCCESS",
        "data": state
    })



# Kiem chung va tra ve tai nguyen AWS.
@app.route("/api/resources")
def resources_api():

    if not can_view_project_resources(g.permissions):
        return json_error(
            "Quyền xem tài nguyên của bạn không bao gồm Account/Region của dự án.",
            403
        )

    try:

        from database.web_database import get_resources_data

        run_id = get_active_run_id()

        snapshot_dir = HISTORY_DIR / run_id

        summary = verify_snapshot(snapshot_dir, "LIVE")

        aws_data = read_json(
            snapshot_dir / "aws_network_data.json"
        )

        data = get_resources_data(run_id)

        verify_version_metadata(summary, data)

        expected_vpcs = sorted(
            aws_data["vpcs"],
            key=lambda item: item["VpcId"]
        )

        actual_vpcs = sorted(
            data["vpcs"],
            key=lambda item: item["VpcId"]
        )

        expected_groups = sorted(
            aws_data["security_groups"],
            key=lambda item: item["GroupId"]
        )

        actual_groups = sorted(
            data["security_groups"],
            key=lambda item: item["GroupId"]
        )

        if expected_vpcs != actual_vpcs:
            raise ValueError(
                "Dữ liệu VPC không khớp Snapshot."
            )

        if expected_groups != actual_groups:
            raise ValueError(
                "Dữ liệu Security Group không khớp Snapshot."
            )

        if (
            data["run_id"] != run_id
            or data["region"] != aws_data["region"]
        ):
            raise ValueError(
                "Thông tin phiên kiểm toán không nhất quán."
            )

        data["snapshot_verified"] = True
        data["database_consistency"] = "PASS"

        return jsonify({
            "status": "SUCCESS",
            "data": data
        })

    except Exception:

        app.logger.exception("AWS resources error")

        return jsonify({
            "status": "ERROR",
            "message": "Không thể tải hoặc kiểm chứng tài nguyên AWS."
        }), 500

# Hien thi trang tai nguyen AWS.
@app.route("/resources")
def resources_page():
    return render_template("resources.html")



# Doi chieu findings va ket qua AI voi SQL Server.
@app.route("/api/findings")
def findings_api():

    try:

        from database.web_database import get_findings_data

        run_id = get_active_run_id()

        snapshot_dir = HISTORY_DIR / run_id

        summary = verify_snapshot(snapshot_dir, "LIVE")

        engine_version = summary.get(
            "audit_engine_version", "2.0"
        )

        if engine_version not in ("2.0", "3.0"):
            raise ValueError("Unsupported audit engine version")

        data = get_findings_data(run_id)

        verify_version_metadata(summary, data)

        if data.get("audit_engine_version") != engine_version:
            raise ValueError("Audit engine version mismatch")

        findings = read_json(
            snapshot_dir / "network_audit_results.json"
        )

        ai_data = read_json(
            snapshot_dir / "ai_structured.json"
        )

        validation = read_json(
            snapshot_dir / "ai_structured_validation.json"
        )

        ai_index = {
            item["finding_id"]: item
            for item in ai_data["analyses"]
        }

        validation_index = {
            item["finding_id"]: item
            for item in validation["results"]
        }

        detail_fields = (
            "AuditEngineVersion",
            "GroundTruthVersion",
            "RuleName",
            "DetectionEvidence",
            "SecurityObjective",
            "RiskPolicy",
            "RiskAssessment",
            "RiskClassification",
            "PotentialImpact",
            "RemediationSteps",
            "VerificationCriteria",
            "Limitations",
            "References"
        )

        expected = {}

        for finding in findings:

            finding_id = finding["FindingId"]

            analysis = ai_index[finding_id]

            check = validation_index[finding_id]

            extended = {
                "ground_truth_version": None,
                "calculated_risk_score": None,
                "calculated_severity": None,
                "requires_context_review": None,
                "audit_details": None
            }

            if engine_version == "3.0":

                if finding["AuditEngineVersion"] != engine_version:
                    raise ValueError("Finding engine version mismatch")

                if finding["GroundTruthVersion"] != "3.0":
                    raise ValueError("Ground Truth version mismatch")

                assessment = finding["RiskAssessment"]
                classification = finding["RiskClassification"]

                extended = {
                    "ground_truth_version":
                        finding["GroundTruthVersion"],

                    "calculated_risk_score":
                        assessment["score"],

                    "calculated_severity":
                        classification["score_severity"],

                    "requires_context_review":
                        classification["requires_context_review"],

                    "audit_details": {
                        field: finding[field]
                        for field in detail_fields
                    }
                }

            expected[finding_id] = {
                **extended,

                "finding_id": finding_id,
                "rule_id": finding["RuleId"],
                "group_id": finding["GroupId"],
                "group_name": finding["GroupName"],
                "vpc_id": finding["VpcId"],
                "direction": finding["Direction"],
                "protocol": finding["Protocol"],
                "port": finding["Port"],
                "from_port": finding["FromPort"],
                "to_port": finding["ToPort"],
                "service": finding["Service"],
                "severity": finding["Severity"],
                "risk_score": finding["RiskScore"],
                "sources": finding["Sources"],
                "issue": finding["Issue"],

                "ai": {

                    "cause": analysis["cause"],
                    "risk": analysis["risk"],

                    "recommendation":
                        analysis["recommendation"],

                    "status": check["status"],
                    "reasons": check["reasons"]
                }
            }

        actual = {
            item["finding_id"]: item
            for item in data["findings"]
        }

        if len(actual) != len(data["findings"]):
            raise ValueError("Duplicate Finding ID")

        if actual != expected:

            raise ValueError(
                "Du lieu SQL Server khong khop Snapshot."
            )

        if len(actual) != data["total_findings"]:

            raise ValueError(
                "So luong phat hien khong nhat quan."
            )

        expected_summary = {

            "run_id": run_id,
            "mode": "LIVE",
            "integrity": "PASS",
            "total_findings": len(findings),
            "ai_pass": validation["pass"],
            "ai_review": validation["review"],
            "ai_fail": validation["fail"],
            "ai_pass_rate": validation["pass_rate"]
        }

        for key, value in expected_summary.items():

            if data.get(key) != value:

                raise ValueError(
                    f"Du lieu khong khop tai: {key}"
                )

        if findings:

            if data["model"] != ai_data["model"]:

                raise ValueError(
                    "Mo hinh AI khong nhat quan."
                )

        else:

            data["model"] = ai_data["model"]

        data["snapshot_verified"] = True

        data["database_consistency"] = "PASS"

        return jsonify({

            "status": "SUCCESS",

            "data": data
        })

    except Exception:

        app.logger.exception("Findings API error")

        return jsonify({

            "status": "ERROR",

            "message":
                "Không thể tải hoặc kiểm chứng kết quả kiểm toán."

        }), 500

# Hien thi cac phat hien bao mat.
@app.route("/findings")
def findings_page():
    return render_template("findings.html")


# Hien thi ket qua chan doan AI.
@app.route("/diagnosis")
def diagnosis_page():
    return render_template("diagnosis.html")



# ============================================================
# AUDIT HISTORY
# ============================================================

RUN_ID_PATTERN = re.compile(
    r"^[0-9]{8}_[0-9]{6}_[0-9a-f]{8}$"
)


# Tong hop va kiem chung lich su kiem toan.
@app.route("/api/history")
def load_history_data():

    from database.web_database import get_history_data

    from datetime import datetime

    active_run_id = get_active_run_id()

    sql_records = get_history_data()

    sql_index = {
        item["run_id"]: item
        for item in sql_records
    }

    if len(sql_index) != len(sql_records):

        raise ValueError(
            "Run ID trong SQL Server bi trung lap."
        )

    snapshots = []

    folder_index = {
        folder.name: folder
        for folder in HISTORY_DIR.iterdir()
        if folder.is_dir()
        and not folder.is_symlink()
        and RUN_ID_PATTERN.fullmatch(folder.name)
    }

    all_run_ids = sorted(
        set(folder_index) | set(sql_index),
        reverse=True
    )

    for run_id in all_run_ids:

        record = {
            "run_id": run_id,
            "is_active": run_id == active_run_id,
            "integrity": "UNVERIFIED",
            "selectable": False
        }

        try:

            folder = folder_index.get(run_id)

            if folder is None:

                raise ValueError(
                    "Khong tim thay Snapshot goc."
                )

            summary = read_json(
                folder / "summary.json"
            )

            if summary.get("schema_version") != "2.0":

                if run_id in sql_index:

                    raise ValueError(
                        "Snapshot LEGACY co du lieu SQL."
                    )

                record.update({
                    "snapshot_status": "LEGACY",
                    "source": "LEGACY_SNAPSHOT",
                    "message": (
                        "Snapshot phiên bản cũ, "
                        "chưa được kiểm chứng theo chuẩn 2.0."
                    )
                })

                snapshots.append(record)

                continue

            summary = verify_snapshot(
                folder, "LIVE"
            )

            if run_id not in sql_index:

                raise ValueError(
                    "Snapshot chua duoc luu vao SQL Server."
                )

            data = sql_index[run_id]

            verify_version_metadata(summary, data)

            expected = {

                "run_id": summary["run_id"],

                "schema_version":
                    summary["schema_version"],

                "snapshot_status":
                    summary["snapshot_status"],

                "integrity": "PASS",

                "region":
                    summary["scope"]["region"],

                "total_vpcs":
                    summary["resource_counts"]["vpcs"],

                "total_security_groups":
                    summary["resource_counts"][
                        "security_groups"
                    ],

                "total_findings":
                    summary["total_findings"],

                "severity":
                    summary["severity_counts"],

                "ai":
                    summary["ai_status_counts"],

                "ai_pass_rate":
                    summary["ai_pass_rate"],

                "ai_overall_status":
                    summary["ai_overall_status"]
            }

            for key, value in expected.items():

                if data.get(key) != value:

                    raise ValueError(
                        f"SQL khong khop Snapshot: {key}"
                    )

            time_fields = {
                "saved_at": "saved_at_utc",
                "collected_at": "collected_at_utc"
            }

            for sql_key, snapshot_key in time_fields.items():

                sql_time = datetime.fromisoformat(
                    data[sql_key].replace("Z", "+00:00")
                )

                snapshot_time = datetime.fromisoformat(
                    summary[snapshot_key].replace(
                        "Z", "+00:00"
                    )
                )

                if sql_time != snapshot_time:

                    raise ValueError(
                        f"Thoi gian khong khop: {sql_key}"
                    )

            record.update(data)

            record.update({
                "selectable": True,
                "snapshot_verified": True,
                "database_consistency": "PASS"
            })

        except Exception:

            app.logger.exception(
                "History verification error: %s",
                run_id
            )

            record.update({

                "snapshot_status": "INVALID",

                "integrity": "FAIL",

                "selectable": False,

                "snapshot_verified": False,

                "database_consistency": "UNVERIFIED",

                "message": (
                    "Không thể kiểm chứng Snapshot "
                    "hoặc đối chiếu dữ liệu SQL Server."
                )
            })

        snapshots.append(record)

    verified_count = sum(
        item["integrity"] == "PASS"
        for item in snapshots
    )

    legacy_count = sum(
        item["snapshot_status"] == "LEGACY"
        for item in snapshots
    )

    invalid_count = sum(
        item["snapshot_status"] == "INVALID"
        for item in snapshots
    )

    return {

        "mode": "LIVE",

        "source": "SQL_SERVER",

        "active_run_id": active_run_id,

        "total_snapshots": len(snapshots),

        "verified_count": verified_count,

        "legacy_count": legacy_count,

        "invalid_count": invalid_count,

        "snapshots": snapshots
    }

# Hien thi trang lich su kiem toan.
@app.route("/history")
def history_page():

    return render_template("history.html")

# ==================================================
# RE-AUDIT API
# ==================================================

from web.web_reaudit import compare_sql


# So sanh hai phien kiem toan.
@app.route("/api/reaudit/compare", methods=["POST"])
def reaudit_compare_api():

    if not same_origin_request():

        return jsonify({
            "status": "ERROR",
            "message": "Nguồn yêu cầu không hợp lệ."
        }), 403

    if not request.is_json:

        return jsonify({
            "status": "ERROR",
            "message": "Yêu cầu phải sử dụng JSON."
        }), 415

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):

        return jsonify({
            "status": "ERROR",
            "message": "Dữ liệu yêu cầu không hợp lệ."
        }), 400

    old_run_id = payload.get("old_run_id")
    new_run_id = payload.get("new_run_id")

    if (
        not isinstance(old_run_id, str)
        or not isinstance(new_run_id, str)
        or not old_run_id
        or not new_run_id
    ):

        return jsonify({
            "status": "ERROR",
            "message": "Phải chọn đầy đủ hai phiên kiểm toán."
        }), 400

    if old_run_id == new_run_id:

        return jsonify({
            "status": "ERROR",
            "message": "Không thể so sánh cùng một phiên."
        }), 400

    try:

        result = compare_sql(
    old_run_id,
    new_run_id
)

        return jsonify({
            "status": "SUCCESS",
            "data": result
        })

    except ValueError as error:

        return jsonify({
            "status": "ERROR",
            "message": str(error)
        }), 400

    except Exception:

        app.logger.exception("Re-audit comparison error")

        return jsonify({
            "status": "ERROR",
            "message": "Không thể thực hiện so sánh Snapshot."
        }), 500

from reporting.web_reaudit_pdf import generate_reaudit_pdf


# Tao bao cao PDF tai kiem toan.
@app.route("/api/reaudit/pdf", methods=["POST"])
def reaudit_pdf_api():

    if not same_origin_request():
        return jsonify({
            "status": "ERROR",
            "message": "Nguồn yêu cầu không hợp lệ."
        }), 403

    if not request.is_json:
        return jsonify({
            "status": "ERROR",
            "message": "Yêu cầu phải sử dụng JSON."
        }), 415

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify({
            "status": "ERROR",
            "message": "Dữ liệu không hợp lệ."
        }), 400

    old_run_id = payload.get("old_run_id")
    new_run_id = payload.get("new_run_id")

    if (
        not isinstance(old_run_id, str)
        or not isinstance(new_run_id, str)
        or not RUN_ID_PATTERN.fullmatch(old_run_id)
        or not RUN_ID_PATTERN.fullmatch(new_run_id)
        or old_run_id == new_run_id
    ):
        return jsonify({
            "status": "ERROR",
            "message": "Hai phiên kiểm toán không hợp lệ."
        }), 400

    try:

        pdf_buffer = generate_reaudit_pdf(
            old_run_id,
            new_run_id
        )

        response = send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=(
                f"AWS_Reaudit_{old_run_id}"
                f"_to_{new_run_id}.pdf"
            ),
            max_age=0
        )

        response.headers["Cache-Control"] = "no-store"

        response.headers["X-Content-Type-Options"] = "nosniff"

        return response

    except ValueError as error:

        return jsonify({
            "status": "ERROR",
            "message": str(error)
        }), 400

    except Exception:

        app.logger.exception("Reaudit PDF error")

        return jsonify({
            "status": "ERROR",
            "message": "Không thể tạo báo cáo tái kiểm toán PDF."
        }), 500

# Hien thi trang tai kiem toan.
@app.route("/reaudit")
def reaudit_page():
    return render_template("reaudit.html")

# ==================================================
# AUDIT REPORTS
# ==================================================

from flask import send_file, abort, url_for


# Lay danh sach bao cao da duoc kiem chung.
@app.route("/api/reports")
def reports_api():

    try:

        history = load_history_data()

        reports = []

        for item in history["snapshots"]:

            if item["integrity"] != "PASS":
                continue

            if not item["selectable"]:
                continue

            run_id = item["run_id"]

            report_path = (
                HISTORY_DIR
                / run_id
                / "structured_security_report.html"
            )

            if not report_path.is_file():
                continue

            if report_path.is_symlink():
                continue

            reports.append({

                "run_id": run_id,

                "region": item["region"],

                "audit_engine_version":
                    item["audit_engine_version"],

                "ai_validator_version":
                    item["ai_validator_version"],

                "saved_at": item["saved_at"],

                "collected_at": item["collected_at"],

                "total_vpcs": item["total_vpcs"],

                "total_security_groups":
                    item["total_security_groups"],

                "total_findings":
                    item["total_findings"],

                "severity": item["severity"],

                "ai_pass_rate":
                    item["ai_pass_rate"],

                "integrity": "PASS",

                "is_active": item["is_active"],

                "file_size": report_path.stat().st_size,

                "view_url": url_for(
                    "report_view",
                    run_id=run_id
                ),

                "download_url": url_for(
                    "report_download",
                    run_id=run_id
                )

            })

        return jsonify({

            "status": "SUCCESS",

            "data": {

                "mode": "LIVE",

                "active_run_id":
                    history["active_run_id"],

                "total_reports": len(reports),

                "reports": reports

            }

        })

    except Exception:

        app.logger.exception("Reports API error")

        return jsonify({

            "status": "ERROR",

            "message": "Không thể tải danh sách báo cáo."

        }), 500


# Kiem tra tinh toan ven truoc khi cung cap bao cao.
def get_verified_report(run_id):

    from pipeline.compare_audit_history import (
        load_verified_snapshot
    )

    from web.web_reaudit import (
        verify_sql_snapshot
    )

    if not RUN_ID_PATTERN.fullmatch(run_id):
        abort(400)

    snapshot_dir = HISTORY_DIR / run_id

    if (
        not snapshot_dir.is_dir()
        or snapshot_dir.is_symlink()
        or snapshot_dir.resolve().parent
            != HISTORY_DIR.resolve()
    ):
        abort(404)

    try:

        # Kiem chung tinh toan ven Snapshot
        snapshot = load_verified_snapshot(
            snapshot_dir,
            "LIVE"
        )

        # Doi chieu du lieu voi SQL Server
        verify_sql_snapshot(snapshot)

    except Exception:

        app.logger.exception(
            "Report verification error: %s",
            run_id
        )

        abort(
            409,
            description=(
                "Snapshot chưa được kiểm chứng "
                "hoặc dữ liệu không nhất quán "
                "với SQL Server."
            )
        )

    report_path = (
        snapshot_dir
        / "structured_security_report.html"
    )

    if (
        not report_path.is_file()
        or report_path.is_symlink()
    ):
        abort(404)

    return report_path
# Hien thi bao cao HTML.
@app.route("/reports/<run_id>/view")
def report_view(run_id):

    report_path = get_verified_report(run_id)

    response = send_file(
        report_path,
        mimetype="text/html",
        as_attachment=False,
        max_age=0
    )

    response.headers["Cache-Control"] = "no-store"

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["Content-Security-Policy"] = (
        "sandbox; default-src 'none'; "
        "style-src 'unsafe-inline'; img-src data:"
    )

    return response


# Cung cap file bao cao HTML.
@app.route("/reports/<run_id>/download")
def report_download(run_id):

    report_path = get_verified_report(run_id)

    response = send_file(
        report_path,
        mimetype="text/html",
        as_attachment=True,
        download_name=f"AWS_Audit_Report_{run_id}.html",
        max_age=0
    )

    response.headers["Cache-Control"] = "no-store"

    return response
# Tao va cung cap bao cao PDF.
@app.route("/reports/<run_id>/pdf")
def report_pdf(run_id):

    from reporting.web_pdf_report import generate_pdf

    # Kiem tra Snapshot va SQL Server
    report_path = get_verified_report(run_id)

    try:

        pdf_buffer = generate_pdf(
            report_path.parent
        )

    except Exception:

        app.logger.exception(
            "PDF generation error: %s",
            run_id
        )

        abort(
            500,
            description="Không thể tạo báo cáo PDF."
        )

    response = send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"AWS_Audit_Report_{run_id}.pdf",
        max_age=0
    )

    response.headers["Cache-Control"] = "no-store"

    response.headers["X-Content-Type-Options"] = (
        "nosniff"
    )

    return response

# Hien thi trang quan ly bao cao.
@app.route("/reports")
def reports_page():

    return render_template("reports.html")

from web.web_system_settings import get_system_settings


# Cung cap thong tin cau hinh he thong.
@app.route("/api/settings")
def settings_api():

    try:

        data = get_system_settings()

        return jsonify({
            "status": "SUCCESS",
            "data": data
        })

    except Exception:

        app.logger.exception("System settings error")

        return jsonify({
            "status": "ERROR",
            "message": "Không thể tải cấu hình hệ thống."
        }), 500


# Hien thi trang cai dat.
@app.route("/settings")
def settings_page():

    return render_template("settings.html")


# Che do demo cua Safety Check (chi ADMIN, tu tat sau thoi han).
@app.route("/api/settings/safety-mode", methods=["GET"])
def safety_mode_api():

    return jsonify({"status": "SUCCESS", "data": safety_mode.status()})


@app.route("/api/settings/safety-mode", methods=["POST"])
def safety_mode_update_api():

    if not same_origin_request():
        return json_error("Nguồn yêu cầu không hợp lệ.", 403)

    payload = request.get_json(silent=True)
    active = payload.get("active") if isinstance(payload, dict) else None

    if type(active) is not bool:
        return json_error("Trạng thái chế độ demo không hợp lệ.", 400)

    try:
        data = (
            safety_mode.enable(current_user()["username"])
            if active else safety_mode.disable()
        )
    except OSError:
        app.logger.exception("Safety demo mode error")
        return json_error("Không thể lưu chế độ demo.", 500)

    log_activity(
        "SAFETY_DEMO_MODE_ON" if active else "SAFETY_DEMO_MODE_OFF",
        details={"until": data["until"]},
        status_code=200
    )

    return jsonify({
        "status": "SUCCESS",
        "message": (
            "Đã bật chế độ demo." if active
            else "Đã tắt chế độ demo. Safety Check hoạt động đầy đủ."
        ),
        "data": data
    })

# ==================================================
# AUTOMATIC AUDIT SCHEDULER
# ==================================================

from threading import RLock

from web.web_scheduler import (
    initialize_scheduler,
    shutdown_scheduler,
    get_scheduler_status,
    configure_schedule
)

from web.web_scheduler_config import (
    load_scheduler_config,
    save_scheduler_config,
    validate_config
)

SCHEDULER_UPDATE_LOCK = RLock()


# Lay trang thai lich kiem toan tu dong.
@app.route("/api/scheduler", methods=["GET"])
def scheduler_status_api():

    try:

        config = load_scheduler_config()

        status = get_scheduler_status()

        return jsonify({
            "status": "SUCCESS",
            "data": {
                "config": config,
                "scheduler": status
            }
        })

    except Exception:

        app.logger.exception(
            "Scheduler status error"
        )

        return jsonify({
            "status": "ERROR",
            "message": "Không thể tải trạng thái lập lịch."
        }), 500

# Cap nhat lich va khoi phuc cau hinh neu co loi.
@app.route("/api/scheduler", methods=["POST"])
def scheduler_update_api():

    if not same_origin_request():

        return jsonify({
            "status": "ERROR",
            "message": "Nguồn yêu cầu không hợp lệ."
        }), 403

    if not request.is_json:

        return jsonify({
            "status": "ERROR",
            "message": "Yêu cầu phải sử dụng JSON."
        }), 415

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):

        return jsonify({
            "status": "ERROR",
            "message": "Cấu hình không hợp lệ."
        }), 400

    try:

        new_config = validate_config({
            "enabled": payload.get("enabled"),
            "mode": payload.get("mode", "daily"),
            "interval_minutes": payload.get("interval_minutes", 60),
            "hour": payload.get("hour"),
            "minute": payload.get("minute"),
            "after_change": payload.get("after_change", True),
            "timezone": "Asia/Ho_Chi_Minh"
        })

    except ValueError as error:

        return jsonify({
            "status": "ERROR",
            "message": str(error)
        }), 400

    with SCHEDULER_UPDATE_LOCK:

        try:

            old_config = load_scheduler_config()

            if not get_scheduler_status()["scheduler_running"]:

                raise RuntimeError(
                    "Scheduler chưa được khởi tạo."
                )

            try:

                configure_schedule(
                    enabled=new_config["enabled"],
                    hour=new_config["hour"],
                    minute=new_config["minute"],
                    mode=new_config["mode"],
                    interval_minutes=new_config["interval_minutes"]
                )

                saved_config = save_scheduler_config(
                    new_config
                )

            except Exception:

                configure_schedule(
                    enabled=old_config["enabled"],
                    hour=old_config["hour"],
                    minute=old_config["minute"],
                    mode=old_config["mode"],
                    interval_minutes=old_config["interval_minutes"]
                )

                raise

            return jsonify({
                "status": "SUCCESS",
                "message": "Đã lưu cài đặt kiểm toán tự động.",
                "data": {
                    "config": saved_config,
                    "scheduler": get_scheduler_status()
                }
            })

        except Exception:

            app.logger.exception(
                "Scheduler update error"
            )

            return jsonify({
                "status": "ERROR",
                "message": "Không thể cập nhật lịch kiểm toán."
            }), 500


# ==================================================
# SECURITY ALERTS API
# ==================================================

from web.web_alerts import (
    get_alerts,
    acknowledge_alert
)


# Lay danh sach canh bao bao mat.
@app.route("/api/alerts", methods=["GET"])
def alerts_api():

    try:

        data = get_alerts()

        return jsonify({
            "status": "SUCCESS",
            "data": data
        })

    except Exception:

        app.logger.exception(
            "Security alerts error"
        )

        return jsonify({
            "status": "ERROR",
            "message": "Không thể tải cảnh báo bảo mật."
        }), 500


# Ghi nhan viec xac nhan canh bao.
@app.route(
    "/api/alerts/<int:alert_id>/acknowledge",
    methods=["POST"]
)
def alert_acknowledge_api(alert_id):

    if not same_origin_request():

        return jsonify({
            "status": "ERROR",
            "message": "Nguồn yêu cầu không hợp lệ."
        }), 403

    try:

        data = acknowledge_alert(alert_id)

        return jsonify({
            "status": "SUCCESS",
            "message": "Đã xác nhận cảnh báo.",
            "data": data
        })

    except ValueError as error:

        return jsonify({
            "status": "ERROR",
            "message": str(error)
        }), 400

    except Exception:

        app.logger.exception(
            "Acknowledge alert error"
        )

        return jsonify({
            "status": "ERROR",
            "message": "Không thể xác nhận cảnh báo."
        }), 500



# Hien thi trang canh bao bao mat.
@app.route("/alerts")
def alerts_page():

    return render_template("alerts.html")


# Hien thi trang quan ly Baseline.
@app.route("/baselines", methods=["GET"])
def baselines_page():

    if not session.get("user_id"):
        return redirect("/login")

    if session.get("role") != "ADMIN":
        return "Access denied", 403

    return render_template("baseline.html")


# Khoi dong he thong Web.
if __name__ == "__main__":

    # Sua ten quyen bi loi font tren database da cai truoc day (chi dong co
    # dau hieu loi ro rang). Loi o day khong duoc chan viec khoi dong web.
    try:
        from tools.repair_permission_text import auto_repair
        auto_repair()
    except Exception as error:
        print(f"Bo qua kiem tra font ten quyen: {type(error).__name__}: {error}")

    initialize_scheduler()

    try:

        app.run(
            host="127.0.0.1",
            port=5000,
            debug=False,
            use_reloader=False
        )

    finally:

        shutdown_scheduler()
