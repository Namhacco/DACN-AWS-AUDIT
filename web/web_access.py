"""Kiem soat truy cap tap trung - Phase 1.

Bao gom:
    - Nap lai tai khoan tu SQL Server tren MOI request
      (Role, IsActive, dau van tay mat khau) va thu hoi phien neu sai lech.
    - Chinh sach phan quyen theo endpoint (mac dinh TU CHOI).
    - CSRF cho moi request thay doi du lieu (header, form hoac JSON).
    - Kiem tra Origin theo host thuc te thay vi gan cung 127.0.0.1.
    - Gioi han dang nhap sai (theo username va theo IP).
    - Ghi LoginHistory va UserActivityLogs (chuoi hash chong chinh sua).
"""

import hashlib
import hmac
import json
import secrets

from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlsplit

from flask import (
    abort,
    current_app,
    g,
    jsonify,
    request,
    session
)

from database.database import get_connection


ROLES = ("ADMIN", "EMPLOYEE")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

GENESIS_HASH = "0" * 64

# Chinh sach gioi han dang nhap sai.
LOGIN_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_USERNAME = 5
MAX_FAILURES_PER_IP = 20


# ==================================================
# ENDPOINT POLICY (DEFAULT DENY)
# ==================================================

ADMIN = frozenset({"ADMIN"})
EMPLOYEE = frozenset({"EMPLOYEE"})
ALL_ROLES = frozenset(ROLES)

# Endpoint khong can dang nhap.
# favicon: bieu tuong tinh, khong chua du lieu (tranh ACCESS_DENIED gia trong nhat ky).
PUBLIC_ENDPOINTS = frozenset({"login", "static", "favicon"})

# Moi endpoint da dang ky phai co mat trong bang nay.
# Endpoint khong co trong bang -> 403 cho moi Role.
ENDPOINT_POLICY = {
    # Chung
    "index": ALL_ROLES,
    "logout": ALL_ROLES,
    "change_password_api": ALL_ROLES,
    "me_api": ALL_ROLES,
    # Anh dai dien: quyen chinh chu/ADMIN kiem tra them trong web_avatar.
    "avatar.get_avatar_api": ALL_ROLES,
    "avatar.upload_avatar_api": ALL_ROLES,
    "avatar.delete_avatar_api": ALL_ROLES,

    # Dashboard va ho so rieng
    "admin_dashboard": ADMIN,
    "admin_profile": ADMIN,
    "employee_dashboard": EMPLOYEE,
    "employee_profile": EMPLOYEE,

    # Kiem toan va du lieu: Role + quyen chi tiet (ENDPOINT_PERMISSIONS)
    "dashboard_api": ALL_ROLES,
    "audit_start_api": ALL_ROLES,
    "audit_status_api": ALL_ROLES,
    "resources_api": ALL_ROLES,
    "resources_page": ALL_ROLES,
    "findings_api": ALL_ROLES,
    "findings_page": ALL_ROLES,
    "diagnosis_page": ALL_ROLES,
    "load_history_data": ALL_ROLES,
    "history_page": ALL_ROLES,
    "reaudit_compare_api": ALL_ROLES,
    "reaudit_pdf_api": ALL_ROLES,
    "reaudit_page": ALL_ROLES,
    "reports_api": ALL_ROLES,
    "report_view": ALL_ROLES,
    "report_download": ALL_ROLES,
    "report_pdf": ALL_ROLES,
    "reports_page": ALL_ROLES,
    "alerts_api": ALL_ROLES,
    "alert_acknowledge_api": ALL_ROLES,
    "alerts_page": ALL_ROLES,

    # Quan tri he thong
    "settings_api": ADMIN,
    "settings_page": ADMIN,
    "scheduler_status_api": ADMIN,
    "scheduler_update_api": ADMIN,
    "safety_mode_api": ADMIN,
    "safety_mode_update_api": ADMIN,
    "baselines_page": ADMIN,
    "baseline_web.baselines_api": ADMIN,
    "baseline_web.baseline_detail_api": ADMIN,

    # Phase 2 - Quan tri nguoi dung, quyen, nhat ky
    "admin.users_page": ADMIN,
    "admin.activity_page": ADMIN,
    "admin.users_api": ADMIN,
    "admin.create_user_api": ADMIN,
    "admin.user_detail_api": ADMIN,
    "admin.update_user_api": ADMIN,
    "admin.reset_password_api": ADMIN,
    "admin.grant_permission_api": ADMIN,
    "admin.revoke_permission_api": ADMIN,
    "admin.permission_catalog_api": ADMIN,
    "admin.activity_api": ADMIN,
    "admin.activity_verify_api": ADMIN,
    "admin.logins_api": ADMIN,
    "admin.overview_api": ADMIN,

    # Phase 3-5 - Ha tang AWS, Execution Engine, Approval Center, AI Remediation.
    # Quyen chi tiet theo pham vi tai nguyen kiem tra lai trong execution_engine.
    "changes.infrastructure_page": ALL_ROLES,
    "changes.inventory_api": ALL_ROLES,
    "changes.catalog_api": ALL_ROLES,
    "changes.changes_page": ALL_ROLES,
    "changes.list_api": ALL_ROLES,
    "changes.count_api": ALL_ROLES,
    "changes.create_api": ALL_ROLES,
    "changes.detail_api": ALL_ROLES,
    "changes.cancel_api": ALL_ROLES,
    "changes.execute_api": ALL_ROLES,
    "changes.from_finding_api": ALL_ROLES,
    "changes.posture_api": ALL_ROLES,
    "changes.from_posture_api": ALL_ROLES,
    "changes.approve_api": ADMIN,
    "changes.reject_api": ADMIN,
    "changes.alerts_api": ADMIN,
    # Phương án AI: ai tạo được yêu cầu thì nhờ AI được; chỉ ADMIN xem xét/duyệt.
    "changes.proposals_api": ALL_ROLES,
    "changes.proposal_detail_api": ALL_ROLES,
    "changes.proposal_draft_api": ALL_ROLES,
    "changes.proposal_for_request_api": ADMIN,
    "changes.proposal_retry_api": ADMIN,
    "changes.proposal_accept_api": ADMIN,
    "changes.proposal_manual_api": ADMIN,
}

# Quyen chuc nang bat buoc (ngoai Role) cho tung endpoint.
# ADMIN luon co du quyen; EMPLOYEE theo RolePermissions + UserPermissions.
ENDPOINT_PERMISSIONS = {
    "dashboard_api": "VIEW_DASHBOARD",
    "audit_status_api": "VIEW_DASHBOARD",
    "audit_start_api": "RUN_AUDIT",
    "resources_api": "VIEW_AWS_RESOURCES",
    "resources_page": "VIEW_AWS_RESOURCES",
    "findings_api": "VIEW_FINDINGS",
    "findings_page": "VIEW_FINDINGS",
    "diagnosis_page": "VIEW_AI_DIAGNOSIS",
    "load_history_data": "VIEW_AUDIT_HISTORY",
    "history_page": "VIEW_AUDIT_HISTORY",
    "reaudit_compare_api": "VIEW_AUDIT_HISTORY",
    "reaudit_pdf_api": "VIEW_AUDIT_HISTORY",
    "reaudit_page": "VIEW_AUDIT_HISTORY",
    "reports_api": "VIEW_REPORTS",
    "report_view": "VIEW_REPORTS",
    "report_download": "VIEW_REPORTS",
    "report_pdf": "VIEW_REPORTS",
    "reports_page": "VIEW_REPORTS",
    "alerts_api": "VIEW_ALERTS",
    "alerts_page": "VIEW_ALERTS",
    "alert_acknowledge_api": "ACKNOWLEDGE_ALERTS",
    "changes.infrastructure_page": "VIEW_AWS_RESOURCES",
    "changes.inventory_api": "VIEW_AWS_RESOURCES",
    "changes.from_finding_api": "EXECUTE_AI_REMEDIATION",
    "changes.posture_api": "VIEW_AWS_RESOURCES",
    "changes.from_posture_api": "VIEW_AWS_RESOURCES",
}

# Khi tai khoan bi bat buoc doi mat khau: chi cho phep cac endpoint nay.
PASSWORD_CHANGE_ENDPOINTS = frozenset({
    "logout",
    "change_password_api",
    "me_api",
    "admin_profile",
    "employee_profile",
})

# Tien to duong dan danh rieng cho tung Role.
PATH_PREFIX_ROLES = (
    ("/admin/", ADMIN),
    ("/api/admin/", ADMIN),
    ("/employee/", EMPLOYEE),
    ("/api/employee/", EMPLOYEE),
)


def dashboard_endpoint(role):

    return {
        "ADMIN": "admin_dashboard",
        "EMPLOYEE": "employee_dashboard",
    }[role]


def profile_endpoint(role):

    return {
        "ADMIN": "admin_profile",
        "EMPLOYEE": "employee_profile",
    }[role]


def is_endpoint_allowed(endpoint, path, role, permissions=None):

    for prefix, roles in PATH_PREFIX_ROLES:
        if path.startswith(prefix) and role not in roles:
            return False

    roles = ENDPOINT_POLICY.get(endpoint)

    if roles is None or role not in roles:
        return False

    code = ENDPOINT_PERMISSIONS.get(endpoint)

    if code is None or role == "ADMIN":
        return True

    return permissions is not None and permissions.allows(code)


# ==================================================
# REQUEST CONTEXT HELPERS
# ==================================================

def client_ip():

    # Khong tin X-Forwarded-For: he thong chay truc tiep, khong qua proxy.
    return (request.remote_addr or "unknown")[:45]


def user_agent():

    return (request.headers.get("User-Agent") or "")[:300]


def is_api_request():

    return request.path.startswith("/api/")


def password_fingerprint(password_hash):

    return hashlib.sha256(
        password_hash.encode("utf-8")
    ).hexdigest()


# ==================================================
# CSRF AND ORIGIN
# ==================================================

def get_csrf_token():

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return session["csrf_token"]


def _received_csrf_token():

    token = request.headers.get("X-CSRF-Token")

    if token:
        return token

    token = request.form.get("csrf_token")

    if token:
        return token

    if request.is_json:

        payload = request.get_json(silent=True)

        if isinstance(payload, dict):
            return payload.get("csrf_token")

    return None


def csrf_valid():

    expected = session.get("csrf_token")
    received = _received_csrf_token()

    return (
        isinstance(expected, str)
        and isinstance(received, str)
        and received.isascii()
        and secrets.compare_digest(expected, received)
    )


def same_origin_request():
    """Origin (hoac Referer) phai trung voi host dang phuc vu request."""

    expected = urlsplit(request.host_url)
    expected = (expected.scheme, expected.netloc)

    source = request.headers.get("Origin") or request.headers.get("Referer")

    if not source:
        return False

    parts = urlsplit(source)

    return (parts.scheme, parts.netloc) == expected


# ==================================================
# CURRENT USER (RELOADED EVERY REQUEST)
# ==================================================

def load_user(user_id):

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(
                """
                -- Khong chon cot DATETIMEOFFSET: pyodbc khong doc duoc kieu nay.
                SELECT UserID, Username, FullName, Role,
                       IsActive, PasswordHash, MustChangePassword
                FROM dbo.Users
                WHERE UserID = ?
                """,
                (user_id,)
            )

            return cursor.fetchone()


def resolve_session_user():
    """Tra ve dict nguoi dung hop le hoac None (va xoa phien) neu bi thu hoi."""

    user_id = session.get("user_id")

    if type(user_id) is not int:
        return None, None

    row = load_user(user_id)

    reason = None

    if row is None:
        reason = "USER_NOT_FOUND"
    elif not row.IsActive:
        reason = "USER_DISABLED"
    elif row.Role not in ROLES:
        reason = "INVALID_ROLE"
    elif row.Role != session.get("role"):
        reason = "ROLE_CHANGED"
    elif not hmac.compare_digest(
        password_fingerprint(row.PasswordHash),
        session.get("pwd_fp", "")
    ):
        reason = "PASSWORD_CHANGED"

    if reason:
        return None, reason

    return {
        "user_id": row.UserID,
        "username": row.Username,
        "full_name": row.FullName,
        "role": row.Role,
        "must_change_password": bool(
            getattr(row, "MustChangePassword", False)
        ),
    }, None


def start_session(user):

    session.clear()
    session.permanent = True
    session["user_id"] = user["user_id"]
    session["username"] = user["username"]
    session["full_name"] = user["full_name"]
    session["role"] = user["role"]
    session["pwd_fp"] = user["password_fingerprint"]
    session["csrf_token"] = secrets.token_hex(32)


def can_view_project_resources(permissions):
    """Xem tai nguyen AWS cua du an: quyen VIEW_AWS_RESOURCES phai bao phu dung Account/Region du an
    (quyen gioi han vung khac khong duoc xem toan bo tai nguyen)."""
    from aws_management import config as aws_config

    return permissions is not None and permissions.allows(
        "VIEW_AWS_RESOURCES",
        strict=True,
        account_id=aws_config.AWS_ACCOUNT_ID,
        region=aws_config.AWS_REGION
    )


def current_user():

    return getattr(g, "current_user", None)


# ==================================================
# DECORATORS (DEFENCE IN DEPTH)
# ==================================================

def roles_required(*roles):

    allowed = frozenset(roles)

    def decorator(view):

        @wraps(view)
        def wrapper(*args, **kwargs):

            user = current_user()

            if user is None:
                abort(401)

            if user["role"] not in allowed:
                abort(403)

            return view(*args, **kwargs)

        return wrapper

    return decorator


def json_error(message, status_code):

    return jsonify({
        "status": "ERROR",
        "message": message
    }), status_code


# ==================================================
# LOGIN HISTORY AND RATE LIMITING
# ==================================================

def _utc_now():

    return datetime.now(timezone.utc).replace(tzinfo=None)


def count_login_failures(cursor, username, ip_address, since):

    cursor.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM dbo.LoginHistory
             WHERE Username = ? AND Success = 0
               AND FailureReason <> 'LOCKED'
               AND CreatedAtUtc >= ?),
            (SELECT COUNT(*) FROM dbo.LoginHistory
             WHERE IPAddress = ? AND Success = 0
               AND FailureReason <> 'LOCKED'
               AND CreatedAtUtc >= ?)
        """,
        (username, since, ip_address, since)
    )

    by_user, by_ip = cursor.fetchone()

    return by_user, by_ip


def login_locked(username, ip_address, cursor=None):

    since = _utc_now() - LOGIN_WINDOW

    if cursor is None:

        with closing(get_connection()) as connection:
            with closing(connection.cursor()) as own_cursor:
                by_user, by_ip = count_login_failures(
                    own_cursor, username, ip_address, since
                )

    else:

        by_user, by_ip = count_login_failures(
            cursor, username, ip_address, since
        )

    return (
        by_user >= MAX_FAILURES_PER_USERNAME
        or by_ip >= MAX_FAILURES_PER_IP
    )


def record_login(username, success, user_id=None, reason=None):

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(
                """
                INSERT INTO dbo.LoginHistory
                    (UserID, Username, Success, FailureReason,
                     IPAddress, UserAgent, CreatedAtUtc)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    (username or "")[:50],
                    1 if success else 0,
                    reason,
                    client_ip(),
                    user_agent(),
                    _utc_now()
                )
            )

        connection.commit()


def recent_logins(user_id, limit=10):

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(
                """
                SELECT TOP (?) Success, FailureReason,
                       IPAddress, CreatedAtUtc
                FROM dbo.LoginHistory
                WHERE UserID = ?
                ORDER BY LoginID DESC
                """,
                (limit, user_id)
            )

            return [
                {
                    "success": bool(row.Success),
                    "reason": row.FailureReason,
                    "ip_address": row.IPAddress,
                    "time_utc": row.CreatedAtUtc.isoformat() + "Z",
                }
                for row in cursor.fetchall()
            ]


# ==================================================
# ACTIVITY LOG (HASH CHAIN)
# ==================================================

def _activity_hash(prev_hash, fields):

    canonical = json.dumps(
        [prev_hash, *fields],
        ensure_ascii=True,
        separators=(",", ":"),
        default=str
    )

    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _clip(value, size):

    if value is None:
        return None

    return str(value)[:size]


def activity_fields(action, details=None, status_code=None, user=None):
    """Chuan hoa mot ban ghi nhat ky tu request hien tai."""

    user = user if user is not None else current_user()

    if isinstance(details, (dict, list)):
        details = json.dumps(details, ensure_ascii=False, default=str)

    return [
        user["user_id"] if user else None,
        _clip(user["username"], 50) if user else None,
        _clip(user["role"], 20) if user else None,
        _clip(action, 100),
        _clip(request.method, 10),
        _clip(request.path, 400),
        status_code,
        details,
        client_ip(),
        user_agent(),
        _utc_now().isoformat(),
    ]


def log_activity_in_transaction(cursor, action, details=None, status_code=None):
    """Ghi nhat ky trong CUNG transaction voi thay doi nghiep vu:
    thay doi va nhat ky cung commit hoac cung rollback."""

    return append_activity(
        cursor,
        activity_fields(action, details, status_code)
    )


def append_activity(cursor, fields):
    """Them mot dong vao chuoi hash. Phai goi trong transaction cua cursor."""

    # Khoa bang de chuoi hash khong bi re nhanh khi ghi dong thoi.
    cursor.execute(
        """
        SELECT TOP 1 RowHash
        FROM dbo.UserActivityLogs WITH (TABLOCKX, HOLDLOCK)
        ORDER BY ActivityID DESC
        """
    )

    row = cursor.fetchone()

    prev_hash = row.RowHash if row else GENESIS_HASH

    row_hash = _activity_hash(prev_hash, fields)

    cursor.execute(
        """
        INSERT INTO dbo.UserActivityLogs
            (UserID, Username, Role, Action, HttpMethod,
             RequestPath, StatusCode, Details, IPAddress,
             UserAgent, CreatedAtUtc, PrevHash, RowHash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            *fields[:10],
            datetime.fromisoformat(fields[10]),
            prev_hash,
            row_hash
        )
    )

    return row_hash


def log_activity(
    action,
    details=None,
    status_code=None,
    user=None
):
    """Ghi nhat ky hoat dong. Loi ghi log khong lam hong request."""

    try:

        fields = activity_fields(action, details, status_code, user)

        with closing(get_connection()) as connection:

            connection.autocommit = False

            try:

                with closing(connection.cursor()) as cursor:
                    append_activity(cursor, fields)

                connection.commit()

            except Exception:

                connection.rollback()
                raise

    except Exception:

        current_app.logger.exception("Activity log error: %s", action)


def verify_activity_chain(cursor=None):
    """Tinh lai toan bo chuoi hash. Tra ve (ok, so_dong, ActivityID loi dau tien)."""

    if cursor is None:

        with closing(get_connection()) as connection:
            with closing(connection.cursor()) as own_cursor:
                return verify_activity_chain(own_cursor)

    cursor.execute(
        """
        SELECT ActivityID, UserID, Username, Role, Action,
               HttpMethod, RequestPath, StatusCode, Details,
               IPAddress, UserAgent, CreatedAtUtc,
               PrevHash, RowHash
        FROM dbo.UserActivityLogs
        ORDER BY ActivityID
        """
    )

    prev_hash = GENESIS_HASH
    count = 0

    for row in cursor.fetchall():

        fields = [
            row.UserID, row.Username, row.Role, row.Action,
            row.HttpMethod, row.RequestPath, row.StatusCode,
            row.Details, row.IPAddress, row.UserAgent,
            row.CreatedAtUtc.isoformat(),
        ]

        if (
            row.PrevHash != prev_hash
            or row.RowHash != _activity_hash(prev_hash, fields)
        ):
            return False, count, row.ActivityID

        prev_hash = row.RowHash
        count += 1

    return True, count, None


def recent_activities(user_id, limit=10):

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(
                """
                SELECT TOP (?) Action, HttpMethod, RequestPath,
                       StatusCode, CreatedAtUtc
                FROM dbo.UserActivityLogs
                WHERE UserID = ?
                ORDER BY ActivityID DESC
                """,
                (limit, user_id)
            )

            return [
                {
                    "action": row.Action,
                    "method": row.HttpMethod,
                    "path": row.RequestPath,
                    "status_code": row.StatusCode,
                    "time_utc": row.CreatedAtUtc.isoformat() + "Z",
                }
                for row in cursor.fetchall()
            ]
