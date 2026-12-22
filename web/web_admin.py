"""Phase 2 - Quan tri nguoi dung, phan quyen, nhat ky va Admin Dashboard.

Nguyen tac:
    - Chi ADMIN (kiem tra tap trung trong web_app + decorator tai day).
    - Moi thay doi ghi nhat ky TRONG CUNG transaction (cung commit / rollback).
    - Mat khau tam chi tra ve MOT lan, khong bao gio ghi vao log.
    - Khong cho Admin tu ha Role / tu vo hieu hoa / xoa Admin cuoi cung.
"""

import re
import secrets
import string

from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint,
    current_app,
    jsonify,
    render_template,
    request
)

from werkzeug.security import generate_password_hash

from aws_management import actions as aws_actions
from database.database import get_connection

from web.web_access import (
    current_user,
    json_error,
    log_activity_in_transaction,
    roles_required,
    verify_activity_chain
)

from web.web_permissions import (
    load_catalog,
    load_permissions,
    normalize_scope
)


admin_bp = Blueprint("admin", __name__)

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,50}$")
ACTION_FILTER_PATTERN = re.compile(r"^[A-Z0-9_.]{1,100}$")

ROLES = ("ADMIN", "EMPLOYEE")

MAX_PAGE_SIZE = 100

admin_only = roles_required("ADMIN")


# ==================================================
# HELPERS
# ==================================================

class AdminError(ValueError):

    def __init__(self, message, status_code=400):

        super().__init__(message)
        self.status_code = status_code


@contextmanager
def transaction():

    with closing(get_connection()) as connection:

        connection.autocommit = False

        try:

            with closing(connection.cursor()) as cursor:
                yield cursor

            connection.commit()

        except Exception:

            connection.rollback()
            raise


def success(data=None, message=None, status_code=200):

    body = {"status": "SUCCESS", "data": data}

    if message:
        body["message"] = message

    return jsonify(body), status_code


def handle_errors(view):

    from functools import wraps

    @wraps(view)
    def wrapper(*args, **kwargs):

        try:
            return view(*args, **kwargs)

        except AdminError as error:
            return json_error(str(error), error.status_code)

        except Exception as error:
            # Ma tra cuu ngan: nguoi dung bao ma nay, quan tri tim dung dong
            # traceback trong cua so chay web_app.py. Khong dua chi tiet loi ra giao dien.
            reference = secrets.token_hex(4).upper()
            current_app.logger.exception(
                "Admin API error [%s] %s: %s",
                reference, request.endpoint, type(error).__name__
            )
            return json_error(
                f"Không thể xử lý yêu cầu quản trị (mã lỗi {reference}). "
                "Xem cửa sổ đang chạy web_app.py để biết chi tiết.",
                500
            )

    return wrapper


def json_payload():

    if not request.is_json:
        raise AdminError("Yêu cầu phải sử dụng JSON.", 415)

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        raise AdminError("Dữ liệu không hợp lệ.")

    return payload


def page_args():

    try:
        page = int(request.args.get("page", 1))
        size = int(request.args.get("page_size", 20))
    except ValueError:
        raise AdminError("Tham số phân trang không hợp lệ.")

    if page < 1 or not 1 <= size <= MAX_PAGE_SIZE:
        raise AdminError("Tham số phân trang không hợp lệ.")

    return page, size


def clean_full_name(value):

    if not isinstance(value, str):
        raise AdminError("Họ tên không hợp lệ.")

    value = " ".join(value.split())

    if not 2 <= len(value) <= 100 or any(ord(ch) < 32 for ch in value):
        raise AdminError("Họ tên phải từ 2 đến 100 ký tự.")

    return value


def clean_username(value):

    if not isinstance(value, str) or not USERNAME_PATTERN.fullmatch(value.strip()):
        raise AdminError(
            "Tên đăng nhập 3-50 ký tự, chỉ gồm chữ, số, dấu chấm, gạch dưới, gạch ngang."
        )

    return value.strip()


def clean_role(value):

    if value not in ROLES:
        raise AdminError("Vai trò không hợp lệ.")

    return value


def parse_date(value, end_of_day=False):

    if not value:
        return None

    try:
        date = datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        raise AdminError("Ngày không hợp lệ (YYYY-MM-DD).")

    if end_of_day:
        date += timedelta(days=1)

    return date


def generate_temp_password(length=16):
    """Mat khau tam ngau nhien, du loai ky tu, chi hien thi mot lan."""

    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+"

    while True:

        password = "".join(secrets.choice(alphabet) for _ in range(length))

        if (
            any(ch.islower() for ch in password)
            and any(ch.isupper() for ch in password)
            and any(ch.isdigit() for ch in password)
            and any(not ch.isalnum() for ch in password)
        ):
            return password


def iso(value):

    if value is None:
        return None

    if isinstance(value, str):
        return value

    return value.isoformat() + ("Z" if value.tzinfo is None else "")


USER_COLUMNS = """
    u.UserID, u.Username, u.FullName, u.Role, u.IsActive,
    u.MustChangePassword,
    CONVERT(VARCHAR(40), u.CreatedAt, 127) AS CreatedAt,
    CONVERT(VARCHAR(40), u.LastLoginAt, 127) AS LastLoginAt,
    CONVERT(VARCHAR(40), u.UpdatedAt, 127) AS UpdatedAt,
    u.CreatedBy
"""


def user_dict(row):

    return {
        "user_id": row.UserID,
        "username": row.Username,
        "full_name": row.FullName,
        "role": row.Role,
        "is_active": bool(row.IsActive),
        "must_change_password": bool(row.MustChangePassword),
        "created_at": row.CreatedAt,
        "last_login_at": row.LastLoginAt,
        "updated_at": row.UpdatedAt,
        "created_by": row.CreatedBy,
    }


def lock_user(cursor, user_id):

    cursor.execute(
        f"SELECT {USER_COLUMNS} FROM dbo.Users u WITH (UPDLOCK, ROWLOCK) "
        "WHERE u.UserID = ?",
        (user_id,)
    )

    row = cursor.fetchone()

    if row is None:
        raise AdminError("Không tìm thấy tài khoản.", 404)

    return row


def active_admin_count(cursor):

    cursor.execute(
        "SELECT COUNT(*) FROM dbo.Users WITH (UPDLOCK, HOLDLOCK) "
        "WHERE Role = 'ADMIN' AND IsActive = 1"
    )

    return cursor.fetchone()[0]


# ==================================================
# PAGES
# ==================================================

@admin_bp.route("/admin/users")
@admin_only
def users_page():

    return render_template("admin/users.html")


@admin_bp.route("/admin/activity")
@admin_only
def activity_page():

    return render_template("admin/activity.html")


# ==================================================
# USERS
# ==================================================

@admin_bp.route("/api/admin/users", methods=["GET"])
@admin_only
@handle_errors
def users_api():

    page, size = page_args()

    where = ["1 = 1"]
    params = []

    query = (request.args.get("q") or "").strip()[:100]

    if query:
        where.append("(u.Username LIKE ? OR u.FullName LIKE ?)")
        like = "%" + query.replace("[", "[[]").replace("%", "[%]").replace("_", "[_]") + "%"
        params += [like, like]

    role = request.args.get("role")

    if role:
        where.append("u.Role = ?")
        params.append(clean_role(role))

    status = request.args.get("status")

    if status in ("active", "inactive"):
        where.append("u.IsActive = ?")
        params.append(1 if status == "active" else 0)
    elif status:
        raise AdminError("Trạng thái lọc không hợp lệ.")

    clause = " AND ".join(where)

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(f"SELECT COUNT(*) FROM dbo.Users u WHERE {clause}", params)

            total = cursor.fetchone()[0]

            cursor.execute(
                f"""
                SELECT {USER_COLUMNS}
                FROM dbo.Users u
                WHERE {clause}
                ORDER BY u.Role, u.Username
                OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
                """,
                (*params, (page - 1) * size, size)
            )

            users = [user_dict(row) for row in cursor.fetchall()]

    return success({
        "users": users,
        "total": total,
        "page": page,
        "page_size": size,
    })


@admin_bp.route("/api/admin/users", methods=["POST"])
@admin_only
@handle_errors
def create_user_api():

    payload = json_payload()

    username = clean_username(payload.get("username"))
    full_name = clean_full_name(payload.get("full_name"))
    role = clean_role(payload.get("role"))

    # Chinh sach tao ADMIN: phai xac nhan ro rang.
    if role == "ADMIN" and payload.get("confirm_admin") is not True:
        raise AdminError("Tạo tài khoản ADMIN cần xác nhận rõ ràng.")

    temp_password = generate_temp_password()

    actor = current_user()

    with transaction() as cursor:

        cursor.execute(
            "SELECT 1 FROM dbo.Users WITH (UPDLOCK, HOLDLOCK) WHERE Username = ?",
            (username,)
        )

        if cursor.fetchone():
            raise AdminError("Tên đăng nhập đã tồn tại.", 409)

        cursor.execute(
            """
            INSERT INTO dbo.Users
                (Username, PasswordHash, FullName, Role, IsActive,
                 MustChangePassword, CreatedBy, UpdatedAt)
            OUTPUT INSERTED.UserID
            VALUES (?, ?, ?, ?, 1, 1, ?, SYSDATETIMEOFFSET())
            """,
            (
                username,
                generate_password_hash(temp_password, method="scrypt"),
                full_name,
                role,
                actor["user_id"],
            )
        )

        user_id = cursor.fetchone()[0]

        log_activity_in_transaction(
            cursor,
            "USER_CREATED",
            {"target_user_id": user_id, "username": username,
             "full_name": full_name, "role": role},
            201
        )

    return success(
        {
            "user_id": user_id,
            "username": username,
            "role": role,
            "temporary_password": temp_password,
        },
        "Đã tạo tài khoản. Mật khẩu tạm chỉ hiển thị một lần.",
        201
    )


@admin_bp.route("/api/admin/users/<int:user_id>", methods=["GET"])
@admin_only
@handle_errors
def user_detail_api(user_id):

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(
                f"SELECT {USER_COLUMNS} FROM dbo.Users u WHERE u.UserID = ?",
                (user_id,)
            )

            row = cursor.fetchone()

            if row is None:
                raise AdminError("Không tìm thấy tài khoản.", 404)

            user = user_dict(row)

            cursor.execute(
                """
                SELECT up.UserPermissionID, up.PermissionCode, p.DisplayName,
                       up.Effect, up.AccountID, up.Region, up.ResourceType,
                       up.ResourceID, up.ActionType, up.IsActive,
                       g.Username AS GrantedBy,
                       CONVERT(VARCHAR(40), up.GrantedAt, 127) AS GrantedAt,
                       r.Username AS RevokedBy,
                       CONVERT(VARCHAR(40), up.RevokedAt, 127) AS RevokedAt
                FROM dbo.UserPermissions up
                JOIN dbo.Permissions p ON p.PermissionCode = up.PermissionCode
                JOIN dbo.Users g ON g.UserID = up.GrantedBy
                LEFT JOIN dbo.Users r ON r.UserID = up.RevokedBy
                WHERE up.UserID = ?
                ORDER BY up.IsActive DESC, up.UserPermissionID DESC
                """,
                (user_id,)
            )

            grants = [
                {
                    "id": r.UserPermissionID,
                    "code": r.PermissionCode,
                    "name": r.DisplayName,
                    "effect": r.Effect,
                    "account_id": r.AccountID,
                    "region": r.Region,
                    "resource_type": r.ResourceType,
                    "resource_id": r.ResourceID,
                    "action_type": r.ActionType,
                    "is_active": bool(r.IsActive),
                    "granted_by": r.GrantedBy,
                    "granted_at": r.GrantedAt,
                    "revoked_by": r.RevokedBy,
                    "revoked_at": r.RevokedAt,
                }
                for r in cursor.fetchall()
            ]

            permissions = load_permissions(user_id, user["role"], cursor)

            catalog = load_catalog(cursor)

            cursor.execute(
                """
                SELECT TOP 20 Success, FailureReason, IPAddress, CreatedAtUtc
                FROM dbo.LoginHistory WHERE UserID = ?
                ORDER BY LoginID DESC
                """,
                (user_id,)
            )

            logins = [
                {
                    "success": bool(r.Success),
                    "reason": r.FailureReason,
                    "ip_address": r.IPAddress,
                    "time_utc": iso(r.CreatedAtUtc),
                }
                for r in cursor.fetchall()
            ]

            cursor.execute(
                """
                SELECT TOP 20 Action, HttpMethod, RequestPath, StatusCode, CreatedAtUtc
                FROM dbo.UserActivityLogs WHERE UserID = ?
                ORDER BY ActivityID DESC
                """,
                (user_id,)
            )

            activities = [
                {
                    "action": r.Action,
                    "method": r.HttpMethod,
                    "path": r.RequestPath,
                    "status_code": r.StatusCode,
                    "time_utc": iso(r.CreatedAtUtc),
                }
                for r in cursor.fetchall()
            ]

    return success({
        "user": user,
        "effective_permissions": [
            {"code": item["code"], "name": item["name"]}
            for item in catalog
            if permissions.allows(item["code"])
        ],
        "grants": grants,
        "recent_logins": logins,
        "recent_activities": activities,
    })


@admin_bp.route("/api/admin/users/<int:user_id>", methods=["PATCH"])
@admin_only
@handle_errors
def update_user_api(user_id):

    payload = json_payload()

    allowed = {"full_name", "is_active", "role"}

    if not payload.keys() - {"csrf_token"} or payload.keys() - allowed - {"csrf_token"}:
        raise AdminError("Chỉ được sửa: họ tên, trạng thái, vai trò.")

    actor = current_user()

    with transaction() as cursor:

        row = lock_user(cursor, user_id)

        before = user_dict(row)
        after = dict(before)

        if "full_name" in payload:
            after["full_name"] = clean_full_name(payload["full_name"])

        if "is_active" in payload:

            if not isinstance(payload["is_active"], bool):
                raise AdminError("Trạng thái không hợp lệ.")

            after["is_active"] = payload["is_active"]

        if "role" in payload:
            after["role"] = clean_role(payload["role"])

        is_self = user_id == actor["user_id"]

        if is_self and after["role"] != before["role"]:
            raise AdminError("Không thể tự thay đổi vai trò của chính mình.", 403)

        if is_self and not after["is_active"]:
            raise AdminError("Không thể tự vô hiệu hóa tài khoản của chính mình.", 403)

        if (
            before["role"] == "ADMIN"
            and before["is_active"]
            and (after["role"] != "ADMIN" or not after["is_active"])
            and active_admin_count(cursor) <= 1
        ):
            raise AdminError("Phải còn ít nhất một ADMIN đang hoạt động.", 409)

        changes = {
            key: {"before": before[key], "after": after[key]}
            for key in ("full_name", "is_active", "role")
            if before[key] != after[key]
        }

        if not changes:
            return success(before, "Không có thay đổi.")

        cursor.execute(
            """
            UPDATE dbo.Users
            SET FullName = ?, IsActive = ?, Role = ?,
                UpdatedAt = SYSDATETIMEOFFSET()
            WHERE UserID = ?
            """,
            (after["full_name"], 1 if after["is_active"] else 0,
             after["role"], user_id)
        )

        revoked = 0

        # Doi Role: thu hoi quyen rieng cu de tranh quyen "ngu dong" quay lai.
        if "role" in changes:

            cursor.execute(
                """
                UPDATE dbo.UserPermissions
                SET IsActive = 0, RevokedBy = ?, RevokedAt = SYSDATETIMEOFFSET()
                WHERE UserID = ? AND IsActive = 1
                """,
                (actor["user_id"], user_id)
            )

            revoked = cursor.rowcount

        action = "USER_UPDATED"

        if changes.keys() == {"is_active"}:
            action = "USER_ENABLED" if after["is_active"] else "USER_DISABLED"
        elif changes.keys() == {"role"}:
            action = "USER_ROLE_CHANGED"

        log_activity_in_transaction(
            cursor,
            action,
            {"target_user_id": user_id, "username": before["username"],
             "changes": changes, "revoked_user_permissions": revoked},
            200
        )

        updated = user_dict(lock_user(cursor, user_id))

    return success(updated, "Đã cập nhật tài khoản.")


@admin_bp.route("/api/admin/users/<int:user_id>/reset-password", methods=["POST"])
@admin_only
@handle_errors
def reset_password_api(user_id):

    actor = current_user()

    if user_id == actor["user_id"]:
        raise AdminError("Hãy dùng trang Hồ sơ cá nhân để đổi mật khẩu của bạn.", 403)

    temp_password = generate_temp_password()

    with transaction() as cursor:

        row = lock_user(cursor, user_id)

        cursor.execute(
            """
            UPDATE dbo.Users
            SET PasswordHash = ?, MustChangePassword = 1,
                UpdatedAt = SYSDATETIMEOFFSET()
            WHERE UserID = ?
            """,
            (generate_password_hash(temp_password, method="scrypt"), user_id)
        )

        log_activity_in_transaction(
            cursor,
            "USER_PASSWORD_RESET",
            {"target_user_id": user_id, "username": row.Username},
            200
        )

    return success(
        {"user_id": user_id, "temporary_password": temp_password},
        "Đã đặt lại mật khẩu. Mọi phiên đăng nhập cũ của tài khoản đã bị thu hồi."
    )


# ==================================================
# PERMISSIONS
# ==================================================

def inactive_permission_codes():
    """Quyen AWS chi dung cho hanh dong da tat (config.ENABLED_ACTIONS): khong hien, khong cap."""

    used = {action.permission for action in aws_actions.CATALOG.values()}
    enabled = {
        action.permission
        for action in aws_actions.CATALOG.values()
        if aws_actions.is_enabled(action)
    }

    return used - enabled


@admin_bp.route("/api/admin/permissions/catalog", methods=["GET"])
@admin_only
@handle_errors
def permission_catalog_api():

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            inactive = inactive_permission_codes()
            catalog = [p for p in load_catalog(cursor) if p["code"] not in inactive]

            cursor.execute("SELECT Role, PermissionCode FROM dbo.RolePermissions")

            role_defaults = {}

            for row in cursor.fetchall():
                role_defaults.setdefault(row.Role, []).append(row.PermissionCode)

            cursor.execute(
                """
                SELECT AccountID, AccountName, DefaultRegion
                FROM dbo.AwsAccounts WHERE IsActive = 1
                ORDER BY AccountName
                """
            )

            accounts = [
                {"account_id": r.AccountID, "name": r.AccountName,
                 "default_region": r.DefaultRegion}
                for r in cursor.fetchall()
            ]

    return success({
        "permissions": catalog,
        "role_defaults": role_defaults,
        "aws_accounts": accounts,
    })


MAX_CODES_PER_GRANT = 30


def requested_permission_codes(payload):
    """Nhan 1 quyen (permission_code) hoac nhieu quyen (permission_codes)."""

    codes = payload.get("permission_codes")

    if codes is None:
        codes = [payload.get("permission_code")]

    if (
        not isinstance(codes, list)
        or not 1 <= len(codes) <= MAX_CODES_PER_GRANT
        or not all(isinstance(c, str) and re.fullmatch(r"[A-Z_]{3,50}", c) for c in codes)
    ):
        raise AdminError("Mã quyền không hợp lệ.")

    if len(set(codes)) != len(codes):
        raise AdminError("Danh sách quyền bị trùng.")

    return codes


@admin_bp.route("/api/admin/users/<int:user_id>/permissions", methods=["POST"])
@admin_only
@handle_errors
def grant_permission_api(user_id):
    """Cap/chan mot hoac nhieu quyen cung pham vi, trong MOT transaction.

    Quyen da co dung pham vi duoc bo qua; neu tat ca deu da co thi bao 409.
    """

    payload = json_payload()

    codes = requested_permission_codes(payload)
    effect = payload.get("effect", "ALLOW")

    if effect not in ("ALLOW", "DENY"):
        raise AdminError("Hiệu lực quyền phải là ALLOW hoặc DENY.")

    actor = current_user()
    granted, skipped = [], []

    with transaction() as cursor:

        row = lock_user(cursor, user_id)

        if row.Role != "EMPLOYEE":
            raise AdminError(
                "Chỉ cấp quyền riêng cho EMPLOYEE (ADMIN đã có toàn quyền).", 409
            )

        inactive = inactive_permission_codes()

        # Buoc 1: kiem tra TAT CA quyen truoc khi ghi, de lo sai khong ghi gi.
        for code in codes:

            if code in inactive:
                raise AdminError(
                    f"Quyền {code} không còn chức năng nào sử dụng (hành động đã tắt)."
                )

            cursor.execute(
                "SELECT DisplayName, SupportsScope FROM dbo.Permissions "
                "WHERE PermissionCode = ?",
                (code,)
            )

            permission = cursor.fetchone()

            if permission is None:
                raise AdminError(f"Quyền không tồn tại: {code}.", 404)

            try:
                scope = normalize_scope(payload, bool(permission.SupportsScope))
            except ValueError as error:
                raise AdminError(
                    f"{permission.DisplayName}: {error}" if len(codes) > 1 else str(error)
                )

        if scope["account_id"]:

            cursor.execute(
                "SELECT 1 FROM dbo.AwsAccounts WHERE AccountID = ? AND IsActive = 1",
                (scope["account_id"],)
            )

            if cursor.fetchone() is None:
                raise AdminError("AWS Account chưa được đăng ký hoặc đã tắt.")

        # Buoc 2: ghi tung quyen (cung pham vi), bo qua quyen da co.
        for code in codes:

            cursor.execute(
                """
                SELECT 1 FROM dbo.UserPermissions WITH (UPDLOCK, HOLDLOCK)
                WHERE UserID = ? AND PermissionCode = ? AND Effect = ? AND IsActive = 1
                  AND ISNULL(AccountID, '') = ISNULL(?, '')
                  AND ISNULL(Region, '') = ISNULL(?, '')
                  AND ISNULL(ResourceType, '') = ISNULL(?, '')
                  AND ISNULL(ResourceID, '') = ISNULL(?, '')
                  AND ISNULL(ActionType, '') = ISNULL(?, '')
                """,
                (user_id, code, effect, scope["account_id"], scope["region"],
                 scope["resource_type"], scope["resource_id"], scope["action_type"])
            )

            if cursor.fetchone():
                skipped.append(code)
                continue

            cursor.execute(
                """
                INSERT INTO dbo.UserPermissions
                    (UserID, PermissionCode, Effect, AccountID, Region,
                     ResourceType, ResourceID, ActionType, GrantedBy)
                OUTPUT INSERTED.UserPermissionID
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, code, effect, scope["account_id"], scope["region"],
                 scope["resource_type"], scope["resource_id"],
                 scope["action_type"], actor["user_id"])
            )

            grant_id = cursor.fetchone()[0]
            granted.append({"id": grant_id, "permission_code": code})

            log_activity_in_transaction(
                cursor,
                "PERMISSION_GRANTED" if effect == "ALLOW" else "PERMISSION_DENIED_SET",
                {"target_user_id": user_id, "username": row.Username,
                 "grant_id": grant_id, "permission": code, "effect": effect,
                 "scope": scope},
                201
            )

        if not granted:
            raise AdminError(
                "Quyền với phạm vi này đã được cấp." if len(codes) == 1
                else "Tất cả quyền đã chọn đều đã được cấp với phạm vi này.",
                409
            )

    data = {**granted[0], "effect": effect, **scope,
            "granted": granted, "skipped": skipped}

    message = (
        "Đã lưu quyền." if len(codes) == 1
        else f"Đã lưu {len(granted)} quyền"
        + (f", bỏ qua {len(skipped)} quyền đã có." if skipped else ".")
    )

    return success(data, message, 201)


@admin_bp.route(
    "/api/admin/users/<int:user_id>/permissions/<int:grant_id>/revoke",
    methods=["POST"]
)
@admin_only
@handle_errors
def revoke_permission_api(user_id, grant_id):

    actor = current_user()

    with transaction() as cursor:

        row = lock_user(cursor, user_id)

        cursor.execute(
            """
            UPDATE dbo.UserPermissions
            SET IsActive = 0, RevokedBy = ?, RevokedAt = SYSDATETIMEOFFSET()
            OUTPUT INSERTED.PermissionCode, INSERTED.Effect
            WHERE UserPermissionID = ? AND UserID = ? AND IsActive = 1
            """,
            (actor["user_id"], grant_id, user_id)
        )

        revoked = cursor.fetchone()

        if revoked is None:
            raise AdminError("Không tìm thấy quyền đang hiệu lực.", 404)

        log_activity_in_transaction(
            cursor,
            "PERMISSION_REVOKED",
            {"target_user_id": user_id, "username": row.Username,
             "grant_id": grant_id, "permission": revoked.PermissionCode,
             "effect": revoked.Effect},
            200
        )

    return success({"id": grant_id}, "Đã thu hồi quyền.")


# ==================================================
# ACTIVITY AND LOGIN LOGS
# ==================================================

@admin_bp.route("/api/admin/activity", methods=["GET"])
@admin_only
@handle_errors
def activity_api():

    page, size = page_args()

    where = ["1 = 1"]
    params = []

    user_id = request.args.get("user_id")

    if user_id:
        if not user_id.isdigit():
            raise AdminError("User không hợp lệ.")
        where.append("a.UserID = ?")
        params.append(int(user_id))

    action = (request.args.get("action") or "").strip().upper()

    if action:
        if not ACTION_FILTER_PATTERN.fullmatch(action):
            raise AdminError("Hành động lọc không hợp lệ.")
        where.append("a.Action LIKE ?")
        params.append(action.replace("_", "[_]") + "%")

    date_from = parse_date(request.args.get("date_from"))
    date_to = parse_date(request.args.get("date_to"), end_of_day=True)

    if date_from:
        where.append("a.CreatedAtUtc >= ?")
        params.append(date_from)

    if date_to:
        where.append("a.CreatedAtUtc < ?")
        params.append(date_to)

    clause = " AND ".join(where)

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(
                f"SELECT COUNT(*) FROM dbo.UserActivityLogs a WHERE {clause}",
                params
            )

            total = cursor.fetchone()[0]

            cursor.execute(
                f"""
                SELECT a.ActivityID, a.UserID, a.Username, a.Role, a.Action,
                       a.HttpMethod, a.RequestPath, a.StatusCode, a.Details,
                       a.IPAddress, a.CreatedAtUtc, a.RowHash
                FROM dbo.UserActivityLogs a
                WHERE {clause}
                ORDER BY a.ActivityID DESC
                OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
                """,
                (*params, (page - 1) * size, size)
            )

            items = [
                {
                    "id": r.ActivityID,
                    "user_id": r.UserID,
                    "username": r.Username,
                    "role": r.Role,
                    "action": r.Action,
                    "method": r.HttpMethod,
                    "path": r.RequestPath,
                    "status_code": r.StatusCode,
                    "details": r.Details,
                    "ip_address": r.IPAddress,
                    "time_utc": iso(r.CreatedAtUtc),
                    "row_hash": r.RowHash,
                }
                for r in cursor.fetchall()
            ]

    return success({
        "items": items,
        "total": total,
        "page": page,
        "page_size": size,
    })


@admin_bp.route("/api/admin/activity/verify", methods=["GET"])
@admin_only
@handle_errors
def activity_verify_api():

    ok, count, broken_id = verify_activity_chain()

    return success({
        "integrity": "PASS" if ok else "FAIL",
        "verified_rows": count,
        "first_broken_id": broken_id,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
    })


@admin_bp.route("/api/admin/logins", methods=["GET"])
@admin_only
@handle_errors
def logins_api():

    page, size = page_args()

    where = ["1 = 1"]
    params = []

    username = (request.args.get("username") or "").strip()[:50]

    if username:
        where.append("l.Username = ?")
        params.append(username)

    result = request.args.get("result")

    if result in ("success", "failure"):
        where.append("l.Success = ?")
        params.append(1 if result == "success" else 0)
    elif result:
        raise AdminError("Kết quả lọc không hợp lệ.")

    clause = " AND ".join(where)

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(f"SELECT COUNT(*) FROM dbo.LoginHistory l WHERE {clause}", params)

            total = cursor.fetchone()[0]

            cursor.execute(
                f"""
                SELECT l.LoginID, l.UserID, l.Username, l.Success,
                       l.FailureReason, l.IPAddress, l.UserAgent, l.CreatedAtUtc
                FROM dbo.LoginHistory l
                WHERE {clause}
                ORDER BY l.LoginID DESC
                OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
                """,
                (*params, (page - 1) * size, size)
            )

            items = [
                {
                    "id": r.LoginID,
                    "user_id": r.UserID,
                    "username": r.Username,
                    "success": bool(r.Success),
                    "reason": r.FailureReason,
                    "ip_address": r.IPAddress,
                    "user_agent": r.UserAgent,
                    "time_utc": iso(r.CreatedAtUtc),
                }
                for r in cursor.fetchall()
            ]

    return success({
        "items": items,
        "total": total,
        "page": page,
        "page_size": size,
    })


# ==================================================
# ADMIN DASHBOARD OVERVIEW
# ==================================================

@admin_bp.route("/api/admin/overview", methods=["GET"])
@admin_only
@handle_errors
def overview_api():

    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)

    with closing(get_connection()) as connection:
        with closing(connection.cursor()) as cursor:

            cursor.execute(
                """
                SELECT
                    COUNT(*),
                    SUM(CASE WHEN IsActive = 1 THEN 1 ELSE 0 END),
                    SUM(CASE WHEN Role = 'ADMIN' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN Role = 'EMPLOYEE' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN MustChangePassword = 1 THEN 1 ELSE 0 END)
                FROM dbo.Users
                """
            )

            total, active, admins, employees, pending_pw = cursor.fetchone()

            cursor.execute(
                """
                SELECT
                    SUM(CASE WHEN Success = 1 THEN 1 ELSE 0 END),
                    SUM(CASE WHEN Success = 0 THEN 1 ELSE 0 END)
                FROM dbo.LoginHistory
                WHERE CreatedAtUtc >= ?
                """,
                (since,)
            )

            login_ok, login_fail = cursor.fetchone()

            cursor.execute("SELECT COUNT(*) FROM dbo.AwsAccounts WHERE IsActive = 1")

            aws_accounts = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(DISTINCT Region) FROM dbo.AuditRuns")

            regions = cursor.fetchone()[0]

            cursor.execute(
                """
                SELECT RunID, AccountID, Region, TotalVPCs, TotalSecurityGroups,
                       TotalFindings, CriticalCount, HighCount,
                       CONVERT(VARCHAR(40), SavedAt, 127) AS SavedAt
                FROM dbo.AuditRuns
                ORDER BY SavedAt
                """
            )

            runs = [
                {
                    "run_id": r.RunID,
                    "account_id": r.AccountID,
                    "region": r.Region,
                    "vpcs": r.TotalVPCs,
                    "security_groups": r.TotalSecurityGroups,
                    "total_findings": r.TotalFindings,
                    "critical": r.CriticalCount,
                    "high": r.HighCount,
                    "saved_at": r.SavedAt,
                }
                for r in cursor.fetchall()
            ]

            severity = {}

            if runs:

                cursor.execute(
                    """
                    SELECT COALESCE(CalculatedSeverity, Severity) AS Sev, COUNT(*)
                    FROM dbo.AuditFindings
                    WHERE RunID = ?
                    GROUP BY COALESCE(CalculatedSeverity, Severity)
                    """,
                    (runs[-1]["run_id"],)
                )

                severity = {row[0]: row[1] for row in cursor.fetchall()}

            cursor.execute(
                "SELECT COUNT(*) FROM dbo.SecurityAlerts WHERE Status = 'NEW'"
            )

            open_alerts = cursor.fetchone()[0]

            cursor.execute(
                """
                SELECT TOP 10 Username, Action, StatusCode, CreatedAtUtc
                FROM dbo.UserActivityLogs
                ORDER BY ActivityID DESC
                """
            )

            recent = [
                {
                    "username": r.Username,
                    "action": r.Action,
                    "status_code": r.StatusCode,
                    "time_utc": iso(r.CreatedAtUtc),
                }
                for r in cursor.fetchall()
            ]

    latest = runs[-1] if runs else None

    return success({
        "users": {
            "total": total,
            "active": active or 0,
            "admins": admins or 0,
            "employees": employees or 0,
            "pending_password_change": pending_pw or 0,
        },
        "logins_24h": {"success": login_ok or 0, "failure": login_fail or 0},
        "aws": {
            "accounts": aws_accounts,
            "regions": regions,
            "vpcs": latest["vpcs"] if latest else None,
            "security_groups": latest["security_groups"] if latest else None,
            "latest_run_id": latest["run_id"] if latest else None,
        },
        "findings": {
            "total": latest["total_findings"] if latest else 0,
            "severity": severity,
        },
        "open_alerts": open_alerts,
        "audit_timeline": runs,
        "recent_activity": recent,
    })
