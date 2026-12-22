"""Execution Engine – vòng đời yêu cầu thay đổi AWS (tách biệt hoàn toàn với Audit Runner).

Luồng: Request -> Authentication -> Authorization -> Resource Scope -> Risk Assessment
       -> Approval Policy -> Execution (aws-remediation) -> Read-after-write Verification
       -> Audit Log (hash chain) + Change History (dbo.ChangeRequests).

Nguyên tắc:
- Chỉ thực thi hành động trong Action Policy (aws_management.actions.CATALOG).
- LOW: tự phê duyệt theo chính sách (trừ khi AI đề xuất hoặc Safety Check có cảnh báo).
  MEDIUM/HIGH và mọi yêu cầu do AI đề xuất: bắt buộc ADMIN phê duyệt.
- Safety BLOCK thì không ai phê duyệt/thực thi được. Cảnh báo phải được ADMIN xác nhận.
- Chuyển APPROVED -> EXECUTING bằng UPDATE có điều kiện: không thể thực thi hai lần.
- Chỉ SUCCEEDED khi AWS API thành công VÀ đọc lại trạng thái AWS khớp mong đợi.
"""

import hashlib
import json
import uuid

from contextlib import closing, contextmanager

from botocore.exceptions import BotoCoreError, ClientError

from aws_management import actions as A
from aws_management import aws_session
from aws_management import config
from aws_management import safety


STATUSES = (
    "PENDING_APPROVAL", "APPROVED", "REJECTED", "CANCELLED",
    "EXECUTING", "SUCCEEDED", "FAILED", "VERIFICATION_FAILED"
)

MIN_JUSTIFICATION = 10
MAX_JUSTIFICATION = 1000
MAX_COMMENT = 1000


class ChangeError(ValueError):

    def __init__(self, message, status_code=400, details=None):
        super().__init__(message)
        self.status_code = status_code
        self.details = details


# Các phụ thuộc bên ngoài – thay được trong unit test.
def _default_connection():
    from database.database import get_connection
    return get_connection()


def _default_audit_log(cursor, action, details):
    from web.web_access import log_activity_in_transaction
    log_activity_in_transaction(cursor, action, details)


def _default_state_reader():
    try:
        return safety.audit_state_reader()
    except (aws_session.AwsScopeError, ClientError, BotoCoreError):
        return None


def _default_remediation_client():
    session, identity = aws_session.verified_session("remediation")
    return aws_session.ec2_client(session), identity


DEPENDENCIES = {
    "connection": _default_connection,
    "audit_log": _default_audit_log,
    "state_reader": _default_state_reader,
    "remediation_client": _default_remediation_client,
}


@contextmanager
def transaction():
    with closing(DEPENDENCIES["connection"]()) as connection:
        connection.autocommit = False
        try:
            with closing(connection.cursor()) as cursor:
                yield cursor
            connection.commit()
        except Exception:
            connection.rollback()
            raise


def audit(cursor, action, details):
    DEPENDENCIES["audit_log"](cursor, action, details)


def canonical(params):
    return json.dumps(params, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ==================================================
# ĐỌC DỮ LIỆU
# ==================================================

SELECT_COLUMNS = """
    r.RequestID, CONVERT(VARCHAR(36), r.RequestUid) AS RequestUid, r.ActionType,
    r.AccountID, r.Region, r.ResourceType, r.ResourceID, r.Parameters, r.ParametersSha256,
    r.Justification, r.RiskLevel, r.Source, r.FindingID, r.SafetyReport, r.Status,
    r.RequestedBy, ru.Username AS RequestedByName, r.RequestedAtUtc,
    r.ReviewedBy, vu.Username AS ReviewedByName, r.ReviewedAtUtc, r.ReviewComment,
    r.SelfApproved, r.AcknowledgedWarnings,
    r.ExecutedBy, eu.Username AS ExecutedByName, r.ExecutionStartedAtUtc,
    r.CompletedAtUtc, r.ExecutionResult, r.ErrorCode
"""

FROM_JOINS = """
    FROM dbo.ChangeRequests r
    JOIN dbo.Users ru ON ru.UserID = r.RequestedBy
    LEFT JOIN dbo.Users vu ON vu.UserID = r.ReviewedBy
    LEFT JOIN dbo.Users eu ON eu.UserID = r.ExecutedBy
"""


def _iso(value):
    return value.isoformat() + "Z" if value is not None else None


def _json(value):
    return json.loads(value) if value else None


def row_dict(row):
    action = A.CATALOG.get(row.ActionType)
    return {
        "request_id": row.RequestID,
        "request_uid": row.RequestUid,
        "action_type": row.ActionType,
        "action_label": action.label if action else row.ActionType,
        "account_id": row.AccountID,
        "region": row.Region,
        "resource_type": row.ResourceType,
        "resource_id": row.ResourceID,
        "parameters": _json(row.Parameters),
        "justification": row.Justification,
        "risk_level": row.RiskLevel,
        "source": row.Source,
        "finding_id": row.FindingID,
        "safety": _json(row.SafetyReport),
        "status": row.Status,
        "requested_by": row.RequestedBy,
        "requested_by_name": row.RequestedByName,
        "requested_at": _iso(row.RequestedAtUtc),
        "reviewed_by_name": row.ReviewedByName,
        "reviewed_at": _iso(row.ReviewedAtUtc),
        "review_comment": row.ReviewComment,
        "self_approved": bool(row.SelfApproved),
        "acknowledged_warnings": _json(row.AcknowledgedWarnings),
        "executed_by_name": row.ExecutedByName,
        "execution_started_at": _iso(row.ExecutionStartedAtUtc),
        "completed_at": _iso(row.CompletedAtUtc),
        "execution_result": _json(row.ExecutionResult),
        "error_code": row.ErrorCode,
    }


def _load(cursor, request_id, lock=False):
    hint = " WITH (UPDLOCK, ROWLOCK)" if lock else ""
    cursor.execute(
        f"SELECT {SELECT_COLUMNS} {FROM_JOINS.replace('dbo.ChangeRequests r', 'dbo.ChangeRequests r' + hint)} "
        "WHERE r.RequestID = ?",
        (request_id,)
    )
    row = cursor.fetchone()
    if row is None:
        raise ChangeError("Không tìm thấy yêu cầu thay đổi.", 404)
    return row


def _visible(row, user):
    return user["role"] == "ADMIN" or row.RequestedBy == user["user_id"]


def get_request(request_id, user):
    with transaction() as cursor:
        row = _load(cursor, request_id)
    if not _visible(row, user):
        raise ChangeError("Không có quyền xem yêu cầu này.", 403)
    return row_dict(row)


def list_requests(user, status=None, limit=100):
    if status is not None and status not in STATUSES:
        raise ChangeError("Trạng thái lọc không hợp lệ.")

    where, args = [], []
    if user["role"] != "ADMIN":
        where.append("r.RequestedBy = ?")
        args.append(user["user_id"])
    if status:
        where.append("r.Status = ?")
        args.append(status)

    sql = (
        f"SELECT TOP {int(limit)} {SELECT_COLUMNS} {FROM_JOINS} "
        + (("WHERE " + " AND ".join(where)) if where else "")
        + " ORDER BY r.RequestID DESC"
    )

    with transaction() as cursor:
        cursor.execute(sql, args)
        return [row_dict(row) for row in cursor.fetchall()]


def action_needed_count(user):
    """So yeu cau dang cho chinh nguoi dung xu ly (badge menu Trung tam phe duyet).

    ADMIN: yeu cau cho phe duyet. EMPLOYEE: yeu cau cua minh da duyet, cho thuc thi.
    """
    if user["role"] == "ADMIN":
        sql, args = "SELECT COUNT(*) FROM dbo.ChangeRequests WHERE Status = 'PENDING_APPROVAL'", ()
    else:
        sql = ("SELECT COUNT(*) FROM dbo.ChangeRequests "
               "WHERE Status = 'APPROVED' AND RequestedBy = ?")
        args = (user["user_id"],)

    with transaction() as cursor:
        cursor.execute(sql, args)
        return int(cursor.fetchone()[0])


def change_alerts(limit=50):
    """Cảnh báo về thay đổi: thực thi lỗi, xác minh thất bại, HIGH tự phê duyệt."""
    with transaction() as cursor:
        cursor.execute(
            f"SELECT TOP {int(limit)} {SELECT_COLUMNS} {FROM_JOINS} "
            "WHERE r.Status IN ('FAILED', 'VERIFICATION_FAILED') "
            "OR (r.SelfApproved = 1 AND r.RiskLevel = 'HIGH') "
            "ORDER BY r.RequestID DESC"
        )
        rows = [row_dict(row) for row in cursor.fetchall()]

    alerts = []
    for item in rows:
        if item["status"] == "VERIFICATION_FAILED":
            level, text = "CRITICAL", "AWS API đã chạy nhưng trạng thái thực tế không khớp mong đợi."
        elif item["status"] == "FAILED":
            level, text = "HIGH", f"Thực thi thất bại ({item['error_code'] or 'lỗi'})."
        else:
            level, text = "WARNING", "Thay đổi rủi ro CAO được tự phê duyệt."
        alerts.append({"level": level, "message": text, "request": item})
    return alerts


# ==================================================
# TẠO YÊU CẦU
# ==================================================

def _clean_text(value, label, minimum, maximum):
    if not isinstance(value, str):
        raise ChangeError(f"{label} là bắt buộc.")
    value = value.strip()
    if not minimum <= len(value) <= maximum:
        raise ChangeError(f"{label} phải từ {minimum} đến {maximum} ký tự.")
    return value


def authorize(permissions, action, params, account_id=config.AWS_ACCOUNT_ID, region=config.AWS_REGION):
    """Kiểm tra quyền chi tiết theo phạm vi (account/region/resource/action)."""
    scope = dict(
        account_id=account_id,
        region=region,
        resource_type=action.resource_type,
        resource_id=A.resource_id(action, params),
        # Quyen co the gioi han theo ma hanh dong (SG_DELETE) hoac loai thao tac (DELETE).
        action_type=(action.code, A.action_verb(action))
    )
    # strict: quyen gioi han pham vi chi khop khi yeu cau co dung gia tri do
    # (vd. quyen chi cho vpc-A khong duoc dung de tao VPC moi).
    if not permissions.allows(action.permission, strict=True, **scope):
        raise ChangeError(
            f"Không có quyền {action.permission} cho phạm vi yêu cầu.", 403
        )
    return scope


def create_request(user, permissions, action_code, raw_params, justification,
                   source="MANUAL", finding_id=None):
    try:
        action = A.get_action(action_code)
        params = A.validate_params(action, raw_params)
    except A.ActionValidationError as error:
        raise ChangeError(str(error)) from error

    justification = _clean_text(justification, "Lý do thay đổi", MIN_JUSTIFICATION, MAX_JUSTIFICATION)

    if source not in ("MANUAL", "AI"):
        raise ChangeError("Nguồn yêu cầu không hợp lệ.")

    scope = authorize(permissions, action, params)

    if source == "AI":
        if not finding_id:
            raise ChangeError("Yêu cầu từ AI phải gắn với một finding.")
        if not permissions.allows("EXECUTE_AI_REMEDIATION", strict=True, **scope):
            raise ChangeError("Không có quyền EXECUTE_AI_REMEDIATION.", 403)

    report = safety.run_safety_check(
        action, params, source=source, reader=DEPENDENCIES["state_reader"](),
        account_id=scope["account_id"], region=scope["region"]
    )

    if safety.blocked(report):
        raise ChangeError("Safety Check chặn yêu cầu này.", 422, details=report)

    parameters = canonical(params)
    digest = sha256(action.code + "|" + parameters)

    auto_approve = (
        report["risk"] == "LOW"
        and source == "MANUAL"
        and report["result"] == "PASS"
    )
    status = "APPROVED" if auto_approve else "PENDING_APPROVAL"

    with transaction() as cursor:
        # Chống tạo trùng: cùng hành động + tham số đang mở.
        cursor.execute(
            "SELECT TOP 1 RequestID FROM dbo.ChangeRequests WITH (UPDLOCK, HOLDLOCK) "
            "WHERE ParametersSha256 = ? AND Status IN ('PENDING_APPROVAL', 'APPROVED', 'EXECUTING')",
            (digest,)
        )
        duplicate = cursor.fetchone()
        if duplicate:
            raise ChangeError(
                f"Đã có yêu cầu #{duplicate.RequestID} giống hệt đang chờ xử lý.", 409
            )

        cursor.execute(
            """
            INSERT INTO dbo.ChangeRequests (
                RequestUid, ActionType, AccountID, Region, ResourceType, ResourceID,
                Parameters, ParametersSha256, Justification, RiskLevel, Source, FindingID,
                SafetyReport, Status, RequestedBy, ReviewedBy, ReviewedAtUtc, ReviewComment
            )
            OUTPUT INSERTED.RequestID
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    CASE WHEN ? = 1 THEN SYSUTCDATETIME() END, ?)
            """,
            (
                str(uuid.uuid4()), action.code, scope["account_id"], scope["region"],
                action.resource_type, scope["resource_id"], parameters, digest,
                justification, report["risk"], source, finding_id,
                canonical(report), status, user["user_id"],
                user["user_id"] if auto_approve else None,
                1 if auto_approve else 0,
                "Tự phê duyệt theo chính sách: rủi ro LOW, Safety Check PASS." if auto_approve else None
            )
        )
        request_id = cursor.fetchone()[0]

        audit(cursor, "CHANGE.CREATE", {
            "request_id": request_id, "action_type": action.code,
            "resource_id": scope["resource_id"], "risk": report["risk"],
            "source": source, "status": status, "safety": report["result"]
        })

    return get_request(request_id, user)


# ==================================================
# PHÊ DUYỆT
# ==================================================

def _require_admin(user):
    if user["role"] != "ADMIN":
        raise ChangeError("Chỉ ADMIN được phê duyệt/từ chối.", 403)


def approve(request_id, admin, comment, acknowledged):
    _require_admin(admin)
    comment = _clean_text(comment or "", "Ghi chú phê duyệt", 5, MAX_COMMENT)

    if not isinstance(acknowledged, list) or not all(isinstance(c, str) for c in acknowledged):
        raise ChangeError("Danh sách cảnh báo đã xác nhận không hợp lệ.")

    with transaction() as cursor:
        row = _load(cursor, request_id)

    if row.Status != "PENDING_APPROVAL":
        raise ChangeError(f"Không thể phê duyệt yêu cầu ở trạng thái {row.Status}.", 409)

    action = _stored_action(row)
    params = _stored_params(row)

    # Safety Check chạy lại với trạng thái AWS mới nhất và thông tin người duyệt.
    report = safety.run_safety_check(
        action, params, source=row.Source, reader=DEPENDENCIES["state_reader"](),
        requester_id=row.RequestedBy, approver_id=admin["user_id"],
        account_id=row.AccountID, region=row.Region
    )

    if safety.blocked(report):
        raise ChangeError("Safety Check chặn yêu cầu này; không thể phê duyệt.", 422, details=report)

    missing = sorted(set(safety.warning_codes(report)) - set(acknowledged))
    if missing:
        raise ChangeError(
            "Phải xác nhận đã đọc toàn bộ cảnh báo trước khi phê duyệt.", 428,
            details={"missing": missing, "safety": report}
        )

    self_approved = admin["user_id"] == row.RequestedBy

    with transaction() as cursor:
        cursor.execute(
            """
            UPDATE dbo.ChangeRequests
            SET Status = 'APPROVED', ReviewedBy = ?, ReviewedAtUtc = SYSUTCDATETIME(),
                ReviewComment = ?, SelfApproved = ?, AcknowledgedWarnings = ?, SafetyReport = ?
            WHERE RequestID = ? AND Status = 'PENDING_APPROVAL'
            """,
            (admin["user_id"], comment, 1 if self_approved else 0,
             json.dumps(safety.warning_codes(report)), canonical(report), request_id)
        )
        if cursor.rowcount != 1:
            raise ChangeError("Yêu cầu đã được xử lý bởi phiên khác.", 409)

        audit(cursor, "CHANGE.APPROVE", {
            "request_id": request_id, "action_type": row.ActionType, "risk": row.RiskLevel,
            "self_approved": self_approved, "acknowledged": safety.warning_codes(report)
        })

    return get_request(request_id, admin)


def reject(request_id, admin, comment):
    _require_admin(admin)
    comment = _clean_text(comment or "", "Lý do từ chối", 5, MAX_COMMENT)

    with transaction() as cursor:
        cursor.execute(
            """
            UPDATE dbo.ChangeRequests
            SET Status = 'REJECTED', ReviewedBy = ?, ReviewedAtUtc = SYSUTCDATETIME(), ReviewComment = ?
            WHERE RequestID = ? AND Status IN ('PENDING_APPROVAL', 'APPROVED')
            """,
            (admin["user_id"], comment, request_id)
        )
        if cursor.rowcount != 1:
            _load(cursor, request_id)
            raise ChangeError("Chỉ từ chối được yêu cầu đang chờ hoặc chưa thực thi.", 409)
        audit(cursor, "CHANGE.REJECT", {"request_id": request_id})

    return get_request(request_id, admin)


def cancel(request_id, user):
    with transaction() as cursor:
        row = _load(cursor, request_id, lock=True)
        if row.RequestedBy != user["user_id"]:
            raise ChangeError("Chỉ người tạo được hủy yêu cầu.", 403)
        if row.Status not in ("PENDING_APPROVAL", "APPROVED"):
            raise ChangeError(f"Không thể hủy yêu cầu ở trạng thái {row.Status}.", 409)
        cursor.execute(
            "UPDATE dbo.ChangeRequests SET Status = 'CANCELLED' WHERE RequestID = ?",
            (request_id,)
        )
        audit(cursor, "CHANGE.CANCEL", {"request_id": request_id})

    return get_request(request_id, user)


# ==================================================
# THỰC THI
# ==================================================

def _stored_action(row):
    """Hành động của yêu cầu đã lưu; hành động đã bị tắt/không còn -> 409 rõ ràng thay vì lỗi 500."""
    try:
        return A.get_action(row.ActionType)
    except A.ActionValidationError as error:
        raise ChangeError(str(error), 409) from error


def _stored_params(row):
    """Tham số lưu trữ phải nguyên vẹn (hash khớp) và vẫn hợp lệ theo Action Policy."""
    if sha256(row.ActionType + "|" + row.Parameters) != row.ParametersSha256:
        raise ChangeError("Tham số yêu cầu đã bị thay đổi sau khi tạo (hash không khớp).", 409)

    action = _stored_action(row)
    try:
        params = A.validate_params(action, json.loads(row.Parameters))
    except A.ActionValidationError as error:
        raise ChangeError(str(error), 409) from error

    if canonical(params) != row.Parameters:
        raise ChangeError("Tham số lưu trữ không ở dạng chuẩn.", 409)

    return params


def _finish(request_id, status, result, error_code=None):
    with transaction() as cursor:
        cursor.execute(
            """
            UPDATE dbo.ChangeRequests
            SET Status = ?, CompletedAtUtc = SYSUTCDATETIME(), ExecutionResult = ?, ErrorCode = ?
            WHERE RequestID = ? AND Status = 'EXECUTING'
            """,
            (status, canonical(result), error_code, request_id)
        )
        audit(cursor, "CHANGE.RESULT", {
            "request_id": request_id, "status": status, "error_code": error_code
        })


def execute(request_id, user, permissions):
    with transaction() as cursor:
        row = _load(cursor, request_id)

    if not _visible(row, user):
        raise ChangeError("Không có quyền thực thi yêu cầu này.", 403)

    if row.Status != "APPROVED":
        raise ChangeError(f"Chỉ thực thi được yêu cầu đã phê duyệt (hiện tại: {row.Status}).", 409)

    if row.AccountID != config.AWS_ACCOUNT_ID or row.Region != config.AWS_REGION:
        raise ChangeError("Yêu cầu không thuộc Account/Region của dự án.", 409)

    action = _stored_action(row)
    params = _stored_params(row)

    # Quyền được kiểm tra lại tại thời điểm thực thi (có thể đã bị thu hồi).
    authorize(permissions, action, params, row.AccountID, row.Region)

    report = safety.run_safety_check(
        action, params, source=row.Source, reader=DEPENDENCIES["state_reader"](),
        account_id=row.AccountID, region=row.Region
    )
    acknowledged = set(_json(row.AcknowledgedWarnings) or [])
    new_warnings = sorted(set(safety.warning_codes(report)) - acknowledged - {"SELF_APPROVAL"})

    if safety.blocked(report) or new_warnings:
        # Trạng thái AWS đã thay đổi kể từ lúc duyệt: trả về chờ duyệt lại.
        with transaction() as cursor:
            cursor.execute(
                "UPDATE dbo.ChangeRequests SET Status = 'PENDING_APPROVAL', SafetyReport = ? "
                "WHERE RequestID = ? AND Status = 'APPROVED'",
                (canonical(report), request_id)
            )
            audit(cursor, "CHANGE.REAPPROVAL_REQUIRED", {
                "request_id": request_id, "safety": report["result"], "new_warnings": new_warnings
            })
        raise ChangeError(
            "Trạng thái AWS đã thay đổi kể từ khi phê duyệt; yêu cầu cần được duyệt lại.", 409,
            details=report
        )

    # Khóa thực thi: APPROVED -> EXECUTING đúng một lần.
    with transaction() as cursor:
        cursor.execute(
            """
            UPDATE dbo.ChangeRequests
            SET Status = 'EXECUTING', ExecutedBy = ?, ExecutionStartedAtUtc = SYSUTCDATETIME()
            WHERE RequestID = ? AND Status = 'APPROVED'
            """,
            (user["user_id"], request_id)
        )
        if cursor.rowcount != 1:
            raise ChangeError("Yêu cầu đang/đã được thực thi bởi phiên khác.", 409)
        audit(cursor, "CHANGE.EXECUTE", {"request_id": request_id, "action_type": row.ActionType})

    context = {"request_uid": row.RequestUid}

    try:
        ec2, identity = DEPENDENCIES["remediation_client"]()
    except aws_session.AwsScopeError as error:
        _finish(request_id, "FAILED", {"stage": "identity", "message": str(error)}, "WRONG_IDENTITY")
        return get_request(request_id, user)
    except (ClientError, BotoCoreError) as error:
        _finish(request_id, "FAILED", {"stage": "identity"}, aws_session.error_code(error))
        return get_request(request_id, user)

    result = {"identity_arn": identity.get("identity_arn"), "stage": "execute"}

    try:
        output = action.execute(ec2, params, context)
    except ClientError as error:
        code = aws_session.error_code(error)
        result["aws_error"] = code
        result["permission_denied"] = aws_session.is_access_denied(error)
        _finish(request_id, "FAILED", result, code)
        return get_request(request_id, user)
    except A.ExecutionFailure as error:
        result["message"] = str(error)
        _finish(request_id, "FAILED", result, "UNEXPECTED_RESPONSE")
        return get_request(request_id, user)
    except BotoCoreError as error:
        _finish(request_id, "FAILED", result, type(error).__name__)
        return get_request(request_id, user)
    except Exception:
        # Không để yêu cầu kẹt ở EXECUTING; kết quả AWS chưa rõ -> FAILED, cần kiểm tra thủ công.
        result["message"] = "Lỗi nội bộ khi gọi AWS API; cần kiểm tra trạng thái AWS thủ công."
        _finish(request_id, "FAILED", result, "INTERNAL_ERROR")
        raise

    result.update(stage="verify", output=output)

    try:
        verified, observed = action.verify(ec2, params, output)
    except (ClientError, BotoCoreError) as error:
        result["verify_error"] = aws_session.error_code(error)
        _finish(request_id, "VERIFICATION_FAILED", result, result["verify_error"])
        return get_request(request_id, user)
    except Exception:
        _finish(request_id, "VERIFICATION_FAILED", result, "INTERNAL_ERROR")
        raise

    result["observed"] = observed
    result["verified"] = verified

    if verified:
        _finish(request_id, "SUCCEEDED", result)
    else:
        _finish(request_id, "VERIFICATION_FAILED", result, "STATE_MISMATCH")

    return get_request(request_id, user)
