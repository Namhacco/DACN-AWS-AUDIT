"""Phương án sửa do AI đề xuất cho Subnet và rule Inbound/Outbound (dbo.ChangeProposals).

Luồng:
  1. Yêu cầu bị Safety Check chặn/cảnh báo (CIDR subnet sai, rule mở ra Internet).
     Người tạo bấm "Nhờ AI đề xuất" (từ form), hoặc ADMIN bấm trên yêu cầu đang chờ duyệt.
  2. Backend đọc trạng thái AWS bằng Audit identity (READ ONLY), tự tính các phương án hợp lệ:
     không rộng hơn yêu cầu gốc, qua Action Policy và Safety Check không bị chặn.
  3. AI (Ollama) chỉ chọn một phương án và giải thích (ai.ai_change_proposal).
  4. ADMIN xem xét:
     - Duyệt   -> tạo yêu cầu thay đổi mới + phê duyệt (Safety Check chạy lại, phải xác nhận
                  cảnh báo). Thực thi vẫn là thao tác riêng, qua aws-remediation và xác minh đọc lại.
     - Yêu cầu phương án khác (kèm lý do) -> AI đề xuất lần tiếp theo, tối đa 3 lần.
     - Tự sửa bằng tay -> đóng phương án, mở form với tham số gốc để ADMIN tự chỉnh.
AI không gọi AWS, không thực thi và không vượt quyền phê duyệt của ADMIN.
"""

import ipaddress
import json
import uuid

from contextlib import contextmanager

from ai import ai_change_proposal as ai

from aws_management import actions as A
from aws_management import config
from aws_management import execution_engine as engine
from aws_management import safety


SUPPORTED_ACTIONS = ("SUBNET_CREATE", "SG_AUTHORIZE_INGRESS", "SG_AUTHORIZE_EGRESS")
MAX_ATTEMPTS = 3
MAX_OPTIONS = 5
STATUSES = ("PROPOSED", "ACCEPTED", "REJECTED", "MANUAL")

# Vấn đề Safety Check mà phương án tự động có thể khắc phục.
FIXABLE = {
    "SUBNET_CREATE": {"SUBNET_SIZE", "SUBNET_OUTSIDE_VPC", "SUBNET_OVERLAP"},
    "SG_AUTHORIZE_INGRESS": {"PUBLIC_ALL_TRAFFIC", "PUBLIC_SENSITIVE_PORT", "PUBLIC_WIDE_PORT_RANGE",
                             "PUBLIC_EXPOSURE", "PUBLIC_ICMP"},
}
FIXABLE["SG_AUTHORIZE_EGRESS"] = FIXABLE["SG_AUTHORIZE_INGRESS"]

DEPENDENCIES = {"ai": ai.generate}

Error = engine.ChangeError

MISSING_TABLE = (
    "Database chưa có bảng dbo.ChangeProposals: hãy chạy migration "
    "database\\migrations\\006_change_proposals.sql (xem HUONG_DAN_CAI_DAT.md)."
)


@contextmanager
def _db():
    """Transaction như execution_engine; báo rõ khi máy chưa chạy migration 006."""
    try:
        with engine.transaction() as cursor:
            yield cursor
    except Error:
        raise
    except Exception as error:
        if "ChangeProposals" in str(error):
            raise Error(MISSING_TABLE, 503) from error
        raise


# ==================================================
# PHƯƠNG ÁN HỢP LỆ (do backend tính, không do AI)
# ==================================================

def _usable_hosts(network):
    # AWS giữ 5 địa chỉ trong mỗi subnet.
    return network.num_addresses - 5


def _subnet_options(params, reader):
    vpc = reader.get("vpc", params["vpc_id"])
    if vpc is None:
        raise Error("Không tìm thấy VPC trong account/region; không có phương án tự động.", 422)

    blocks = safety.vpc_cidrs(vpc)
    existing = [ipaddress.ip_network(c) for _id, c in safety.existing_subnets(reader, params["vpc_id"]) if c]
    low, high = safety.SUBNET_PREFIX_RANGE
    wanted = min(max(ipaddress.ip_network(params["cidr"]).prefixlen, low), high)
    sizes = [(wanted, 3)] + [(size, 1) for size in (wanted + 1, wanted - 1) if low <= size <= high]

    context = [f"VPC {params['vpc_id']} có dải: {', '.join(map(str, blocks)) or 'không rõ'}."]
    context.append(
        "Subnet đang có: " + (", ".join(map(str, existing)) if existing else "chưa có subnet nào") + "."
    )

    options = []
    for size, count in sizes:
        found = 0
        for block in blocks:
            if size < block.prefixlen:
                continue
            for network in block.subnets(new_prefix=size):
                if found >= count:
                    break
                if any(network.overlaps(other) for other in existing):
                    continue
                note = "cùng kích thước yêu cầu" if size == wanted else f"kích thước /{size}"
                options.append((
                    {**params, "cidr": str(network)},
                    str(network),
                    f"Tạo subnet {network} trong VPC {params['vpc_id']} "
                    f"({_usable_hosts(network)} địa chỉ dùng được, {note}, không trùng subnet nào)."
                ))
                found += 1

    return options, context


def _sg_options(action, params, reader):
    group = reader.get("security_group", params["group_id"])
    if group is None:
        raise Error("Không tìm thấy Security Group; không có phương án tự động.", 422)

    vpc_id = group.get("VpcId")
    vpc = reader.get("vpc", vpc_id) if vpc_id else None
    original = ipaddress.ip_network(params["cidr"])
    egress = action.code.endswith("EGRESS")
    direction = "Outbound tới" if egress else "Inbound từ"

    if params["protocol"] == "-1":
        traffic = "toàn bộ lưu lượng"
    else:
        ports = params["from_port"] if params["from_port"] == params["to_port"] else \
            f"{params['from_port']}-{params['to_port']}"
        traffic = f"{params['protocol'].upper()} cổng {ports}"

    targets = []
    if vpc is not None:
        if original.version == 4:
            targets += [(block, f"toàn bộ VPC {vpc_id}") for block in safety.vpc_cidrs(vpc)]
            targets += [
                (ipaddress.ip_network(cidr), f"chỉ subnet {subnet_id}")
                for subnet_id, cidr in safety.existing_subnets(reader, vpc_id)[:4] if cidr
            ]
        else:
            targets += [
                (ipaddress.ip_network(item["Ipv6CidrBlock"]), f"dải IPv6 của VPC {vpc_id}")
                for item in vpc.get("Ipv6CidrBlockAssociationSet", []) if item.get("Ipv6CidrBlock")
            ]

    context = [
        f"Security Group {params['group_id']} ({group.get('GroupName', '')}) thuộc VPC {vpc_id}.",
        f"Yêu cầu gốc mở {traffic} với {params['cidr']} (Internet).",
    ]

    options = []
    for network, scope in targets:
        if network.version != original.version or network == original or not network.subnet_of(original):
            continue
        options.append((
            {**params, "cidr": str(network)},
            str(network),
            f"{direction} {network} ({scope}) cho {traffic}, thay vì {params['cidr']}."
        ))

    return options, context


def build_options(action, params, reader, exclude=()):
    """Phương án hợp lệ: [(params, key, summary, safety_report)], đã loại phương án trong exclude."""
    if action.code == "SUBNET_CREATE":
        raw, context = _subnet_options(params, reader)
    else:
        raw, context = _sg_options(action, params, reader)

    original_digest = engine.canonical(params)
    options, seen = [], set(exclude)

    for candidate, key, summary in raw:
        try:
            candidate = A.validate_params(action, candidate)
        except A.ActionValidationError:
            continue
        digest = engine.canonical(candidate)
        if digest in seen or digest == original_digest:
            continue
        report = safety.run_safety_check(
            action, candidate, reader=reader,
            account_id=config.AWS_ACCOUNT_ID, region=config.AWS_REGION
        )
        if safety.blocked(report) or _fixable_problems(action, report):
            continue
        seen.add(digest)
        options.append({"params": candidate, "key": key, "summary": summary, "safety": report})
        if len(options) >= MAX_OPTIONS:
            break

    return options, context


def _fixable_problems(action, report):
    codes = FIXABLE.get(action.code, set())
    return [item for item in report["items"] if item["code"] in codes]


# ==================================================
# ĐỌC DỮ LIỆU
# ==================================================

SELECT = """
    SELECT p.ProposalID, CONVERT(VARCHAR(36), p.CaseUid) AS CaseUid, p.Attempt, p.ActionType,
           p.AccountID, p.Region, p.OriginalRequestID, p.OriginalParameters, p.OriginalSafety,
           p.ProposedParameters, p.ProposalSafety, p.Explanation, p.Feedback, p.AiModel, p.Status,
           p.RequestedBy, ru.Username AS RequestedByName, p.RequestedAtUtc,
           vu.Username AS ReviewedByName, p.ReviewedAtUtc, p.ReviewComment, p.ResultRequestID
    FROM dbo.ChangeProposals p
    JOIN dbo.Users ru ON ru.UserID = p.RequestedBy
    LEFT JOIN dbo.Users vu ON vu.UserID = p.ReviewedBy
"""


def _iso(value):
    return value.isoformat() + "Z" if value is not None else None


def row_dict(row):
    action = A.CATALOG.get(row.ActionType)
    return {
        "proposal_id": row.ProposalID,
        "case_uid": row.CaseUid,
        "attempt": row.Attempt,
        "max_attempts": MAX_ATTEMPTS,
        "action_type": row.ActionType,
        "action_label": action.label if action else row.ActionType,
        "account_id": row.AccountID,
        "region": row.Region,
        "original_request_id": row.OriginalRequestID,
        "original_parameters": json.loads(row.OriginalParameters),
        "original_safety": json.loads(row.OriginalSafety),
        "proposed_parameters": json.loads(row.ProposedParameters),
        "proposal_safety": json.loads(row.ProposalSafety),
        "explanation": row.Explanation,
        "feedback": row.Feedback,
        "ai_model": row.AiModel,
        "status": row.Status,
        "requested_by": row.RequestedBy,
        "requested_by_name": row.RequestedByName,
        "requested_at": _iso(row.RequestedAtUtc),
        "reviewed_by_name": row.ReviewedByName,
        "reviewed_at": _iso(row.ReviewedAtUtc),
        "review_comment": row.ReviewComment,
        "result_request_id": row.ResultRequestID,
    }


def _load(cursor, proposal_id, lock=False):
    hint = " WITH (UPDLOCK, ROWLOCK)" if lock else ""
    cursor.execute(
        SELECT.replace("dbo.ChangeProposals p", "dbo.ChangeProposals p" + hint) + " WHERE p.ProposalID = ?",
        (proposal_id,)
    )
    row = cursor.fetchone()
    if row is None:
        raise Error("Không tìm thấy phương án.", 404)
    return row


def _case_rows(cursor, case_uid):
    cursor.execute(SELECT + " WHERE p.CaseUid = ? ORDER BY p.Attempt", (case_uid,))
    return cursor.fetchall()


def _visible(row, user):
    return user["role"] == "ADMIN" or row.RequestedBy == user["user_id"]


def get_proposal(proposal_id, user):
    with _db() as cursor:
        row = _load(cursor, proposal_id)
        if not _visible(row, user):
            raise Error("Không có quyền xem phương án này.", 403)
        history = [row_dict(item) for item in _case_rows(cursor, row.CaseUid)]
    item = row_dict(row)
    item["history"] = history
    return item


def list_proposals(user, status=None, limit=100):
    if status is not None and status not in STATUSES:
        raise Error("Trạng thái lọc không hợp lệ.")

    where, args = [], []
    if user["role"] != "ADMIN":
        where.append("p.RequestedBy = ?")
        args.append(user["user_id"])
    if status:
        where.append("p.Status = ?")
        args.append(status)

    sql = SELECT.replace("SELECT", f"SELECT TOP {int(limit)}", 1)
    sql += (" WHERE " + " AND ".join(where)) if where else ""
    sql += " ORDER BY p.ProposalID DESC"

    with _db() as cursor:
        cursor.execute(sql, args)
        return [row_dict(row) for row in cursor.fetchall()]


def pending_count(user):
    """Số phương án AI chờ ADMIN xem xét (badge menu). Chưa có bảng -> 0, không làm hỏng badge."""
    if user["role"] != "ADMIN":
        return 0
    try:
        with _db() as cursor:
            cursor.execute("SELECT COUNT(*) FROM dbo.ChangeProposals WHERE Status = 'PROPOSED'")
            return int(cursor.fetchone()[0])
    except Error:
        return 0


# ==================================================
# SINH PHƯƠNG ÁN
# ==================================================

def _supported(action_code):
    if action_code not in SUPPORTED_ACTIONS:
        raise Error("AI chỉ đề xuất phương án cho Tạo Subnet và thêm rule Inbound/Outbound.", 422)
    return A.get_action(action_code)


def _reader():
    reader = engine.DEPENDENCIES["state_reader"]()
    if reader is None:
        raise Error("Không đọc được trạng thái AWS hiện tại; AI không thể đề xuất phương án.", 503)
    return reader


def _problems_or_error(action, report):
    problems = _fixable_problems(action, report)
    if not problems:
        raise Error(
            "Yêu cầu này không có lỗi CIDR subnet hoặc rule mở ra Internet để AI đề xuất sửa.", 409,
            details=report
        )
    return problems


def _generate(action, params, report, reader, rejected=(), feedback=None):
    exclude = [engine.canonical(item["params"]) for item in rejected]
    options, context = build_options(action, params, reader, exclude)

    if not options:
        raise Error(
            "Không còn phương án an toàn nào để AI đề xuất (đã loại phương án bị từ chối). "
            "Hãy tự sửa bằng tay.", 422
        )

    case = {
        "action_label": action.label,
        "action_type": action.code,
        "original": params,
        "problems": [item["message"] for item in _fixable_problems(action, report)],
        "context": context,
        "options": options,
        "rejected": [{"summary": item["summary"], "reason": item["reason"]} for item in rejected],
        "feedback": feedback,
    }

    try:
        result = DEPENDENCIES["ai"](case)
    except ai.ProposalAIError as error:
        raise Error(str(error), error.status_code) from error

    chosen = options[result["option_index"]]
    return {
        "params": chosen["params"],
        "safety": chosen["safety"],
        "explanation": result["explanation"],
        "model": result["model"],
        "prompt_sha256": result["prompt_sha256"],
    }


def _insert(cursor, user, action, case_uid, attempt, original_params, original_report,
            generated, original_request_id=None, feedback=None):
    proposed = engine.canonical(generated["params"])
    cursor.execute(
        """
        INSERT INTO dbo.ChangeProposals (
            CaseUid, Attempt, ActionType, AccountID, Region, OriginalRequestID,
            OriginalParameters, OriginalSafety, ProposedParameters, ProposedSha256, ProposalSafety,
            Explanation, Feedback, AiModel, PromptSha256, Status, RequestedBy
        )
        OUTPUT INSERTED.ProposalID
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?)
        """,
        (
            case_uid, attempt, action.code, config.AWS_ACCOUNT_ID, config.AWS_REGION, original_request_id,
            engine.canonical(original_params), engine.canonical(original_report), proposed,
            engine.sha256(action.code + "|" + proposed), engine.canonical(generated["safety"]),
            generated["explanation"][:2000], feedback, generated["model"], generated["prompt_sha256"],
            user["user_id"]
        )
    )
    proposal_id = cursor.fetchone()[0]
    engine.audit(cursor, "PROPOSAL.CREATE", {
        "proposal_id": proposal_id, "case_uid": case_uid, "attempt": attempt,
        "action_type": action.code, "original_request_id": original_request_id,
        "model": generated["model"]
    })
    return proposal_id


def propose_for_draft(user, permissions, action_code, raw_params):
    """Người tạo yêu cầu nhờ AI sửa một bản nháp bị Safety Check chặn/cảnh báo."""
    action = _supported(action_code)
    try:
        params = A.validate_params(action, raw_params)
    except A.ActionValidationError as error:
        raise Error(f"{error} Hãy sửa lỗi định dạng trước khi nhờ AI.") from error

    engine.authorize(permissions, action, params)
    reader = _reader()
    report = safety.run_safety_check(
        action, params, reader=reader, account_id=config.AWS_ACCOUNT_ID, region=config.AWS_REGION
    )
    _problems_or_error(action, report)
    generated = _generate(action, params, report, reader)

    with _db() as cursor:
        proposal_id = _insert(cursor, user, action, str(uuid.uuid4()), 1, params, report, generated)

    return get_proposal(proposal_id, user)


def propose_for_request(request_id, admin):
    """ADMIN nhờ AI đề xuất phương án khác cho một yêu cầu đang chờ duyệt."""
    engine._require_admin(admin)

    with _db() as cursor:
        row = engine._load(cursor, request_id)
        cursor.execute(
            "SELECT TOP 1 ProposalID FROM dbo.ChangeProposals "
            "WHERE OriginalRequestID = ? AND Status = 'PROPOSED'",
            (request_id,)
        )
        open_item = cursor.fetchone()

    if row.Status != "PENDING_APPROVAL":
        raise Error(f"Chỉ nhờ AI cho yêu cầu đang chờ duyệt (hiện: {row.Status}).", 409)
    if open_item:
        raise Error(f"Đã có phương án #{open_item.ProposalID} đang chờ xem xét cho yêu cầu này.", 409)

    action = _supported(row.ActionType)
    params = engine._stored_params(row)
    reader = _reader()
    report = safety.run_safety_check(
        action, params, reader=reader, account_id=row.AccountID, region=row.Region
    )
    _problems_or_error(action, report)
    generated = _generate(action, params, report, reader)

    with _db() as cursor:
        proposal_id = _insert(cursor, admin, action, str(uuid.uuid4()), 1, params, report,
                              generated, original_request_id=request_id)

    return get_proposal(proposal_id, admin)


def _rejected_history(rows, current_reason=None, current_id=None):
    items = []
    for row in rows:
        reason = current_reason if row.ProposalID == current_id else row.ReviewComment
        if row.ProposalID == current_id or row.Status == "REJECTED":
            params = json.loads(row.ProposedParameters)
            items.append({
                "params": params,
                "summary": f"Lần {row.Attempt}: {params.get('cidr', engine.canonical(params))}",
                "reason": reason or "",
            })
    return items


def retry(proposal_id, admin, reason):
    """ADMIN thấy phương án không hợp lý -> ghi lý do, AI đề xuất phương án khác (tối đa 3 lần)."""
    engine._require_admin(admin)
    reason = engine._clean_text(reason or "", "Lý do cần phương án khác", 5, engine.MAX_COMMENT)

    with _db() as cursor:
        row = _load(cursor, proposal_id)
        history = _case_rows(cursor, row.CaseUid)

    if row.Status != "PROPOSED":
        raise Error(f"Phương án đã được xử lý ({row.Status}).", 409)
    if row.Attempt >= MAX_ATTEMPTS:
        raise Error(
            f"AI đã đề xuất đủ {MAX_ATTEMPTS} lần cho vấn đề này. Hãy tự sửa bằng tay.", 409
        )

    action = _supported(row.ActionType)
    original = json.loads(row.OriginalParameters)
    reader = _reader()
    report = safety.run_safety_check(
        action, original, reader=reader, account_id=row.AccountID, region=row.Region
    )
    rejected = _rejected_history(history, reason, proposal_id)
    generated = _generate(action, original, report, reader, rejected=rejected, feedback=reason)

    with _db() as cursor:
        cursor.execute(
            """
            UPDATE dbo.ChangeProposals
            SET Status = 'REJECTED', ReviewedBy = ?, ReviewedAtUtc = SYSUTCDATETIME(), ReviewComment = ?
            WHERE ProposalID = ? AND Status = 'PROPOSED'
            """,
            (admin["user_id"], reason, proposal_id)
        )
        if cursor.rowcount != 1:
            raise Error("Phương án đã được xử lý bởi phiên khác.", 409)
        engine.audit(cursor, "PROPOSAL.REJECT", {"proposal_id": proposal_id, "next": True})
        new_id = _insert(cursor, admin, action, row.CaseUid, row.Attempt + 1, original, report,
                         generated, original_request_id=row.OriginalRequestID, feedback=reason)

    return get_proposal(new_id, admin)


def accept(proposal_id, admin, admin_permissions, comment, acknowledged):
    """ADMIN duyệt phương án -> tạo yêu cầu thay đổi và phê duyệt (chưa thực thi)."""
    engine._require_admin(admin)
    comment = engine._clean_text(comment or "", "Ghi chú phê duyệt", 5, engine.MAX_COMMENT)
    if not isinstance(acknowledged, list) or not all(isinstance(c, str) for c in acknowledged):
        raise Error("Danh sách cảnh báo đã xác nhận không hợp lệ.")

    with _db() as cursor:
        row = _load(cursor, proposal_id)

    if row.Status != "PROPOSED":
        raise Error(f"Phương án đã được xử lý ({row.Status}).", 409)

    action = _supported(row.ActionType)
    params = json.loads(row.ProposedParameters)

    # Kiểm tra trước với trạng thái AWS mới nhất để không tạo yêu cầu rồi mới báo thiếu xác nhận.
    report = safety.run_safety_check(
        action, params, reader=engine.DEPENDENCIES["state_reader"](),
        requester_id=admin["user_id"], approver_id=admin["user_id"],
        account_id=row.AccountID, region=row.Region
    )
    if safety.blocked(report):
        raise Error("Safety Check chặn phương án này với trạng thái AWS hiện tại.", 422, details=report)
    missing = sorted(set(safety.warning_codes(report)) - set(acknowledged))
    if missing:
        raise Error(
            "Phải xác nhận đã đọc toàn bộ cảnh báo trước khi duyệt phương án.", 428,
            details={"missing": missing, "safety": report}
        )

    origin = f"yêu cầu #{row.OriginalRequestID}" if row.OriginalRequestID else "yêu cầu bị Safety Check chặn"
    justification = (
        f"Phương án AI #{proposal_id} (lần {row.Attempt}/{MAX_ATTEMPTS}) thay cho {origin} "
        f"của {row.RequestedByName}. {row.Explanation}"
    )[:engine.MAX_JUSTIFICATION]

    request = engine.create_request(admin, admin_permissions, action.code, params, justification)

    with _db() as cursor:
        cursor.execute(
            """
            UPDATE dbo.ChangeProposals
            SET Status = 'ACCEPTED', ReviewedBy = ?, ReviewedAtUtc = SYSUTCDATETIME(),
                ReviewComment = ?, ResultRequestID = ?
            WHERE ProposalID = ? AND Status = 'PROPOSED'
            """,
            (admin["user_id"], comment, request["request_id"], proposal_id)
        )
        updated = cursor.rowcount == 1
        if updated:
            engine.audit(cursor, "PROPOSAL.ACCEPT", {
                "proposal_id": proposal_id, "request_id": request["request_id"]
            })

    if not updated:
        engine.cancel(request["request_id"], admin)
        raise Error("Phương án đã được xử lý bởi phiên khác.", 409)

    if row.OriginalRequestID:
        try:
            engine.reject(
                row.OriginalRequestID, admin,
                f"Thay bằng phương án AI #{proposal_id} (yêu cầu #{request['request_id']})."
            )
        except Error:
            pass   # yêu cầu gốc đã được xử lý trước đó

    try:
        request = engine.approve(request["request_id"], admin, comment, acknowledged)
        message = (f"Đã duyệt phương án và tạo yêu cầu #{request['request_id']} (đã phê duyệt). "
                   "Bấm Thực thi để áp dụng lên AWS.")
    except Error as error:
        message = (f"Đã tạo yêu cầu #{request['request_id']} nhưng chưa phê duyệt được: {error}")

    return {"proposal": get_proposal(proposal_id, admin), "request": request, "message": message}


def close_manual(proposal_id, admin, comment):
    """ADMIN đóng phương án để tự sửa bằng tay (mở form với tham số gốc)."""
    engine._require_admin(admin)
    comment = (comment or "").strip() or "ADMIN tự sửa bằng tay."
    comment = engine._clean_text(comment, "Ghi chú", 5, engine.MAX_COMMENT)

    with _db() as cursor:
        cursor.execute(
            """
            UPDATE dbo.ChangeProposals
            SET Status = 'MANUAL', ReviewedBy = ?, ReviewedAtUtc = SYSUTCDATETIME(), ReviewComment = ?
            WHERE ProposalID = ? AND Status = 'PROPOSED'
            """,
            (admin["user_id"], comment, proposal_id)
        )
        if cursor.rowcount != 1:
            _load(cursor, proposal_id)
            raise Error("Phương án đã được xử lý.", 409)
        engine.audit(cursor, "PROPOSAL.MANUAL", {"proposal_id": proposal_id})

    return get_proposal(proposal_id, admin)
