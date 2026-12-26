"""Phương án sửa do AI đề xuất cho Subnet và rule Inbound/Outbound (dbo.ChangeProposals).

Luồng:
  1. Yêu cầu bị Safety Check chặn/cảnh báo (CIDR subnet sai, rule mở ra Internet).
     Người tạo bấm "Nhờ AI đề xuất" (từ form), hoặc ADMIN bấm trên yêu cầu đang chờ duyệt.
  2. Backend đọc trạng thái AWS bằng Audit identity (READ ONLY), tự tính các phương án hợp lệ:
     không rộng hơn yêu cầu gốc, qua Action Policy và Safety Check không bị chặn.
  3. AI (Ollama) chỉ chọn một phương án và giải thích (ai.ai_change_proposal).
  4. ADMIN xem xét:
     - Duyệt   -> tạo yêu cầu thay đổi mới + phê duyệt (Safety Check chạy lại, phải xác nhận
                  cảnh báo). "Duyệt và thực thi": cùng cú bấm đó, Execution Engine (không phải AI)
                  thực thi bằng aws-remediation và xác minh đọc lại trạng thái AWS.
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
                    f"({_usable_hosts(network)} địa chỉ dùng được, {note}, không trùng subnet nào).",
                    None,
                    None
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
            targets += [(block, f"toàn bộ VPC {vpc_id}", "vpc") for block in safety.vpc_cidrs(vpc)]
            targets += [
                (ipaddress.ip_network(cidr), f"chỉ subnet {subnet_id}", "subnet")
                for subnet_id, cidr in safety.existing_subnets(reader, vpc_id)[:4] if cidr
            ]
        else:
            targets += [
                (ipaddress.ip_network(item["Ipv6CidrBlock"]), f"dải IPv6 của VPC {vpc_id}", "vpc")
                for item in vpc.get("Ipv6CidrBlockAssociationSet", []) if item.get("Ipv6CidrBlock")
            ]

    context = [
        f"Security Group {params['group_id']} ({group.get('GroupName', '')}) thuộc VPC {vpc_id}.",
        f"Yêu cầu gốc mở {traffic} với {params['cidr']} (Internet).",
    ]

    options = []
    for network, scope, kind in targets:
        if network.version != original.version or network == original or not network.subnet_of(original):
            continue
        if egress:
            effect = (f"máy trong Security Group {params['group_id']} kết nối ra được tới máy đích trong "
                      f"{network} ({scope}) bằng {traffic}; rule này không cho kết nối ra Internet.")
        else:
            effect = (f"máy nguồn trong {network} ({scope}) kết nối vào được máy trong Security Group "
                      f"{params['group_id']} bằng {traffic}; rule này không cho Internet kết nối vào.")
        options.append((
            {**params, "cidr": str(network)},
            str(network),
            f"{direction} {network} ({scope}) cho {traffic}, thay vì {params['cidr']}.",
            kind,
            effect
        ))

    return options, context


def implementation_plan(action_code, params, account_id=config.AWS_ACCOUNT_ID, region=config.AWS_REGION):
    """Các bước thực hiện và cách kiểm tra lại: do HỆ THỐNG sinh từ tham số thật (không do AI viết)."""
    approve = "ADMIN duyệt: hệ thống tạo yêu cầu thay đổi và chạy lại Safety Check với trạng thái AWS mới nhất."
    identity = (f"Execution Engine xác minh Account {account_id} / {region} qua STS GetCallerIdentity "
                "bằng profile aws-remediation (không dùng profile default) trước khi gọi AWS API")
    reaudit = ("Nếu bật \"Kiểm toán sau khi thay đổi AWS\" (Cài đặt), hệ thống tự kiểm toán lại "
               "để cập nhật Findings.")
    status = "Trung tâm phê duyệt: yêu cầu ở trạng thái \"Thành công – đã xác minh\" (verified = true)."

    if action_code == "SUBNET_CREATE":
        zone = f", AvailabilityZone={params['availability_zone']}" if params.get("availability_zone") else ""
        return {
            "steps": [
                approve,
                f"{identity}: EC2 CreateSubnet(VpcId={params['vpc_id']}, CidrBlock={params['cidr']}{zone}).",
                "Đọc lại DescribeSubnets: chỉ báo thành công khi subnet ở trạng thái available, "
                f"thuộc {params['vpc_id']} và đúng CIDR {params['cidr']}; không khớp thì ghi Xác minh thất bại.",
                reaudit,
            ],
            "verification": [
                f"Trang Hạ tầng AWS → tab Subnet: có subnet {params['cidr']} thuộc {params['vpc_id']}, trạng thái available.",
                status,
                "Kiểm tra chỉ đọc (PowerShell): aws ec2 describe-subnets --filters "
                f"Name=vpc-id,Values={params['vpc_id']} Name=cidr-block,Values={params['cidr']} "
                f"--profile aws-audit --region {region}",
            ],
        }

    egress = action_code.endswith("EGRESS")
    direction = "Outbound tới" if egress else "Inbound từ"
    api = "AuthorizeSecurityGroupEgress" if egress else "AuthorizeSecurityGroupIngress"
    family = "CidrIpv6" if ":" in params["cidr"] else "CidrIp"
    if params["protocol"] == "-1":
        traffic, ports = "toàn bộ giao thức (-1)", ""
    else:
        traffic = f"{params['protocol'].upper()} cổng {params['from_port']}-{params['to_port']}"
        ports = f", FromPort={params['from_port']}, ToPort={params['to_port']}"
    return {
        "steps": [
            approve,
            f"{identity}: EC2 {api}(GroupId={params['group_id']}, IpProtocol={params['protocol']}{ports}, "
            f"{family}={params['cidr']}).",
            f"Đọc lại DescribeSecurityGroupRules: chỉ báo thành công khi thấy đúng rule {direction} "
            f"{params['cidr']}, {traffic}.",
            reaudit,
        ],
        "verification": [
            f"Trang Hạ tầng AWS → tab Security Group Rule: {params['group_id']} có rule {direction} "
            f"{params['cidr']} ({traffic})" + (
                "; nếu còn rule Outbound mở 0.0.0.0/0 thì tạo yêu cầu Thu hồi Outbound Rule riêng, "
                "khi đó giới hạn mới có hiệu lực."
                if egress else " và không có rule tương ứng mở 0.0.0.0/0."),
            status,
            "Sau kiểm toán lại: trang Kiểm toán bảo mật không có finding mở cổng này ra Internet.",
            "Kiểm tra chỉ đọc (PowerShell): aws ec2 describe-security-group-rules --filters "
            f"Name=group-id,Values={params['group_id']} --profile aws-audit --region {region}",
        ],
    }


def network_model_errors(action, original, candidate, reader):
    """[PA-11] Phương án phải đúng mô hình mạng của dự án (kiểm tra độc lập với AI).

    Subnet: nằm trong dải VPC, không trùng subnet đang có, kích thước /16../28, cùng VPC.
    Rule  : cùng Security Group/chiều/giao thức/cổng, nguồn-đích nằm trong và hẹp hơn
            yêu cầu gốc, không phải 0.0.0.0/0 hay ::/0.
    """
    errors = []
    picked = ipaddress.ip_network(candidate["cidr"])

    if action.code == "SUBNET_CREATE":
        if candidate.get("vpc_id") != original.get("vpc_id"):
            errors.append("[PA-11] Phương án đổi sang VPC khác.")
        vpc = reader.get("vpc", candidate["vpc_id"])
        existing = safety.existing_subnets(reader, candidate["vpc_id"])
        for code, message in safety.subnet_cidr_problems(
            str(picked), safety.vpc_cidrs(vpc) if vpc else [], existing
        ):
            errors.append(f"[PA-11] {message}")
        if vpc is None:
            errors.append("[PA-11] Không xác minh được dải VPC của phương án.")
        return errors

    for field in ("group_id", "protocol", "from_port", "to_port"):
        if candidate.get(field) != original.get(field):
            errors.append(f"[PA-11] Phương án đổi {field} so với yêu cầu gốc.")
    source = ipaddress.ip_network(original["cidr"])
    if candidate["cidr"] in A.PUBLIC_CIDRS:
        errors.append("[PA-11] Phương án vẫn mở ra Internet (0.0.0.0/0 hoặc ::/0).")
    if picked.version != source.version or not picked.subnet_of(source) or picked == source:
        errors.append(f"[PA-11] {picked} không hẹp hơn nguồn/đích gốc {source}.")
    return errors


def build_options(action, params, reader, exclude=()):
    """Phương án hợp lệ: [(params, key, summary, safety_report)], đã loại phương án trong exclude."""
    if action.code == "SUBNET_CREATE":
        raw, context = _subnet_options(params, reader)
    else:
        raw, context = _sg_options(action, params, reader)

    original_digest = engine.canonical(params)
    options, seen = [], set(exclude)

    for candidate, key, summary, scope, effect in raw:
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
        if network_model_errors(action, params, candidate, reader):
            continue
        seen.add(digest)
        options.append({"params": candidate, "key": key, "summary": summary, "scope": scope, "effect": effect,
                        "safety": report})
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
        "sections": ai.parse(row.Explanation),
        "plan": implementation_plan(row.ActionType, json.loads(row.ProposedParameters),
                                    row.AccountID, row.Region),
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


def build_case(action, params, report, reader, rejected=(), feedback=None):
    """Dữ liệu đưa cho AI: vấn đề, bối cảnh mạng và các phương án hợp lệ do backend tính."""
    exclude = [engine.canonical(item["params"]) for item in rejected]
    options, context = build_options(action, params, reader, exclude)

    # Ý kiến ADMIN đo được (chỉ subnet, /NN): đưa phương án đáp ứng lên đầu và ghi rõ (luật PA-13).
    if feedback:
        for option in options:
            if ai.feedback_match(action.code, feedback, option):
                option["summary"] += " (đáp ứng ý kiến ADMIN)"
        options.sort(key=lambda option: not ai.feedback_match(action.code, feedback, option))

    if not options:
        raise Error(
            "Không còn phương án an toàn nào để AI đề xuất (đã loại phương án bị từ chối). "
            "Hãy tự sửa bằng tay.", 422
        )

    vpc_id = params.get("vpc_id") or (reader.get("security_group", params.get("group_id")) or {}).get("VpcId")
    vpc = reader.get("vpc", vpc_id) if vpc_id else None

    case = {
        "action_label": action.label,
        "action_type": action.code,
        "original": params,
        "vpc_cidrs": [str(block) for block in safety.vpc_cidrs(vpc)] if vpc else [],
        "problem_codes": [item["code"] for item in _fixable_problems(action, report)],
        "problems": [item["message"] for item in _fixable_problems(action, report)],
        "context": context,
        "options": options,
        "rejected": [{"summary": item["summary"], "reason": item["reason"]} for item in rejected],
        "feedback": feedback,
    }
    return case


def _generate(action, params, report, reader, rejected=(), feedback=None):
    case = build_case(action, params, report, reader, rejected, feedback)
    options = case["options"]

    try:
        result = DEPENDENCIES["ai"](case)
    except ai.ProposalAIError as error:
        raise Error(str(error), error.status_code) from error

    chosen = options[result["option_index"]]

    # Kiểm tra lại độc lập với AI ngay trước khi lưu (phòng phương án bị sửa giữa chừng).
    problems = network_model_errors(action, params, chosen["params"], reader)
    if problems:
        raise Error("Phương án AI chọn không đúng mô hình mạng: " + " ".join(problems), 502)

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


def accept(proposal_id, admin, admin_permissions, comment, acknowledged, execute=False):
    """ADMIN duyệt phương án -> tạo yêu cầu thay đổi và phê duyệt.

    execute=True: ADMIN đã xác nhận thực thi luôn -> Execution Engine thực thi trên AWS ngay sau khi
    phê duyệt (vẫn kiểm tra lại quyền, Safety Check, và chỉ SUCCEEDED khi đọc lại AWS khớp).
    """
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
        f"của {row.RequestedByName}. {ai.parse(row.Explanation).get('solution', '')}"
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
    except Error as error:
        message = f"Đã tạo yêu cầu #{request['request_id']} nhưng chưa phê duyệt được: {error}"
        return {"proposal": get_proposal(proposal_id, admin), "request": request,
                "message": message, "executed": False}

    if not execute:
        message = (f"Đã duyệt phương án và tạo yêu cầu #{request['request_id']} (đã phê duyệt). "
                   "Bấm Thực thi để áp dụng lên AWS.")
        return {"proposal": get_proposal(proposal_id, admin), "request": request,
                "message": message, "executed": False}

    try:
        request = engine.execute(request["request_id"], admin, admin_permissions)
    except Error as error:
        message = (f"Đã duyệt phương án (yêu cầu #{request['request_id']}) nhưng chưa thực thi được: "
                   f"{error}")
        return {"proposal": get_proposal(proposal_id, admin),
                "request": engine.get_request(request["request_id"], admin),
                "message": message, "executed": False}

    messages = {
        "SUCCEEDED": "Đã thực thi phương án trên AWS và xác minh trạng thái thực tế khớp.",
        "FAILED": "Thực thi thất bại – AWS chưa thay đổi hoặc bị từ chối.",
        "VERIFICATION_FAILED": "AWS API đã chạy nhưng không xác minh được trạng thái mong đợi.",
    }
    message = f"Yêu cầu #{request['request_id']}: " + messages.get(request["status"], request["status"])
    return {"proposal": get_proposal(proposal_id, admin), "request": request,
            "message": message, "executed": True}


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
