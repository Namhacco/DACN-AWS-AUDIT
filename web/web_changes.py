"""Quản lý hạ tầng AWS qua Web UI + Approval Center + AI Remediation có kiểm soát.

- Mọi API đều qua kiểm tra tập trung (ENDPOINT_POLICY/ENDPOINT_PERMISSIONS + CSRF) trong web_app,
  sau đó Execution Engine kiểm tra lại quyền chi tiết theo phạm vi tài nguyên.
- Không có endpoint nào chỉ cập nhật SQL Server để giả lập thay đổi AWS:
  thay đổi chỉ xảy ra trong execution_engine.execute() qua AWS API thật + xác minh đọc lại.
"""

import json
import re

from flask import Blueprint, current_app, g, jsonify, render_template, request

from audit import network_posture
from aws_management import actions as A
from aws_management import aws_session
from aws_management import config as aws_config
from aws_management import execution_engine as engine
from aws_management import inventory
from aws_management import proposals
from database.database import get_connection

from web import web_audit_runner
from web.web_scheduler_config import load_scheduler_config
from web.web_access import can_view_project_resources, current_user, json_error


changes_bp = Blueprint("changes", __name__)

RUN_ID_PATTERN = re.compile(r"^[0-9]{8}_[0-9]{6}_[0-9a-f]{8}$")
FINDING_ID_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def success(data=None, message=None, status_code=200):
    body = {"status": "SUCCESS", "data": data}
    if message:
        body["message"] = message
    return jsonify(body), status_code


def handle(view):
    from functools import wraps

    @wraps(view)
    def wrapper(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except engine.ChangeError as error:
            body = {"status": "ERROR", "message": str(error)}
            if error.details is not None:
                body["details"] = error.details
            return jsonify(body), error.status_code
        except aws_session.AwsScopeError:
            return json_error("Kết nối AWS sai Account/IAM identity; đã dừng thao tác.", 503)
        except Exception:
            current_app.logger.exception("Change API error: %s", request.endpoint)
            return json_error("Không thể xử lý yêu cầu thay đổi hạ tầng.", 500)

    return wrapper


def payload():
    if not request.is_json:
        raise engine.ChangeError("Yêu cầu phải sử dụng JSON.", 415)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise engine.ChangeError("Dữ liệu không hợp lệ.")
    return body


# ==================================================
# TRANG
# ==================================================

@changes_bp.route("/infrastructure")
def infrastructure_page():
    return render_template("infrastructure.html")


@changes_bp.route("/changes")
def changes_page():
    return render_template("changes.html")


# ==================================================
# INVENTORY (READ ONLY, aws-audit)
# ==================================================

@changes_bp.route("/api/infrastructure/inventory")
@handle
def inventory_api():
    if not can_view_project_resources(g.permissions):
        return json_error("Quyền xem tài nguyên của bạn không bao gồm Account/Region của dự án.", 403)
    data = inventory.collect_inventory()
    return success(data)


@changes_bp.route("/api/changes/catalog")
@handle
def catalog_api():
    permissions = g.permissions
    return success(A.catalog_for_ui(lambda action: permissions.allows(action.permission)))


# ==================================================
# YÊU CẦU THAY ĐỔI
# ==================================================

@changes_bp.route("/api/changes", methods=["GET"])
@handle
def list_api():
    status = request.args.get("status") or None
    return success(engine.list_requests(current_user(), status=status))


@changes_bp.route("/api/changes/count")
@handle
def count_api():
    """So yeu cau cho nguoi dung hien tai xu ly (badge tren menu)."""
    user = current_user()
    return success({
        "count": engine.action_needed_count(user) + proposals.pending_count(user)
    })


@changes_bp.route("/api/changes", methods=["POST"])
@handle
def create_api():
    body = payload()
    item = engine.create_request(
        current_user(), g.permissions,
        body.get("action_type"), body.get("parameters"), body.get("justification")
    )
    message = (
        "Yêu cầu rủi ro LOW đã được tự phê duyệt theo chính sách."
        if item["status"] == "APPROVED"
        else "Đã gửi yêu cầu, chờ ADMIN phê duyệt."
    )
    return success(item, message, 201)


@changes_bp.route("/api/changes/<int:request_id>")
@handle
def detail_api(request_id):
    return success(engine.get_request(request_id, current_user()))


@changes_bp.route("/api/changes/<int:request_id>/approve", methods=["POST"])
@handle
def approve_api(request_id):
    body = payload()
    item = engine.approve(
        request_id, current_user(), body.get("comment"), body.get("acknowledged_warnings", [])
    )
    return success(item, "Đã phê duyệt yêu cầu.")


@changes_bp.route("/api/changes/<int:request_id>/reject", methods=["POST"])
@handle
def reject_api(request_id):
    body = payload()
    return success(engine.reject(request_id, current_user(), body.get("comment")), "Đã từ chối yêu cầu.")


@changes_bp.route("/api/changes/<int:request_id>/cancel", methods=["POST"])
@handle
def cancel_api(request_id):
    return success(engine.cancel(request_id, current_user()), "Đã hủy yêu cầu.")


@changes_bp.route("/api/changes/<int:request_id>/execute", methods=["POST"])
@handle
def execute_api(request_id):
    item = engine.execute(request_id, current_user(), g.permissions)
    item["reaudit"] = trigger_reaudit(item)
    messages = {
        "SUCCEEDED": "Thực thi thành công và đã xác minh trạng thái thực tế trên AWS.",
        "FAILED": "Thực thi thất bại – AWS chưa thay đổi hoặc bị từ chối.",
        "VERIFICATION_FAILED": "AWS API đã chạy nhưng không xác minh được trạng thái mong đợi.",
    }
    message = messages.get(item["status"], item["status"])
    if item["reaudit"] == "STARTED":
        message += " Đã tự động chạy lại kiểm toán để cập nhật Findings."
    elif item["reaudit"] == "QUEUED":
        message += " Đã xếp hàng kiểm toán lại (đang có phiên kiểm toán khác chạy)."
    return success(item, message)


# ==================================================
# PHƯƠNG ÁN SỬA DO AI ĐỀ XUẤT (Subnet, Inbound/Outbound)
# ==================================================

@changes_bp.route("/api/proposals")
@handle
def proposals_api():
    return success(proposals.list_proposals(current_user(), request.args.get("status") or None))


@changes_bp.route("/api/proposals/<int:proposal_id>")
@handle
def proposal_detail_api(proposal_id):
    return success(proposals.get_proposal(proposal_id, current_user()))


@changes_bp.route("/api/proposals/draft", methods=["POST"])
@handle
def proposal_draft_api():
    body = payload()
    item = proposals.propose_for_draft(
        current_user(), g.permissions, body.get("action_type"), body.get("parameters")
    )
    return success(item, f"AI đã đề xuất phương án #{item['proposal_id']}, chờ ADMIN xem xét.", 201)


@changes_bp.route("/api/changes/<int:request_id>/propose", methods=["POST"])
@handle
def proposal_for_request_api(request_id):
    item = proposals.propose_for_request(request_id, current_user())
    return success(item, f"AI đã đề xuất phương án #{item['proposal_id']}.", 201)


@changes_bp.route("/api/proposals/<int:proposal_id>/retry", methods=["POST"])
@handle
def proposal_retry_api(proposal_id):
    item = proposals.retry(proposal_id, current_user(), payload().get("reason"))
    return success(item, f"AI đã đề xuất phương án mới (lần {item['attempt']}/{item['max_attempts']}).", 201)


@changes_bp.route("/api/proposals/<int:proposal_id>/accept", methods=["POST"])
@handle
def proposal_accept_api(proposal_id):
    body = payload()
    result = proposals.accept(
        proposal_id, current_user(), g.permissions,
        body.get("comment"), body.get("acknowledged_warnings", []),
        execute=body.get("execute") is True
    )
    message = result["message"]
    if result["executed"]:
        result["reaudit"] = trigger_reaudit(result["request"])
        if result["reaudit"] == "STARTED":
            message += " Đã tự động chạy lại kiểm toán."
        elif result["reaudit"] == "QUEUED":
            message += " Đã xếp hàng kiểm toán lại."
    return success(result, message)


@changes_bp.route("/api/proposals/<int:proposal_id>/manual", methods=["POST"])
@handle
def proposal_manual_api(proposal_id):
    item = proposals.close_manual(proposal_id, current_user(), payload().get("comment"))
    return success(item, "Đã đóng phương án; hãy tự sửa yêu cầu bằng tay.")


# Trạng thái mà AWS có thể đã thay đổi -> cần kiểm toán lại.
REAUDIT_STATUSES = frozenset({"SUCCEEDED", "VERIFICATION_FAILED"})


def after_change_enabled():
    """Cài đặt "Kiểm toán sau khi thay đổi AWS" (mặc định bật; đọc lỗi -> vẫn kiểm toán cho an toàn)."""
    if not aws_config.AUTO_REAUDIT_AFTER_CHANGE:
        return False
    try:
        return load_scheduler_config()["after_change"]
    except Exception:
        current_app.logger.exception("Không đọc được cài đặt kiểm toán sau thay đổi")
        return True


def trigger_reaudit(item):
    """Tự kiểm toán lại sau thay đổi; lỗi khởi động kiểm toán không làm hỏng kết quả thực thi."""
    if item.get("status") not in REAUDIT_STATUSES or not after_change_enabled():
        return None
    try:
        return web_audit_runner.request_reaudit(f"Sau thay đổi #{item['request_id']}")
    except Exception:
        current_app.logger.exception("Không thể khởi động kiểm toán lại sau thay đổi")
        return "ERROR"


@changes_bp.route("/api/changes/alerts")
@handle
def alerts_api():
    return success(engine.change_alerts())


# ==================================================
# AI REMEDIATION (ĐỀ XUẤT, KHÔNG TỰ THỰC THI)
# ==================================================

def load_finding(run_id, finding_id):
    if not RUN_ID_PATTERN.fullmatch(run_id or "") or not FINDING_ID_PATTERN.fullmatch(finding_id or ""):
        raise engine.ChangeError("RunID/FindingID không hợp lệ.")

    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT f.GroupID, f.Direction, f.Protocol, f.FromPort, f.ToPort, f.Sources,
                   f.RuleID, f.Severity, r.AccountID, r.Region, a.ValidationStatus
            FROM dbo.AuditFindings f
            JOIN dbo.AuditRuns r ON r.RunID = f.RunID
            LEFT JOIN dbo.AIAnalyses a ON a.RunID = f.RunID AND a.FindingID = f.FindingID
            WHERE f.RunID = ? AND f.FindingID = ?
            """,
            (run_id, finding_id)
        )
        return cursor.fetchone()
    finally:
        connection.close()


def remediation_parameters(finding, cidr):
    """Tham số thu hồi rule lấy từ dữ liệu kiểm toán xác định (không lấy từ văn bản AI)."""
    direction = (finding.Direction or "").lower()
    if direction not in ("inbound", "outbound"):
        raise engine.ChangeError("Finding không gắn với một rule Security Group.")

    sources = json.loads(finding.Sources or "[]")
    if cidr not in sources:
        raise engine.ChangeError("CIDR phải là một nguồn trong finding.")

    params = {"group_id": finding.GroupID, "protocol": finding.Protocol, "cidr": cidr}
    if finding.Protocol != "-1":
        params.update(from_port=finding.FromPort, to_port=finding.ToPort)

    action = "SG_REVOKE_INGRESS" if direction == "inbound" else "SG_REVOKE_EGRESS"
    return action, params


@changes_bp.route("/api/changes/from-finding", methods=["POST"])
@handle
def from_finding_api():
    body = payload()
    finding = load_finding(body.get("run_id"), body.get("finding_id"))

    if finding is None:
        raise engine.ChangeError("Không tìm thấy finding.", 404)

    if finding.AccountID != aws_config.AWS_ACCOUNT_ID or finding.Region != aws_config.AWS_REGION:
        raise engine.ChangeError("Finding không thuộc AWS Account/Region của dự án.", 409)

    if finding.ValidationStatus not in ("PASS", "REVIEW"):
        raise engine.ChangeError(
            "Phân tích AI của finding này không đạt AI Validator (FAIL/thiếu); không tạo đề xuất.", 409
        )

    action, params = remediation_parameters(finding, body.get("cidr"))

    item = engine.create_request(
        current_user(), g.permissions, action, params, body.get("justification"),
        source="AI", finding_id=body.get("finding_id")
    )
    return success(item, "Đã tạo đề xuất khắc phục từ AI – chờ ADMIN phê duyệt.", 201)


# ==================================================
# QUÉT TÀI NGUYÊN MẠNG KHÁC (VPC, Subnet, Route Table, NACL, Gateway, Elastic IP)
# ==================================================

def scan_posture():
    """Quét trạng thái AWS hiện tại (READ ONLY); luôn đọc mới để không sửa theo dữ liệu cũ."""
    if not can_view_project_resources(g.permissions):
        raise engine.ChangeError("Quyền xem tài nguyên của bạn không bao gồm Account/Region của dự án.", 403)
    data = inventory.collect_inventory()
    return {**network_posture.scan(data["resources"]), "scanned_at": data["collection_completed_at"]}


def posture_finding(finding_id):
    if not isinstance(finding_id, str) or not FINDING_ID_PATTERN.fullmatch(finding_id):
        raise engine.ChangeError("FindingID không hợp lệ.")
    for item in scan_posture()["findings"]:
        if item["finding_id"] == finding_id:
            return item
    raise engine.ChangeError("Phát hiện này không còn trên AWS; hãy quét lại.", 409)


@changes_bp.route("/api/infrastructure/posture")
@handle
def posture_api():
    return success(scan_posture())


@changes_bp.route("/api/changes/from-posture", methods=["POST"])
@handle
def from_posture_api():
    """Tạo yêu cầu sửa. Hành động và tham số lấy từ kết quả quét, không nhận từ trình duyệt."""
    body = payload()
    finding = posture_finding(body.get("finding_id"))
    fix = finding["fix"]
    if fix is None:
        raise engine.ChangeError("Phát hiện này không có cách sửa tự động an toàn; hãy xử lý bằng tay.", 409)
    item = engine.create_request(
        current_user(), g.permissions, fix["action_type"], fix["parameters"], body.get("justification"),
        finding_id=finding["finding_id"]
    )
    return success(item, "Đã tạo yêu cầu sửa, chờ ADMIN phê duyệt.", 201)
