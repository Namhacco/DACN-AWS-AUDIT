"""Module kiểm chứng dữ liệu và tạo báo cáo HTML có cấu trúc (Structured Report 2.0).

Cung cấp hàm `load_report_data(mode)` để đọc, đối chiếu toàn vẹn (SHA-256, Finding ID,
metadata, phiên bản Ground Truth 2.0/3.0, thống kê PASS/REVIEW/FAIL) giữa kết quả
kiểm toán, đầu ra AI có cấu trúc và kết quả AI Validator; đồng thời dựng file
`structured_security_report.html`.
"""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import json
import sys
from html import escape
from pathlib import Path
from collections import Counter
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent


def read_json(path):
    """Đọc và parse nội dung JSON từ đường dẫn file theo chuẩn UTF-8."""
    return json.loads(
        path.read_text(encoding="utf-8")
    )


def e(value):
    """Escape ký tự đặc biệt HTML để chống XSS khi render báo cáo."""
    return escape(str(value), quote=True)

# ============================================================
# KIEM TRA DU LIEU BAO CAO 2.0
# ============================================================

import hashlib

from audit import algorithm_registry as registry

from validate_ai_structured import (
    parse_json,
    build_findings_index,
    build_analyses_index,
    validate_ai_header,
    check_metadata,
)


def load_report_data(mode):
    """Tải và kiểm tra toàn diện tính nhất quán dữ liệu báo cáo theo chế độ `TEST` hoặc `LIVE`.

    Thực hiện chuỗi kiểm tra R-01 đến R-10: tồn tại file, cấu trúc JSON,
    SHA-256 dữ liệu đầu vào, cặp phiên bản AI Validator/Ground Truth (2.1/2.0 hoặc 3.0/3.0),
    khớp Finding ID giữa findings - AI - validator, đối chiếu metadata (kể cả V3 RiskAssessment)
    và đối soát các chỉ số thống kê (pass_rate, overall_status).

    Tham số:
        mode (str): Chế độ thực thi (`TEST` hoặc `LIVE`).

    Trả về:
        dict: Từ điển chứa toàn bộ dữ liệu đã xác thực và chỉ số tổng hợp.
    """
    if mode not in ("TEST", "LIVE"):
        raise ValueError("Chỉ hỗ trợ chế độ TEST hoặc LIVE.")

    folder = BASE_DIR / "results" / mode.lower()

    if mode == "TEST":
        findings_file = (
            BASE_DIR / "network_audit_test_results.json"
        )
    else:
        findings_file = (
            folder / "network_audit_results.json"
        )

    ai_file = folder / "ai_structured.json"

    validation_file = (
        folder / "ai_structured_validation.json"
    )

    # R-01: Kiem tra file dau vao
    for path in (
        findings_file,
        ai_file,
        validation_file
    ):
        if not path.is_file():
            raise ValueError(
                f"Không tìm thấy file: {path}"
            )

    # R-02: Doc va kiem tra JSON
    raw_findings = findings_file.read_bytes()

    findings = parse_json(raw_findings)
    ai_data = parse_json(ai_file.read_bytes())

    validation = parse_json(
        validation_file.read_bytes()
    )

    # Tính SHA-256 trên byte thô của file findings để đối chiếu tính toàn vẹn đầu vào
    input_sha256 = hashlib.sha256(
        raw_findings
    ).hexdigest()

    findings_index = build_findings_index(findings)

    # R-03, R-04, R-05, R-07:
    # Kiem tra phien ban, mode, SHA-256 va so luong
    analyses = validate_ai_header(
        ai_data,
        mode,
        findings,
        input_sha256
    )

    if not isinstance(validation, dict):
        raise ValueError(
            "Dữ liệu kiểm chứng không hợp lệ."
        )

    if validation.get("schema_version") != "2.0":
        raise ValueError(
            "Phiên bản dữ liệu kiểm chứng không tương thích."
        )

    ai_validator_version = validation.get(
        "ai_validator_version", "2.1"
    )

    ground_truth_version = validation.get(
        "ground_truth_version"
    )

    # Chỉ cho phép cặp phiên bản Validator và Ground Truth tương thích đã kiểm định
    if (
        ai_validator_version not in registry.VALIDATOR_VERSIONS
        or ground_truth_version
        != registry.ai_ground_truth_version(ai_validator_version)
    ):
        raise ValueError(
            "Unsupported validator and ground truth combination."
        )

    if validation.get("mode") != mode:
        raise ValueError(
            "Chế độ kiểm chứng không khớp."
        )

    if validation.get("status") != "SUCCESS":
        raise ValueError(
            "Quá trình kiểm chứng chưa hoàn thành."
        )

    if validation.get("input_sha256") != input_sha256:
        raise ValueError(
            "SHA-256 của dữ liệu kiểm chứng không khớp."
        )

    if validation.get("integrity_check") != "PASS":
        raise ValueError(
            "Kiểm tra tính toàn vẹn chưa đạt yêu cầu."
        )

    # R-06: Kiem tra Finding ID
    analyses_index = build_analyses_index(analyses)

    checks = validation.get("results")

    checks_index = build_analyses_index(checks)

    expected_ids = set(findings_index)

    if set(analyses_index) != expected_ids:
        raise ValueError(
            "Finding ID của AI không khớp dữ liệu kiểm toán."
        )

    if set(checks_index) != expected_ids:
        raise ValueError(
            "Finding ID của Validator không khớp dữ liệu kiểm toán."
        )

    # R-07: Kiem tra so luong
    total = len(findings)

    for field in ("total_findings", "total_analyses"):
        value = validation.get(field)

        if type(value) is not int or value != total:
            raise ValueError(
                f"Số lượng không hợp lệ: {field}"
            )

    severity_counts = Counter()
    status_counts = Counter()

    for finding_id, finding in findings_index.items():
        analysis = analyses_index[finding_id]
        check = checks_index[finding_id]

        # R-08: Kiem tra metadata
        metadata_errors = check_metadata(
            analysis,
            finding
        )

        if metadata_errors:
            raise ValueError(
                f"Metadata AI không khớp: {finding_id}"
            )

        fields = {
            "finding_id": "FindingId",
            "rule_id": "RuleId",
            "group_id": "GroupId",
            "direction": "Direction",
            "protocol": "Protocol",
            "from_port": "FromPort",
            "to_port": "ToPort",
            "port": "Port",
            "service": "Service",
            "severity": "Severity",
            "risk_score": "RiskScore",
            "sources": "Sources"
        }

        for field, original in fields.items():
            if (
                field not in check
                or type(check[field]) is not type(finding[original])
                or check[field] != finding[original]
            ):
                raise ValueError(
                    f"Metadata Validator không khớp: "
                    f"{finding_id} - {field}"
                )

        # Nếu dùng Validator 3.0, đối chiếu thêm điểm rủi ro tính toán và cờ context review
        if ai_validator_version in registry.V3_VALIDATOR_VERSIONS:

            if (
                finding.get("AuditEngineVersion") != "3.0"
                or finding.get("GroundTruthVersion") != "3.0"
            ):
                raise ValueError(
                    f"Invalid engine version: {finding_id}"
                )

            assessment = finding["RiskAssessment"]
            classification = finding["RiskClassification"]

            expected_metadata = {
                "ai_validator_version": ai_validator_version,
                "ground_truth_version": "3.0",
                "calculated_risk_score": assessment["score"],
                "calculated_severity": classification["score_severity"],
                "requires_context_review": classification["requires_context_review"]
            }

            for field, expected in expected_metadata.items():

                if (
                    field not in check
                    or type(check[field]) is not type(expected)
                    or check[field] != expected
                ):
                    raise ValueError(
                        f"Validator V3 metadata mismatch: "
                        f"{finding_id} - {field}"
                    )

        for field in ("cause", "risk", "recommendation"):
            value = analysis.get(field)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Nội dung AI không hợp lệ: {field}"
                )

        # R-09: Kiem tra trang thai
        status = check.get("status")

        if status not in ("PASS", "REVIEW", "FAIL"):
            raise ValueError(
                f"Trạng thái kiểm chứng không hợp lệ: {status}"
            )

        for field in ("failures", "reviews", "reasons"):
            values = check.get(field)

            if (
                not isinstance(values, list)
                or not all(
                    isinstance(value, str)
                    for value in values
                )
            ):
                raise ValueError(
                    f"Dữ liệu lý do không hợp lệ: {field}"
                )

        # Xác minh trạng thái (PASS/REVIEW/FAIL) phải khớp logic danh sách failures/reviews
        expected_status = (
            "FAIL" if check["failures"]
            else "REVIEW" if check["reviews"]
            else "PASS"
        )

        if status != expected_status:
            raise ValueError(
                f"Trạng thái không khớp lý do: {finding_id}"
            )

        severity = finding["Severity"]

        if severity not in (
            "CRITICAL", "HIGH", "REVIEW", "INFO"
        ):
            raise ValueError(
                f"Mức độ nghiêm trọng không hợp lệ: {severity}"
            )

        severity_counts[severity] += 1
        status_counts[status] += 1

    # R-10: Kiem tra thong ke
    for status in ("PASS", "REVIEW", "FAIL"):
        value = validation.get(status.lower())

        if (
            type(value) is not int
            or value != status_counts[status]
        ):
            raise ValueError(
                f"Thống kê kiểm chứng không khớp: {status}"
            )

    passed = status_counts["PASS"]
    review = status_counts["REVIEW"]
    failed = status_counts["FAIL"]

    pass_rate = round(
        passed / total * 100 if total else 0,
        2
    )

    if validation.get("pass_rate") != pass_rate:
        raise ValueError(
            "Tỷ lệ đạt yêu cầu không khớp."
        )

    overall_status = (
        "FAIL" if failed
        else "REVIEW" if review or total == 0
        else "PASS"
    )

    if validation.get("overall_status") != overall_status:
        raise ValueError(
            "Kết luận kiểm chứng không khớp."
        )

    return {
        "mode": mode,
        "folder": folder,
        "findings": findings,
        "ai_data": ai_data,
        "validation": validation,
        "ai_validator_version": ai_validator_version,
        "ground_truth_version": ground_truth_version,
        "analyses_index": analyses_index,
        "checks_index": checks_index,
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "total": total,
        "pass_rate": pass_rate,
        "overall_status": overall_status,
        "input_sha256": input_sha256,
        "integrity_check": "PASS"
    }

# ============================================================
# CAU HINH HIEN THI BAO CAO 2.0
# ============================================================

SEVERITY_LABELS = {
    "CRITICAL": "Nghiêm trọng",
    "HIGH": "Cao",
    "REVIEW": "Cần xem xét",
    "INFO": "Thông tin"
}

STATUS_LABELS = {
    "PASS": "Đạt yêu cầu",
    "REVIEW": "Cần xem xét",
    "FAIL": "Không đạt"
}

MODE_LABELS = {
    "TEST": "Kiểm thử mô phỏng (TEST)",
    "LIVE": "Dữ liệu AWS (LIVE)"
}

DIRECTION_LABELS = {
    "inbound": "Đi vào",
    "outbound": "Đi ra"
}

PROTOCOL_LABELS = {
    "tcp": "TCP",
    "udp": "UDP",
    "icmp": "ICMP",
    "-1": "Tất cả giao thức"
}


def display_port(port):
    """Định dạng số cổng để hiển thị (trả về 'Không áp dụng' nếu None)."""
    if port is None:
        return "Không áp dụng"

    return str(port)


def display_service(service):
    """Định dạng tên dịch vụ AWS để hiển thị thân thiện."""
    if service == "ALL":
        return "Tất cả dịch vụ"

    return str(service)


def display_port_range(start, end):
    """Định dạng dải cổng (`start - end` hoặc cổng đơn nếu trùng nhau)."""
    if start is None or end is None:
        return "Không áp dụng"

    if start == end:
        return str(start)

    return f"{start} - {end}"


# ============================================================
# TAO BAO CAO HTML
# ============================================================

def generate_report(mode):
    """Tổng hợp dữ liệu đã kiểm chứng và xuất file `structured_security_report.html`.

    Hỗ trợ hiển thị cả mô hình đánh giá rủi ro V2.0 và V3.0 (RiskAssessment/RiskClassification),
    đồng thời ghi file theo cơ chế atomic (ghi tạm rồi đổi tên).

    Tham số:
        mode (str): Chế độ kiểm toán (`TEST` hoặc `LIVE`).

    Trả về:
        Path: Đường dẫn file báo cáo HTML đã lưu.
    """

    data = load_report_data(mode)

    folder = data["folder"]

    findings = data["findings"]
    ai_data = data["ai_data"]
    validation = data["validation"]

    analyses_index = data["analyses_index"]
    checks_index = data["checks_index"]

    severity_counts = data["severity_counts"]
    status_counts = data["status_counts"]

    # Xác định phiên bản Audit Engine đồng nhất trong tập findings (không cho phép trộn V2/V3)
    engine_versions = {
        item.get("AuditEngineVersion", "2.0")
        for item in findings
    }

    if not engine_versions:
        engine_versions = {
            "3.0"
            if data["ai_validator_version"]
            in registry.V3_VALIDATOR_VERSIONS
            else "UNKNOWN"
        }

    if len(engine_versions) != 1:
        raise ValueError("Mixed audit engine versions")

    engine_version = next(iter(engine_versions))

    if engine_version not in ("2.0", "3.0", "UNKNOWN"):
        raise ValueError("Unsupported audit engine version")

    is_v3 = engine_version == "3.0"

    severity_labels = dict(SEVERITY_LABELS)

    # Với Engine 3.0, sử dụng thang mức độ score_severity (CRITICAL/HIGH/MEDIUM/LOW/INFO)
    if is_v3:

        severity_labels = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
            "INFO": "INFO"
        }

        severity_counts = Counter(
            item["RiskClassification"]["score_severity"]
            for item in findings
        )

        if set(severity_counts) - set(severity_labels):
            raise ValueError("Invalid calculated severity")

    total = data["total"]
    pass_rate = data["pass_rate"]
    overall_status = data["overall_status"]

    generated_at = datetime.now().astimezone().strftime(
        "%d/%m/%Y %H:%M:%S %z"
    )

    cards = []
    risk_bars = []
    rows = []
    details = []

    # ========================================================
    # THE THONG KE
    # ========================================================

    cards.append(f"""
        <div class="card">
            <span>Tổng số phát hiện</span>
            <h2>{total}</h2>
        </div>
    """)

    for severity, label in severity_labels.items():

        count = severity_counts[severity]

        cards.append(f"""
            <div class="card">
                <span>{e(label)}</span>
                <h2 class="{severity}">{count}</h2>
            </div>
        """)

        percent = count / total * 100 if total else 0

        risk_bars.append(f"""
            <div class="bar-label">
                <strong>{e(label)}</strong>
                <span>{count} ({percent:.1f}%)</span>
            </div>

            <div class="bar-track">
                <div class="bar-fill bg-{severity}"
                     style="width:{percent:.2f}%">
                </div>
            </div>
        """)

    # ========================================================
    # CHI TIET TUNG PHAT HIEN
    # ========================================================

    for index, finding in enumerate(findings, 1):

        finding_id = finding["FindingId"]

        analysis = analyses_index[finding_id]
        check = checks_index[finding_id]

        rule_id = e(finding["RuleId"])
        group_id = e(finding["GroupId"])

        group_name = e(
            finding.get("GroupName", "Không xác định")
        )

        vpc_id = e(
            finding.get("VpcId", "Không xác định")
        )

        service = e(
            display_service(finding["Service"])
        )

        port = e(
            display_port(finding["Port"])
        )

        port_range = e(
            display_port_range(
                finding["FromPort"],
                finding["ToPort"]
            )
        )

        direction = e(
            DIRECTION_LABELS[finding["Direction"]]
        )

        protocol = e(
            PROTOCOL_LABELS.get(
                finding["Protocol"],
                finding["Protocol"]
            )
        )

        risk_details_html = ""

        if is_v3:

            assessment = finding["RiskAssessment"]
            classification = finding["RiskClassification"]

            severity = classification["score_severity"]
            risk_score = assessment["score"]

            context_review = (
                "YES"
                if classification["requires_context_review"]
                else "NO"
            )

            risk_details_html = f"""
                <p><strong>Risk model:</strong>
                {e(assessment["model_version"])}</p>

                <p><strong>Risk model status:</strong>
                {e(assessment["status"])}</p>

                <p><strong>Risk formula:</strong>
                {e(assessment["formula"])}</p>

                <p><strong>Context review:</strong>
                {context_review}</p>

                <p><strong>Legacy risk score:</strong>
                {e(finding["RiskScore"])}/100</p>

                <p><strong>Legacy severity:</strong>
                {e(finding["Severity"])}</p>
            """

        else:

            severity = finding["Severity"]
            risk_score = finding["RiskScore"]

        severity_label = severity_labels[severity]

        status = check["status"]
        status_label = STATUS_LABELS[status]

        sources = e(
            ", ".join(finding["Sources"])
        )

        address_label = (
            "Địa chỉ đích"
            if finding["Direction"] == "outbound"
            else "Địa chỉ nguồn"
        )

        reasons_html = "".join(
            f"<li>{e(reason)}</li>"
            for reason in check["reasons"]
        )

        if not reasons_html:
            reasons_html = (
                "<li>Không phát hiện vi phạm "
                "trong các quy tắc kiểm chứng.</li>"
            )

        warning_html = ""

        if status == "REVIEW":
            warning_html = """
                <div class="notice">
                    Nội dung AI cần được chuyên gia
                    kiểm tra trước khi áp dụng.
                </div>
            """

        elif status == "FAIL":
            warning_html = """
                <div class="notice danger-notice">
                    Nội dung AI không đạt yêu cầu.
                    Không sử dụng khuyến nghị này
                    để thay đổi cấu hình AWS.
                </div>
            """

        rows.append(f"""
            <tr>
                <td>{index}</td>
                <td>{rule_id}</td>
                <td>{group_id}</td>
                <td>{service}</td>
                <td>{direction}</td>
                <td>{port}</td>
                <td>{sources}</td>

                <td class="{severity}">
                    {e(severity_label)}
                </td>

                <td>{risk_score}/100</td>

                <td class="{status}">
                    {e(status_label)} ({status})
                </td>

                <td>
                    <a href="#finding-{index}">
                        Chi tiết
                    </a>
                </td>
            </tr>
        """)

        details.append(f"""
            <section class="panel"
                     id="finding-{index}">

                <h3>
                    {index}. {rule_id} - {service}
                </h3>

                <div class="metadata">

                    <p><strong>Security Group:</strong>
                    {group_id}</p>

                    <p><strong>Tên nhóm:</strong>
                    {group_name}</p>

                    <p><strong>VPC:</strong>
                    {vpc_id}</p>

                    <p><strong>Chiều lưu lượng:</strong>
                    {direction}</p>

                    <p><strong>Giao thức:</strong>
                    {protocol}</p>

                    <p><strong>Cổng phát hiện:</strong>
                    {port}</p>

                    <p><strong>Phạm vi cổng:</strong>
                    {port_range}</p>

                    <p><strong>{address_label}:</strong>
                    {sources}</p>

                    <p><strong>Mức độ:</strong>
                    <span class="{severity}">
                        {e(severity_label)}
                    </span></p>

                    <p><strong>Điểm rủi ro:</strong>
                    {risk_score}/100</p>

                    {risk_details_html}

                </div>

                <p class="identifier">
                    <strong>Finding ID:</strong>
                    {e(finding_id)}
                </p>

                <h4>Kết quả kiểm toán cấu hình</h4>

                <div class="analysis">
                    {e(finding["Issue"])}
                </div>

                <h4>Nguyên nhân do AI phân tích</h4>

                <div class="analysis">
                    {e(analysis["cause"])}
                </div>

                <h4>Đánh giá rủi ro của AI</h4>

                <div class="analysis">
                    {e(analysis["risk"])}
                </div>

                <h4>Khuyến nghị khắc phục của AI</h4>

                <div class="analysis">
                    {e(analysis["recommendation"])}
                </div>

                <h4>Kết quả kiểm chứng AI</h4>

                <p class="{status}">
                    {e(status_label)} ({status})
                </p>

                <ul>{reasons_html}</ul>

                {warning_html}

                <a href="#top">Về đầu báo cáo</a>

            </section>
        """)

    if not findings:

        rows.append("""
            <tr>
                <td colspan="11">
                    Không có phát hiện thuộc phạm vi
                    các quy tắc kiểm toán hiện tại.
                </td>
            </tr>
        """)

        details.append("""
            <div class="notice">
                Không có phát hiện để phân tích AI.
                Kết quả này không chứng minh toàn bộ
                hạ tầng AWS an toàn.
            </div>
        """)

    rate_text = (
        f"{pass_rate:.2f}%"
        if total
        else "Không áp dụng"
    )

    # ========================================================
    # GIAO DIEN HTML
    # ========================================================

    html = f"""
<!DOCTYPE html>
<html lang="vi">
<head>

<meta charset="UTF-8">

<meta name="viewport"
      content="width=device-width, initial-scale=1.0">

<title>Báo cáo kiểm toán bảo mật AWS 2.0</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    font-family: Arial, sans-serif;
    background: #f1f5f9;
    color: #1e293b;
    line-height: 1.6;
}}

header {{
    background: #0f172a;
    color: white;
    padding: 36px;
}}

header h1 {{
    margin: 0 0 12px;
    font-size: 28px;
}}

header p {{
    margin: 5px 0;
    color: #cbd5e1;
}}

.container {{
    max-width: 1500px;
    margin: auto;
    padding: 24px;
}}

.cards {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
}}

.card, .panel {{
    background: white;
    padding: 22px;
    border-radius: 10px;
    border: 1px solid #e2e8f0;
}}

.panel {{
    margin-bottom: 24px;
}}

.card span {{
    font-size: 14px;
    color: #475569;
}}

.card h2 {{
    font-size: 34px;
    margin: 8px 0 0;
}}

.CRITICAL, .FAIL {{
    color: #b91c1c;
    font-weight: bold;
}}

.HIGH {{
    color: #c2410c;
    font-weight: bold;
}}

.REVIEW {{
    color: #a16207;
    font-weight: bold;
}}

.INFO {{
    color: #1d4ed8;
    font-weight: bold;
}}

.PASS {{
    color: #15803d;
    font-weight: bold;
}}

.MEDIUM {{
    color: #a16207;
    font-weight: bold;
}}

.LOW {{
    color: #0f766e;
    font-weight: bold;
}}

.bg-MEDIUM {{
    background: #eab308;
}}

.bg-LOW {{
    background: #14b8a6;
}}

.bg-CRITICAL {{
    background: #dc2626;
}}

.bg-HIGH {{
    background: #ea580c;
}}

.bg-REVIEW {{
    background: #d97706;
}}

.bg-INFO {{
    background: #2563eb;
}}

.bar-label {{
    display: flex;
    justify-content: space-between;
}}

.bar-track {{
    height: 18px;
    background: #e2e8f0;
    border-radius: 5px;
    overflow: hidden;
    margin: 8px 0 20px;
}}

.bar-fill {{
    height: 100%;
}}

.table-wrap {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 14px;
}}

th, td {{
    padding: 12px;
    text-align: left;
    border-bottom: 1px solid #e2e8f0;
    overflow-wrap: anywhere;
}}

th {{
    background: #0f172a;
    color: white;
}}

tr:hover {{
    background: #f8fafc;
}}

.metadata {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(250px, 1fr));
    gap: 8px 20px;
}}

.metadata p {{
    margin: 4px 0;
    overflow-wrap: anywhere;
}}

.analysis {{
    background: #f8fafc;
    padding: 16px;
    border-left: 4px solid #2563eb;
    white-space: pre-line;
    overflow-wrap: anywhere;
}}

.identifier {{
    background: #f1f5f9;
    padding: 12px;
    font-size: 13px;
    overflow-wrap: anywhere;
}}

.notice {{
    background: #fff7ed;
    padding: 18px;
    border-left: 4px solid #d97706;
    margin: 16px 0;
}}

.danger-notice {{
    background: #fef2f2;
    border-left-color: #dc2626;
}}

a {{
    color: #1d4ed8;
}}

footer {{
    text-align: center;
    color: #64748b;
    padding: 24px;
}}

@media print {{

    body {{
        background: white;
    }}

    .container {{
        padding: 0;
    }}

    .panel {{
        border-radius: 0;
    }}

    h2, h3, h4 {{
        break-after: avoid;
    }}

    tr {{
        break-inside: avoid;
    }}

    .table-wrap {{
        overflow: visible;
    }}

    table {{
        font-size: 10px;
    }}
}}

</style>

</head>

<body id="top">

<header>

    <h1>BÁO CÁO KIỂM TOÁN BẢO MẬT AWS</h1>

    <p>Hệ thống kiểm toán cấu hình mạng và bảo mật
       ứng dụng trí tuệ nhân tạo</p>

    <p>Report version: 2.0</p>

    <p>Audit Engine: {e(engine_version)}</p>

    <p>AI Validator: {e(data["ai_validator_version"])}</p>

    <p>Validation Ground Truth: {e(data["ground_truth_version"])}</p>

    <p>Chế độ: {e(MODE_LABELS[mode])}</p>

    <p>Thời gian tạo báo cáo: {e(generated_at)}</p>

</header>

<main class="container">

    <h2>1. Tổng quan kết quả kiểm toán</h2>

    <div class="cards">
        {''.join(cards)}
    </div>

    <section class="panel">

        <h2>2. Phân bố mức độ rủi ro</h2>

        {''.join(risk_bars)}

    </section>

    <section class="panel">

        <h2>3. Tổng quan kiểm chứng AI</h2>

        <div class="cards">

            <div class="card">
                <span>Đạt yêu cầu (PASS)</span>
                <h2 class="PASS">
                    {status_counts["PASS"]}
                </h2>
            </div>

            <div class="card">
                <span>Cần xem xét (REVIEW)</span>
                <h2 class="REVIEW">
                    {status_counts["REVIEW"]}
                </h2>
            </div>

            <div class="card">
                <span>Không đạt (FAIL)</span>
                <h2 class="FAIL">
                    {status_counts["FAIL"]}
                </h2>
            </div>

            <div class="card">
                <span>Tỷ lệ đạt quy tắc kiểm chứng</span>
                <h2>{e(rate_text)}</h2>
            </div>

        </div>

        <p><strong>Kết luận kiểm chứng:</strong>

            <span class="{overall_status}">
                {e(STATUS_LABELS[overall_status])}
                ({overall_status})
            </span>

        </p>

        <p>
            Tỷ lệ trên phản ánh kết quả kiểm chứng
            theo quy tắc, không phải độ chính xác
            tuyệt đối của AI.
        </p>

    </section>

    <section class="panel">

        <h2>4. Danh sách phát hiện bảo mật</h2>

        <div class="table-wrap">

            <table>

                <thead>
                    <tr>
                        <th>STT</th>
                        <th>Mã quy tắc</th>
                        <th>Security Group</th>
                        <th>Dịch vụ</th>
                        <th>Chiều lưu lượng</th>
                        <th>Cổng</th>
                        <th>CIDR</th>
                        <th>Mức độ</th>
                        <th>Điểm rủi ro</th>
                        <th>Kiểm chứng AI</th>
                        <th>Chi tiết</th>
                    </tr>
                </thead>

                <tbody>
                    {''.join(rows)}
                </tbody>

            </table>

        </div>

    </section>

    <h2>5. Phân tích chi tiết từng phát hiện</h2>

    {''.join(details)}

    <section class="panel">

        <h2>6. Tính nhất quán và toàn vẹn dữ liệu</h2>

        <p>
            <strong>Kiểm tra dữ liệu:</strong>
            <span class="PASS">Đạt yêu cầu (PASS)</span>
        </p>

        <p>
            Đã đối chiếu SHA-256 của dữ liệu kiểm toán,
            Finding ID, metadata, chế độ thực thi,
            phiên bản và số lượng phát hiện.
        </p>

        <p class="identifier">
            <strong>SHA-256:</strong>
            {e(data["input_sha256"])}
        </p>

        <p>
            SHA-256 được sử dụng để kiểm tra tính
            nhất quán của dữ liệu kiểm toán,
            không thay thế chữ ký số.
        </p>

    </section>

    <section class="panel">

        <h2>7. Thông tin hệ thống</h2>

        <p><strong>Mô hình AI:</strong>
        {e(ai_data.get("model", "Không xác định"))}</p>

        <p><strong>Phiên bản dữ liệu AI:</strong>
        {e(ai_data["schema_version"])}</p>

        <p><strong>Audit Engine:</strong>
        {e(engine_version)}</p>

        <p><strong>AI Validator:</strong>
        {e(data["ai_validator_version"])}</p>

        <p><strong>Phiên bản Ground Truth:</strong>
        {e(validation["ground_truth_version"])}</p>

        <p><strong>Thời gian phân tích AI (UTC):</strong>
        {e(ai_data.get("generated_at_utc", "Không xác định"))}</p>

        <p><strong>Thời gian kiểm chứng AI (UTC):</strong>
        {e(validation.get("validated_at_utc", "Không xác định"))}</p>

        <p><strong>Phương pháp kiểm chứng:</strong>
        Đối chiếu dữ liệu và quy tắc Ground Truth.</p>

    </section>

    <section class="panel">

        <h2>8. Kết luận và giới hạn kiểm toán</h2>

        <p>
            Hệ thống ghi nhận {total} phát hiện
            thuộc phạm vi kiểm toán hiện tại.
        </p>

        <p>
            Kết quả kiểm chứng AI gồm
            {status_counts["PASS"]} đạt yêu cầu,
            {status_counts["REVIEW"]} cần xem xét và
            {status_counts["FAIL"]} không đạt.
        </p>

        <div class="notice">

            <strong>Giới hạn của hệ thống</strong>

            <p>
                Phát hiện Security Group phản ánh
                quyền truy cập được cấu hình,
                không chứng minh khả năng truy cập
                thực tế từ Internet.
            </p>

            <p>
                Điểm rủi ro được xác định theo
                Ground Truth, không do AI tự quyết định.
            </p>

            <p>
                Kết quả PASS không bảo đảm nội dung
                AI chính xác tuyệt đối.
            </p>

            <p>
                Khuyến nghị AI cần được kiểm tra
                trước khi áp dụng vào môi trường AWS.
            </p>

            <p>
                Báo cáo không xác nhận rằng cấu hình
                đã được khắc phục hoặc đã tái kiểm toán.
            </p>

            <p>
                {"Dữ liệu TEST là dữ liệu mô phỏng, không đại diện cho môi trường AWS thực tế."
                if mode == "TEST"
                else "Kết quả LIVE chỉ phản ánh dữ liệu đã thu thập và phạm vi quy tắc kiểm toán hiện tại."}
            </p>

        </div>

    </section>

</main>

<footer>

    Hệ thống kiểm toán mạng và bảo mật AWS

    <br>

    Đồ án chuyên ngành

</footer>

</body>

</html>
"""

    # ========================================================
    # LUU BAO CAO
    # ========================================================

    # Ghi file HTML thông qua file tạm (.html.tmp) để đảm bảo atomic write
    output_file = (
        folder / "structured_security_report.html"
    )

    temp_file = output_file.with_suffix(".html.tmp")

    folder.mkdir(parents=True, exist_ok=True)

    try:

        temp_file.write_text(
            html,
            encoding="utf-8"
        )

        temp_file.replace(output_file)

    finally:

        temp_file.unlink(missing_ok=True)

    print("=" * 60)
    print("BÁO CÁO KIỂM TOÁN BẢO MẬT AWS 2.0")
    print("=" * 60)

    print("Chế độ:", MODE_LABELS[mode])
    print("Tổng số phát hiện:", total)

    for severity, label in severity_labels.items():

        print(
            f"{label}:",
            severity_counts[severity]
        )

    print("-" * 60)

    print("AI đạt yêu cầu:", status_counts["PASS"])
    print("AI cần xem xét:", status_counts["REVIEW"])
    print("AI không đạt:", status_counts["FAIL"])

    print("Tỷ lệ đạt:", rate_text)

    print(
        "Kết luận kiểm chứng:",
        STATUS_LABELS[overall_status]
    )

    print("Kiểm tra dữ liệu: PASS")

    print("Đã tạo báo cáo:", output_file)

    print("=" * 60)

    return output_file


# ============================================================
# CHUONG TRINH CHINH
# ============================================================

if __name__ == "__main__":

    try:

        mode = (
            sys.argv[1].upper()
            if len(sys.argv) > 1
            else "TEST"
        )

        generate_report(mode)

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:

        print("LỖI XUẤT BÁO CÁO:", error)

        sys.exit(1)