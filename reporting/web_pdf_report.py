"""Module xuất báo cáo PDF kiểm toán bảo mật AWS (LIVE) bằng ReportLab.

Xác thực tính toàn vẹn của snapshot (manifest trước/sau, chữ ký snapshot và đối chiếu
SQL Server) trước khi tổng hợp các phần: thông tin phiên, phân bố rủi ro, kết quả
kiểm chứng AI, chi tiết từng phát hiện và giới hạn đánh giá vào luồng `BytesIO`.
"""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

from audit import algorithm_registry as registry

import os
from pathlib import Path
from io import BytesIO
from xml.sax.saxutils import escape
from datetime import datetime, timezone, timedelta

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)

from audit.audit_snapshot_integrity import (
    verify_snapshot,
    verify_manifest,
    read_json
)

from pipeline.compare_audit_history import (
    load_verified_snapshot
)

from web.web_reaudit import verify_sql_snapshot


BASE_DIR = Path(__file__).resolve().parent.parent
FONT_DIR = BASE_DIR / "fonts"

NAVY = colors.HexColor("#173254")
BLUE = colors.HexColor("#2563eb")
GRAY = colors.HexColor("#64748b")
LIGHT = colors.HexColor("#f1f5f9")

SEVERITY_LABELS = {
    "CRITICAL": "Nghiêm trọng",
    "HIGH": "Cao",
    "REVIEW": "Cần xem xét",
    "INFO": "Thông tin"
}

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "REVIEW": "#ca8a04",
    "INFO": "#2563eb"
}


def font_path(file_name):
    """Uu tien fonts/ cua du an; neu khong co (font ban quyen khong dua len Git)
    thi dung font co san cua Windows."""

    local = FONT_DIR / file_name

    if local.exists():
        return str(local)

    windows = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts" / file_name

    if windows.exists():
        return str(windows)

    raise FileNotFoundError(
        f"Khong tim thay font {file_name} trong {FONT_DIR} hoac thu muc Fonts cua Windows."
    )


def register_fonts():
    """Đăng ký bộ font TrueType Arial (thường và đậm) để hỗ trợ tiếng Việt trong PDF."""

    pdfmetrics.registerFont(
        TTFont(
            "Arial",
            font_path("arial.ttf")
        )
    )

    pdfmetrics.registerFont(
        TTFont(
            "ArialBold",
            font_path("arialbd.ttf")
        )
    )

    pdfmetrics.registerFontFamily(
        "Arial",
        normal="Arial",
        bold="ArialBold"
    )


def make_styles():
    """Khởi tạo bộ ParagraphStyle chuẩn cho tiêu đề, đề mục và nội dung báo cáo PDF."""

    return {
        "title": ParagraphStyle(
            "ReportTitle",
            fontName="ArialBold",
            fontSize=21,
            leading=28,
            textColor=NAVY,
            alignment=1,
            spaceAfter=12
        ),

        "subtitle": ParagraphStyle(
            "ReportSubtitle",
            fontName="Arial",
            fontSize=11,
            leading=17,
            textColor=GRAY,
            alignment=1,
            spaceAfter=16
        ),

        "heading": ParagraphStyle(
            "SectionHeading",
            fontName="ArialBold",
            fontSize=14,
            leading=20,
            textColor=NAVY,
            spaceBefore=14,
            spaceAfter=10,
            keepWithNext=True
        ),

        "finding": ParagraphStyle(
            "FindingHeading",
            fontName="ArialBold",
            fontSize=11,
            leading=17,
            textColor=NAVY,
            spaceBefore=12,
            spaceAfter=7,
            keepWithNext=True
        ),

        "body": ParagraphStyle(
            "Body",
            fontName="Arial",
            fontSize=10,
            leading=16,
            spaceAfter=6
        )
    }


def safe(value):
    """Escape ký tự XML cho ReportLab Paragraph và đổi xuống dòng thành thẻ `<br/>`."""

    if value is None:
        value = "Không áp dụng"

    return escape(str(value)).replace(
        "\n", "<br/>"
    )


def format_time(value):
    """Chuyển chuỗi thời gian ISO-8601 UTC sang định dạng giờ Việt Nam (UTC+7)."""

    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    vietnam = timezone(timedelta(hours=7))

    return timestamp.astimezone(vietnam).strftime(
        "%d/%m/%Y %H:%M:%S UTC+7"
    )


def load_pdf_data(snapshot_dir):
    """Nạp và kiểm chứng toàn vẹn dữ liệu snapshot LIVE trước khi dựng PDF.

    Thực hiện kiểm tra manifest trước khi đọc, verify snapshot và đối chiếu SQL Server,
    đọc JSON phát hiện/AI/kiểm chứng, sau đó verify lại manifest để phát hiện thay đổi
    trong quá trình tạo báo cáo (chống race condition / TOCTOU).

    Tham số:
        snapshot_dir (str | Path): Thư mục chứa snapshot LIVE.

    Trả về:
        dict: Gồm `summary`, `findings`, `analyses` (index theo finding_id),
              `checks` (index theo finding_id) và tên `model` AI.
    """

    snapshot_dir = Path(snapshot_dir)

    # Kiểm tra manifest trước khi đọc dữ liệu snapshot
    manifest_before = verify_manifest(
        snapshot_dir, "LIVE"
    )

    summary = verify_snapshot(
        snapshot_dir, "LIVE"
    )

    snapshot = load_verified_snapshot(
        snapshot_dir, "LIVE"
    )

    verify_sql_snapshot(snapshot)

    findings = read_json(
        snapshot_dir / "network_audit_results.json"
    )

    ai_data = read_json(
        snapshot_dir / "ai_structured.json"
    )

    validation = read_json(
        snapshot_dir / "ai_structured_validation.json"
    )

    # Xác minh lại manifest sau khi đọc xong để bảo đảm snapshot không bị sửa giữa chừng
    manifest_after = verify_manifest(
        snapshot_dir, "LIVE"
    )

    if manifest_before != manifest_after:
        raise ValueError(
            "Snapshot đã thay đổi khi tạo PDF."
        )

    analyses = {
        item["finding_id"]: item
        for item in ai_data["analyses"]
    }

    checks = {
        item["finding_id"]: item
        for item in validation["results"]
    }

    return {
        "summary": summary,
        "findings": findings,
        "analyses": analyses,
        "checks": checks,
        "model": ai_data["model"]
    }


def draw_footer(canvas, doc):
    """Vẽ đường kẻ chân trang, tên hệ thống và số trang lên mỗi trang PDF."""

    width, height = A4

    canvas.saveState()

    canvas.setStrokeColor(
        colors.HexColor("#cbd5e1")
    )

    canvas.line(
        18 * mm,
        17 * mm,
        width - 18 * mm,
        17 * mm
    )

    canvas.setFont("Arial", 8)
    canvas.setFillColor(GRAY)

    canvas.drawString(
        18 * mm,
        12 * mm,
        "AWS Security Audit System 3.0"
    )

    canvas.drawRightString(
        width - 18 * mm,
        12 * mm,
        f"Trang {doc.page}"
    )

    canvas.restoreState()


def generate_pdf(snapshot_dir):
    """Tạo tài liệu PDF báo cáo kiểm toán bảo mật AWS từ một snapshot đã kiểm chứng.

    Tham số:
        snapshot_dir (str | Path): Đường dẫn thư mục snapshot LIVE.

    Trả về:
        BytesIO: Bộ đệm chứa nội dung PDF hoàn chỉnh (đã đưa con trỏ về đầu `seek(0)`).
    """

    register_fonts()

    data = load_pdf_data(snapshot_dir)

    summary = data["summary"]
    findings = data["findings"]
    analyses = data["analyses"]
    checks = data["checks"]

    engine_version = summary.get(
        "audit_engine_version", "2.0"
    )

    ai_validator_version = summary.get(
        "ai_validator_version", "2.1"
    )

    is_v3 = engine_version == "3.0"

    severity_labels = dict(SEVERITY_LABELS)
    severity_colors = dict(SEVERITY_COLORS)

    # Nếu sử dụng Audit Engine 3.0 thì dùng thang mức độ 5 cấp (có MEDIUM/LOW)
    if is_v3:

        severity_labels = {
            "CRITICAL": SEVERITY_LABELS["CRITICAL"],
            "HIGH": SEVERITY_LABELS["HIGH"],
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
            "INFO": SEVERITY_LABELS["INFO"]
        }

        severity_colors.update({
            "MEDIUM": "#ca8a04",
            "LOW": "#16a34a"
        })

    def get_severity(finding):
        """Lấy nhãn mức độ rủi ro tương thích với Engine V2 hoặc V3."""

        if is_v3:
            return finding["RiskClassification"]["score_severity"]

        return finding["Severity"]

    def get_risk_score(finding):
        """Lấy điểm rủi ro tương thích với Engine V2 hoặc V3."""

        if is_v3:
            return finding["RiskAssessment"]["score"]

        return finding["RiskScore"]

    severity_counts = {
        severity: 0
        for severity in severity_labels
    }

    for finding in findings:
        severity_counts[get_severity(finding)] += 1

    context_review_count = sum(
        finding["RiskClassification"]["requires_context_review"]
        for finding in findings
    ) if is_v3 else 0

    styles = make_styles()

    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=24 * mm,
        title="Bao cao kiem toan AWS",
        author="AWS Security Audit System"
    )

    story = []

    def heading(text):
        """Thêm đoạn tiêu đề mục lớn vào danh sách phần tử PDF (`story`)."""
        story.append(
            Paragraph(safe(text), styles["heading"])
        )

    def body(label, value):
        """Thêm dòng thông tin dạng `Nhãn: Giá trị` vào `story`."""
        story.append(
            Paragraph(
                f"<b>{safe(label)}:</b> {safe(value)}",
                styles["body"]
            )
        )

    def table(rows, widths):
        """Tạo bảng ReportLab có lặp lại dòng tiêu đề khi ngắt trang và tô màu xen kẽ."""

        content = [
            [
                Paragraph(
                    safe(cell),
                    styles["body"]
                )
                for cell in row
            ]
            for row in rows
        ]

        result = Table(
            content,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT"
        )

        result.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#dbeafe")),

            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, LIGHT]),

            ("GRID", (0, 0), (-1, -1),
             0.4, colors.HexColor("#cbd5e1")),

            ("VALIGN", (0, 0), (-1, -1), "TOP"),

            ("LEFTPADDING", (0, 0), (-1, -1), 8),

            ("RIGHTPADDING", (0, 0), (-1, -1), 8),

            ("TOPPADDING", (0, 0), (-1, -1), 6),

            ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
        ]))

        story.append(result)
        story.append(Spacer(1, 8))

    # 1. TONG QUAN

    story.append(Paragraph(
        "BÁO CÁO KIỂM TOÁN<br/>BẢO MẬT AWS",
        styles["title"]
    ))

    story.append(Paragraph(
        "AWS SECURITY AUDIT SYSTEM 3.0",
        styles["subtitle"]
    ))

    heading("1. Thông tin phiên kiểm toán")

    body("Run ID", summary["run_id"])
    body("Audit Engine Version", engine_version)
    body("AI Validator Version", ai_validator_version)
    body("Audit Ground Truth Version", engine_version)
    body(
        "AI Ground Truth Version",
        registry.ai_ground_truth_version(ai_validator_version)
    )
    body("Chế độ", "LIVE AWS")
    body("Region", summary["scope"]["region"])

    body(
        "Thời gian thu thập",
        format_time(summary["collected_at_utc"])
    )

    body(
        "Thời gian lưu Snapshot",
        format_time(summary["saved_at_utc"])
    )

    body(
        "Thời gian xuất PDF",
        format_time(
            datetime.now(timezone.utc).isoformat()
        )
    )

    body(
        "Số lượng VPC",
        summary["resource_counts"]["vpcs"]
    )

    body(
        "Số lượng Security Group",
        summary["resource_counts"]["security_groups"]
    )

    body(
        "Tổng số phát hiện",
        summary["total_findings"]
    )

    # 2. THONG KE RUI RO

    heading("2. Phân bố mức độ rủi ro")

    rows = [
        ["Mức độ", "Số lượng", "Tỷ lệ"]
    ]

    total = summary["total_findings"]

    for severity, label in severity_labels.items():

        count = severity_counts[severity]

        rate = count / total * 100 if total else 0

        rows.append([
            label,
            count,
            f"{rate:.2f}%"
        ])

    table(rows, [86 * mm, 44 * mm, 44 * mm])

    if is_v3:

        body("Context Review", context_review_count)

        body(
            "Risk Assessment Status",
            "PROVISIONAL"
        )

        body(
            "Risk Model",
            "Additive Configuration Risk"
        )

    # 3. KIEM CHUNG AI

    heading("3. Kết quả kiểm chứng AI")

    body("Mô hình AI", data["model"])

    counts = summary["ai_status_counts"]

    table([
        ["Trạng thái", "Số lượng"],
        ["PASS - Đạt yêu cầu", counts["PASS"]],
        ["REVIEW - Cần xem xét", counts["REVIEW"]],
        ["FAIL - Không đạt", counts["FAIL"]]
    ], [120 * mm, 54 * mm])

    body(
        "Tỷ lệ đạt yêu cầu",
        f'{summary["ai_pass_rate"]:.2f}%'
    )

    body(
        "Trạng thái tổng thể",
        summary["ai_overall_status"]
    )

    # 4. CHI TIET PHAT HIEN

    

    heading("4. Chi tiết phát hiện bảo mật")

    # Sắp xếp phát hiện theo độ ưu tiên mức độ rủi ro tăng dần chỉ số và điểm rủi ro giảm dần
    priority = {
        severity: index
        for index, severity in enumerate(severity_labels)
    }

    ordered_findings = sorted(
        findings,
        key=lambda item: (
            priority[get_severity(item)],
            -get_risk_score(item)
        )
    )

    if not ordered_findings:
        body("Kết quả", "Không có phát hiện.")

    for index, finding in enumerate(
        ordered_findings, start=1
    ):

        finding_id = finding["FindingId"]

        analysis = analyses[finding_id]
        check = checks[finding_id]

        severity = get_severity(finding)

        label = severity_labels[severity]
        color = severity_colors[severity]

        story.append(Paragraph(
            f'{index}. {safe(finding["RuleId"])}'
            f' - {safe(finding["Service"])}'
            f' - <font color="{color}">'
            f'{safe(label)}</font>',
            styles["finding"]
        ))

        body("Finding ID", finding_id)

        body(
            "Security Group",
            finding["GroupName"]
        )

        body("Group ID", finding["GroupId"])
        body("VPC ID", finding["VpcId"])

        body(
            "Hướng kết nối",
            finding["Direction"]
        )

        body("Giao thức", finding["Protocol"])
        body("Cổng", finding["Port"])

        body(
            "Nguồn hoặc đích CIDR",
            ", ".join(finding["Sources"])
        )

        body(
            "Điểm rủi ro",
            f'{get_risk_score(finding)}/100'
        )

        if is_v3:

            assessment = finding["RiskAssessment"]
            classification = finding["RiskClassification"]

            body(
                "Risk Model Version",
                assessment["model_version"]
            )

            body(
                "Risk Assessment Status",
                assessment["status"]
            )

            body(
                "Risk Formula",
                assessment["formula"]
            )

            body(
                "Calculated Severity",
                classification["score_severity"]
            )

            body(
                "Context Review",
                "YES" if classification[
                    "requires_context_review"
                ] else "NO"
            )

            for component, details in (
                assessment["components"].items()
            ):

                body(
                    component,
                    f'{details["score"]}/{details["max_score"]}'
                )

        body("Sai lệch cấu hình", finding["Issue"])

        body(
            "Nguyên nhân do AI phân tích",
            analysis["cause"]
        )

        body(
            "Rủi ro do AI phân tích",
            analysis["risk"]
        )

        body(
            "Khuyến nghị của AI",
            analysis["recommendation"]
        )

        body(
            "Kết quả kiểm chứng AI",
            check["status"]
        )

        if check["status"] != "PASS":

            body(
                "Cảnh báo",
                "Nội dung AI cần được người quản trị "
                "đánh giá trước khi áp dụng."
            )

        for reason in check["reasons"]:
            body("Lý do kiểm chứng", reason)

        story.append(Spacer(1, 10))

    # 5. TINH TOAN VEN

    heading("5. Kiểm chứng tính toàn vẹn")

    body("Snapshot", "PASS")
    body("Đối chiếu SQL Server", "PASS")

    body(
        "SHA-256 dữ liệu phát hiện",
        summary["findings_sha256"]
    )

    # 6. GIOI HAN

    heading("6. Giới hạn đánh giá")

    limitations = [

        "Risk scores are configuration-based estimates, "
        "not CVSS scores or attack probabilities.",

        "Actual network reachability and business impact "
        "require additional assessment.",
        "Báo cáo phản ánh cấu hình AWS tại "
        "thời điểm thu thập dữ liệu.",

        "Phạm vi kiểm toán giới hạn trong VPC, "
        "Security Group và bộ quy tắc hiện hành.",

        "Phát hiện cấu hình không đồng nghĩa "
        "đã xảy ra tấn công thực tế.",

        "Kết quả PASS của Validator không bảo đảm "
        "nội dung AI chính xác tuyệt đối.",

        "Hệ thống không tự động thay đổi "
        "cấu hình AWS.",

        "Đối chiếu SQL Server sử dụng cơ chế "
        "kiểm chứng phiên và Findings; không "
        "khẳng định đã đối chiếu từng nội dung AI.",

        "SHA-256 hỗ trợ kiểm tra tính toàn vẹn, "
        "không thay thế chữ ký số xác thực nguồn."
    ]

    for index, message in enumerate(
        limitations, start=1
    ):
        story.append(Paragraph(
            f"{index}. {safe(message)}",
            styles["body"]
        ))

    # Kết xuất toàn bộ story thành PDF vào bộ đệm và đưa con trỏ về đầu stream
    doc.build(
        story,
        onFirstPage=draw_footer,
        onLaterPages=draw_footer
    )

    buffer.seek(0)

    return buffer