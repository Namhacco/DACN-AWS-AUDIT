"""Module xuất báo cáo PDF tái kiểm toán (Re-audit Comparison) giữa hai phiên LIVE AWS.

So sánh hai phiên kiểm toán đã lưu trong SQL Server thông qua `compare_sql`,
xác nhận các điều kiện kiểm chứng (`integrity_check`, `comparability_check`,
`database_consistency`) đều đạt `PASS`, sau đó kết xuất báo cáo PDF gồm:
tổng quan thay đổi, bảng so sánh mức độ rủi ro, danh sách phát hiện biến mất/còn tồn tại/mới,
đánh giá hiệu quả khắc phục và các giới hạn đánh giá.
"""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

from audit import algorithm_registry as registry

from io import BytesIO
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)

from reporting.web_pdf_report import (
    register_fonts,
    make_styles,
    safe,
    format_time,
    draw_footer,
    LIGHT,
    SEVERITY_LABELS
)

from web.web_reaudit import compare_sql


def generate_reaudit_pdf(old_run_id, new_run_id):
    """Tạo báo cáo PDF so sánh tái kiểm toán giữa hai Run ID (`old_run_id` và `new_run_id`).

    Tham số:
        old_run_id (str): Mã phiên kiểm toán trước.
        new_run_id (str): Mã phiên kiểm toán sau.

    Trả về:
        BytesIO: Bộ đệm chứa file PDF hoàn chỉnh (đã đưa con trỏ về đầu `seek(0)`).
    """

    register_fonts()

    # So sánh hai phiên từ SQL Server ở chế độ chỉ đọc (không ghi file trung gian)
    data = compare_sql(
        old_run_id,
        new_run_id,
        save_result=False
    )

    # Bắt buộc cả 3 lớp kiểm chứng tính toàn vẹn, khả năng so sánh và nhất quán DB đều PASS
    for key in (
        "integrity_check",
        "comparability_check",
        "database_consistency"
    ):

        if data[key] != "PASS":

            raise ValueError(
                f"Kiểm chứng không thành công: {key}"
            )

    engine_version = data["audit_engine_version"]
    ai_validator_version = data["ai_validator_version"]

    is_v3 = engine_version == "3.0"

    severity_labels = dict(SEVERITY_LABELS)

    # Chuẩn hóa thang mức độ và hàm trích xuất tương thích cả Engine V2 và V3
    if is_v3:

        severity_labels = {
            "CRITICAL": SEVERITY_LABELS["CRITICAL"],
            "HIGH": SEVERITY_LABELS["HIGH"],
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
            "INFO": SEVERITY_LABELS["INFO"]
        }

    def get_severity(item):
        """Trả về mức độ rủi ro của finding theo Engine V2 hoặc V3."""

        if is_v3:
            return item["RiskClassification"]["score_severity"]

        return item["Severity"]

    def get_risk_score(item):
        """Trả về điểm rủi ro của finding theo Engine V2 hoặc V3."""

        if is_v3:
            return item["RiskAssessment"]["score"]

        return item["RiskScore"]

    styles = make_styles()

    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=24 * mm,
        title="Bao cao tai kiem toan AWS",
        author="AWS Security Audit System"
    )

    story = []

    def heading(text):
        """Thêm tiêu đề mục lớn vào luồng nội dung PDF (`story`)."""

        story.append(
            Paragraph(
                safe(text),
                styles["heading"]
            )
        )

    def body(label, value):
        """Thêm dòng thông tin `Nhãn: Giá trị` vào `story`."""

        story.append(
            Paragraph(
                f"<b>{safe(label)}:</b> {safe(value)}",
                styles["body"]
            )
        )

    def table(rows, widths):
        """Dựng bảng ReportLab theo đơn vị mm, tự lặp tiêu đề khi sang trang."""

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
            colWidths=[
                width * mm for width in widths
            ],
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

            ("VALIGN", (0, 0), (-1, -1),
             "TOP"),

            ("LEFTPADDING", (0, 0), (-1, -1), 6),

            ("RIGHTPADDING", (0, 0), (-1, -1), 6),

            ("TOPPADDING", (0, 0), (-1, -1), 6),

            ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
        ]))

        story.append(result)
        story.append(Spacer(1, 8))

    # TIEU DE BAO CAO

    story.append(Paragraph(
        "BÁO CÁO TÁI KIỂM TOÁN<br/>BẢO MẬT AWS",
        styles["title"]
    ))

    story.append(Paragraph(
        "AWS SECURITY AUDIT SYSTEM 3.0",
        styles["subtitle"]
    ))

    # 1. THONG TIN HAI PHIEN

    heading("1. Thông tin hai phiên kiểm toán")

    body("Chế độ", "LIVE AWS")
    body("Nguồn dữ liệu", data["source"])
    body("Region", data["scope"]["region"])

    body("Audit Engine Version", engine_version)
    body("AI Validator Version", ai_validator_version)
    body("Audit Ground Truth Version", engine_version)

    body(
        "AI Ground Truth Version",
        registry.ai_ground_truth_version(ai_validator_version)
    )

    body("Phiên trước", data["old_run"])

    body(
        "Thời gian thu thập trước",
        format_time(data["old_collected_at_utc"])
    )

    body("Phiên sau", data["new_run"])

    body(
        "Thời gian thu thập sau",
        format_time(data["new_collected_at_utc"])
    )

    body(
        "Thời gian xuất PDF",
        format_time(
            datetime.now(timezone.utc).isoformat()
        )
    )

    body(
        "Tính toàn vẹn",
        data["integrity_check"]
    )

    body(
        "Điều kiện so sánh",
        data["comparability_check"]
    )

    body(
        "Đối chiếu SQL Server",
        data["database_consistency"]
    )

    # 2. TONG QUAN KET QUA

    heading("2. Tổng quan kết quả tái kiểm toán")

    old_total = data["old_total"]
    new_total = data["new_total"]

    disappeared = data["disappeared_count"]
    persistent = data["persistent_count"]
    new_count = data["new_count"]

    # Chỉ tính tỷ lệ giảm khi phiên trước có ít nhất 1 phát hiện để tránh chia cho 0
    reduction = (
        (old_total - new_total)
        / old_total * 100
        if old_total else None
    )

    reduction_text = (
        f"{reduction:.2f}%"
        if reduction is not None
        else "Không áp dụng"
    )

    table([
        ["Chỉ tiêu", "Kết quả"],
        ["Tổng phát hiện trước", old_total],
        ["Tổng phát hiện sau", new_total],
        ["Phát hiện biến mất", disappeared],
        ["Phát hiện còn tồn tại", persistent],
        ["Phát hiện mới", new_count],
        ["Tỷ lệ giảm tổng phát hiện", reduction_text]
    ], [115, 55])

    # 3. SO SANH MUC DO RUI RO

    heading("3. So sánh mức độ rủi ro")

    rows = [
        ["Mức độ", "Trước", "Sau", "Thay đổi"]
    ]

    severity_counts = {}

    # Engine V3 dùng khóa `calculated_severity_comparison` thay vì `severity_comparison`
    comparison_key = (
        "calculated_severity_comparison"
        if is_v3 else "severity_comparison"
    )

    comparison = data[comparison_key]

    for severity, label in severity_labels.items():

        old_count = comparison[severity]["old"]
        after_count = comparison[severity]["new"]

        difference = after_count - old_count

        severity_counts[severity] = (
            old_count,
            after_count
        )

        rows.append([
            label,
            old_count,
            after_count,
            f"{difference:+d}"
            if difference else "0"
        ])

    table(rows, [70, 32, 32, 36])

    if is_v3:

        context = data["context_review_comparison"]

        table([
            ["Context Review", "Before", "After", "Change"],
            [
                "Requires context review",
                context["old"],
                context["new"],
                f'{context["new"] - context["old"]:+d}'
            ]
        ], [70, 32, 32, 36])

        body("Risk Assessment Status", "PROVISIONAL")

    # 4, 5, 6. CHI TIET PHAT HIEN

    def findings_section(title, findings):
        """Kết xuất một mục danh sách phát hiện (biến mất / còn tồn tại / mới) được sắp xếp theo mức độ rủi ro."""

        heading(title)

        if not findings:

            body(
                "Kết quả",
                "Không có phát hiện."
            )

            return

        # Sắp xếp ưu tiên theo thứ tự mức độ rủi ro, sau đó đến điểm rủi ro giảm dần
        priority = {
            severity: index
            for index, severity in enumerate(severity_labels)
        }

        ordered = sorted(
            findings,
            key=lambda item: (
                priority[get_severity(item)],
                -get_risk_score(item),
                item["RuleId"],
                item["GroupId"]
            )
        )

        for index, item in enumerate(
            ordered, start=1
        ):

            story.append(Paragraph(
                f'{index}. {safe(item["RuleId"])}'
                f' - {safe(item["Service"])}',
                styles["finding"]
            ))

            body(
                "Security Group",
                item["GroupName"]
            )

            body("Group ID", item["GroupId"])
            body("VPC ID", item["VpcId"])
            body("Hướng kết nối", item["Direction"])
            body("Giao thức", item["Protocol"])
            body("Cổng", item["Port"])

            body(
                "Nguồn hoặc đích CIDR",
                ", ".join(item["Sources"])
            )

            body(
                "Mức độ",
                severity_labels[get_severity(item)]
            )

            body(
                "Điểm rủi ro",
                f'{get_risk_score(item)}/100'
            )

            if is_v3:

                assessment = item["RiskAssessment"]
                classification = item["RiskClassification"]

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
                    "Context Review",
                    "YES" if classification[
                        "requires_context_review"
                    ] else "NO"
                )

            body(
                "Sai lệch cấu hình",
                item["Issue"]
            )

            body("Finding ID", item["FindingId"])

            story.append(Spacer(1, 6))

    findings_section(
        "4. Các phát hiện đã biến mất",
        data["disappeared"]
    )

    findings_section(
        "5. Các phát hiện còn tồn tại",
        data["persistent"]
    )

    findings_section(
        "6. Các phát hiện mới",
        data["new_issues"]
    )

    # 7. DANH GIA HIEU QUA

    heading("7. Đánh giá hiệu quả khắc phục")

    body(
        "Thay đổi tổng số phát hiện",
        f"{old_total} xuống {new_total}"
        if new_total < old_total
        else f"{old_total} thành {new_total}"
    )

    body(
        "Tỷ lệ giảm tổng phát hiện",
        reduction_text
    )

    old_critical, new_critical = (
        severity_counts["CRITICAL"]
    )

    body(
        "Phát hiện nghiêm trọng trước",
        old_critical
    )

    body(
        "Phát hiện nghiêm trọng sau",
        new_critical
    )

    if old_critical:

        critical_reduction = (
            (old_critical - new_critical)
            / old_critical * 100
        )

        body(
            "Tỷ lệ giảm phát hiện nghiêm trọng",
            f"{critical_reduction:.2f}%"
        )

    else:

        body(
            "Tỷ lệ giảm phát hiện nghiêm trọng",
            "Không áp dụng"
        )

    body(
        "Kết luận",
        f"Có {disappeared} phát hiện biến mất, "
        f"{persistent} phát hiện còn tồn tại "
        f"và {new_count} phát hiện mới."
    )

    body(
        "Khuyến nghị",
        "Tiếp tục đánh giá các phát hiện "
        "còn tồn tại và phát hiện mới. "
        "Thực hiện tái kiểm toán sau khi "
        "thay đổi cấu hình AWS."
    )

    # 8. TINH TOAN VEN VA GIOI HAN

    heading("8. Tính toàn vẹn và giới hạn đánh giá")

    body(
        "SHA-256 Findings phiên trước",
        data["old_findings_sha256"]
    )

    body(
        "SHA-256 Findings phiên sau",
        data["new_findings_sha256"]
    )

    limitations = [

        "Kết quả chỉ phản ánh cấu hình AWS "
        "tại hai thời điểm thu thập dữ liệu.",

        "Phát hiện biến mất không đồng nghĩa "
        "toàn bộ rủi ro đã được khắc phục.",

        "Phạm vi đánh giá giới hạn trong "
        "VPC, Security Group và bộ quy tắc "
        "kiểm toán hiện hành.",

        "Hệ thống không tự động thay đổi "
        "cấu hình AWS.",

        "Tỷ lệ giảm số phát hiện không phải "
        "tỷ lệ an toàn của toàn bộ hệ thống.",

        "SHA-256 hỗ trợ kiểm tra tính toàn vẹn "
        "nhưng không thay thế chữ ký số."
    ]

    # Bổ sung giới hạn riêng của Engine V3 và gộp thêm các giới hạn từ kết quả compare_sql (tránh trùng lặp)
    if is_v3:

        limitations.extend([
            "Calculated risk scores are configuration-based "
            "estimates, not CVSS scores or attack probabilities.",

            "Actual network reachability and business impact "
            "require additional assessment.",

            "Context Review is separate from calculated severity."
        ])

    for message in data.get("limitations", []):

        if message not in limitations:
            limitations.append(message)

    for index, message in enumerate(
        limitations, start=1
    ):

        story.append(Paragraph(
            f"{index}. {safe(message)}",
            styles["body"]
        ))

    # Build tài liệu PDF vào bộ nhớ đệm và reset con trỏ đọc về 0
    doc.build(
        story,
        onFirstPage=draw_footer,
        onLaterPages=draw_footer
    )

    buffer.seek(0)

    return buffer