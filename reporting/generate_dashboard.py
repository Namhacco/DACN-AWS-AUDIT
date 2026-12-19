"""Module tạo Dashboard HTML 2.0 cho Hệ thống Kiểm toán Bảo mật AWS.

Tổng hợp kết quả kiểm toán đã kiểm chứng từ `load_report_data`,
tải và kiểm tra dữ liệu so sánh lịch sử (nếu có), sau đó dựng
giao diện Dashboard trực quan và ghi file an toàn theo cơ chế atomic.
"""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import json
import sys
import html

from pathlib import Path
from datetime import datetime

from reporting.generate_structured_report import load_report_data
from validate_ai_structured import parse_json


BASE_DIR = Path(__file__).resolve().parent.parent
HISTORY_DIR = BASE_DIR / "results" / "history"

DASHBOARD_VERSION = "2.0"

MODE_LABELS = {
    "TEST": "Kiểm thử mô phỏng (TEST)",
    "LIVE": "Dữ liệu AWS (LIVE)"
}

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

DIRECTION_LABELS = {
    "inbound": "Đi vào",
    "outbound": "Đi ra"
}

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "REVIEW": "#ca8a04",
    "INFO": "#2563eb"
}

STATUS_COLORS = {
    "PASS": "#16a34a",
    "REVIEW": "#ca8a04",
    "FAIL": "#dc2626"
}


# ============================================================
# CAC HAM HO TRO
# ============================================================

def safe(value):
    """Escape ký tự đặc biệt HTML để chống XSS khi chèn dữ liệu động."""

    return html.escape(
        str(value),
        quote=True
    )


def display_port(value):
    """Định dạng giá trị cổng mạng để hiển thị thân thiện trên giao diện."""

    if value is None:
        return "Không áp dụng"

    return str(value)


def display_service(value):
    """Định dạng tên dịch vụ AWS (chuyển `ALL` sang nhãn tiếng Việt)."""

    if value == "ALL":
        return "Tất cả dịch vụ"

    return str(value)


def make_card(label, value, color="#17365d"):
    """Tạo khối HTML card hiển thị một chỉ số thống kê và màu nhấn."""

    return f"""
    <div class="card">
        <div class="card-label">{safe(label)}</div>
        <div class="number" style="color:{color}">
            {safe(value)}
        </div>
    </div>
    """


def make_bar(label, value, maximum, color):
    """Tạo thanh tiến độ (horizontal bar) tỷ lệ theo giá trị lớn nhất."""

    # Tránh chia cho 0 khi tổng số bằng 0
    width = (
        value / maximum * 100
        if maximum > 0
        else 0
    )

    return f"""
    <div class="bar-row">
        <div class="bar-label">{safe(label)}</div>
        <div class="bar-track">
            <div class="bar-fill"
                 style="width:{width:.2f}%;
                        background:{color}">
            </div>
        </div>
        <strong>{safe(value)}</strong>
    </div>
    """


# ============================================================
# DOC VA KIEM TRA DU LIEU LICH SU
# ============================================================

def load_comparison_data(mode):
    """Đọc và kiểm tra cấu trúc file so sánh lịch sử `latest_comparison.json`.

    Tham số:
        mode (str): Chế độ kiểm toán (`TEST` hoặc `LIVE`).

    Trả về:
        dict: Trạng thái khả dụng (`available`), dữ liệu đã kiểm tra và thông báo.
    """

    if mode not in MODE_LABELS:

        raise ValueError(
            "Chỉ hỗ trợ chế độ TEST hoặc LIVE."
        )

    comparison_file = (
        HISTORY_DIR
        / mode
        / "latest_comparison.json"
    )

    # Nếu chưa từng chạy so sánh lịch sử thì trả về trạng thái không khả dụng
    if not comparison_file.is_file():

        return {
            "available": False,
            "message": (
                "Chưa có dữ liệu so sánh giữa "
                "hai phiên kiểm toán."
            )
        }

    try:

        data = parse_json(
            comparison_file.read_bytes()
        )

        if not isinstance(data, dict):

            raise ValueError(
                "Dữ liệu so sánh không hợp lệ."
            )

        if data.get("mode") != mode:

            raise ValueError(
                "Chế độ dữ liệu lịch sử không khớp."
            )

        # Kiểm tra các trường đếm số lượng phải là số nguyên không âm (loại trừ bool)
        count_fields = [
            "old_total",
            "new_total",
            "disappeared_count",
            "persistent_count",
            "new_count"
        ]

        for field in count_fields:

            value = data.get(field)

            if type(value) is not int or value < 0:

                raise ValueError(
                    f"Số liệu lịch sử không hợp lệ: {field}"
                )

        # Đối chiếu độ dài từng danh sách phát hiện với trường đếm tương ứng
        list_fields = {
            "disappeared": "disappeared_count",
            "persistent": "persistent_count",
            "new_issues": "new_count"
        }

        for list_name, count_name in list_fields.items():

            items = data.get(list_name)

            if not isinstance(items, list):

                raise ValueError(
                    f"Danh sách không hợp lệ: {list_name}"
                )

            if len(items) != data[count_name]:

                raise ValueError(
                    f"Số lượng không khớp: {list_name}"
                )

            if not all(
                isinstance(item, dict)
                for item in items
            ):

                raise ValueError(
                    f"Phát hiện không hợp lệ: {list_name}"
                )

        # Xác minh đẳng thức số lượng giữa phiên trước và phiên sau
        if data["old_total"] != (
            data["disappeared_count"]
            + data["persistent_count"]
        ):

            raise ValueError(
                "Tổng số phát hiện phiên trước không khớp."
            )

        if data["new_total"] != (
            data["persistent_count"]
            + data["new_count"]
        ):

            raise ValueError(
                "Tổng số phát hiện phiên sau không khớp."
            )

        for field in (
            "old_run",
            "new_run",
            "compared_at_utc"
        ):

            value = data.get(field)

            if not isinstance(value, str) or not value.strip():

                raise ValueError(
                    f"Thiếu thông tin lịch sử: {field}"
                )

        if data["old_run"] == data["new_run"]:

            raise ValueError(
                "Hai phiên kiểm toán phải khác nhau."
            )

        return {
            "available": True,
            "data": data,
            "verified": False,
            "message": (
                "Dữ liệu lịch sử đã được kiểm tra "
                "về cấu trúc và số lượng. "
                "Chưa xác minh đầy đủ Finding ID, "
                "phạm vi kiểm toán và tính toàn vẹn "
                "của hai phiên."
            )
        }

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:

        return {
            "available": False,
            "message": (
                "Không thể sử dụng dữ liệu lịch sử: "
                + str(error)
            )
        }


# ============================================================
# TAO KHU VUC SO SANH LICH SU
# ============================================================

def build_history_section(comparison):
    """Dựng HTML cho mục 5 (So sánh và tái kiểm toán) từ dữ liệu lịch sử."""

    if not comparison["available"]:

        return f"""
        <section class="section">
            <h2>5. So sánh và tái kiểm toán</h2>

            <div class="notice warning">
                {safe(comparison["message"])}
            </div>

            <p>
                Kết quả kiểm toán hiện tại vẫn được
                hiển thị độc lập với dữ liệu lịch sử.
            </p>
        </section>
        """

    data = comparison["data"]

    disappeared = data["disappeared_count"]
    persistent = data["persistent_count"]
    new_issues = data["new_count"]

    # Dùng giá trị tối thiểu là 1 để tỷ lệ thanh biểu đồ không bị chia cho 0
    maximum = max(
        disappeared,
        persistent,
        new_issues,
        1
    )

    cards = (
        make_card(
            "Phát hiện đã biến mất",
            disappeared,
            "#16a34a"
        )
        + make_card(
            "Phát hiện còn tồn tại",
            persistent,
            "#dc2626"
        )
        + make_card(
            "Phát hiện mới xuất hiện",
            new_issues,
            "#2563eb"
        )
    )

    bars = (
        make_bar(
            "Đã biến mất",
            disappeared,
            maximum,
            "#16a34a"
        )
        + make_bar(
            "Còn tồn tại",
            persistent,
            maximum,
            "#dc2626"
        )
        + make_bar(
            "Mới xuất hiện",
            new_issues,
            maximum,
            "#2563eb"
        )
    )

    return f"""
    <section class="section">

        <h2>5. So sánh và tái kiểm toán</h2>

        <div class="notice warning">
            {safe(comparison["message"])}
        </div>

        <div class="cards">
            {cards}
        </div>

        {bars}

        <div class="metadata">
            <p>
                <strong>Phiên trước:</strong>
                {safe(data["old_run"])}
            </p>

            <p>
                <strong>Phiên sau:</strong>
                {safe(data["new_run"])}
            </p>

            <p>
                <strong>Thời gian so sánh UTC:</strong>
                {safe(data["compared_at_utc"])}
            </p>

            <p>
                <strong>Tổng phát hiện trước:</strong>
                {safe(data["old_total"])}
            </p>

            <p>
                <strong>Tổng phát hiện sau:</strong>
                {safe(data["new_total"])}
            </p>
        </div>

        <p class="note">
            Đây là kết quả của hai phiên lịch sử.
            Không mặc định phiên sau chính là
            phiên kiểm toán đang hiển thị phía trên.
        </p>

        <p class="note">
            Phát hiện biến mất không đồng nghĩa
            rủi ro đã được khắc phục.
            Cần xác minh cấu hình AWS và phạm vi
            kiểm toán trước khi kết luận.
        </p>

    </section>
    """


# ============================================================
# TAO DASHBOARD 2.0
# ============================================================

def generate_dashboard(mode):
    """Tạo file `dashboard.html` cho chế độ `TEST` hoặc `LIVE` và lưu vào thư mục lịch sử.

    Tham số:
        mode (str): Chế độ chạy (`TEST` hoặc `LIVE`).

    Trả về:
        Path: Đường dẫn tới file `dashboard.html` đã xuất.
    """

    if mode not in MODE_LABELS:

        raise ValueError(
            "Chỉ hỗ trợ chế độ TEST hoặc LIVE."
        )

    # Tai su dung bo kiem tra du lieu bao cao 2.0
    data = load_report_data(mode)

    findings = data["findings"]
    severity_counts = data["severity_counts"]
    status_counts = data["status_counts"]

    total = data["total"]
    pass_rate = data["pass_rate"]
    overall_status = data["overall_status"]

    comparison = load_comparison_data(mode)

    generated_at = (
        datetime.now()
        .astimezone()
        .strftime("%d/%m/%Y %H:%M:%S %z")
    )

    # --------------------------------------------------------
    # 1. TONG QUAN
    # --------------------------------------------------------

    overview_cards = make_card(
        "Tổng số phát hiện",
        total
    )

    for severity in (
        "CRITICAL",
        "HIGH",
        "REVIEW",
        "INFO"
    ):

        overview_cards += make_card(
            SEVERITY_LABELS[severity],
            severity_counts[severity],
            SEVERITY_COLORS[severity]
        )

    # --------------------------------------------------------
    # 2. PHAN BO RUI RO
    # --------------------------------------------------------

    severity_bars = ""

    for severity in (
        "CRITICAL",
        "HIGH",
        "REVIEW",
        "INFO"
    ):

        severity_bars += make_bar(
            SEVERITY_LABELS[severity],
            severity_counts[severity],
            total,
            SEVERITY_COLORS[severity]
        )

    # --------------------------------------------------------
    # 3. KIEM CHUNG AI
    # --------------------------------------------------------

    ai_cards = ""
    ai_bars = ""

    for status in (
        "PASS",
        "REVIEW",
        "FAIL"
    ):

        ai_cards += make_card(
            STATUS_LABELS[status],
            status_counts[status],
            STATUS_COLORS[status]
        )

        ai_bars += make_bar(
            STATUS_LABELS[status],
            status_counts[status],
            total,
            STATUS_COLORS[status]
        )

    rate_text = (
        f"{pass_rate:.2f}%"
        if total > 0
        else "Không áp dụng"
    )

    ai_warning = ""

    if overall_status == "FAIL":

        ai_warning = """
        <div class="notice danger">
            Có nội dung AI không đạt yêu cầu.
            Không sử dụng khuyến nghị không đạt
            để thay đổi cấu hình AWS.
        </div>
        """

    elif overall_status == "REVIEW":

        ai_warning = """
        <div class="notice warning">
            Kết quả cần được xem xét thêm.
            Không tự động áp dụng khuyến nghị AI.
        </div>
        """

    # --------------------------------------------------------
    # 4. DANH SACH PHAT HIEN
    # --------------------------------------------------------

    rows = ""

    for index, finding in enumerate(
        findings,
        start=1
    ):

        finding_id = finding["FindingId"]

        check = data["checks_index"][finding_id]

        severity = finding["Severity"]
        status = check["status"]

        sources = ", ".join(
            finding["Sources"]
        )

        rows += f"""
        <tr>
            <td>{index}</td>

            <td>{safe(finding["RuleId"])}</td>

            <td>{safe(finding["GroupId"])}</td>

            <td>
                {safe(display_service(finding["Service"]))}
            </td>

            <td>
                {safe(DIRECTION_LABELS[finding["Direction"]])}
            </td>

            <td>
                {safe(display_port(finding["Port"]))}
            </td>

            <td>{safe(sources)}</td>

            <td>
                <span class="tag"
                      style="color:{SEVERITY_COLORS[severity]}">
                    {safe(SEVERITY_LABELS[severity])}
                </span>
            </td>

            <td>
                <strong
                    style="color:{SEVERITY_COLORS[severity]}">
                    {safe(finding["RiskScore"])}
                </strong>
            </td>

            <td>
                <span class="tag"
                      style="color:{STATUS_COLORS[status]}">
                    {safe(STATUS_LABELS[status])}
                </span>
            </td>
        </tr>
        """

    if not rows:

        rows = """
        <tr>
            <td colspan="10" class="empty">
                Không có phát hiện trong phạm vi
                kiểm toán hiện tại.
            </td>
        </tr>
        """

    # --------------------------------------------------------
    # 5. SO SANH LICH SU
    # --------------------------------------------------------

    history_section = build_history_section(
        comparison
    )

    # --------------------------------------------------------
    # 6. PHAM VI DU LIEU
    # --------------------------------------------------------

    if mode == "TEST":

        scope_notice = (
            "Dashboard sử dụng dữ liệu kiểm thử "
            "mô phỏng, không phản ánh trạng thái "
            "AWS thực tế."
        )

    else:

        scope_notice = (
            "Dashboard sử dụng kết quả được lưu "
            "ở chế độ LIVE. Kết quả phản ánh phạm vi "
            "dữ liệu đã thu thập, không phải "
            "giám sát AWS theo thời gian thực."
        )

    # --------------------------------------------------------
    # 7. TAO GIAO DIEN HTML
    # --------------------------------------------------------

    document = f"""<!DOCTYPE html>
<html lang="vi">

<head>

<meta charset="UTF-8">

<meta name="viewport"
      content="width=device-width, initial-scale=1">

<title>Dashboard kiểm toán bảo mật AWS 2.0</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    font-family: Arial, sans-serif;
    background: #f1f5f9;
    color: #1e293b;
    margin: 0;
    padding: 28px;
    line-height: 1.6;
}}

.container {{
    max-width: 1400px;
    margin: auto;
}}

.header {{
    background: #17365d;
    color: white;
    padding: 30px;
    border-radius: 12px;
    margin-bottom: 22px;
}}

.header h1 {{
    margin: 0 0 12px;
    font-size: 28px;
}}

.header p {{
    margin: 4px 0;
}}

.section {{
    background: white;
    padding: 24px;
    border-radius: 12px;
    margin-bottom: 22px;
    box-shadow: 0 2px 8px #0000000d;
}}

.section h2 {{
    margin-top: 0;
    color: #17365d;
    font-size: 21px;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 12px;
}}

.cards {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(155px, 1fr));
    gap: 15px;
    margin: 18px 0;
}}

.card {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 9px;
    padding: 20px;
}}

.card-label {{
    color: #475569;
    font-size: 14px;
}}

.number {{
    font-size: 36px;
    font-weight: bold;
    margin-top: 6px;
}}

.bar-row {{
    display: grid;
    grid-template-columns: 150px 1fr 40px;
    align-items: center;
    gap: 15px;
    margin: 18px 0;
}}

.bar-track {{
    background: #e2e8f0;
    height: 23px;
    border-radius: 5px;
    overflow: hidden;
}}

.bar-fill {{
    height: 100%;
    border-radius: 5px;
}}

.rate {{
    font-size: 30px;
    font-weight: bold;
    color: #17365d;
}}

.notice {{
    padding: 15px;
    border-radius: 7px;
    margin: 15px 0;
    overflow-wrap: anywhere;
}}

.warning {{
    background: #fffbeb;
    color: #854d0e;
    border-left: 4px solid #ca8a04;
}}

.danger {{
    background: #fef2f2;
    color: #991b1b;
    border-left: 4px solid #dc2626;
}}

.neutral {{
    background: #eff6ff;
    color: #1e40af;
    border-left: 4px solid #2563eb;
}}

.table-wrap {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}}

th {{
    background: #17365d;
    color: white;
    padding: 12px;
    text-align: left;
    white-space: nowrap;
}}

td {{
    padding: 12px;
    border-bottom: 1px solid #e2e8f0;
    overflow-wrap: anywhere;
}}

tr:nth-child(even) {{
    background: #f8fafc;
}}

.tag {{
    font-weight: bold;
}}

.empty {{
    text-align: center;
    color: #64748b;
}}

.metadata {{
    background: #f8fafc;
    padding: 16px;
    border-radius: 8px;
    overflow-wrap: anywhere;
}}

.metadata p {{
    margin: 6px 0;
}}

.hash {{
    font-family: Consolas, monospace;
    font-size: 13px;
    overflow-wrap: anywhere;
}}

.note {{
    font-size: 14px;
    color: #64748b;
}}

.footer {{
    text-align: center;
    font-size: 13px;
    color: #64748b;
    padding: 15px;
}}

@media(max-width: 650px) {{

    body {{
        padding: 12px;
    }}

    .header {{
        padding: 20px;
    }}

    .header h1 {{
        font-size: 23px;
    }}

    .section {{
        padding: 16px;
    }}

    .bar-row {{
        grid-template-columns: 100px 1fr 25px;
        gap: 8px;
        font-size: 12px;
    }}
}}

@media print {{

    body {{
        background: white;
        padding: 0;
    }}

    .section {{
        box-shadow: none;
        border: 1px solid #ddd;
    }}

    .card, .bar-row {{
        break-inside: avoid;
    }}
}}

</style>

</head>

<body>

<div class="container">

    <header class="header">

        <h1>DASHBOARD KIỂM TOÁN BẢO MẬT AWS 2.0</h1>

        <p>
            Chế độ: {safe(MODE_LABELS[mode])}
        </p>

        <p>
            Thời gian tạo: {safe(generated_at)}
        </p>

        <p>
            Hệ thống kiểm toán cấu hình mạng
            và bảo mật ứng dụng trí tuệ nhân tạo
        </p>

    </header>

    <section class="section">

        <h2>1. Tổng quan kiểm toán</h2>

        <div class="notice neutral">
            {safe(scope_notice)}
        </div>

        <div class="cards">
            {overview_cards}
        </div>

    </section>

    <section class="section">

        <h2>2. Phân bố mức độ rủi ro</h2>

        {severity_bars}

        <p class="note">
            Mức độ và điểm rủi ro được xác định
            theo bộ quy tắc Ground Truth 2.0,
            không phải do AI tự quyết định.
        </p>

    </section>

    <section class="section">

        <h2>3. Kết quả kiểm chứng AI</h2>

        <div class="cards">
            {ai_cards}
        </div>

        {ai_bars}

        <p>Tỷ lệ nội dung AI đạt yêu cầu:</p>

        <div class="rate">
            {safe(rate_text)}
        </div>

        <p>
            <strong>Kết luận kiểm chứng:</strong>

            <span style="color:{STATUS_COLORS[overall_status]}">
                {safe(STATUS_LABELS[overall_status])}
            </span>
        </p>

        {ai_warning}

    </section>

    <section class="section">

        <h2>4. Danh sách phát hiện bảo mật</h2>

        <div class="table-wrap">

            <table>

                <thead>
                    <tr>
                        <th>STT</th>
                        <th>Quy tắc</th>
                        <th>Security Group</th>
                        <th>Dịch vụ</th>
                        <th>Hướng</th>
                        <th>Cổng</th>
                        <th>Nguồn/Đích CIDR</th>
                        <th>Mức độ</th>
                        <th>Điểm rủi ro</th>
                        <th>Kiểm chứng AI</th>
                    </tr>
                </thead>

                <tbody>
                    {rows}
                </tbody>

            </table>

        </div>

    </section>

    {history_section}

    <section class="section">

        <h2>6. Kiểm tra tính nhất quán dữ liệu</h2>

        <div class="metadata">

            <p>
                <strong>Kết quả kiểm tra:</strong>
                {safe(data["integrity_check"])}
            </p>

            <p>
                <strong>Đối chiếu Finding ID:</strong>
                Đạt yêu cầu
            </p>

            <p>
                <strong>Đối chiếu metadata:</strong>
                Đạt yêu cầu
            </p>

            <p>
                <strong>SHA-256 dữ liệu kiểm toán:</strong>
            </p>

            <p class="hash">
                {safe(data["input_sha256"])}
            </p>

            <p>
                <strong>Phiên bản Dashboard:</strong>
                {safe(DASHBOARD_VERSION)}
            </p>

            <p>
                <strong>Mô hình AI:</strong>
                {safe(data["ai_data"].get("model", "Không rõ"))}
            </p>

        </div>

        <p class="note">
            SHA-256 hiện tại dùng để đối chiếu
            dữ liệu phát hiện bảo mật.
            Chưa xác minh mã băm riêng của
            toàn bộ nội dung phân tích AI.
        </p>

    </section>

    <section class="section">

        <h2>7. Giới hạn đánh giá</h2>

        <ul>

            <li>
                Kết quả chỉ phản ánh phạm vi
                cấu hình đã được kiểm toán.
            </li>

            <li>
                Cấu hình Security Group không đủ
                để khẳng định tài nguyên thực sự
                có thể truy cập từ Internet.
            </li>

            <li>
                Điểm rủi ro không phải xác suất
                xảy ra tấn công.
            </li>

            <li>
                AI hỗ trợ phân tích và khuyến nghị,
                không thay thế quyết định của
                người quản trị.
            </li>

            <li>
                Kết quả AI đạt yêu cầu không bảo đảm
                nội dung chính xác tuyệt đối.
            </li>

            <li>
                Phát hiện biến mất chưa chứng minh
                cấu hình đã được khắc phục.
            </li>

            <li>
                Dashboard không tự động thay đổi
                cấu hình AWS.
            </li>

        </ul>

    </section>

    <footer class="footer">

        Hệ thống kiểm toán bảo mật AWS
        | Dashboard 2.0

    </footer>

</div>

</body>
</html>
"""

    # --------------------------------------------------------
    # GHI FILE AN TOAN
    # --------------------------------------------------------

    output_folder = HISTORY_DIR / mode

    output_folder.mkdir(
        parents=True,
        exist_ok=True
    )

    output_file = (
        output_folder / "dashboard.html"
    )

    # Ghi ra file tạm rồi replace để đảm bảo ghi atomic, tránh hỏng file khi gián đoạn
    temp_file = output_file.with_suffix(
        ".html.tmp"
    )

    try:

        temp_file.write_text(
            document,
            encoding="utf-8"
        )

        temp_file.replace(output_file)

    finally:

        temp_file.unlink(
            missing_ok=True
        )

    # --------------------------------------------------------
    # HIEN THI KET QUA
    # --------------------------------------------------------

    print("=" * 60)
    print("DASHBOARD KIỂM TOÁN BẢO MẬT AWS 2.0")
    print("=" * 60)

    print("Chế độ:", MODE_LABELS[mode])
    print("Tổng số phát hiện:", total)

    for severity in (
        "CRITICAL",
        "HIGH",
        "REVIEW",
        "INFO"
    ):

        print(
            SEVERITY_LABELS[severity] + ":",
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

    print(
        "Kiểm tra dữ liệu:",
        data["integrity_check"]
    )

    print("-" * 60)

    if comparison["available"]:

        print(
            "Lịch sử: Có dữ liệu so sánh, "
            "chưa xác minh đầy đủ."
        )

    else:

        print(
            "Lịch sử:",
            comparison["message"]
        )

    print("Đã tạo Dashboard:", output_file)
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

        generate_dashboard(mode)

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:

        print(
            "LỖI DASHBOARD:",
            error
        )

        sys.exit(1)