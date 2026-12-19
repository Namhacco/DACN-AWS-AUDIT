"""Module tạo báo cáo HTML cơ bản (phiên bản văn bản AI tự do) cho Hệ thống Kiểm toán Bảo mật AWS.

Đọc dữ liệu phát hiện Security Group, báo cáo phân tích dạng văn bản từ Ollama
và kết quả AI Validation (theo chế độ `TEST` hoặc `LIVE`), sau đó kết xuất
thành file `security_audit_report.html`.
"""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import json
import sys
import html
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent


def safe(value):
    """Escape ký tự HTML đặc biệt để đảm bảo an toàn khi nhúng dữ liệu vào template."""
    return html.escape(str(value), quote=True)


def generate_report(mode):
    """Tạo và lưu file báo cáo HTML `security_audit_report.html` theo chế độ `TEST` hoặc `LIVE`.

    Tham số:
        mode (str): Chế độ đầu vào (`TEST` dùng dữ liệu gốc ở thư mục root;
            khác `TEST` sẽ đọc từ `results/live`).
    """
    # Xác định đường dẫn file đầu vào và thư mục đầu ra theo chế độ chạy
    if mode == "TEST":
        findings_file = BASE_DIR / "network_audit_test_results.json"
        ai_file = BASE_DIR / "ai_network_test_report.txt"
        validation_file = BASE_DIR / "ai_network_validation.json"
        output_dir = BASE_DIR / "results" / "test"
    else:
        output_dir = BASE_DIR / "results" / "live"
        findings_file = output_dir / "network_audit_results.json"
        ai_file = output_dir / "ai_network_report.txt"
        validation_file = output_dir / "ai_network_validation.json"

    for file in [findings_file, ai_file, validation_file]:
        if not file.is_file():
            raise FileNotFoundError(f"Thieu file: {file}")

    # Đọc và kiểm tra kiểu dữ liệu cơ bản của 3 nguồn đầu vào
    findings = json.loads(findings_file.read_text(encoding="utf-8"))
    validation = json.loads(validation_file.read_text(encoding="utf-8"))
    ai_report = ai_file.read_text(encoding="utf-8")

    if not isinstance(findings, list):
        raise ValueError("Findings phai la danh sach.")

    if not isinstance(validation, dict):
        raise ValueError("Validation phai la object.")

    if not ai_report.strip():
        raise ValueError("Bao cao AI rong.")

    # Tổng hợp số lượng phát hiện theo mức độ HIGH và INFO
    total = len(findings)
    high = sum(
        1 for item in findings
        if item.get("Severity") == "HIGH"
    )
    info = sum(
        1 for item in findings
        if item.get("Severity") == "INFO"
    )

    # Dựng các dòng HTML cho bảng phát hiện Security Group
    rows = ""

    for item in findings:
        severity = str(item.get("Severity", "UNKNOWN"))
        severity_class = (
            "high" if severity == "HIGH" else "info"
        )

        sources = item.get("Sources", [])
        if isinstance(sources, list):
            sources = ", ".join(map(str, sources))

        rows += f"""
        <tr>
            <td>{safe(item.get("GroupId", ""))}</td>
            <td>{safe(item.get("Service", ""))}</td>
            <td>{safe(item.get("Port", ""))}</td>
            <td>{safe(sources)}</td>
            <td>
                <span class="{severity_class}">
                    {safe(severity)}
                </span>
            </td>
        </tr>
        """

    if not rows:
        rows = """
        <tr>
            <td colspan="5">
                Khong co phat hien trong pham vi kiem tra.
            </td>
        </tr>
        """

    # Kết xuất danh sách kết quả kiểm tra và cảnh báo từ bộ AI Validation
    checks_html = ""

    for check in validation.get("checks", []):
        checks_html += (
            "<li>"
            + safe(check.get("Service", ""))
            + " - Port "
            + safe(check.get("Port", ""))
            + ": "
            + safe(check.get("Status", ""))
            + "</li>"
        )

    if not checks_html:
        checks_html = "<li>Khong co muc kiem chung theo cong.</li>"

    warnings_html = ""

    for warning in validation.get("warnings", []):
        warnings_html += "<li>" + safe(warning) + "</li>"

    if not warnings_html:
        warnings_html = "<li>Khong ghi nhan canh bao tu bo kiem chung.</li>"

    generated_at = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    document = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AWS Security Audit Report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    background: #f3f6fb;
    color: #243247;
    margin: 0;
    padding: 30px;
}}
.container {{
    max-width: 1100px;
    margin: auto;
}}
.header {{
    background: #17365d;
    color: white;
    padding: 28px;
    border-radius: 12px;
}}
.header h1 {{ margin: 0 0 10px; }}
.cards {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 15px;
    margin: 25px 0;
}}
.card, .section {{
    background: white;
    padding: 22px;
    border-radius: 12px;
    box-shadow: 0 2px 8px #00000012;
}}
.number {{
    font-size: 32px;
    font-weight: bold;
}}
.section {{ margin-bottom: 20px; }}
table {{
    width: 100%;
    border-collapse: collapse;
}}
th, td {{
    padding: 12px;
    border-bottom: 1px solid #ddd;
    text-align: left;
    overflow-wrap: anywhere;
}}
th {{ background: #edf2f8; }}
.high {{
    color: #b42318;
    font-weight: bold;
}}
.info {{
    color: #1763aa;
    font-weight: bold;
}}
.ai-text {{
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    line-height: 1.7;
}}
.note {{
    color: #667085;
    font-size: 13px;
}}
@media(max-width: 650px) {{
    .cards {{ grid-template-columns: 1fr; }}
    body {{ padding: 12px; }}
    .section {{ overflow-x: auto; }}
}}
</style>
</head>
<body>
<div class="container">

<div class="header">
<h1>AWS Network Security Audit</h1>
<p>Che do: {safe(mode)}</p>
<p>Thoi gian tao bao cao: {safe(generated_at)}</p>
</div>

<div class="cards">
<div class="card">
<div>Tong phat hien</div>
<div class="number">{total}</div>
</div>
<div class="card">
<div>HIGH</div>
<div class="number high">{high}</div>
</div>
<div class="card">
<div>INFO</div>
<div class="number info">{info}</div>
</div>
</div>

<div class="section">
<h2>1. Ket qua kiem toan Security Group</h2>
<table>
<thead>
<tr>
<th>Security Group</th>
<th>Dich vu</th>
<th>Port</th>
<th>Nguon</th>
<th>Muc do</th>
</tr>
</thead>
<tbody>{rows}</tbody>
</table>
</div>

<div class="section">
<h2>2. Phan tich cua AI Ollama</h2>
<div class="ai-text">{safe(ai_report)}</div>
</div>

<div class="section">
<h2>3. Ket qua AI Validation</h2>
<h3>Cac muc kiem tra</h3>
<ul>{checks_html}</ul>
<h3>Canh bao</h3>
<ul>{warnings_html}</ul>
<p class="note">
PASS chi xac nhan tu khoa phu hop, khong bao dam
noi dung AI hoan toan chinh xac.
</p>
</div>

<div class="section">
<h2>4. Gioi han kiem toan</h2>
<p>
Bao cao dua tren cac quy tac Security Group da thu thap.
Khong xac minh kha nang truy cap Internet thuc te,
Network ACL, route table hoac trang thai dich vu.
Khong co phat hien khong dong nghia AWS an toan.
</p>
</div>

</div>
</body>
</html>"""

    # Lưu file báo cáo HTML hoàn chỉnh ra thư mục đích
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / "security_audit_report.html"
    output_file.write_text(document, encoding="utf-8")

    print("===== HTML REPORT =====")
    print("Mode:", mode)
    print("Total findings:", total)
    print("HIGH:", high)
    print("INFO:", info)
    print("Saved to:", output_file)


if __name__ == "__main__":
    try:
        mode = (
            sys.argv[1].upper()
            if len(sys.argv) > 1
            else "TEST"
        )

        if mode not in ("TEST", "LIVE"):
            raise ValueError("Chi ho tro TEST hoac LIVE.")

        generate_report(mode)

    except (OSError, ValueError, TypeError, KeyError) as e:
        print("LOI TAO BAO CAO:", e)
        sys.exit(1)
