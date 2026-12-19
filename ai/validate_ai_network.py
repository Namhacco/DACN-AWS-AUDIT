"""Module kiểm chứng báo cáo AI dạng văn bản cho dữ liệu kiểm thử (TEST).

Đọc báo cáo `ai_network_test_report.txt` và findings mô phỏng
`network_audit_test_results.json`, đối chiếu các khuyến nghị theo cổng HIGH
(SSH, RDP, MySQL, PostgreSQL), cảnh báo đề xuất WAF cho SSH/RDP hoặc kết luận
an toàn quá mức, và lưu kết quả kiểm chứng ra `ai_network_validation.json`.
"""

import sys as _sys
from pathlib import Path as _Path

# Thêm thư mục gốc dự án vào sys.path khi chạy trực tiếp trong gói ai/.
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import json
import re
import unicodedata
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_FILE = BASE_DIR / "ai_network_test_report.txt"
FINDINGS_FILE = BASE_DIR / "network_audit_test_results.json"
OUTPUT_FILE = BASE_DIR / "ai_network_validation.json"


def normalize(text):
    """Chuẩn hóa chuỗi về chữ thường không dấu tiếng Việt để so khớp từ khóa."""
    text = unicodedata.normalize("NFD", text.lower())
    text = "".join(
        c for c in text
        if unicodedata.category(c) != "Mn"
    )
    return text.replace("đ", "d")


def contains_any(text, keywords):
    """Trả về True nếu `text` chứa ít nhất một từ khóa trong `keywords`."""
    return any(keyword in text for keyword in keywords)


def validate_ai():
    """Chạy kiểm chứng heuristic cho báo cáo AI TEST và ghi kết quả JSON."""
    if not REPORT_FILE.exists():
        print("Khong tim thay bao cao AI.")
        return

    if not FINDINGS_FILE.exists():
        print("Khong tim thay du lieu kiem toan.")
        return

    report = REPORT_FILE.read_text(encoding="utf-8")
    normalized = normalize(report)

    with FINDINGS_FILE.open("r", encoding="utf-8") as f:
        findings = json.load(f)

    if not isinstance(findings, list):
        print("Du lieu kiem toan khong hop le.")
        return

    results = []
    warnings = []

    # Kiem tra AI co de xuat WAF cho SSH/RDP khong
    sentences = re.split(r"[.!?\n]+", normalized)

    for sentence in sentences:
        if (
            "waf" in sentence
            and contains_any(sentence, ["ssh", "rdp", "port 22", "3389"])
            and contains_any(
                sentence,
                ["de xuat", "su dung", "trien khai",
                 "cai dat", "bao ve", "khac phuc"]
            )
        ):
            warnings.append(
                "Can xem xet: AI nhac den WAF "
                "trong khuyen nghi cho SSH/RDP."
            )
            break

    # Danh sách quy tắc từ khóa cần xuất hiện ứng với từng cổng dịch vụ mức HIGH.
    checks = {
        22: {
            "service": "SSH",
            "keywords": [
                "gioi han ip", "han che ip",
                "ip nguon", "dia chi ip",
                "session manager", "vpn",
                "allowlist"
            ]
        },
        3389: {
            "service": "RDP",
            "keywords": [
                "gioi han ip", "han che ip",
                "ip nguon", "dia chi ip",
                "vpn", "allowlist"
            ]
        },
        3306: {
            "service": "MySQL",
            "keywords": [
                "gioi han truy cap",
                "han che truy cap",
                "mang rieng", "private subnet",
                "security group", "ip nguon"
            ]
        },
        5432: {
            "service": "PostgreSQL",
            "keywords": [
                "gioi han truy cap",
                "han che truy cap",
                "mang rieng", "private subnet",
                "security group", "ip nguon"
            ]
        }
    }

    # Lọc các cổng đang có phát hiện mức độ HIGH để kiểm tra khuyến nghị tương ứng.
    detected_ports = {
        item.get("Port") for item in findings
        if item.get("Severity") == "HIGH"
    }

    for port, rule in checks.items():
        if port not in detected_ports:
            continue

        found = contains_any(
            normalized,
            rule["keywords"]
        )

        results.append({
            "Port": port,
            "Service": rule["service"],
            "Status": "PASS" if found else "REVIEW",
            "Message": (
                "Tim thay noi dung khuyen nghi phu hop"
                if found else
                "Chua tim thay tu khoa khuyen nghi can thiet"
            )
        })

    # Cảnh báo khi không có finding nhưng báo cáo lại khẳng định an toàn tuyệt đối.
    if not findings:
        if contains_any(
            normalized,
            ["khong co lo hong", "hoan toan an toan",
             "khong co rui ro"]
        ):
            warnings.append(
                "Can xem xet: AI co the ket luan "
                "qua muc khi khong co phat hien."
            )

    validation = {
        "total_findings": len(findings),
        "checks": results,
        "warnings": warnings,
        "note": (
            "Kiem chung dua tren tu khoa va quy tac. "
            "PASS khong dam bao khuyen nghi AI hoan toan dung."
        )
    }

    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
        json.dump(
            validation,
            f,
            indent=4,
            ensure_ascii=False
        )

    print("===== AI VALIDATION ENGINE =====")
    print("Tong phat hien:", len(findings))

    for item in results:
        print(
            item["Service"],
            item["Port"],
            "=>",
            item["Status"]
        )

    for warning in warnings:
        print("WARNING:", warning)

    print("Da luu:", OUTPUT_FILE)


if __name__ == "__main__":
    validate_ai()
