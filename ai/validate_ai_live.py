"""Module kiểm chứng báo cáo AI dạng văn bản cho chế độ LIVE.

Đọc báo cáo `results/live/ai_network_report.txt` và findings gốc
`results/live/network_audit_results.json`, kiểm tra theo từ khóa khuyến nghị
cho các cổng mức HIGH (22, 3389, 3306, 5432), cảnh báo đề xuất WAF sai cho SSH/RDP
hoặc kết luận an toàn quá mức, rồi ghi kết quả ra `ai_network_validation.json`.
"""

import sys as _sys
from pathlib import Path as _Path

# Thêm thư mục gốc dự án vào sys.path khi chạy trực tiếp trong gói ai/.
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import json
import re
import sys
import unicodedata
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
LIVE_DIR = BASE_DIR / "results" / "live"

REPORT_FILE = LIVE_DIR / "ai_network_report.txt"
FINDINGS_FILE = LIVE_DIR / "network_audit_results.json"
OUTPUT_FILE = LIVE_DIR / "ai_network_validation.json"

# Bộ từ khóa khuyến nghị kỳ vọng theo số cổng dịch vụ mức HIGH.
CHECKS = {
    22: ("SSH", [
        "gioi han ip", "han che ip", "ip nguon",
        "dia chi ip", "session manager", "vpn",
        "allowlist", "chi cho phep ip"
    ]),
    3389: ("RDP", [
        "gioi han ip", "han che ip", "ip nguon",
        "dia chi ip", "vpn", "allowlist"
    ]),
    3306: ("MySQL", [
        "gioi han truy cap", "han che truy cap",
        "mang rieng", "private subnet",
        "security group", "ip nguon"
    ]),
    5432: ("PostgreSQL", [
        "gioi han truy cap", "han che truy cap",
        "mang rieng", "private subnet",
        "security group", "ip nguon"
    ])
}


def normalize(text):
    """Chuyển văn bản về chữ thường không dấu tiếng Việt để đối chiếu từ khóa."""
    text = unicodedata.normalize("NFD", text.lower())
    text = "".join(
        c for c in text
        if unicodedata.category(c) != "Mn"
    )
    return text.replace("đ", "d")


def contains_any(text, keywords):
    """Kiểm tra `text` có chứa ít nhất một từ khóa trong `keywords` hay không."""
    return any(word in text for word in keywords)


def validate_live():
    """Thực thi kiểm chứng heuristic cho báo cáo AI LIVE và xuất file JSON."""
    if not REPORT_FILE.exists():
        print("LOI: Khong tim thay bao cao AI LIVE.")
        sys.exit(1)

    if not FINDINGS_FILE.exists():
        print("LOI: Khong tim thay ket qua kiem toan LIVE.")
        sys.exit(1)

    try:
        report = REPORT_FILE.read_text(encoding="utf-8")
        findings = json.loads(
            FINDINGS_FILE.read_text(encoding="utf-8")
        )

        if not report.strip():
            raise ValueError("Bao cao AI rong.")

        if not isinstance(findings, list):
            raise ValueError("Findings phai la danh sach.")

        normalized = normalize(report)
        results = []
        warnings = []

        # Kiem tra khuyen nghi WAF cho SSH/RDP
        sentences = re.split(r"[.!?\n]+", normalized)

        for sentence in sentences:
            if (
                "waf" in sentence
                and contains_any(
                    sentence,
                    ["ssh", "rdp", "port 22", "3389"]
                )
                and contains_any(
                    sentence,
                    ["de xuat", "su dung", "trien khai",
                     "bao ve", "khac phuc"]
                )
            ):
                warnings.append(
                    "REVIEW: Kiem tra khuyen nghi "
                    "WAF lien quan SSH/RDP."
                )
                break

        # Chỉ kiểm tra các cổng có phát hiện mức độ HIGH trong dữ liệu kiểm toán.
        detected_ports = {
            item.get("Port")
            for item in findings
            if item.get("Severity") == "HIGH"
        }

        for port, (service, keywords) in CHECKS.items():
            if port not in detected_ports:
                continue

            found = contains_any(normalized, keywords)

            results.append({
                "Port": port,
                "Service": service,
                "Status": "PASS" if found else "REVIEW",
                "Message": (
                    "Tim thay tu khoa khuyen nghi"
                    if found else
                    "Chua tim thay khuyen nghi phu hop"
                )
            })

        # Cảnh báo nếu không có finding nào nhưng AI lại kết luận an toàn tuyệt đối.
        if not findings:
            if contains_any(
                normalized,
                ["hoan toan an toan", "khong co rui ro",
                 "khong co lo hong"]
            ):
                warnings.append(
                    "REVIEW: AI co the ket luan "
                    "qua muc khi khong co phat hien."
                )

        validation = {
            "mode": "LIVE",
            "validated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "total_findings": len(findings),
            "checks": results,
            "warnings": warnings,
            "note": (
                "PASS chi xac nhan tu khoa xuat hien "
                "trong bao cao. Can kiem tra thu cong "
                "de danh gia do chinh xac."
            )
        }

        OUTPUT_FILE.write_text(
            json.dumps(
                validation,
                indent=4,
                ensure_ascii=False
            ),
            encoding="utf-8"
        )

        print("===== AI LIVE VALIDATION =====")
        print("Total findings:", len(findings))

        for item in results:
            print(
                item["Service"],
                item["Port"],
                "=>",
                item["Status"]
            )

        for warning in warnings:
            print("WARNING:", warning)

        print("Saved to:", OUTPUT_FILE)

    except (OSError, ValueError, TypeError) as e:
        print("LOI KIEM CHUNG:", e)
        sys.exit(1)


if __name__ == "__main__":
    validate_live()
