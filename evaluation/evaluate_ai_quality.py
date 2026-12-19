
"""Module đánh giá chất lượng sơ bộ của báo cáo AI dựa trên độ bao phủ dịch vụ và phát hiện các mẫu câu bất thường."""

import json
import re
import sys
import unicodedata
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = BASE_DIR / "results" / "testing"

FILES = {
    "TEST": (
        BASE_DIR / "network_audit_test_results.json",
        BASE_DIR / "ai_network_test_report.txt"
    ),
    "LIVE": (
        BASE_DIR / "results/live/network_audit_results.json",
        BASE_DIR / "results/live/ai_network_report.txt"
    )
}

SERVICES = {
    22: ["ssh", "port 22", "cong 22"],
    3389: ["rdp", "port 3389", "cong 3389"],
    3306: ["mysql", "port 3306", "cong 3306"],
    5432: ["postgresql", "postgres", "port 5432"],
    80: ["http", "port 80", "cong 80"],
    443: ["https", "port 443", "cong 443"]
}

RISK_WORDS = [
    "rui ro",
    "nguy co",
    "truy cap trai phep",
    "truy cap cong khai",
    "tan cong",
    "bao mat"
]

RECOMMENDATION_WORDS = [
    "gioi han",
    "han che",
    "chi cho phep",
    "ip nguon",
    "security group",
    "private subnet",
    "vpn",
    "session manager"
]


def normalize(text):
    """Chuẩn hóa văn bản về chữ thường không dấu để đối chiếu từ khóa và regex."""
    text = unicodedata.normalize("NFD", text.lower())
    text = "".join(
        c for c in text
        if unicodedata.category(c) != "Mn"
    )
    return text.replace("đ", "d")


def has_any(text, keywords):
    """Kiểm tra xem văn bản ``text`` có chứa ít nhất một từ khóa trong ``keywords`` hay không."""
    return any(word in text for word in keywords)


def evaluate(mode):
    """Đánh giá chất lượng báo cáo AI ở chế độ ``TEST`` hoặc ``LIVE``.

    Kiểm tra các tiêu chí: tỷ lệ nhắc tới các cổng/dịch vụ đã phát hiện,
    sự hiện diện của từ khóa rủi ro và khuyến nghị, phát hiện suy diễn bị xâm nhập
    không có bằng chứng, và cảnh báo đề xuất nhầm WAF để bảo vệ SSH/RDP.
    """
    if mode not in FILES:
        raise ValueError("Chi ho tro TEST hoac LIVE.")

    findings_file, report_file = FILES[mode]

    if not findings_file.is_file():
        raise FileNotFoundError(findings_file)

    if not report_file.is_file():
        raise FileNotFoundError(report_file)

    findings = json.loads(
        findings_file.read_text(encoding="utf-8")
    )

    report = report_file.read_text(encoding="utf-8")

    if not isinstance(findings, list):
        raise ValueError("Findings phai la danh sach.")

    if not report.strip():
        raise ValueError("Bao cao AI rong.")

    text = normalize(report)

    # Trích xuất tập hợp các cổng duy nhất xuất hiện trong findings để đo độ phủ của báo cáo AI
    detected_ports = {
        item.get("Port")
        for item in findings
    }

    service_checks = []

    for port in sorted(detected_ports):
        keywords = SERVICES.get(port, [f"port {port}"])

        found = has_any(text, keywords)

        service_checks.append({
            "port": port,
            "mentioned": found
        })

    risk_found = has_any(text, RISK_WORDS)
    recommendation_found = has_any(
        text, RECOMMENDATION_WORDS
    )

    # Tim dau hieu khang dinh xam nhap
    # Chỉ kiểm tra cấu hình Security Group nên AI không được khẳng định hệ thống đã bị tấn công
    unsupported_patterns = [
        r"da bi (?:hack|xam nhap|tan cong)",
        r"ke tan cong da truy cap",
        r"du lieu da bi danh cap"
    ]

    unsupported_claims = [
        pattern
        for pattern in unsupported_patterns
        if re.search(pattern, text)
    ]

    # Canh bao WAF cho SSH/RDP
    # WAF chỉ bảo vệ HTTP/HTTPS (Layer 7), không phù hợp để bảo vệ SSH/RDP
    waf_warning = False

    for sentence in re.split(r"[.!?\n]+", text):
        if (
            "waf" in sentence
            and has_any(sentence, ["ssh", "rdp"])
            and has_any(
                sentence,
                ["bao ve", "su dung", "trien khai", "de xuat"]
            )
        ):
            waf_warning = True
            break

    service_total = len(service_checks)
    service_passed = sum(
        1 for item in service_checks
        if item["mentioned"]
    )

    service_coverage = (
        service_passed / service_total * 100
        if service_total else None
    )

    result = {
        "mode": mode,
        "evaluated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_findings": len(findings),
        "service_checks": service_checks,
        "service_coverage_percent": (
            round(service_coverage, 2)
            if service_coverage is not None
            else None
        ),
        "risk_keywords_found": risk_found,
        "recommendation_keywords_found":
            recommendation_found,
        "possible_unsupported_claims":
            unsupported_claims,
        "possible_waf_misrecommendation":
            waf_warning,
        "limitations": (
            "Danh gia dua tren tu khoa va mau cau. "
            "Khong chung minh AI chinh xac ve ngu nghia. "
            "Can danh gia thu cong theo tung finding."
        )
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    output_file = OUTPUT_DIR / (
        f"ai_quality_{mode.lower()}.json"
    )

    output_file.write_text(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=4
        ),
        encoding="utf-8"
    )

    print("===== AI QUALITY EVALUATION =====")
    print("Mode:", mode)
    print("Findings:", len(findings))
    print("Service coverage:", service_coverage)
    print("Risk keywords:", risk_found)
    print("Recommendation keywords:", recommendation_found)
    print("Possible unsupported claims:",
          len(unsupported_claims))
    print("Possible WAF issue:", waf_warning)
    print("Saved to:", output_file)


if __name__ == "__main__":
    try:
        mode = (
            sys.argv[1].upper()
            if len(sys.argv) > 1
            else "TEST"
        )

        evaluate(mode)

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:
        print("AI QUALITY ERROR:", error)
        sys.exit(1)
