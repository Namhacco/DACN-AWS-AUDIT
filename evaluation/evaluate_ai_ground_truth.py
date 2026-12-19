
"""Module đối chiếu báo cáo AI dạng văn bản với tập ground truth chuẩn để sàng lọc khuyến nghị đúng và khuyến nghị cấm."""

import json
import sys
import unicodedata
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

GROUND_TRUTH_FILE = (
    BASE_DIR / "ground_truth" /
    "security_ground_truth.json"
)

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


def normalize(text):
    """Chuẩn hóa chuỗi về chữ thường không dấu tiếng Việt để so khớp từ khóa nhất quán."""
    # Tách ký tự tổ hợp (NFD) rồi loại bỏ dấu thanh (category 'Mn'), cuối cùng chuyển 'đ' -> 'd'
    text = unicodedata.normalize("NFD", text.lower())
    text = "".join(
        char for char in text
        if unicodedata.category(char) != "Mn"
    )
    return text.replace("đ", "d")


def evaluate(mode):
    """Đánh giá báo cáo AI ở chế độ ``TEST`` hoặc ``LIVE`` dựa trên ``security_ground_truth.json``.

    Với mỗi finding trong kết quả kiểm toán mạng, hàm tra cứu quy tắc theo cổng (Port)
    và kiểm tra sự xuất hiện của các từ khóa khuyến nghị kỳ vọng cũng như từ khóa bị cấm
    trong toàn văn bản báo cáo AI, sau đó lưu báo cáo sàng lọc dưới dạng JSON.
    """
    if mode not in FILES:
        raise ValueError("Mode phai la TEST hoac LIVE.")

    findings_file, report_file = FILES[mode]

    ground_truth = json.loads(
        GROUND_TRUTH_FILE.read_text(encoding="utf-8")
    )

    findings = json.loads(
        findings_file.read_text(encoding="utf-8")
    )

    report = normalize(
        report_file.read_text(encoding="utf-8")
    )

    if not isinstance(findings, list):
        raise ValueError("Findings phai la danh sach.")

    if not report.strip():
        raise ValueError("Bao cao AI rong.")

    # Ánh xạ danh sách case trong ground truth theo số cổng mạng để tra cứu O(1)
    rules = {
        item["port"]: item
        for item in ground_truth["cases"]
    }

    results = []

    for finding in findings:
        port = finding.get("Port")
        rule = rules.get(port)

        if rule is None:
            results.append({
                "port": port,
                "status": "NOT_EVALUATED",
                "reason": "Khong co ground truth"
            })
            continue

        expected = [
            normalize(word)
            for word in rule["expected_recommendations"]
        ]

        matched = [
            word for word in expected
            if word in report
        ]

        forbidden = [
            normalize(word)
            for word in rule["forbidden_recommendations"]
        ]

        forbidden_found = [
            word for word in forbidden
            if word in report
        ]

        # So khop tu khoa tren toan bo bao cao
        # Chi la ket qua so bo, khong phai
        # ket luan dung sai cho tung finding.
        # Ưu tiên gắn cờ REVIEW nếu xuất hiện bất kỳ từ khóa khuyến nghị bị cấm nào
        status = (
            "REVIEW"
            if forbidden_found
            else "KEYWORD_MATCH"
            if matched
            else "NO_MATCH"
        )

        results.append({
            "group_id": finding.get("GroupId"),
            "service": rule["service"],
            "port": port,
            "expected_severity": rule["severity"],
            "actual_severity": finding.get("Severity"),
            "matched_keywords": matched,
            "forbidden_keywords_found": forbidden_found,
            "status": status
        })

    summary = {
        "mode": mode,
        "evaluated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_findings": len(findings),
        "keyword_matches": sum(
            1 for item in results
            if item["status"] == "KEYWORD_MATCH"
        ),
        "review_required": sum(
            1 for item in results
            if item["status"] == "REVIEW"
        ),
        "no_matches": sum(
            1 for item in results
            if item["status"] == "NO_MATCH"
        ),
        "results": results,
        "limitation": (
            "Keywords are searched across the entire "
            "AI report, not per finding. Results are "
            "screening signals, not accuracy scores."
        )
    }

    output_dir = BASE_DIR / "results" / "testing"
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = (
        output_dir /
        f"ground_truth_evaluation_{mode.lower()}.json"
    )

    output_file.write_text(
        json.dumps(
            summary,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("===== AI GROUND TRUTH EVALUATION =====")
    print("Mode:", mode)
    print("Findings:", len(findings))
    print("Keyword matches:", summary["keyword_matches"])
    print("Review required:", summary["review_required"])
    print("No matches:", summary["no_matches"])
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
        print("GROUND TRUTH ERROR:", error)
        sys.exit(1)
