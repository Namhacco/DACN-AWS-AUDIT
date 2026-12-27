
"""Kiểm thử tích hợp toàn hệ thống (end-to-end) ở chế độ TEST (`TC01` - `TC12`).

Kiểm tra sự tồn tại các file bắt buộc, cú pháp Python, thư viện phụ thuộc, kết nối Ollama
và mô hình `qwen2.5:3b`, unit test, đánh giá độ chính xác/hiệu năng, chạy pipeline phân tích AI,
tính nhất quán dữ liệu giữa audit/AI/validator, sinh báo cáo HTML và xử lý đầu vào không hợp lệ.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import json
import sys
import time
import subprocess
import py_compile
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = BASE_DIR / "results" / "testing"
TEST_DIR = BASE_DIR / "results" / "test"

REQUIRED_FILES = [
    "main.py",
    "pipeline/run_full_audit.py",
    "pipeline/run_full_live.py",
    "audit/audit_live_network.py",
    "ai/ai_structured_analysis.py",
    "validate_ai_structured.py",
    "pipeline/run_structured_pipeline.py",
    "reporting/generate_structured_report.py",
    "reporting/generate_html_report.py",
    "pipeline/save_audit_history.py",
    "pipeline/compare_audit_history.py",
    "reporting/generate_dashboard.py",
    "tests/test_audit_engine.py",
    "evaluation/evaluate_audit_accuracy.py",
    "evaluation/benchmark_audit.py",
    "evaluation/evaluate_ai_quality.py",
    "evaluation/evaluate_ai_ground_truth.py",
    "ground_truth/security_ground_truth.json"
]

results = []


def require(condition, message):
    """Ném RuntimeError với `message` nếu điều kiện kiểm tra không thỏa mãn."""
    if not condition:
        raise RuntimeError(message)


def run_test(test_id, name, function):
    """Thực thi một bước kiểm thử, đo thời gian chạy và lưu kết quả vào `results`."""
    start = time.perf_counter()

    print(f"\n[{test_id}] {name}", flush=True)

    try:
        function()
        status = "PASS"
        message = "Test completed"

    except Exception as error:
        status = "FAIL"
        message = str(error)

    elapsed = time.perf_counter() - start

    results.append({
        "test_id": test_id,
        "name": name,
        "status": status,
        "message": message,
        "duration_seconds": round(elapsed, 4)
    })

    print("Result:", status)
    print("Message:", message)
    print("Time:", f"{elapsed:.4f}s")

    return status == "PASS"


def skip_test(test_id, name, reason):
    """Ghi nhận một bước kiểm thử ở trạng thái SKIP khi điều kiện tiên quyết không sẵn sàng."""
    results.append({
        "test_id": test_id,
        "name": name,
        "status": "SKIP",
        "message": reason,
        "duration_seconds": 0
    })

    print(f"[{test_id}] SKIP: {reason}")


def run_script(script, *args, expected_code=0):
    """Chạy script Python con bằng interpreter hiện tại và kiểm tra mã thoát."""
    process = subprocess.run(
        [sys.executable, str(BASE_DIR / script), *args],
        cwd=BASE_DIR,
        timeout=1800
    )

    require(
        process.returncode == expected_code,
        f"{script}: exit code {process.returncode}"
    )


def read_json(path):
    """Đọc và giải mã file JSON UTF-8."""
    return json.loads(
        path.read_text(encoding="utf-8")
    )


# --- Các hàm kiểm tra thành phần cho từng test case TC01..TC12 ---

def check_files():
    """TC01: Kiểm tra đầy đủ các file mã nguồn và ground truth bắt buộc."""
    missing = [
        name for name in REQUIRED_FILES
        if not (BASE_DIR / name).is_file()
    ]

    require(not missing, f"Missing files: {missing}")


def check_syntax():
    """TC02: Biên dịch kiểm tra cú pháp cho toàn bộ file Python trong `REQUIRED_FILES`."""
    for name in REQUIRED_FILES:
        if name.endswith(".py"):
            py_compile.compile(
                str(BASE_DIR / name),
                doraise=True
            )


def check_libraries():
    """TC03: Xác minh có thể import `boto3` và `requests`."""
    import boto3
    import requests

    print("Boto3:", boto3.__version__)
    print("Requests:", requests.__version__)


def check_ollama():
    """TC04: Kiểm tra dịch vụ Ollama cục bộ đang phản hồi tại cổng 11434."""
    import requests

    response = requests.get(
        "http://127.0.0.1:11434/api/tags",
        timeout=10
    )

    response.raise_for_status()


def check_model():
    """TC05: Kiểm tra mô hình `qwen2.5:3b` đã có sẵn trên Ollama."""
    import requests

    response = requests.get(
        "http://127.0.0.1:11434/api/tags",
        timeout=10
    )

    response.raise_for_status()

    models = [
        item.get("name")
        for item in response.json().get("models", [])
    ]

    require(
        "qwen2.5:3b" in models,
        "Required AI model not found"
    )


def check_unit_tests():
    """TC06: Chạy bộ unit test kiểm toán mạng."""
    run_script("tests/test_audit_engine.py")


def check_accuracy():
    """TC07: Chạy đánh giá độ chính xác của audit engine và kiểm tra file kết quả."""
    output = OUTPUT_DIR / "accuracy_results.json"
    output.unlink(missing_ok=True)

    run_script("evaluation/evaluate_audit_accuracy.py")

    require(
        output.is_file(),
        "Accuracy result missing"
    )

    data = read_json(output)

    require(
        isinstance(data, dict) and bool(data),
        "Invalid accuracy result"
    )

    print(json.dumps(data, indent=2))


def check_benchmark():
    """TC08: Chạy benchmark hiệu năng và xác nhận tất cả lượt chạy đều thành công."""
    output = OUTPUT_DIR / "benchmark_results.json"
    output.unlink(missing_ok=True)

    run_script("evaluation/benchmark_audit.py")

    data = read_json(output)

    require(
        data["successful_runs"] == data["planned_runs"],
        "Some benchmark runs failed"
    )

    require(
        data["average_time_seconds"] > 0,
        "Invalid execution time"
    )


def check_pipeline():
    """TC09: Chạy pipeline có cấu trúc ở chế độ TEST và kiểm tra trạng thái SUCCESS."""
    for name in [
        "ai_structured.json",
        "ai_structured_validation.json",
        "structured_pipeline_summary.json"
    ]:
        (TEST_DIR / name).unlink(missing_ok=True)

    run_script("pipeline/run_structured_pipeline.py", "TEST")

    summary = read_json(
        TEST_DIR / "structured_pipeline_summary.json"
    )

    require(
        summary["overall_status"] == "SUCCESS",
        "Pipeline failed"
    )


def check_consistency():
    """TC10: Đối chiếu số lượng, định danh, metadata và thống kê giữa audit, AI và validator."""
    findings = read_json(
        BASE_DIR / "network_audit_test_results.json"
    )

    ai = read_json(
        TEST_DIR / "ai_structured.json"
    )

    validation = read_json(
        TEST_DIR / "ai_structured_validation.json"
    )

    analyses = ai["analyses"]
    checks = validation["results"]

    require(
        ai["mode"] == validation["mode"] == "TEST",
        "Mode mismatch"
    )

    require(
        len(findings) == len(analyses) == len(checks),
        "Finding count mismatch"
    )

    audit_keys = Counter(
        (str(x["GroupId"]), str(x["Port"]))
        for x in findings
    )

    ai_keys = Counter(
        (str(x["group_id"]), str(x["port"]))
        for x in analyses
    )

    validation_keys = Counter(
        (str(x["group_id"]), str(x["port"]))
        for x in checks
    )

    require(
        audit_keys == ai_keys == validation_keys,
        "Finding identity mismatch"
    )

    require(
        all(count == 1 for count in audit_keys.values()),
        "Duplicate finding identity"
    )

    audit_index = {
        (str(x["GroupId"]), str(x["Port"])): x
        for x in findings
    }

    for item in analyses:
        key = (
            str(item["group_id"]),
            str(item["port"])
        )

        original = audit_index[key]

        for a, b in [
            ("service", "Service"),
            ("severity", "Severity"),
            ("sources", "Sources")
        ]:
            require(
                item.get(a) == original.get(b),
                f"Metadata mismatch: {key} {a}"
            )

    counts = Counter(x["status"] for x in checks)

    require(
        all(
            x["status"] in ("PASS", "REVIEW", "FAIL")
            for x in checks
        ),
        "Invalid validation status"
    )

    for status in ["PASS", "REVIEW", "FAIL"]:
        require(
            validation[status.lower()] == counts[status],
            "Validation summary mismatch"
        )


def check_html():
    """TC11: Sinh báo cáo HTML có cấu trúc cho chế độ TEST và kiểm tra các mục chính."""
    output = TEST_DIR / "structured_security_report.html"
    output.unlink(missing_ok=True)

    run_script("reporting/generate_structured_report.py", "TEST")

    require(output.is_file(), "HTML report missing")

    content = output.read_text(encoding="utf-8")

    require(
        "BÁO CÁO KIỂM TOÁN BẢO MẬT AWS" in content,
        "Report title missing"
    )

    require(
        "Nguyên nhân do AI phân tích" in content,
        "AI analysis section missing"
    )

    require(
        "</html>" in content,
        "HTML report incomplete"
    )


def check_invalid_input():
    """TC12: Xác nhận validator từ chối chế độ đầu vào không hợp lệ với mã thoát 1."""
    run_script(
        "validate_ai_structured.py",
        "INVALID_MODE",
        expected_code=1
    )


def main():
    """Điều phối thực thi toàn bộ 12 bài kiểm thử hệ thống và lưu tổng kết JSON."""
    print("=" * 45)
    print("AWS AUDIT FULL SYSTEM TEST")
    print("=" * 45)

    start = time.perf_counter()

    run_test("TC01", "Required files", check_files)
    run_test("TC02", "Python syntax", check_syntax)
    run_test("TC03", "Python libraries", check_libraries)

    ollama_ok = run_test(
        "TC04", "Ollama API", check_ollama
    )

    model_ok = run_test(
        "TC05", "AI model", check_model
    )

    run_test("TC06", "Unit tests", check_unit_tests)
    run_test("TC07", "Accuracy evaluation", check_accuracy)
    run_test("TC08", "Performance benchmark", check_benchmark)

    pipeline_ok = False

    if ollama_ok and model_ok:
        pipeline_ok = run_test(
            "TC09", "TEST pipeline", check_pipeline
        )
    else:
        skip_test(
            "TC09", "TEST pipeline",
            "Ollama or AI model unavailable"
        )

    if pipeline_ok:
        consistent = run_test(
            "TC10", "Data consistency", check_consistency
        )

        if consistent:
            run_test("TC11", "HTML report", check_html)
        else:
            skip_test(
                "TC11", "HTML report",
                "Data consistency failed"
            )
    else:
        skip_test(
            "TC10", "Data consistency",
            "Pipeline unavailable"
        )
        skip_test(
            "TC11", "HTML report",
            "Pipeline unavailable"
        )

    run_test(
        "TC12", "Invalid input", check_invalid_input
    )

    total = len(results)
    passed = sum(x["status"] == "PASS" for x in results)
    failed = sum(x["status"] == "FAIL" for x in results)
    skipped = sum(x["status"] == "SKIP" for x in results)

    summary = {
        "tested_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "mode": "TEST",
        "total_tests": total,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "pass_rate_percent": round(passed / total * 100, 2),
        "total_duration_seconds": round(
            time.perf_counter() - start, 4
        ),
        "results": results
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    output = OUTPUT_DIR / "full_system_test_results.json"

    output.write_text(
        json.dumps(summary, indent=4),
        encoding="utf-8"
    )

    print("\n" + "=" * 45)
    print("FULL SYSTEM TEST SUMMARY")
    print("=" * 45)
    print("Total tests:", total)
    print("PASS:", passed)
    print("FAIL:", failed)
    print("SKIP:", skipped)
    print("Pass rate:", summary["pass_rate_percent"], "%")
    print("Total time:", summary["total_duration_seconds"])
    print("Saved to:", output)

    if failed or skipped:
        sys.exit(1)


if __name__ == "__main__":
    main()
