
"""
Pipeline chạy luồng phân tích và kiểm chứng AI có cấu trúc (Structured AI Pipeline).

Hỗ trợ cả hai chế độ TEST và LIVE: gọi pipeline kiểm toán mạng tương ứng, sau đó
chạy `ai/ai_structured_analysis.py` và `validate_ai_structured.py`, đồng thời đo
thời gian từng bước và ghi báo cáo tổng hợp ra `structured_pipeline_summary.json`.
"""

import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Ánh xạ từng chế độ tới danh sách các bước thực thi tuần tự
PIPELINES = {
    "TEST": [
        ("Network Audit", "pipeline/run_full_audit.py"),
        ("Structured AI", "ai/ai_structured_analysis.py"),
        ("AI Validation", "validate_ai_structured.py")
    ],
    "LIVE": [
        ("Network Audit", "pipeline/run_full_live.py"),
        ("Structured AI", "ai/ai_structured_analysis.py"),
        ("AI Validation", "validate_ai_structured.py")
    ]
}

OUTPUT_FILES = {
    "TEST": BASE_DIR / "results/test/structured_pipeline_summary.json",
    "LIVE": BASE_DIR / "results/live/structured_pipeline_summary.json"
}


def run_step(name, script, mode=None):
    """
    Chạy một bước trong structured pipeline, đo thời gian thực thi và trả về metadata trạng thái.

    Tham số:
        name (str): Tên hiển thị của bước.
        script (str): Đường dẫn tương đối từ BASE_DIR tới script Python.
        mode (str | None): Tham số TEST/LIVE truyền vào script (nếu script hỗ trợ).

    Trả về:
        dict: Thông tin step, script, duration_seconds, status (SUCCESS/FAILED) và return_code.
    """
    script_path = BASE_DIR / script

    if not script_path.is_file():
        raise FileNotFoundError(script_path)

    command = [sys.executable, str(script_path)]

    if mode is not None:
        command.append(mode)

    print(f"\n===== {name} =====", flush=True)

    start = time.perf_counter()

    process = subprocess.run(
        command,
        cwd=BASE_DIR
    )

    elapsed = time.perf_counter() - start

    result = {
        "step": name,
        "script": script,
        "duration_seconds": round(elapsed, 4),
        "status": (
            "SUCCESS"
            if process.returncode == 0
            else "FAILED"
        ),
        "return_code": process.returncode
    }

    return result


def main(mode):
    """Điều phối toàn bộ structured pipeline theo chế độ TEST hoặc LIVE và lưu tệp tóm tắt JSON."""
    if mode not in PIPELINES:
        raise ValueError("Chi ho tro TEST hoac LIVE.")

    print("===================================")
    print("AWS STRUCTURED AUDIT PIPELINE")
    print("Mode:", mode)
    print("===================================")

    results = []
    overall_status = "SUCCESS"

    start_all = time.perf_counter()

    for name, script in PIPELINES[mode]:
        # Pipeline cu khong nhan tham so MODE.
        # Hai script moi nhan TEST hoac LIVE.
        argument = (
            None
            if script in (
                "pipeline/run_full_audit.py",
                "pipeline/run_full_live.py"
            )
            else mode
        )

        try:
            result = run_step(
                name,
                script,
                argument
            )

        except OSError as error:
            result = {
                "step": name,
                "script": script,
                "status": "FAILED",
                "error": str(error)
            }

        results.append(result)

        # Dừng pipeline ngay khi có bước thất bại để tránh chạy AI trên dữ liệu lỗi
        if result["status"] != "SUCCESS":
            overall_status = "FAILED"
            print(
                "\nPIPELINE STOPPED:",
                name,
                flush=True
            )
            break

    total_time = time.perf_counter() - start_all

    summary = {
        "mode": mode,
        "executed_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "overall_status": overall_status,
        "total_duration_seconds": round(
            total_time, 4
        ),
        "steps": results
    }

    output_file = OUTPUT_FILES[mode]
    output_file.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output_file.write_text(
        json.dumps(
            summary,
            indent=4,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    print("\n===================================")
    print("PIPELINE STATUS:", overall_status)
    print(
        "TOTAL TIME:",
        f"{total_time:.4f}s"
    )
    print("SUMMARY:", output_file)
    print("===================================")

    if overall_status != "SUCCESS":
        sys.exit(1)


if __name__ == "__main__":
    try:
        mode = (
            sys.argv[1].upper()
            if len(sys.argv) > 1
            else "TEST"
        )

        main(mode)

    except (OSError, ValueError) as error:
        print("PIPELINE ERROR:", error)
        sys.exit(1)
