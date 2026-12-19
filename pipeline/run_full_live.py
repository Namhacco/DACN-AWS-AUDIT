
"""
Pipeline điều phối kiểm toán đầy đủ ở chế độ AWS LIVE (READ_ONLY).

Chạy tuần tự 4 bước qua subprocess và xác minh mỗi bước đều sinh ra tệp kết quả
hợp lệ, khác rỗng trong `results/live/`:
1. Thu thập cấu hình AWS (`audit/run_live_audit.py`).
2. Kiểm toán Security Group (`audit/audit_live_network.py`).
3. Phân tích rủi ro bằng AI (`ai/ai_live_analysis.py`).
4. Kiểm chứng kết quả AI (`ai/validate_ai_live.py`).
"""

import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LIVE_DIR = BASE_DIR / "results" / "live"

# Định nghĩa tuần tự: (Tên bước hiển thị, đường dẫn script, tên file đầu ra kỳ vọng)
STEPS = [
    (
        "THU THAP CAU HINH AWS",
        "audit/run_live_audit.py",
        "aws_network_data.json"
    ),
    (
        "KIEM TOAN SECURITY GROUP",
        "audit/audit_live_network.py",
        "network_audit_results.json"
    ),
    (
        "AI PHAN TICH RUI RO",
        "ai/ai_live_analysis.py",
        "ai_network_report.txt"
    ),
    (
        "KIEM CHUNG KET QUA AI",
        "ai/validate_ai_live.py",
        "ai_network_validation.json"
    )
]


def run_step(number, title, script, output):
    """Thực thi một bước trong pipeline LIVE, xóa tệp đầu ra cũ trước khi chạy và kiểm tra tệp mới sinh."""
    print("\n" + "=" * 55, flush=True)
    print(f"BUOC {number}: {title}", flush=True)
    print("=" * 55, flush=True)

    script_path = BASE_DIR / script
    output_path = LIVE_DIR / output

    if not script_path.is_file():
        raise RuntimeError(f"Thieu chuong trinh: {script}")

    # Xoa ket qua cu de tranh nham lan voi lan chay moi
    if output_path.exists():
        output_path.unlink()

    result = subprocess.run(
        [sys.executable, str(script_path)],
        cwd=BASE_DIR
    )

    if result.returncode != 0:
        raise RuntimeError(f"Chuong trinh that bai: {script}")

    if not output_path.is_file():
        raise RuntimeError(f"Khong tao duoc file: {output}")

    if output_path.stat().st_size == 0:
        raise RuntimeError(f"File ket qua rong: {output}")

    print(f"HOAN THANH BUOC {number}", flush=True)


def main():
    """Khởi tạo thư mục kết quả LIVE và chạy lần lượt 4 bước kiểm toán; thoát với mã lỗi 1 nếu có sự cố."""
    print("=" * 55)
    print("AWS NETWORK SECURITY AUDIT SYSTEM")
    print("LIVE MODE - PYTHON + BOTO3 + OLLAMA")
    print("=" * 55)

    print("Region: ap-southeast-2")
    print("Che do: KIEM TOAN CHI DOC")

    LIVE_DIR.mkdir(parents=True, exist_ok=True)

    try:
        for number, (title, script, output) in enumerate(
            STEPS, start=1
        ):
            run_step(number, title, script, output)

        print("\n" + "=" * 55)
        print("QUY TRINH LIVE HOAN TAT")
        print("=" * 55)

        print("Ket qua luu tai:", LIVE_DIR)

        for _, _, output in STEPS:
            print("-", output)

    except (RuntimeError, OSError) as error:
        print("\nLOI:", error)
        print("Quy trinh LIVE chua hoan tat.")
        sys.exit(1)


if __name__ == "__main__":
    main()

