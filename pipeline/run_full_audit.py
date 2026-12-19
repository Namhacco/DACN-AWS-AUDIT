
"""
Pipeline điều phối kiểm toán đầy đủ ở chế độ mô phỏng (SIMULATED TEST).

Thực hiện tuần tự 3 bước:
1. Kiểm toán cổng mạng Security Group (`audit/check_network_ports.py`).
2. Phân tích rủi ro bằng AI (`ai/ai_network_analysis.py`).
3. Kiểm chứng kết quả AI (`ai/validate_ai_network.py`).
Nếu thiếu dữ liệu kiểm thử, tự động gọi `tools/create_test_data.py` để khởi tạo.
"""

import subprocess
import sys
import shutil
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

def run_step(title, script):
    """Chạy một script bước trong pipeline bằng trình thông dịch Python hiện tại; dừng chương trình nếu thất bại."""
    print("\n" + "=" * 50, flush=True)
    print(title, flush=True)
    print("=" * 50, flush=True)

    result = subprocess.run(
        [sys.executable, str(BASE_DIR / script)],
        cwd=BASE_DIR
    )

    if result.returncode != 0:
        print("BUOC THAT BAI:", title)
        sys.exit(1)

    print("HOAN THANH:", title)


def main():
    """Chuẩn bị dữ liệu đầu vào TEST, kiểm tra sự tồn tại của các script và chạy tuần tự 3 bước kiểm toán."""
    print("AWS NETWORK SECURITY AUDIT SYSTEM")
    print("CHE DO: SIMULATED TEST")

    test_file = BASE_DIR / "aws_network_test_data.json"

    # Tự động sinh bộ dữ liệu TEST mẫu nếu chưa tồn tại trên đĩa
    if not test_file.exists():
        print("Khong tim thay du lieu kiem thu.")
        print("Dang tu dong tao du lieu TEST...")

        import subprocess

        generator = BASE_DIR / "tools" / "create_test_data.py"

        if not generator.is_file():
            print("LOI: Thieu tools/create_test_data.py")
            sys.exit(1)

        result = subprocess.run(
            [sys.executable, str(generator)],
            cwd=str(BASE_DIR)
        )

        if result.returncode != 0 or not test_file.is_file():
            print("LOI: Khong the tao du lieu TEST.")
            sys.exit(1)

        print("TAO DU LIEU TEST THANH CONG.")

    # Tao ban sao de khong sua du lieu AWS that
    shutil.copyfile(
        test_file,
        BASE_DIR / "aws_network_pipeline_input.json"
    )

    # Kiem tra cac file chuong trinh
    scripts = [
        "audit/check_network_ports.py",
        "ai/ai_network_analysis.py",
        "ai/validate_ai_network.py"
    ]

    for script in scripts:
        if not (BASE_DIR / script).exists():
            print("Thieu file:", script)
            sys.exit(1)

    print("\nChuan bi chay quy trinh kiem toan...")

    run_step(
        "BUOC 1: KIEM TOAN CONG MANG",
        "audit/check_network_ports.py"
    )

    run_step(
        "BUOC 2: AI PHAN TICH RUI RO",
        "ai/ai_network_analysis.py"
    )

    run_step(
        "BUOC 3: KIEM CHUNG AI",
        "ai/validate_ai_network.py"
    )

    print("\n" + "=" * 50)
    print("QUY TRINH KIEM TOAN HOAN TAT")
    print("=" * 50)

    print("Ket qua:")
    print("- network_audit_test_results.json")
    print("- ai_network_test_report.txt")
    print("- ai_network_validation.json")


if __name__ == "__main__":
    main()
