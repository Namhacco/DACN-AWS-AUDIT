
"""Giao diện dòng lệnh (CLI) trung tâm điều phối các quy trình kiểm toán, báo cáo, lịch sử, kiểm thử và đánh giá AI trong AWS Security Audit System."""

import os
import sys
import json
import shutil
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"


def run_script(script, *args):
    """Thực thi một script Python con với thư mục làm việc là gốc dự án.

    Tham số:
        script: Đường dẫn tương đối của script so với ``BASE_DIR``.
        *args: Các đối số dòng lệnh truyền thêm cho script.

    Trả về:
        ``True`` nếu script tồn tại và kết thúc với mã thoát 0, ngược lại ``False``.
    """
    script_path = BASE_DIR / script

    if not script_path.is_file():
        print("LOI: Khong tim thay", script)
        return False

    # Dùng sys.executable để đảm bảo script con chạy trong cùng môi trường Python/venv hiện tại
    command = [
        sys.executable,
        str(script_path),
        *args
    ]

    print("\nDang chay:", script, flush=True)

    try:
        process = subprocess.run(
            command,
            cwd=BASE_DIR
        )

        if process.returncode != 0:
            print("LOI:", script)
            return False

        return True

    except OSError as error:
        print("LOI:", error)
        return False


def choose_mode():
    """Hiển thị tùy chọn chế độ chạy (TEST hoặc LIVE) và đọc lựa chọn từ người dùng.

    Trả về:
        Chuỗi ``"TEST"`` hoặc ``"LIVE"`` nếu hợp lệ, ngược lại trả về ``None``.
    """
    print("\n1. TEST")
    print("2. LIVE")

    choice = input("Chon che do: ").strip()

    if choice == "1":
        return "TEST"

    if choice == "2":
        return "LIVE"

    print("Lua chon khong hop le.")
    return None


def open_file(path):
    """Mở tệp báo cáo hoặc kết quả bằng ứng dụng mặc định của hệ điều hành Windows.

    Tham số:
        path: Đối tượng ``Path`` trỏ tới tệp cần mở.

    Trả về:
        ``True`` nếu mở tệp thành công, ``False`` nếu thiếu tệp hoặc lỗi hệ điều hành.
    """
    if not path.is_file():
        print("Khong tim thay file:", path)
        return False

    try:
        os.startfile(str(path))
        return True

    except OSError as error:
        print("LOI MO FILE:", error)
        return False


def audit(mode):
    """Điều phối toàn bộ pipeline kiểm toán bảo mật theo chế độ TEST hoặc LIVE.

    Ở chế độ ``LIVE``, hàm yêu cầu người dùng xác nhận rõ ràng ``YES`` trước khi gọi AWS API.
    Sau khi chạy tuần tự các bước phân tích có cấu trúc, sinh báo cáo HTML và lưu lịch sử,
    hàm tự động mở tệp báo cáo ``structured_security_report.html``.
    """
    if mode == "LIVE":
        # Cảnh báo an toàn trước khi gọi trực tiếp AWS API trên tài khoản thật
        print("\nCANH BAO:")
        print("Che do LIVE se goi AWS API.")
        print("Chi su dung tai khoan co quyen doc.")
        print("Dam bao AWS Access Key da duoc bao ve.")

        confirm = input(
            "Nhap YES de tiep tuc: "
        ).strip()

        if confirm != "YES":
            print("Da huy kiem toan LIVE.")
            return

    # Danh sách các bước xử lý tuần tự trong pipeline kiểm toán
    steps = [
        ("pipeline/run_structured_pipeline.py", mode),
        ("reporting/generate_html_report.py", mode),
        ("reporting/generate_structured_report.py", mode),
        ("pipeline/save_audit_history.py", mode)
    ]

    for script, argument in steps:
        if not run_script(script, argument):
            print("\nQUY TRINH KIEM TOAN THAT BAI.")
            return

    print("\nKIEM TOAN HOAN TAT.")

    report = (
        RESULTS_DIR /
        mode.lower() /
        "structured_security_report.html"
    )

    open_file(report)


def view_report(structured=False):
    """Mở báo cáo HTML kiểm toán (bản thường hoặc bản Structured AI) theo chế độ đã chọn.

    Tham số:
        structured: ``True`` để mở ``structured_security_report.html``,
            ``False`` để mở ``security_audit_report.html``.
    """
    mode = choose_mode()

    if mode is None:
        return

    filename = (
        "structured_security_report.html"
        if structured
        else "security_audit_report.html"
    )

    path = (
        RESULTS_DIR /
        mode.lower() /
        filename
    )

    open_file(path)


def view_history():
    """Liệt kê các lần chạy kiểm toán đã lưu trong lịch sử và mở tệp ``summary.json`` tương ứng."""
    mode = choose_mode()

    if mode is None:
        return

    folder = (
        RESULTS_DIR /
        "history" /
        mode
    )

    if not folder.is_dir():
        print("Chua co lich su kiem toan.")
        return

    # Chỉ lấy các thư mục lịch sử hợp lệ có chứa summary.json và sắp xếp mới nhất lên đầu
    runs = sorted(
        [
            path for path in folder.iterdir()
            if path.is_dir()
            and (path / "summary.json").is_file()
        ],
        key=lambda path: path.name,
        reverse=True
    )

    print("\n===== AUDIT HISTORY =====")
    print("Mode:", mode)
    print("Total runs:", len(runs))

    for index, path in enumerate(runs, 1):
        print(f"{index}. {path.name}")

    if not runs:
        return

    choice = input(
        "\nChon lan kiem toan (0 de quay lai): "
    ).strip()

    if not choice.isdigit():
        print("Lua chon khong hop le.")
        return

    number = int(choice)

    if number == 0:
        return

    if 1 <= number <= len(runs):
        summary = runs[number - 1] / "summary.json"
        open_file(summary)

    else:
        print("Lua chon khong hop le.")


def compare_history():
    """So sánh các lần kiểm toán trong lịch sử, sinh lại dashboard và mở tệp ``dashboard.html``."""
    mode = choose_mode()

    if mode is None:
        return

    if not run_script(
        "pipeline/compare_audit_history.py", mode
    ):
        return

    if not run_script(
        "reporting/generate_dashboard.py", mode
    ):
        return

    path = (
        RESULTS_DIR /
        "history" /
        mode /
        "dashboard.html"
    )

    open_file(path)


def view_dashboard():
    """Mở nhanh tệp ``dashboard.html`` hiện có của chế độ TEST hoặc LIVE."""
    mode = choose_mode()

    if mode is None:
        return

    path = (
        RESULTS_DIR /
        "history" /
        mode /
        "dashboard.html"
    )

    open_file(path)


def evaluate_ai():
    """Chạy bộ script đánh giá chất lượng AI, đối chiếu ground truth và kiểm tra cấu trúc đầu ra."""
    mode = choose_mode()

    if mode is None:
        return

    scripts = [
        "evaluation/evaluate_ai_quality.py",
        "evaluation/evaluate_ai_ground_truth.py",
        "validate_ai_structured.py"
    ]

    for script in scripts:
        if not run_script(script, mode):
            return

    print("\nAI EVALUATION COMPLETED.")


def check_environment():
    """Kiểm tra trạng thái Python, thư viện phụ thuộc, dịch vụ Ollama và các tệp bắt buộc của hệ thống."""
    print("\n===== SYSTEM ENVIRONMENT =====")
    print("Python:", sys.version.split()[0])
    print("Executable:", sys.executable)
    print("Project:", BASE_DIR)

    # Kiểm tra các thư viện Python cốt lõi cần thiết cho AWS SDK và gọi API Ollama
    for package in ["boto3", "requests"]:
        try:
            module = __import__(package)

            print(
                package,
                "OK",
                getattr(module, "__version__", "")
            )

        except ImportError:
            print(package, "MISSING")

    ollama = shutil.which("ollama")

    if ollama:
        print("Ollama CLI: OK")
    else:
        print("Ollama CLI: NOT FOUND")

    # Kiểm tra kết nối tới Ollama API cục bộ và sự hiện diện của model qwen2.5:3b
    try:
        import requests

        response = requests.get(
            "http://127.0.0.1:11434/api/tags",
            timeout=5
        )

        response.raise_for_status()

        models = [
            item.get("name")
            for item in response.json().get(
                "models", []
            )
        ]

        print("Ollama API: OK")
        print("Installed models:", models)

        if "qwen2.5:3b" in models:
            print("Required model: OK")
        else:
            print("Required model: MISSING")

    except Exception as error:
        print("Ollama API: ERROR", error)

    # Danh sách các tệp pipeline, AI, báo cáo, kiểm thử và ground truth cốt lõi
    required_files = [
        "pipeline/run_full_audit.py",
        "pipeline/run_full_live.py",
        "ai/ai_structured_analysis.py",
        "validate_ai_structured.py",
        "pipeline/run_structured_pipeline.py",
        "reporting/generate_html_report.py",
        "reporting/generate_structured_report.py",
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

    print("\n===== REQUIRED FILES =====")

    missing = 0

    for filename in required_files:
        path = BASE_DIR / filename

        if path.is_file():
            print("[OK]", filename)

        else:
            print("[MISSING]", filename)
            missing += 1

    print("\nMissing files:", missing)

    if missing == 0:
        print("All required files are present.")

    print("AWS credentials: NOT CHECKED")


def show_menu():
    """In menu chức năng chính của AWS Security Audit System ra màn hình console."""
    print("\n" + "=" * 45)
    print("       AWS SECURITY AUDIT SYSTEM")
    print("=" * 45)
    print("Python | Boto3 | Ollama AI")
    print("-" * 45)

    print("1. Kiem toan TEST")
    print("2. Kiem toan LIVE AWS")
    print("3. Xem bao cao kiem toan")
    print("4. Xem lich su kiem toan")
    print("5. So sanh ket qua kiem toan")
    print("6. Xem Dashboard")
    print("7. Chay Unit Test")
    print("8. Danh gia do chinh xac")
    print("9. Benchmark hieu nang")
    print("10. Danh gia chat luong AI")
    print("11. Xem bao cao Structured AI")
    print("12. Kiem tra moi truong he thong")
    print("0. Thoat chuong trinh")

    print("=" * 45)


def main():
    """Vòng lặp chính tiếp nhận lựa chọn menu từ người dùng và gọi chức năng tương ứng."""
    while True:
        show_menu()

        choice = input(
            "Nhap lua chon: "
        ).strip()

        if choice == "1":
            audit("TEST")

        elif choice == "2":
            audit("LIVE")

        elif choice == "3":
            view_report()

        elif choice == "4":
            view_history()

        elif choice == "5":
            compare_history()

        elif choice == "6":
            view_dashboard()

        elif choice == "7":
            run_script("tests/test_audit_engine.py")

        elif choice == "8":
            run_script(
                "evaluation/evaluate_audit_accuracy.py"
            )

        elif choice == "9":
            run_script("evaluation/benchmark_audit.py")

        elif choice == "10":
            evaluate_ai()

        elif choice == "11":
            view_report(structured=True)

        elif choice == "12":
            check_environment()

        elif choice == "0":
            print("\nDa thoat chuong trinh.")
            break

        else:
            print("Lua chon khong hop le.")

        input("\nNhan Enter de quay lai menu...")


if __name__ == "__main__":
    try:
        main()

    except (KeyboardInterrupt, EOFError):
        print("\nDa dung chuong trinh.")
