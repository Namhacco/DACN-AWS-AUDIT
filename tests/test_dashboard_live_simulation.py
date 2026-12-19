"""Kiểm thử mô phỏng tạo Dashboard HTML ở chế độ LIVE so sánh chéo với chế độ TEST.

Chạy độc lập trong thư mục tạm từ dữ liệu fixture baseline (không kết nối AWS hay AI),
kiểm tra tính nhất quán số liệu, SHA-256, 7 khu vực hiển thị, hỗ trợ UTF-8 và dọn file tạm.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import json
import shutil
import tempfile

from pathlib import Path
from unittest.mock import patch

import reporting.generate_dashboard as dashboard
import reporting.generate_structured_report as report


BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURE_DIR = BASE_DIR / "tests" / "fixtures" / "baseline"

PASSED = 0
FAILED = 0


def check(name, condition):
    """Ghi nhận kết quả PASS/FAIL cho từng tiêu chí kiểm thử mô phỏng Dashboard."""

    global PASSED, FAILED

    if condition:

        PASSED += 1
        print(f"[PASS] {name}")

    else:

        FAILED += 1
        print(f"[FAIL] {name}")


def main():
    """Thực thi kịch bản sinh và đối chiếu Dashboard TEST vs LIVE mô phỏng (20 tiêu chí)."""

    print("=" * 65)
    print("KIỂM THỬ DASHBOARD 2.0 - LIVE MÔ PHỎNG")
    print("=" * 65)

    source_findings = (
        FIXTURE_DIR / "network_audit_test_results.json"
    )

    source_ai = (
        FIXTURE_DIR
        / "ai_structured.json"
    )

    source_validation = (
        FIXTURE_DIR
        / "ai_structured_validation.json"
    )

    for source in (
        source_findings,
        source_ai,
        source_validation
    ):

        if not source.is_file():

            raise FileNotFoundError(
                f"Thiếu dữ liệu kiểm thử: {source}"
            )

    with tempfile.TemporaryDirectory(
        prefix="aws_dashboard_test_"
    ) as temp:

        temp_dir = Path(temp)

        test_dir = temp_dir / "results" / "test"
        live_dir = temp_dir / "results" / "live"

        history_dir = (
            temp_dir / "results" / "history"
        )

        test_dir.mkdir(parents=True)
        live_dir.mkdir(parents=True)

        # ------------------------------------------------
        # 1. CHUAN BI DU LIEU TEST
        # ------------------------------------------------

        shutil.copy2(
            source_findings,
            temp_dir / "network_audit_test_results.json"
        )

        shutil.copy2(
            source_ai,
            test_dir / "ai_structured.json"
        )

        shutil.copy2(
            source_validation,
            test_dir / "ai_structured_validation.json"
        )

        # ------------------------------------------------
        # 2. CHUAN BI DU LIEU LIVE MO PHONG
        # ------------------------------------------------

        shutil.copy2(
            source_findings,
            live_dir / "network_audit_results.json"
        )

        for source in (
            source_ai,
            source_validation
        ):

            data = json.loads(
                source.read_text(
                    encoding="utf-8-sig"
                )
            )

            data["mode"] = "LIVE"

            destination = live_dir / source.name

            destination.write_text(
                json.dumps(
                    data,
                    indent=4,
                    ensure_ascii=False
                ),
                encoding="utf-8"
            )

        # ------------------------------------------------
        # 3. KIEM THU TRONG THU MUC TAM
        # ------------------------------------------------

        with patch.object(
            report,
            "BASE_DIR",
            temp_dir
        ), patch.object(
            dashboard,
            "BASE_DIR",
            temp_dir
        ), patch.object(
            dashboard,
            "HISTORY_DIR",
            history_dir
        ):

            test_data = report.load_report_data(
                "TEST"
            )

            live_data = report.load_report_data(
                "LIVE"
            )

            test_output = dashboard.generate_dashboard(
                "TEST"
            )

            live_output = dashboard.generate_dashboard(
                "LIVE"
            )

            test_html = test_output.read_text(
                encoding="utf-8"
            )

            live_html = live_output.read_text(
                encoding="utf-8"
            )

            print("\n" + "=" * 65)
            print("KẾT QUẢ ĐỐI CHIẾU")
            print("=" * 65)

            check(
                "TC01 - Tạo Dashboard TEST",
                test_output.is_file()
            )

            check(
                "TC02 - Tạo Dashboard LIVE",
                live_output.is_file()
            )

            check(
                "TC03 - Đường dẫn TEST chính xác",
                test_output
                == history_dir / "TEST" / "dashboard.html"
            )

            check(
                "TC04 - Đường dẫn LIVE chính xác",
                live_output
                == history_dir / "LIVE" / "dashboard.html"
            )

            check(
                "TC05 - Tổng số phát hiện nhất quán",
                test_data["total"]
                == live_data["total"]
            )

            check(
                "TC06 - Mức độ rủi ro nhất quán",
                test_data["severity_counts"]
                == live_data["severity_counts"]
            )

            check(
                "TC07 - Kết quả kiểm chứng AI nhất quán",
                test_data["status_counts"]
                == live_data["status_counts"]
            )

            check(
                "TC08 - Tỷ lệ AI đạt nhất quán",
                test_data["pass_rate"]
                == live_data["pass_rate"]
            )

            check(
                "TC09 - Kết luận kiểm chứng nhất quán",
                test_data["overall_status"]
                == live_data["overall_status"]
            )

            check(
                "TC10 - SHA-256 nhất quán",
                test_data["input_sha256"]
                == live_data["input_sha256"]
            )

            check(
                "TC11 - Nhãn chế độ TEST chính xác",
                "Kiểm thử mô phỏng (TEST)"
                in test_html
            )

            check(
                "TC12 - Nhãn chế độ LIVE chính xác",
                "Dữ liệu AWS (LIVE)"
                in live_html
            )

            check(
                "TC13 - SHA-256 xuất hiện trên Dashboard LIVE",
                live_data["input_sha256"]
                in live_html
            )

            check(
                "TC14 - Hoạt động khi chưa có lịch sử",
                "Chưa có dữ liệu so sánh"
                in live_html
            )

            check(
                "TC15 - Cảnh báo giới hạn giám sát LIVE",
                "giám sát AWS theo thời gian thực"
                in live_html
            )

            sections = [
                "1. Tổng quan kiểm toán",
                "2. Phân bố mức độ rủi ro",
                "3. Kết quả kiểm chứng AI",
                "4. Danh sách phát hiện bảo mật",
                "5. So sánh và tái kiểm toán",
                "6. Kiểm tra tính nhất quán dữ liệu",
                "7. Giới hạn đánh giá"
            ]

            check(
                "TC16 - Hiển thị đầy đủ 7 khu vực",
                all(
                    section in live_html
                    for section in sections
                )
            )

            check(
                "TC17 - Hiển thị đầy đủ Security Group",
                all(
                    dashboard.safe(finding["GroupId"])
                    in live_html
                    for finding in live_data["findings"]
                )
            )

            check(
                "TC18 - Hỗ trợ tiếng Việt UTF-8",
                'charset="UTF-8"' in live_html
                and "kiểm toán" in live_html.lower()
            )

            check(
                "TC19 - Không còn file HTML tạm",
                not test_output.with_suffix(
                    ".html.tmp"
                ).exists()
                and not live_output.with_suffix(
                    ".html.tmp"
                ).exists()
            )

            check(
                "TC20 - Kiểm tra tính nhất quán dữ liệu",
                test_data["integrity_check"] == "PASS"
                and live_data["integrity_check"] == "PASS"
            )

    # ----------------------------------------------------
    # 4. TONG KET
    # ----------------------------------------------------

    print("\n" + "=" * 65)
    print("TỔNG KẾT KIỂM THỬ")
    print("=" * 65)

    total = PASSED + FAILED

    rate = (
        PASSED / total * 100
        if total > 0
        else 0
    )

    print("Tổng số trường hợp:", total)
    print("Đạt:", PASSED)
    print("Không đạt:", FAILED)
    print(f"Tỷ lệ đạt: {rate:.2f}%")

    print(
        "Kết luận:",
        "PASS" if FAILED == 0 else "FAIL"
    )

    print("Đã dọn dẹp thư mục kiểm thử tạm thời.")
    print("Không kết nối AWS.")
    print("Không gọi mô hình AI.")
    print("Không ghi đè dữ liệu kiểm toán hiện có.")

    print("=" * 65)

    return 0 if FAILED == 0 else 1


if __name__ == "__main__":

    raise SystemExit(main())