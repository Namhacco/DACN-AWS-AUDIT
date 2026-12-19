"""Kiểm thử mô phỏng sinh báo cáo HTML có cấu trúc ở chế độ LIVE so sánh với chế độ TEST.

Tạo bản sao dữ liệu fixture baseline trong thư mục tạm, chuyển metadata sang `LIVE`,
kiểm tra tính nhất quán SHA-256, FindingId, thống kê và xác minh nội dung báo cáo HTML.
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

import reporting.generate_structured_report as report


BASE_DIR = Path(__file__).resolve().parent.parent
FIXTURE_DIR = BASE_DIR / "tests" / "fixtures" / "baseline"


def require(condition, message):
    """Ném AssertionError kèm thông báo tiếng Việt nếu điều kiện kiểm tra sai."""
    if not condition:
        raise AssertionError(message)


def test_live_report():
    """Chạy kịch bản 9 bước kiểm tra tính nhất quán báo cáo giữa TEST và LIVE mô phỏng."""

    print("=" * 60)
    print("KIỂM THỬ BÁO CÁO LIVE MÔ PHỎNG")
    print("=" * 60)

    # Doc du lieu tu Baseline Fixtures
    test_folder = FIXTURE_DIR

    # Tao moi truong kiem thu doc lap
    with tempfile.TemporaryDirectory(
        prefix="aws_report_live_test_"
    ) as temp_dir:

        temp_base = Path(temp_dir)

        # Chuan bi du lieu TEST trong thu muc tam
        temp_test_folder = temp_base / "results" / "test"
        temp_test_folder.mkdir(parents=True, exist_ok=True)

        shutil.copyfile(
            FIXTURE_DIR / "network_audit_test_results.json",
            temp_base / "network_audit_test_results.json"
        )

        for filename in (
            "ai_structured.json",
            "ai_structured_validation.json"
        ):
            shutil.copyfile(
                FIXTURE_DIR / filename,
                temp_test_folder / filename
            )

        with patch.object(
            report,
            "BASE_DIR",
            temp_base
        ):
            test_data = report.load_report_data("TEST")

        print("[1] Đọc dữ liệu TEST: PASS")

        live_folder = (
            temp_base / "results" / "live"
        )

        live_folder.mkdir(
            parents=True,
            exist_ok=True
        )

        print("[2] Tạo thư mục kiểm thử tạm: PASS")

        # Sao chep nguyen ven du lieu kiem toan
        # De bao toan ma bam SHA-256
        shutil.copyfile(
            FIXTURE_DIR / "network_audit_test_results.json",
            live_folder / "network_audit_results.json"
        )

        # Chuyen metadata sang che do LIVE mo phong
        for filename in (
            "ai_structured.json",
            "ai_structured_validation.json"
        ):

            data = json.loads(
                (test_folder / filename).read_text(
                    encoding="utf-8-sig"
                )
            )

            data["mode"] = "LIVE"

            (live_folder / filename).write_text(
                json.dumps(
                    data,
                    ensure_ascii=False,
                    indent=4
                ),
                encoding="utf-8"
            )

        print("[3] Chuẩn bị dữ liệu LIVE mô phỏng: PASS")

        # Chuyen duong dan module sang thu muc tam
        with patch.object(
            report,
            "BASE_DIR",
            temp_base
        ):

            live_data = report.load_report_data("LIVE")

            require(
                live_data["mode"] == "LIVE",
                "Chế độ LIVE không hợp lệ."
            )

            require(
                live_data["integrity_check"] == "PASS",
                "Kiểm tra tính toàn vẹn thất bại."
            )

            require(
                live_data["input_sha256"]
                == test_data["input_sha256"],
                "SHA-256 không khớp."
            )

            print("[4] Kiểm tra SHA-256: PASS")

            require(
                live_data["findings"]
                == test_data["findings"],
                "Dữ liệu phát hiện không khớp."
            )

            require(
                set(live_data["analyses_index"])
                == set(test_data["analyses_index"]),
                "Finding ID của AI không khớp."
            )

            require(
                set(live_data["checks_index"])
                == set(test_data["checks_index"]),
                "Finding ID của Validator không khớp."
            )

            print("[5] Đối chiếu Finding ID: PASS")

            require(
                live_data["severity_counts"]
                == test_data["severity_counts"],
                "Phân bố rủi ro không khớp."
            )

            require(
                live_data["status_counts"]
                == test_data["status_counts"],
                "Thống kê kiểm chứng không khớp."
            )

            require(
                live_data["pass_rate"]
                == test_data["pass_rate"],
                "Tỷ lệ đạt không khớp."
            )

            require(
                live_data["overall_status"]
                == test_data["overall_status"],
                "Kết luận kiểm chứng không khớp."
            )

            print("[6] Đối chiếu thống kê TEST/LIVE: PASS")

            # Xuat bao cao LIVE trong thu muc tam
            output_file = report.generate_report("LIVE")

            require(
                output_file
                == live_folder / "structured_security_report.html",
                "Đường dẫn báo cáo không hợp lệ."
            )

            require(
                output_file.is_file(),
                "Không tìm thấy báo cáo HTML."
            )

            print("[7] Xuất báo cáo HTML LIVE: PASS")

            html = output_file.read_text(
                encoding="utf-8"
            )

            required_contents = [
                "BÁO CÁO KIỂM TOÁN BẢO MẬT AWS",
                "Dữ liệu AWS (LIVE)",
                "Nguyên nhân do AI phân tích",
                "Đánh giá rủi ro của AI",
                "Khuyến nghị khắc phục của AI",
                "Kết quả kiểm chứng AI",
                live_data["input_sha256"]
            ]

            for content in required_contents:

                require(
                    content in html,
                    f"Thiếu nội dung báo cáo: {content}"
                )

            for finding in live_data["findings"]:

                require(
                    finding["FindingId"] in html,
                    "Báo cáo thiếu Finding ID."
                )

            print("[8] Kiểm tra nội dung HTML: PASS")

    require(
        not temp_base.exists(),
        "Thư mục tạm chưa được dọn dẹp."
    )

    print("[9] Dọn dẹp môi trường kiểm thử: PASS")

    print("=" * 60)
    print("KẾT QUẢ KIỂM THỬ")
    print("Tổng số bước: 9")
    print("Thành công: 9")
    print("Thất bại: 0")
    print("TEST-LIVE REPORT CONSISTENCY: PASS")
    print("Không kết nối AWS thực tế.")
    print("Không gọi lại Ollama.")
    print("Không ghi đè dữ liệu LIVE hiện có.")
    print("=" * 60)


if __name__ == "__main__":
    test_live_report()