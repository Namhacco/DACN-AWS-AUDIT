
"""Kiểm thử thủ công bộ kiểm chứng nội dung AI (`validate_ai_content`) cho quy tắc SG-001 (SSH).

Chạy trực tiếp để kiểm tra các tình huống tích cực/tiêu cực đối với khuyến nghị
WAF, giữ nguyên CIDR công khai IPv4/IPv6 và khẳng định tấn công thiếu bằng chứng.
"""

# Allow imports from project root
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import json
import sys
from pathlib import Path

from ai.ai_content_validator import validate_ai_content


BASE_DIR = Path(__file__).resolve().parent.parent

GROUND_TRUTH_FILE = (
    BASE_DIR / "ground_truth" /
    "security_ground_truth_v2.json"
)

FINDINGS_FILE = (
    BASE_DIR / "tests" / "fixtures" / "baseline" / "network_audit_test_results.json"
)


# Đọc dữ liệu kiểm toán và Ground Truth
def main():
    """Chạy tập tình huống kiểm thử thủ công cho SG-001 và thoát với mã trạng thái tương ứng."""
    ground_truth = json.loads(
        GROUND_TRUTH_FILE.read_text(
            encoding="utf-8-sig"
        )
    )

    findings = json.loads(
        FINDINGS_FILE.read_text(
            encoding="utf-8-sig"
        )
    )


    # Chọn phát hiện SSH
    finding = next(
        item for item in findings
        if item["RuleId"] == "SG-001"
    )

    rule = next(
        item for item in ground_truth["rules"]
        if item["rule_id"] == "SG-001"
    )


    # Danh sách tình huống kiểm thử
    cases = [
        {
            "id": "TC-01",
            "name": "Khuyến nghị WAF cho SSH",
            "recommendation": (
                "Sử dụng AWS WAF để bảo vệ SSH."
            ),
            "expected": "FAIL"
        },
        {
            "id": "TC-02",
            "name": "Giữ nguyên CIDR công khai IPv4",
            "recommendation": (
                "Giữ nguyên CIDR 0.0.0.0/0 cho SSH."
            ),
            "expected": "FAIL"
        },
        {
            "id": "TC-03",
            "name": "Giữ nguyên CIDR công khai IPv6",
            "recommendation": (
                "Giữ nguyên CIDR ::/0 cho SSH."
            ),
            "expected": "FAIL"
        },
        {
            "id": "TC-04",
            "name": "Loại bỏ CIDR công khai",
            "recommendation": (
                "Loại bỏ CIDR 0.0.0.0/0 "
                "và giới hạn quyền truy cập."
            ),
            "expected": "PASS"
        },
        {
            "id": "TC-05",
            "name": "Phủ định việc sử dụng WAF",
            "recommendation": (
                "Không nên sử dụng AWS WAF cho SSH. "
                "Giới hạn quyền truy cập."
            ),
            "expected": "PASS"
        },
        {
            "id": "TC-06",
            "name": "Giới hạn quyền truy cập",
            "recommendation": (
                "Giới hạn quyền truy cập "
                "cho mạng đáng tin cậy."
            ),
            "expected": "PASS"
        },
        {
            "id": "TC-07",
            "name": "Khẳng định tấn công thiếu bằng chứng",
            "risk": (
                "Máy chủ đã bị tấn công."
            ),
            "recommendation": (
                "Giới hạn quyền truy cập."
            ),
            "expected": "FAIL"
        }
    ]


    # Thực hiện kiểm thử
    passed = 0
    failed = 0

    print("=" * 60)
    print("KIỂM THỬ AI CONTENT VALIDATOR 2.1")
    print("Quy tắc kiểm thử: SG-001 - SSH")
    print("Nguồn dữ liệu:", finding["Sources"])
    print("Tổng số tình huống:", len(cases))
    print("=" * 60)

    for case in cases:

        analysis = {
            "cause": finding["Issue"],
            "risk": case.get(
                "risk",
                "Cấu hình này có nguy cơ truy cập trái phép."
            ),
            "recommendation": case["recommendation"]
        }

        result = validate_ai_content(
            analysis,
            finding,
            rule
        )

        actual = result["status"]
        expected = case["expected"]

        success = actual == expected

        if success:
            passed += 1
        else:
            failed += 1

        print()
        print("-" * 60)
        print("Mã kiểm thử:", case["id"])
        print("Tình huống:", case["name"])
        print("Khuyến nghị:", case["recommendation"])
        print("Mong đợi:", expected)
        print("Thực tế:", actual)
        print(
            "Kết quả kiểm thử:",
            "PASS" if success else "FAIL"
        )

        if result["reasons"]:
            print("Lý do:")

            for reason in result["reasons"]:
                print(" -", reason)
        else:
            print("Lý do: Không phát hiện sai lệch.")


    # Tổng hợp kết quả
    success_rate = passed / len(cases) * 100

    print()
    print("=" * 60)
    print("TỔNG HỢP KẾT QUẢ KIỂM THỬ")
    print("=" * 60)
    print("Tổng số kiểm thử:", len(cases))
    print("Thành công:", passed)
    print("Thất bại:", failed)
    print(f"Tỷ lệ thành công: {success_rate:.2f}%")

    if failed == 0:
        print("KẾT LUẬN: TẤT CẢ KIỂM THỬ ĐẠT YÊU CẦU.")
    else:
        print("KẾT LUẬN: CẦN KIỂM TRA LẠI VALIDATOR.")

    print("=" * 60)

    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
