
"""
Module kiểm toán cổng mạng Security Group ở chế độ kiểm thử mô phỏng (TEST).

Đọc tệp đầu vào `aws_network_pipeline_input.json`, gọi engine kiểm toán v2.0
(`security_audit_engine.audit_security_groups`), ghi danh sách findings ra JSON
và in báo cáo tóm tắt ra console.
"""

import json
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from security_audit_engine import audit_security_groups


BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "aws_network_pipeline_input.json"
OUTPUT_FILE = BASE_DIR / "network_audit_test_results.json"


# Bảng chuyển đổi mức độ rủi ro
SEVERITY_LABELS = {
    "CRITICAL": "NGHIÊM TRỌNG",
    "HIGH": "CAO",
    "REVIEW": "CẦN XEM XÉT",
    "INFO": "THÔNG TIN"
}


# Bảng chuyển đổi chiều lưu lượng
DIRECTION_LABELS = {
    "inbound": "Đi vào",
    "outbound": "Đi ra"
}


# Bảng hiển thị giao thức
PROTOCOL_LABELS = {
    "tcp": "TCP",
    "udp": "UDP",
    "icmp": "ICMP",
    "-1": "Tất cả giao thức"
}


def display_port(port):
    """Định dạng giá trị cổng mạng để hiển thị thân thiện khi cổng bằng None (quy tắc mọi giao thức)."""
    if port is None:
        return "Không áp dụng"

    return str(port)


def audit_network():
    """Thực thi kiểm toán dữ liệu mô phỏng, lưu tệp kết quả và thống kê số lượng phát hiện theo mức độ."""
    if not INPUT_FILE.is_file():
        raise FileNotFoundError(
            f"Không tìm thấy tệp dữ liệu: {INPUT_FILE}"
        )

    # Dùng encoding utf-8-sig để tự động bỏ qua UTF-8 BOM nếu tệp được tạo trên Windows
    with INPUT_FILE.open("r", encoding="utf-8-sig") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError(
            "Dữ liệu đầu vào phải là một đối tượng JSON."
        )

    security_groups = data.get("security_groups")

    if not isinstance(security_groups, list):
        raise ValueError(
            "Dữ liệu nhóm bảo mật phải là một danh sách."
        )

    # Sử dụng bộ kiểm toán bảo mật phiên bản 2.0
    findings = audit_security_groups(security_groups)

    # Lưu kết quả kiểm toán
    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
        json.dump(
            findings,
            f,
            indent=4,
            ensure_ascii=False
        )

    print("=" * 60)
    print("KIỂM TOÁN BẢO MẬT MẠNG AWS 2.0")
    print("CHẾ ĐỘ: KIỂM THỬ MÔ PHỎNG")
    print("=" * 60)

    print("Tổng số nhóm bảo mật:", len(security_groups))
    print("Tổng số phát hiện:", len(findings))

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "REVIEW": 0,
        "INFO": 0
    }

    for item in findings:
        severity = item["Severity"]
        direction = item["Direction"]
        protocol = item["Protocol"]

        severity_counts[severity] = (
            severity_counts.get(severity, 0) + 1
        )

        severity_label = SEVERITY_LABELS.get(
            severity, severity
        )

        direction_label = DIRECTION_LABELS.get(
            direction, direction
        )

        protocol_label = PROTOCOL_LABELS.get(
            protocol, protocol
        )

        service_label = item["Service"]

        if service_label == "ALL":
            service_label = "Tất cả dịch vụ"

        if direction == "outbound":
            address_label = "Địa chỉ đích"
        else:
            address_label = "Địa chỉ nguồn"

        print("-" * 60)

        print("Mã phát hiện:", item["FindingId"])
        print("Mã quy tắc:", item["RuleId"])
        print("Nhóm bảo mật:", item["GroupId"])
        print("Chiều lưu lượng:", direction_label)
        print("Giao thức:", protocol_label)

        print(
            "Cổng bắt đầu:",
            display_port(item["FromPort"])
        )

        print(
            "Cổng kết thúc:",
            display_port(item["ToPort"])
        )

        print(
            "Cổng dịch vụ:",
            display_port(item["Port"])
        )

        print("Dịch vụ:", service_label)
        print("Mức độ nghiêm trọng:", severity_label)
        print(f"Điểm rủi ro: {item['RiskScore']}/100")

        print(
            f"{address_label}:",
            ", ".join(item["Sources"])
        )

        print("Mô tả phát hiện:", item["Issue"])

    print("=" * 60)
    print("TỔNG HỢP RỦI RO")
    print("=" * 60)

    for severity, count in severity_counts.items():
        label = SEVERITY_LABELS.get(
            severity, severity
        )

        print(f"{label}: {count}")

    print("=" * 60)
    print("KIỂM TOÁN HOÀN TẤT")
    print("Đã lưu kết quả tại:", OUTPUT_FILE)
    print("=" * 60)


if __name__ == "__main__":
    audit_network()
