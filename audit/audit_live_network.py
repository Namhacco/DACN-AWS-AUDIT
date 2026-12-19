
"""
Module kiểm toán bảo mật mạng cho dữ liệu AWS LIVE đã thu thập.

Đọc dữ liệu Security Group từ `results/live/aws_network_data.json`, kiểm tra tính hợp lệ
của chế độ LIVE_AWS, chạy engine kiểm toán phiên bản 2.0 hoặc 3.0 (qua tham số CLI
`--engine-version`), sau đó lưu findings ra `results/live/network_audit_results.json`.
"""

# Xu ly tham so truyen vao tu dong lenh CLI.
import argparse
# Doc du lieu cau hinh AWS va ghi ket qua kiem toan JSON.
import json
# Quan ly duong dan import va ma trang thai khi thoat.
import sys
# Quan ly duong dan file doc lap voi thu muc hien tai.
from pathlib import Path

# Them thu muc goc du an vao duong dan tim kiem module.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Import ham kiem toan Security Group cua Engine 2.0.
from security_audit_engine import audit_security_groups

# Import Engine 3.0 voi mo hinh danh gia rui ro mo rong.
from audit.security_audit_engine_v3 import (
    audit_security_groups as audit_security_groups_v3
)


# Xac dinh thu muc goc cua he thong kiem toan.
BASE_DIR = Path(__file__).resolve().parent.parent

# Duong dan du lieu AWS LIVE do module thu thap tao ra.
INPUT_FILE = (
    BASE_DIR / "results" / "live" / "aws_network_data.json"
)

# Duong dan luu danh sach phat hien bao mat sau kiem toan.
OUTPUT_FILE = (
    BASE_DIR / "results" / "live" / "network_audit_results.json"
)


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


# Hiển thị giá trị cổng
def display_port(port):
    """Định dạng cổng hiển thị; trả về 'Không áp dụng' nếu quy tắc không gắn cổng cụ thể."""
    # Xu ly truong hop quy tac khong ap dung cong cu the.
    if port is None:
        return "Không áp dụng"

    # Chuyen so cong thanh chuoi de hien thi.
    return str(port)


# Giữ lại để tương thích với Unit Test 1.0
def allows_port(rule, port):
    """
    Kiểm tra một quy tắc Security Group (phiên bản 1.0) có cho phép lưu lượng qua cổng chỉ định không.

    Tham số:
        rule (dict): Quy tắc Security Group.
        port (int): Số hiệu cổng cần kiểm tra.

    Trả về:
        bool: True nếu giao thức là '-1' hoặc TCP/6 có dải [FromPort, ToPort] chứa port.
    """
    # Lay giao thuc mang tu quy tac Security Group.
    protocol = str(rule.get("IpProtocol", ""))

    # Gia tri -1 dai dien cho tat ca giao thuc.
    if protocol == "-1":
        return True

    # Ham tuong thich v1.0 chi kiem tra TCP hoac tat ca giao thuc.
    if protocol not in ("tcp", "6"):
        return False

    # Lay cong bat dau cua khoang cong duoc cho phep.
    start = rule.get("FromPort")
    # Lay cong ket thuc cua khoang cong duoc cho phep.
    end = rule.get("ToPort")

    # Kiem tra hai dau khoang cong va cong can kiem tra.
    return (
        start is not None
        and end is not None
        and start <= port <= end
    )


# Giữ lại để tương thích với Unit Test 1.0
def public_sources(rule):
    """Trích xuất danh sách dải CIDR công khai hoàn toàn (0.0.0.0/0, ::/0) từ quy tắc (tương thích v1.0)."""
    # Khoi tao danh sach CIDR cong khai hoan toan.
    sources = []

    # Duyet danh sach dia chi IPv4 cua quy tac.
    for item in rule.get("IpRanges", []):
        # Nhan dien CIDR dai dien cho toan bo dia chi IPv4.
        if item.get("CidrIp") == "0.0.0.0/0":
            sources.append("0.0.0.0/0")

    # Duyet danh sach dia chi IPv6 cua quy tac.
    for item in rule.get("Ipv6Ranges", []):
        # Nhan dien CIDR dai dien cho toan bo dia chi IPv6.
        if item.get("CidrIpv6") == "::/0":
            sources.append("::/0")

    # Tra ve danh sach CIDR cong khai da phat hien.
    return sources


def main():
    """Điểm khởi chạy CLI: phân tích `--engine-version`, kiểm tra dữ liệu LIVE, chạy kiểm toán và in báo cáo."""
    # Khoi tao bo phan tich tham so dong lenh.
    parser = argparse.ArgumentParser()

    # Khai bao tham so lua chon phien ban Audit Engine.
    parser.add_argument(
        "--engine-version",
        choices=["2.0", "3.0"],
        # Mac dinh su dung Engine 2.0 de duy tri tuong thich.
        default="2.0"
    )

    # Doc va kiem tra tham so do nguoi goi cung cap.
    args = parser.parse_args()
    # Luu phien ban thuat toan duoc lua chon.
    engine_version = args.engine_version

    # Dung kiem toan neu chua co file du lieu AWS LIVE.
    if not INPUT_FILE.is_file():
        print("LỖI: Không tìm thấy dữ liệu AWS LIVE.")
        print("Đường dẫn:", INPUT_FILE)
        sys.exit(1)

    # Doc file JSON voi ho tro UTF-8 BOM.
    with INPUT_FILE.open("r", encoding="utf-8-sig") as f:
        # Chuyen noi dung JSON thanh doi tuong Python.
        data = json.load(f)

    # Kiem tra cau truc cap cao nhat cua du lieu dau vao.
    if not isinstance(data, dict):
        print("LỖI: Cấu trúc JSON không hợp lệ.")
        sys.exit(1)

    # Bảo đảm không dùng nhầm dữ liệu TEST cho luồng kiểm toán LIVE
    if data.get("data_type") != "LIVE_AWS":
        print("LỖI: Dữ liệu không thuộc chế độ AWS LIVE.")
        sys.exit(1)

    # Trich xuat danh sach Security Group can kiem toan.
    security_groups = data.get("security_groups")

    # Tu choi du lieu neu danh sach Security Group khong hop le.
    if not isinstance(security_groups, list):
        print("LỖI: Dữ liệu nhóm bảo mật không hợp lệ.")
        sys.exit(1)

    # Sử dụng bộ kiểm toán bảo mật phiên bản 2.0
    # Lựa chọn engine v3.0 (có RiskAssessment/Classification) hoặc v2.0 theo tham số CLI
    # Lua chon Engine theo tham so CLI thay vi co dinh phien ban.
    if engine_version == "3.0":
        # Chay Engine 3.0 de tao findings va thong tin rui ro mo rong.
        findings = audit_security_groups_v3(
            security_groups
        )
    else:
        # Chay Engine 2.0 khi su dung phien ban tuong thich cu.
        findings = audit_security_groups(
            security_groups
        )

    # Tạo thư mục lưu kết quả
    # Bao dam thu muc luu ket qua da ton tai.
    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Lưu kết quả kiểm toán
    # Mo file ket qua de ghi danh sach findings moi.
    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
        # Chuyen danh sach findings thanh JSON co dinh dang de doc.
        json.dump(
            findings,
            f,
            indent=4,
            # Giu nguyen ky tu Unicode trong noi dung ket qua.
            ensure_ascii=False
        )

    print("=" * 60)
    print(f"KIỂM TOÁN BẢO MẬT MẠNG AWS {engine_version}")
    print("CHẾ ĐỘ: DỮ LIỆU AWS LIVE")
    print("=" * 60)

    print("Tổng số nhóm bảo mật:", len(security_groups))
    print("Tổng số phát hiện:", len(findings))

    # Khoi tao bo dem muc do nghiem trong theo truong Severity cu.
    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "REVIEW": 0,
        "INFO": 0
    }

    # Duyet tung phat hien de thong ke va hien thi chi tiet.
    for item in findings:
        # Lay muc do nghiem trong tu truong Severity tuong thich cu.
        severity = item["Severity"]
        # Xac dinh chieu luu luong inbound hoac outbound.
        direction = item["Direction"]
        # Lay giao thuc mang cua phat hien.
        protocol = item["Protocol"]

        # Tang bo dem cua muc do nghiem trong tuong ung.
        severity_counts[severity] = (
            severity_counts.get(severity, 0) + 1
        )

        # Chuyen muc do nghiem trong sang nhan hien thi.
        severity_label = SEVERITY_LABELS.get(
            severity, severity
        )

        # Chuyen chieu luu luong sang nhan tieng Viet.
        direction_label = DIRECTION_LABELS.get(
            direction, direction
        )

        # Chuan hoa ten giao thuc khi hien thi.
        protocol_label = PROTOCOL_LABELS.get(
            protocol, protocol
        )

        # Lay ten dich vu lien quan den quy tac bao mat.
        service_label = item["Service"]

        # Hien thi nhan tong quat cho quy tac tat ca dich vu.
        if service_label == "ALL":
            service_label = "Tất cả dịch vụ"

        # Outbound hien thi dia chi dich, inbound hien thi dia chi nguon.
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
            # Ghep danh sach CIDR thanh chuoi de hien thi.
            ", ".join(item["Sources"])
        )

        print("Mô tả phát hiện:", item["Issue"])

    print("=" * 60)
    print("TỔNG HỢP RỦI RO")
    print("=" * 60)

    # Duyet bang thong ke de in tong so findings theo tung muc do.
    for severity, count in severity_counts.items():
        # Lay nhan tieng Viet, giu gia tri goc neu khong co anh xa.
        label = SEVERITY_LABELS.get(
            severity, severity
        )

        print(f"{label}: {count}")

    print("=" * 60)
    print("KIỂM TOÁN DỮ LIỆU AWS LIVE HOÀN TẤT")
    print("Đã lưu kết quả tại:", OUTPUT_FILE)
    print("=" * 60)


# Chi khoi chay main khi file duoc thuc thi truc tiep.
if __name__ == "__main__":
    main()
