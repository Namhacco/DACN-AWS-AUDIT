
"""
Module kiểm toán chuyên biệt cho cổng SSH (phiên bản legacy).

Quét dữ liệu Security Group đã thu thập để phát hiện các quy tắc inbound cho phép
truy cập SSH (cổng 22 hoặc tất cả giao thức -1) từ Internet công khai (0.0.0.0/0, ::/0).
"""

import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_FILE = BASE_DIR / "data" / "aws_network_data.json"
OUTPUT_FILE = BASE_DIR / "results" / "legacy" / "ssh_audit_results.json"


def allows_ssh(permission):
    """
    Kiểm tra một quy tắc Security Group có cho phép lưu lượng SSH (cổng 22) hay không.

    Tham số:
        permission (dict): Đối tượng quy tắc inbound trong IpPermissions.

    Trả về:
        bool: True nếu quy tắc mở cổng 22 (TCP/6) hoặc mở toàn bộ giao thức (-1).
    """
    protocol = str(permission.get("IpProtocol", ""))

    # Trong AWS, giao thức TCP có thể biểu diễn là "tcp" hoặc số hiệu IANA "6"; "-1" là mọi giao thức
    if protocol not in ("tcp", "6", "-1"):
        return False

    if protocol == "-1":
        return True

    start = permission.get("FromPort")
    end = permission.get("ToPort")

    return (
        start is not None
        and end is not None
        and start <= 22 <= end
    )


def audit_ssh():
    """Đọc dữ liệu mạng AWS, lọc các quy tắc mở SSH ra Internet và xuất kết quả JSON."""
    with INPUT_FILE.open("r", encoding="utf-8") as f:
        data = json.load(f)

    findings = []

    for sg in data.get("security_groups", []):
        for rule in sg.get("IpPermissions", []):
            if not allows_ssh(rule):
                continue

            # Thu thập các dải CIDR công khai hoàn toàn (IPv4 và IPv6)
            sources = []

            for item in rule.get("IpRanges", []):
                if item.get("CidrIp") == "0.0.0.0/0":
                    sources.append("0.0.0.0/0")

            for item in rule.get("Ipv6Ranges", []):
                if item.get("CidrIpv6") == "::/0":
                    sources.append("::/0")

            if sources:
                findings.append({
                    "GroupId": sg.get("GroupId"),
                    "GroupName": sg.get("GroupName"),
                    "VpcId": sg.get("VpcId"),
                    "Severity": "HIGH",
                    "Issue": "SSH accessible from Internet",
                    "Sources": sources,
                    "Recommendation": (
                        "Restrict SSH to trusted IP addresses "
                        "or use AWS Systems Manager Session Manager."
                    )
                })

    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
        json.dump(findings, f, indent=4, ensure_ascii=False)

    print("===== KET QUA KIEM TOAN SSH =====")
    print("Tong so phat hien:", len(findings))

    for finding in findings:
        print("-----------------------------")
        print("Security Group:", finding["GroupId"])
        print("Muc do:", finding["Severity"])
        print("Nguon:", ", ".join(finding["Sources"]))
        print("Loi:", finding["Issue"])

    print("Da luu:", OUTPUT_FILE)


if __name__ == "__main__":
    audit_ssh()
