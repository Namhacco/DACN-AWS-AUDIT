
"""Script tạo tệp dữ liệu mạng AWS giả lập (``aws_network_test_data.json``) phục vụ chạy kiểm toán ở chế độ TEST."""

import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_FILE = BASE_DIR / "aws_network_test_data.json"

# Tập dữ liệu mô phỏng gồm 1 VPC và 4 Security Group mở công khai (0.0.0.0/0) các cổng phổ biến
test_data = {
    "region": "ap-southeast-2",
    "data_type": "SIMULATED_TEST",
    "vpcs": [
        {
            "VpcId": "vpc-test001",
            "CidrBlock": "10.0.0.0/16"
        }
    ],
    "security_groups": [
        {
            "GroupId": "sg-test-ssh",
            "GroupName": "test-ssh-public",
            "VpcId": "vpc-test001",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [
                        {"CidrIp": "0.0.0.0/0"}
                    ]
                }
            ]
        },
        {
            "GroupId": "sg-test-rdp",
            "GroupName": "test-rdp-public",
            "VpcId": "vpc-test001",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 3389,
                    "ToPort": 3389,
                    "IpRanges": [
                        {"CidrIp": "0.0.0.0/0"}
                    ]
                }
            ]
        },
        {
            "GroupId": "sg-test-mysql",
            "GroupName": "test-mysql-public",
            "VpcId": "vpc-test001",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 3306,
                    "ToPort": 3306,
                    "IpRanges": [
                        {"CidrIp": "0.0.0.0/0"}
                    ]
                }
            ]
        },
        {
            "GroupId": "sg-test-web",
            "GroupName": "test-public-web",
            "VpcId": "vpc-test001",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [
                        {"CidrIp": "0.0.0.0/0"}
                    ]
                }
            ]
        }
    ]
}

# Ghi dữ liệu giả lập ra tệp JSON ở thư mục gốc dự án
with OUTPUT_FILE.open("w", encoding="utf-8") as f:
    json.dump(test_data, f, indent=4)

print("===== TAO DU LIEU KIEM THU =====")
print("Da tao 4 Security Group gia lap")
print("SSH 22: Public")
print("RDP 3389: Public")
print("MySQL 3306: Public")
print("HTTPS 443: Public")
print("Da luu:", OUTPUT_FILE)
