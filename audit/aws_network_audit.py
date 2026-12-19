
"""
Module thu thập dữ liệu mạng AWS (phiên bản cơ bản/legacy) qua boto3.

Kết nối tới dịch vụ EC2 tại region chỉ định để lấy danh sách VPC và Security Group
(có hỗ trợ phân trang), sau đó lưu kết quả thô ra tệp JSON phục vụ các bước kiểm toán cũ.
"""

import boto3
import json
from datetime import datetime, timezone
from pathlib import Path
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aws_management import aws_session
from aws_management import config as aws_config

REGION = aws_config.AWS_REGION
BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_FILE = BASE_DIR / "data" / "aws_network_data.json"


def collect_network_data():
    """Thu thập toàn bộ VPC và Security Group từ AWS EC2 và ghi ra tệp JSON."""
    # Chi dung Audit identity da xac minh STS (dung tai khoan du an).
    session, _identity = aws_session.verified_session("audit")
    ec2 = aws_session.ec2_client(session)

    print("Dang thu thap cau hinh mang AWS...")

    vpcs = ec2.describe_vpcs()["Vpcs"]

    # Dùng paginator để lấy đầy đủ Security Group khi số lượng vượt quá giới hạn 1 trang API
    security_groups = []
    paginator = ec2.get_paginator("describe_security_groups")

    for page in paginator.paginate():
        security_groups.extend(page["SecurityGroups"])

    data = {
        "region": REGION,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "vpcs": vpcs,
        "security_groups": security_groups
    }

    # Tham số default=str giúp tuần tự hóa các đối tượng datetime trả về từ AWS SDK
    with OUTPUT_FILE.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, default=str)

    print("Thu thap thanh cong!")
    print("So luong VPC:", len(vpcs))
    print("So luong Security Group:", len(security_groups))
    print("Da luu vao:", OUTPUT_FILE)


if __name__ == "__main__":
    try:
        collect_network_data()
    except (NoCredentialsError, ClientError, BotoCoreError) as e:
        print("Loi ket noi AWS:", e)
