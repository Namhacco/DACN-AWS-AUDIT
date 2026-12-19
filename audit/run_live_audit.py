"""
Module thu thập dữ liệu cấu hình mạng AWS LIVE (chế độ chỉ đọc - READ_ONLY).

Sử dụng boto3 (STS và EC2) để xác định AWS Account ID, thu thập toàn bộ VPC và
Security Group có phân trang đầy đủ, kiểm tra tính duy nhất của định danh tài nguyên
và ghi tệp `results/live/aws_network_data.json` theo cơ chế atomic write (schema v2.0).
"""

# Thu vien doc va ghi du lieu theo dinh dang JSON.
import json
# Su dung bieu thuc chinh quy de kiem tra AWS Account ID.
import re
# Ho tro ket thuc chuong trinh voi ma trang thai loi.
import sys
# Tao dinh danh duy nhat cho phien thu thap va file tam.
import uuid

# Quan ly duong dan file va thu muc.
from pathlib import Path
# Xu ly thoi gian thu thap theo mui gio UTC.
from datetime import datetime, timezone

# AWS SDK cho Python, dung de goi cac API cua AWS.
import boto3

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Cau hinh AWS tap trung: chi tai khoan du an, profile aws-audit (read-only).
from aws_management import aws_session
from aws_management import config as aws_config

# Cac ngoai le lien quan den xac thuc va goi AWS API.
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError
)


# ==================================================
# CAU HINH HE THONG
# ==================================================

# Xac dinh thu muc goc cua du an.
BASE_DIR = Path(__file__).resolve().parent.parent

# Thu muc luu du lieu AWS thu thap thuc te.
OUTPUT_DIR = BASE_DIR / "results" / "live"

# File dau vao cho qua trinh kiem toan bao mat.
OUTPUT_FILE = OUTPUT_DIR / "aws_network_data.json"

# Gioi han pham vi thu thap theo Region cua du an.
REGION = aws_config.AWS_REGION

# Profile thu thap: chi doc, khong bao gio dung profile default.
AUDIT_PURPOSE = "audit"

# Phien ban cau truc du lieu thu thap.
SCHEMA_VERSION = "2.0"


# ==================================================
# THOI GIAN UTC
# ==================================================

def utc_now():
    """Trả về dấu thời gian hiện tại theo chuẩn UTC ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


# ==================================================
# XAC DINH TAI KHOAN AWS
# ==================================================

def get_account_id(session):
    """
    Gọi AWS STS `get_caller_identity` để lấy và kiểm tra định dạng 12 chữ số của Account ID.

    Tham số:
        session (boto3.Session): Phiên làm việc AWS đã cấu hình region.

    Trả về:
        str: Chuỗi AWS Account ID gồm đúng 12 chữ số.
    """
    # Khoi tao STS client de xac dinh danh tinh AWS.
    sts = session.client("sts")

    # Lay thong tin danh tinh dang su dung AWS API.
    identity = sts.get_caller_identity()

    # Trich xuat ma tai khoan AWS tu ket qua STS.
    account_id = identity.get("Account")

    if (
        not isinstance(account_id, str)
        or not re.fullmatch(r"[0-9]{12}", account_id)
    ):

        raise ValueError(
            "AWS Account ID không hợp lệ."
        )

    # Dung lai neu profile ket noi sai tai khoan hoac sai IAM identity.
    try:
        aws_session.require_identity(identity, AUDIT_PURPOSE)
    except aws_session.AwsScopeError as error:
        raise ValueError(str(error)) from error

    return account_id


# ==================================================
# THU THAP DU LIEU CO PHAN TRANG
# ==================================================

def collect_paginated_resources(
    client,
    operation,
    result_key
):
    """
    Thu thập toàn bộ tài nguyên từ một AWS EC2 API có hỗ trợ phân trang (paginator).

    Tham số:
        client: Boto3 EC2 client.
        operation (str): Tên phép gọi API (ví dụ: 'describe_vpcs', 'describe_security_groups').
        result_key (str): Khóa chứa danh sách tài nguyên trong mỗi trang kết quả.

    Trả về:
        list[dict]: Danh sách đầy đủ tài nguyên qua tất cả các trang.
    """
    # Khoi tao danh sach chua tai nguyen tu tat ca cac trang.
    resources = []

    # Tao bo phan trang de tranh bo sot tai nguyen.
    paginator = client.get_paginator(operation)

    # Duyet lan luot tung trang ket qua do AWS tra ve.
    for page in paginator.paginate():

        # Tu choi ket qua neu thieu truong du lieu bat buoc.
        if result_key not in page:

            raise ValueError(
                f"Thiếu trường dữ liệu: {result_key}"
            )

        # Lay danh sach tai nguyen cua trang hien tai.
        items = page[result_key]

        # Kiem tra kieu du lieu truoc khi xu ly.
        if not isinstance(items, list):

            raise ValueError(
                f"Dữ liệu {result_key} không hợp lệ."
            )

        # Kiem tra cau truc cua tung tai nguyen.
        for item in items:

            if not isinstance(item, dict):

                raise ValueError(
                    f"Tài nguyên {result_key} không hợp lệ."
                )

        # Gop tai nguyen cua trang hien tai vao danh sach chung.
        resources.extend(items)

    return resources


# ==================================================
# KIEM TRA DINH DANH TAI NGUYEN
# ==================================================

def validate_resource_ids(
    resources,
    id_field
):
    """Kiểm tra mọi phần tử tài nguyên đều có định danh khác rỗng và không bị trùng lặp."""
    # Luu cac dinh danh da gap de phat hien trung lap.
    seen = set()

    for resource in resources:

        # Lay VpcId hoac GroupId tuy theo loai tai nguyen.
        resource_id = resource.get(id_field)

        if (
            not isinstance(resource_id, str)
            or not resource_id.strip()
        ):

            raise ValueError(
                f"Thiếu định danh tài nguyên: {id_field}"
            )

        # Dung xu ly neu phat hien dinh danh trung lap.
        if resource_id in seen:

            raise ValueError(
                f"Trùng định danh tài nguyên: {resource_id}"
            )

        # Danh dau dinh danh da duoc kiem tra.
        seen.add(resource_id)


# ==================================================
# GHI JSON AN TOAN
# ==================================================

def write_json_atomic(path, data):
    """
    Ghi dữ liệu JSON theo cơ chế nguyên tử (ghi ra tệp tạm rồi replace) để tránh hỏng tệp đích khi gặp lỗi giữa chừng.
    """
    # Tao thu muc dau ra neu chua ton tai.
    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Tao file tam co ten duy nhat trong cung thu muc.
    temp_file = path.with_name(
        path.name
        + "."
        + uuid.uuid4().hex
        + ".tmp"
    )

    try:

        # Ghi du lieu vao file tam thay vi ghi truc tiep file dich.
        with temp_file.open(
            "w",
            encoding="utf-8"
        ) as file:

            # allow_nan=False bảo đảm chuẩn JSON nghiêm ngặt; default=str xử lý datetime từ AWS
            json.dump(
                data,
                file,
                indent=4,
                ensure_ascii=False,
                default=str,
                allow_nan=False
            )

        # Chi thay the file dich sau khi ghi JSON thanh cong.
        temp_file.replace(path)

    finally:

        # Don dep file tam ngay ca khi xay ra ngoai le.
        temp_file.unlink(missing_ok=True)


# ==================================================
# THU THAP DU LIEU AWS LIVE
# ==================================================

def collect_live_data():
    """
    Điều phối quá trình thu thập dữ liệu LIVE từ AWS: xóa tệp cũ, định danh tài khoản,
    lấy VPC và Security Group, đóng gói metadata scope v2.0 và ghi ra tệp kết quả.
    """
    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Xoa du lieu cu de tranh su dung nham
    # Loai bo ket qua cu de tranh kiem toan nham du lieu.
    OUTPUT_FILE.unlink(missing_ok=True)

    # Tao ma dinh danh rieng cho lan thu thap hien tai.
    collection_id = uuid.uuid4().hex

    # Ghi nhan thoi diem bat dau thu thap.
    started_at = utc_now()

    print("=" * 60)
    print("THU THẬP CẤU HÌNH MẠNG AWS 2.0")
    print("=" * 60)

    print("Region:", REGION)
    print("Chế độ: READ ONLY")
    print("Collection ID:", collection_id)

    # Khoi tao phien AWS
    # Khoi tao phien AWS theo Region da cau hinh.
    session = boto3.Session(
        profile_name=aws_config.PURPOSES[AUDIT_PURPOSE]["profile"],
        region_name=REGION
    )

    # Xac dinh tai khoan AWS
    print("\nĐang xác định tài khoản AWS...")

    account_id = get_account_id(session)

    print("AWS Account ID:", account_id)

    # Khoi tao EC2 client
    # Su dung EC2 API de doc cau hinh VPC va Security Group.
    ec2 = session.client("ec2")

    # Thu thap VPC
    print("\nĐang thu thập VPC...")

    # Thu thap danh sach VPC qua API describe_vpcs.
    vpcs = collect_paginated_resources(
        ec2,
        "describe_vpcs",
        "Vpcs"
    )

    validate_resource_ids(
        vpcs,
        "VpcId"
    )

    # Thu thap Security Group
    print("Đang thu thập Security Group...")

    # Thu thap Security Group va cac quy tac mang.
    security_groups = collect_paginated_resources(
        ec2,
        "describe_security_groups",
        "SecurityGroups"
    )

    validate_resource_ids(
        security_groups,
        "GroupId"
    )

    # Tao du lieu thu thap
    # Dong goi cau hinh AWS va metadata cua phien thu thap.
    data = {
        "schema_version": SCHEMA_VERSION,

        "data_type": "LIVE_AWS",

        "collection_id": collection_id,

        "collection_status": "SUCCESS",

        "account_id": account_id,

        "region": REGION,

        "collection_started_at_utc": started_at,

        "collected_at": utc_now(),

        # Mo ta pham vi thu thap de phuc vu kiem chung Snapshot.
        "scope": {
            "account_id": account_id,

            "region": REGION,

            "resource_types": [
                "VPC",
                "SECURITY_GROUP"
            ],

            "filters": [],

            "pagination_complete": True,

            "access_mode": "READ_ONLY"
        },

        # Thong ke so luong tai nguyen da thu thap.
        "resource_counts": {
            "vpcs": len(vpcs),

            "security_groups": len(
                security_groups
            )
        },

        "vpcs": vpcs,

        "security_groups": security_groups
    }

    # Chi cong bo file khi thu thap thanh cong
    # Cong bo ket qua sau khi thu thap va kiem tra thanh cong.
    write_json_atomic(
        OUTPUT_FILE,
        data
    )

    print("\n" + "=" * 60)
    print("KẾT QUẢ THU THẬP AWS")
    print("=" * 60)

    print("Schema Version:", SCHEMA_VERSION)
    print("Collection ID:", collection_id)
    print("AWS Account ID:", account_id)
    print("Region:", REGION)

    print("Số lượng VPC:", len(vpcs))

    print(
        "Số lượng Security Group:",
        len(security_groups)
    )

    print("Phân trang: HOÀN TẤT")
    print("Trạng thái thu thập: SUCCESS")
    print("Đã lưu:", OUTPUT_FILE)

    return data


# ==================================================
# CHUONG TRINH CHINH
# ==================================================

# Chi tu dong chay thu thap khi file duoc khoi chay truc tiep.
if __name__ == "__main__":

    try:

        collect_live_data()

    except (
        NoCredentialsError,
        ClientError,
        BotoCoreError,
        OSError,
        ValueError,
        TypeError,
        KeyError
    ) as error:

        print("\n" + "=" * 60)
        print("THU THẬP DỮ LIỆU AWS THẤT BẠI")
        print("=" * 60)

        print("Trạng thái thu thập: FAILED")
        print("Nguyên nhân:", error)

        print(
            "Không tiếp tục kiểm toán "
            "khi thu thập dữ liệu thất bại."
        )

        # Tra ma loi cho pipeline de ngan tiep tuc kiem toan.
        sys.exit(1)