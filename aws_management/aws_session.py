"""Tạo Boto3 Session theo mục đích và xác minh danh tính thực tế bằng STS.

Quy tắc:
- Chỉ dùng profile đã khai báo trong `config.PURPOSES`; không bao giờ dùng `default`.
- Trước khi dùng, gọi STS GetCallerIdentity: sai Account hoặc sai IAM identity => dừng.
- Region cố định theo cấu hình dự án.
"""

import boto3

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from aws_management import config


# Retry chuẩn của AWS SDK (exponential backoff) + timeout ngắn để UI không treo.
BOTO_CONFIG = Config(
    region_name=config.AWS_REGION,
    retries={"max_attempts": 5, "mode": "standard"},
    connect_timeout=10,
    read_timeout=30,
    user_agent_extra="DACN-AWS-SAS"
)

STS_CONFIG = Config(
    region_name=config.AWS_REGION,
    retries={"max_attempts": 2, "mode": "standard"},
    connect_timeout=5,
    read_timeout=10
)


class AwsScopeError(RuntimeError):
    """Profile kết nối sai tài khoản / sai identity / sai region, hoặc không xác thực được."""


def create_session(purpose):
    """Tạo Session cho mục đích `audit` hoặc `remediation` (chưa xác minh)."""
    if purpose not in config.PURPOSES:
        raise AwsScopeError(f"Mục đích AWS không hợp lệ: {purpose!r}")

    profile = config.PURPOSES[purpose]["profile"]

    if profile in config.FORBIDDEN_PROFILES:
        raise AwsScopeError("Không được dùng profile default.")

    return boto3.Session(
        profile_name=profile,
        region_name=config.AWS_REGION
    )


def require_identity(identity, purpose):
    """Kiểm tra kết quả GetCallerIdentity khớp Account và IAM identity của mục đích."""
    if not isinstance(identity, dict):
        raise AwsScopeError("Không đọc được danh tính AWS.")

    if identity.get("Account") != config.AWS_ACCOUNT_ID:
        raise AwsScopeError(
            "Sai AWS Account: kết nối tới "
            f"{identity.get('Account')!r}, dự án chỉ cho phép "
            f"{config.AWS_ACCOUNT_ID}."
        )

    if identity.get("Arn") != config.expected_arn(purpose):
        raise AwsScopeError(
            f"Sai IAM identity cho mục đích {purpose}: {identity.get('Arn')!r}."
        )

    return {
        "account_id": identity["Account"],
        "identity_arn": identity["Arn"],
        "region": config.AWS_REGION,
        "purpose": purpose,
        "profile": config.PURPOSES[purpose]["profile"]
    }


def verified_session(purpose):
    """Trả về (session, identity) sau khi xác minh STS. Lỗi => AwsScopeError."""
    session = create_session(purpose)

    try:
        identity = session.client("sts", config=STS_CONFIG).get_caller_identity()

    except (BotoCoreError, ClientError) as error:
        raise AwsScopeError(
            f"Không xác thực được profile {config.PURPOSES[purpose]['profile']}: "
            f"{type(error).__name__}"
        ) from error

    return session, require_identity(identity, purpose)


def ec2_client(session):
    """EC2 client cố định region + retry; kiểm tra region thực tế."""
    client = session.client("ec2", config=BOTO_CONFIG)

    if client.meta.region_name != config.AWS_REGION:
        raise AwsScopeError("Sai AWS Region.")

    return client


def error_code(error):
    """Mã lỗi AWS an toàn để hiển thị/ghi log (không chứa credential)."""
    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code", "ClientError")

    return type(error).__name__


ACCESS_DENIED_CODES = frozenset({
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedAccess",
    "AuthFailure"
})


def is_access_denied(error):
    return error_code(error) in ACCESS_DENIED_CODES
