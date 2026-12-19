"""Cấu hình AWS tập trung của DACN (không chứa credential).

Credential được AWS SDK đọc từ profile trong ~/.aws; mã nguồn chỉ biết TÊN profile.
Toàn bộ dự án chỉ quản lý một AWS Account. Profile `default` bị cấm.
"""

AWS_ACCOUNT_ID = "326204937233"

# IAM của hai identity chỉ cho phép region này (ap-southeast-1 bị từ chối).
AWS_REGION = "ap-southeast-2"

AWS_AUDIT_PROFILE = "aws-audit"
AWS_AUDIT_USER = "dacn-limited-user"

AWS_REMEDIATION_PROFILE = "aws-remediation"
AWS_REMEDIATION_USER = "dacn-remediation-service"

# Sau mỗi thay đổi đã chạy trên AWS (SUCCEEDED / VERIFICATION_FAILED), tự chạy lại
# kiểm toán để Findings / Dashboard phản ánh trạng thái mới gần thời gian thực.
AUTO_REAUDIT_AFTER_CHANGE = True

FORBIDDEN_PROFILES = frozenset({"default"})

PURPOSES = {
    # Thu thập / kiểm toán: chỉ đọc.
    "audit": {
        "profile": AWS_AUDIT_PROFILE,
        "user": AWS_AUDIT_USER
    },
    # Execution Engine: thực thi thay đổi đã được phê duyệt.
    "remediation": {
        "profile": AWS_REMEDIATION_PROFILE,
        "user": AWS_REMEDIATION_USER
    }
}


def identity_arn(user):
    """ARN IAM user mong đợi trong tài khoản dự án."""
    return f"arn:aws:iam::{AWS_ACCOUNT_ID}:user/{user}"


def expected_arn(purpose):
    return identity_arn(PURPOSES[purpose]["user"])
