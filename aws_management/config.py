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

# Hanh dong duoc BAT tren he thong (giao dien + backend): nhom VPC (gom DNS),
# Subnet, Security Group (rule inbound/outbound) va cac hanh dong SUA ma bo quet tai nguyen mang
# (audit.network_posture) de xuat cho Route Table, NACL, Gateway, Elastic IP. Cac hanh dong con lai
# trong actions.CATALOG bi tu choi o backend (tao, duyet, thuc thi). Muon bat: them ma vao day.
ENABLED_ACTIONS = frozenset({
    # VPC
    "VPC_CREATE", "VPC_SET_DNS", "VPC_DELETE",
    # Subnet
    "SUBNET_CREATE", "SUBNET_SET_PUBLIC_IP", "SUBNET_DELETE",
    # Security Group
    "SG_CREATE", "SG_DELETE",
    "SG_AUTHORIZE_INGRESS", "SG_REVOKE_INGRESS",   # inbound
    "SG_AUTHORIZE_EGRESS", "SG_REVOKE_EGRESS",     # outbound
    # Sua loi do bo quet tai nguyen mang phat hien
    "RT_DELETE_ROUTE", "NACL_DELETE_ENTRY", "IGW_DELETE", "NAT_DELETE", "EIP_RELEASE",
})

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
