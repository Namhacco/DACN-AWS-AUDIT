
"""Module xây dựng và chuẩn hóa ngữ cảnh chẩn đoán đầu vào cho AI.

Chịu trách nhiệm xác thực cấu trúc finding từ Audit Engine (các trường bắt buộc,
định dạng mã quy tắc, mã băm FindingId, cổng/giao thức, điểm rủi ro và danh sách CIDR)
trước khi đưa vào prompt phân tích AI nhằm tránh dữ liệu sai lệch hoặc thiếu sót.
"""

import re
from ipaddress import ip_network


# Danh sách các trường bắt buộc phải có trong một bản ghi finding đầu vào.
REQUIRED_FIELDS = (
    "RuleId",
    "FindingId",
    "GroupId",
    "Direction",
    "Protocol",
    "FromPort",
    "ToPort",
    "Port",
    "Service",
    "Severity",
    "RiskScore",
    "Sources",
    "Issue"
)


# Xac thuc va chuan hoa du lieu dau vao cho AI.
def build_diagnosis_context(finding):
    """Xác thực và trích xuất ngữ cảnh chuẩn hóa từ một finding kiểm toán.

    Args:
        finding (dict): Bản ghi phát hiện bảo mật từ Audit Engine.

    Returns:
        dict: Từ điển ngữ cảnh chỉ chứa các trường hợp lệ thuộc `REQUIRED_FIELDS`.

    Raises:
        ValueError: Khi finding sai kiểu dữ liệu, thiếu trường hoặc giá trị không hợp lệ.
    """
    if not isinstance(finding, dict):
        raise ValueError("Finding must be a dictionary.")

    missing = [
        field for field in REQUIRED_FIELDS
        if field not in finding
    ]

    if missing:
        raise ValueError(
            "Missing fields: " + ", ".join(missing)
        )

    # Chỉ sao chép các trường đã khai báo để loại bỏ dữ liệu thừa không cần thiết.
    context = {
        field: finding[field]
        for field in REQUIRED_FIELDS
    }

    text_fields = (
        "RuleId",
        "FindingId",
        "GroupId",
        "Direction",
        "Protocol",
        "Service",
        "Severity",
        "Issue"
    )

    for field in text_fields:
        value = context[field]

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Invalid text field: {field}"
            )

    # Chỉ chấp nhận các mã quy tắc Security Group hợp lệ từ SG-001 đến SG-009.
    if not re.fullmatch(
        r"SG-00[1-9]", context["RuleId"]
    ):
        raise ValueError("Invalid RuleId.")

    # FindingId phải là chuỗi hex SHA-256 đúng 64 ký tự.
    if not re.fullmatch(
        r"[a-f0-9]{64}", context["FindingId"]
    ):
        raise ValueError("Invalid FindingId.")

    if context["Direction"] not in (
        "inbound", "outbound"
    ):
        raise ValueError("Invalid Direction.")

    if context["Severity"] not in (
        "CRITICAL", "HIGH", "REVIEW", "INFO"
    ):
        raise ValueError("Invalid Severity.")

    score = context["RiskScore"]

    # Dùng `type(score) is not int` để tránh bool (True/False) vượt qua kiểm tra isinstance(..., int).
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Invalid RiskScore.")

    for field in ("FromPort", "ToPort", "Port"):
        value = context[field]

        if value is not None:
            if type(value) is not int or not 0 <= value <= 65535:
                raise ValueError(
                    f"Invalid port field: {field}"
                )

    # Giao thức "-1" (tất cả giao thức) không gắn với dải cổng cụ thể nên các trường cổng phải là None.
    if context["Protocol"] == "-1":
        if any(
            context[field] is not None
            for field in ("FromPort", "ToPort", "Port")
        ):
            raise ValueError(
                "All Protocol must have null ports."
            )

    else:
        start = context["FromPort"]
        end = context["ToPort"]
        port = context["Port"]

        if None in (start, end, port):
            raise ValueError("Missing TCP port information.")

        if not start <= port <= end:
            raise ValueError("Invalid port range.")

    sources = context["Sources"]

    if not isinstance(sources, list) or not sources:
        raise ValueError("Invalid Sources.")

    # Xác thực từng nguồn CIDR ở chế độ strict=True (không cho phép bit host khác 0).
    for source in sources:
        if not isinstance(source, str):
            raise ValueError("Invalid CIDR type.")

        try:
            ip_network(source, strict=True)
        except ValueError as error:
            raise ValueError(
                f"Invalid CIDR: {source}"
            ) from error

    # Tạo bản sao danh sách để tránh sửa đổi ngoài ý muốn lên đối tượng finding gốc.
    context["Sources"] = list(sources)

    return context
