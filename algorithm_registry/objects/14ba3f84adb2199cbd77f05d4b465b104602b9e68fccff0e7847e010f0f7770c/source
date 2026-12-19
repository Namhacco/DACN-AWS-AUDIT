"""
Module tính điểm rủi ro cấu hình (Risk Scoring) cho engine kiểm toán v3.0.

Áp dụng mô hình cộng tính (ADDITIVE_CONFIGURATION_RISK) trên thang 0-100 dựa trên
4 thành phần: Exposure (E, tối đa 30), Service Sensitivity (S, tối đa 35),
Traffic Direction (D, tối đa 15) và Permission Scope (P, tối đa 20).
"""

MODEL_VERSION = "1.1"

# Trọng số tối đa của từng tiêu chí trong tổng điểm 100
MAX_SCORES = {
    "exposure": 30,
    "service_sensitivity": 35,
    "traffic_direction": 15,
    "permission_scope": 20
}

# Điểm nhạy cảm dịch vụ theo từng mã quy tắc trong bộ Ground Truth
SERVICE_SCORES = {
    "SG-001": 35,
    "SG-002": 35,
    "SG-003": 35,
    "SG-004": 30,
    "SG-005": 30,
    "SG-006": 30,
    "SG-007": 10,
    "SG-008": 5,
    "SG-009": 15
}


# Tinh diem rui ro theo cong thuc E + S + D + P.
def calculate_risk(finding):
    """
    Tính toán chi tiết điểm rủi ro cấu hình theo công thức E + S + D + P cho một finding.

    Tham số:
        finding (dict): Bản ghi finding chuẩn hóa từ engine kiểm toán.

    Trả về:
        dict: Cấu trúc RiskAssessment gồm tổng điểm, chi tiết 4 thành phần,
              điểm/mức độ legacy và danh sách giới hạn mô hình.
    """
    rule_id = finding["RuleId"]
    direction = finding["Direction"]
    protocol = finding["Protocol"]
    sources = finding["Sources"]

    if rule_id not in SERVICE_SCORES:
        raise ValueError("Unsupported rule")

    if direction not in ("inbound", "outbound"):
        raise ValueError("Invalid traffic direction")

    # Chỉ tính điểm khi quy tắc có ít nhất một dải CIDR công khai hoàn toàn (0.0.0.0/0 hoặc ::/0)
    public_sources = sorted(
        set(sources) & {"0.0.0.0/0", "::/0"}
    )

    if not public_sources:
        raise ValueError("No unrestricted CIDR")

    # Thành phần E (Exposure): giảm điểm phơi nhiễm với HTTP/HTTPS/Egress vì thường có chủ đích công khai
    exposure_scores = {
        "SG-001": 30,
        "SG-002": 30,
        "SG-003": 30,
        "SG-004": 30,
        "SG-005": 30,
        "SG-006": 30,
        "SG-007": 5,
        "SG-008": 0,
        "SG-009": 10
    }

    exposure = exposure_scores[rule_id]
    sensitivity = SERVICE_SCORES[rule_id]

    # Thành phần D (Traffic Direction): inbound mặc định rủi ro cao hơn outbound
    direction_score = (
        15 if direction == "inbound" else 5
    )

    # HTTP (SG-007) và HTTPS (SG-008) là dịch vụ web công khai nên không cộng thêm điểm chiều lưu lượng
    if rule_id in ("SG-007", "SG-008"):
        direction_score = 0

    start = finding.get("FromPort")
    end = finding.get("ToPort")

    # Thành phần P (Permission Scope): đánh giá độ rộng của giao thức và dải cổng được mở
    if protocol == "-1":
        scope = 20
        scope_reason = "All protocols"

    elif (
        type(start) is int
        and type(end) is int
        and 0 <= start <= end <= 65535
    ):
        if start < end:
            scope = 15
            scope_reason = "Multiple ports"
        else:
            scope = 5
            scope_reason = "Single port"

        # Quản trị từ xa (SSH SG-001, RDP SG-002) bị tăng mức phạt phạm vi cổng
        if rule_id in ("SG-001", "SG-002"):
            scope = 20 if start < end else 15
            scope_reason = (
                "Remote administration permission"
            )

    else:
        raise ValueError("Invalid permission scope")

    components = {
        "exposure": {
            "score": exposure,
            "max_score": 30,
            "reason": "Public exposure adjusted by service policy",
            "evidence": public_sources
        },
        "service_sensitivity": {
            "score": sensitivity,
            "max_score": 35,
            "reason": "Project service sensitivity policy",
            "evidence": finding["Service"]
        },
        "traffic_direction": {
            "score": direction_score,
            "max_score": 15,
            "reason": "Traffic direction adjusted by service policy",
            "evidence": direction
        },
        "permission_scope": {
            "score": scope,
            "max_score": 20,
            "reason": scope_reason,
            "evidence": {
                "protocol": protocol,
                "from_port": start,
                "to_port": end
            }
        }
    }

    total = sum(
        item["score"]
        for item in components.values()
    )

    if not 0 <= total <= 100:
        raise ValueError("Invalid risk score")

    return {
        "model_version": MODEL_VERSION,
        "method": "ADDITIVE_CONFIGURATION_RISK",
        "status": "PROVISIONAL",
        "formula": "E + S + D + P",
        "score": total,
        "max_score": 100,
        "components": components,
        "legacy_score": finding["RiskScore"],
        "legacy_severity": finding["Severity"],
        "limitations": [
            "Internal project scoring model",
            "Not a CVSS score",
            "Not an attack probability",
            "Actual reachability is not assessed",
            "Actual business impact is not assessed"
        ]
    }


if __name__ == "__main__":
    print("AWS RISK SCORING MODULE")
    print("MODEL VERSION:", MODEL_VERSION)
    print("TOTAL CRITERIA:", len(MAX_SCORES))
    print("MAXIMUM SCORE:", sum(MAX_SCORES.values()))
    print("SUPPORTED RULES:", len(SERVICE_SCORES))
    print("MODULE INITIALIZATION: PASS")
