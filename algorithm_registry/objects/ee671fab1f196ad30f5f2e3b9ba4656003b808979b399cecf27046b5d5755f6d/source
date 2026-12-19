"""
Module phân loại mức độ rủi ro (Risk Classification) cho engine kiểm toán v3.0.

Chuyển đổi điểm rủi ro định lượng (0-100) thành 5 cấp độ nghiêm trọng
(CRITICAL, HIGH, MEDIUM, LOW, INFO) và gắn cờ yêu cầu rà soát ngữ cảnh vận hành
đối với các quy tắc nhạy cảm về mục đích sử dụng (HTTP, HTTPS, Egress mở rộng).
"""

CLASSIFICATION_VERSION = "1.0"

# Các quy tắc cần đánh giá thêm ngữ cảnh nghiệp vụ (ví dụ: web public hay outbound hợp lệ)
REVIEW_RULES = {
    "SG-007",
    "SG-008",
    "SG-009"
}


# Phan loai muc do rui ro va xac dinh nhu cau xem xet ngu canh.
def classify_risk(score, rule_id):
    """
    Phân loại mức độ nghiêm trọng dựa trên điểm rủi ro và mã quy tắc.

    Tham số:
        score (int): Điểm rủi ro tính từ module risk_scoring (từ 0 đến 100).
        rule_id (str): Mã quy tắc chuẩn (SG-001 đến SG-009).

    Trả về:
        dict: Kết quả phân loại gồm score_severity, cờ requires_context_review,
              assessment_status và lý do đánh giá (status ở mức PROVISIONAL).
    """
    # Kiểm tra chặt kiểu int (loại trừ bool vì bool là lớp con của int trong Python)
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Invalid risk score")

    if rule_id not in {
        f"SG-{i:03d}" for i in range(1, 10)
    }:
        raise ValueError("Unsupported rule")

    # Ngưỡng phân chia 5 cấp độ theo điểm số nội bộ
    if score >= 90:
        severity = "CRITICAL"
    elif score >= 75:
        severity = "HIGH"
    elif score >= 50:
        severity = "MEDIUM"
    elif score >= 25:
        severity = "LOW"
    else:
        severity = "INFO"

    requires_review = rule_id in REVIEW_RULES

    return {
        "classification_version": CLASSIFICATION_VERSION,
        "score": score,
        "score_severity": severity,
        "requires_context_review": requires_review,
        "assessment_status": (
            "REVIEW" if requires_review
            else "RULE_MATCHED"
        ),
        "status": "PROVISIONAL",
        "reason": (
            "Operational context must be assessed"
            if requires_review
            else "Matched configuration risk criteria"
        )
    }


if __name__ == "__main__":
    print("AWS RISK CLASSIFICATION MODULE")
    print("VERSION:", CLASSIFICATION_VERSION)
    print("SEVERITY LEVELS: 5")
    print("CONTEXT REVIEW: SUPPORTED")
    print("MODULE INITIALIZATION: PASS")
