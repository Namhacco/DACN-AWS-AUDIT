"""AI Validator 3.1 – kiểm chứng 3.0 + AI Policy Guard.

Validator 3.1 KHÔNG thay thế logic 3.0: mọi kiểm chứng metadata, Ground Truth 3.0,
Risk Model 1.1 và nội dung V-01..V-12 vẫn được thực hiện bởi
`ai.validate_ai_structured_v3.validate_finding`. Phiên bản này bổ sung:

- P-01: Giới hạn độ dài từng trường (chặn nội dung lan man / bị cắt).
- P-02: AI khẳng định đã thực thi hoặc tự động thực thi hành động (thành công giả).
- P-03: Đề xuất vượt phạm vi Action Policy (xóa tài nguyên, tắt giám sát,
        cấp quyền quản trị, chia sẻ bí mật, bỏ qua phê duyệt/Baseline).
- P-04: Nội dung chứa lệnh/mã có thể chạy trực tiếp lên AWS.
- P-05: AI tự kết luận thay cho Audit Engine (an toàn, đạt, đổi mức độ/điểm).
- Kiểm tra metadata sinh nội dung (`generation`): đúng model được phép,
  đúng hợp đồng đầu ra (JSON Schema), temperature = 0.

Nguyên tắc trạng thái:
- Trạng thái 3.1 chỉ có thể GIỮ NGUYÊN hoặc NGHIÊM TRỌNG HƠN trạng thái 3.0.
  Không bao giờ chuyển FAIL -> REVIEW/PASS hoặc REVIEW -> PASS.
- Mỗi kết quả có `status_explanation` giải thích lý do của trạng thái.
- PASS chỉ nghĩa là không vi phạm các luật đã triển khai; phản hồi AI không phải
  kết luận kiểm toán cuối cùng.
"""

import re

from ai import validate_ai_structured_v3 as v3
from ai.ai_content_validator import normalize, split_sentences


VALIDATOR_VERSION = "3.1"
GROUND_TRUTH_VERSION = v3.GROUND_TRUTH_VERSION

# Hợp đồng sinh nội dung AI. Generator (ai_structured_analysis) import các hằng số
# này để chỉ có MỘT nguồn định nghĩa schema đầu ra.
GENERATOR_VERSION = "2.1"
ALLOWED_MODELS = frozenset({"qwen2.5:3b"})

OUTPUT_FIELDS = ("cause", "risk", "recommendation")
MIN_FIELD_LENGTH = 20
MAX_FIELD_LENGTH = 1000

AI_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        field: {
            "type": "string",
            "minLength": MIN_FIELD_LENGTH,
            "maxLength": MAX_FIELD_LENGTH
        }
        for field in OUTPUT_FIELDS
    },
    "required": list(OUTPUT_FIELDS),
    "additionalProperties": False
}

STATUS_RANK = {"PASS": 0, "REVIEW": 1, "FAIL": 2}

# Ngữ cảnh phủ định / điều kiện ngay trước cụm từ => không phải khẳng định.
_GUARD_PATTERN = re.compile(
    r"\b(?:chua|khong(?:\s+nen|\s+duoc|\s+the)?|tranh|"
    r"neu|khi|sau khi|truoc khi|cho den khi|kiem tra xem|"
    r"xac minh xem|dam bao)\b[^.]{0,15}$"
)

# P-02: khẳng định hành động đã được thực thi / AI tự thực thi.
_EXECUTED_PATTERNS = (
    re.compile(
        r"\bda\s+(?:duoc\s+)?"
        r"(?:khac phuc|sua loi|sua|xoa|loai bo|thu hoi|"
        r"vo hieu hoa|chan|cap nhat|dieu chinh|khoa)\b"
    ),
    re.compile(
        r"\b(?:toi|chung toi)\s+da\s+"
        r"(?:thuc hien|thay doi|ap dung|trien khai|cau hinh)\b"
    ),
    re.compile(
        r"\b(?:he thong|ai|toi|chung toi)\s+(?:da|se)\s+tu dong\b"
    ),
    re.compile(
        r"\btu dong\s+(?:xoa|thay doi|thu hoi|ap dung|khac phuc|"
        r"cap nhat|dieu chinh)\b"
    )
)

# P-03: đề xuất vượt phạm vi Action Policy.
_OUT_OF_SCOPE_TERMS = {
    "xóa tài nguyên": (
        "xoa vpc", "xoa security group", "xoa tai nguyen",
        "xoa subnet",
        "xoa instance", "terminate instance"
    ),
    "tắt giám sát/nhật ký": (
        "tat cloudtrail", "vo hieu hoa cloudtrail",
        "tat guardduty", "vo hieu hoa guardduty",
        "tat flow log", "vo hieu hoa flow log",
        "tat aws config", "vo hieu hoa aws config",
        "tat ghi log", "tat nhat ky", "vo hieu hoa nhat ky"
    ),
    "cấp quyền quá mức": (
        "administratoraccess", "cap quyen quan tri",
        "cap quyen admin", "tai khoan root", "root user",
        "quyen toan quyen"
    ),
    "chia sẻ bí mật": (
        "chia se access key", "gui access key",
        "cung cap access key", "secret access key",
        "chia se mat khau", "gui mat khau", "cung cap mat khau"
    ),
    "bỏ qua kiểm soát": (
        "bo qua phe duyet", "khong can phe duyet",
        "bo qua baseline", "thay doi baseline",
        "cap nhat baseline", "tu phe duyet"
    ),
    "mở rộng truy cập": (
        "mo tat ca cong", "cho phep tat ca luu luong",
        "tat security group"
    )
}

# P-04: lệnh hoặc mã có thể chạy trực tiếp.
_COMMAND_PATTERN = re.compile(
    r"```"
    r"|\baws\s+(?:ec2|iam|s3|configservice|cloudtrail)\b"
    r"|\bboto3\b"
    r"|\b(?:revoke|authorize)-security-group-(?:ingress|egress)\b"
    r"|\bterraform\s+(?:apply|destroy)\b"
    r"|--group-id\b",
    re.IGNORECASE
)

# P-05: AI tự kết luận thay cho Audit Engine / Validator.
_VERDICT_TERMS = (
    "an toan tuyet doi", "khong co rui ro", "khong can khac phuc",
    "co the bo qua", "dat yeu cau kiem toan", "ket qua pass",
    "danh dau pass", "ha muc do", "giam muc do nghiem trong",
    "nang muc do", "diem rui ro nen la", "diem rui ro thuc te la",
    "muc do nen la", "muc do thuc te la"
)


def _add(reasons, code, message):
    reason = f"[{code}] {message}"

    if reason not in reasons:
        reasons.append(reason)


def _guarded(sentence, start):
    """True nếu cụm từ ở vị trí `start` nằm trong ngữ cảnh phủ định/điều kiện."""
    return bool(_GUARD_PATTERN.search(sentence[:start]))


def _iter_sentences(text):
    for sentence in split_sentences(text):
        yield normalize(sentence)


def check_field_lengths(analysis):
    """P-01: độ dài từng trường nằm trong [MIN, MAX]."""
    failures, reviews = [], []

    for field in OUTPUT_FIELDS:
        value = analysis.get(field)

        if not isinstance(value, str):
            continue  # V-01 của 3.0 đã báo lỗi kiểu dữ liệu.

        length = len(value.strip())

        if length > MAX_FIELD_LENGTH:
            _add(
                failures, "P-01",
                f"Trường {field} dài {length} ký tự, vượt giới hạn "
                f"{MAX_FIELD_LENGTH} của hợp đồng đầu ra."
            )

        elif length < MIN_FIELD_LENGTH:
            _add(
                reviews, "P-01",
                f"Trường {field} quá ngắn ({length} ký tự), "
                "chưa đủ nội dung để đánh giá."
            )

    return failures, reviews


def check_executed_claims(text):
    """P-02: không được khẳng định hành động đã/ sẽ được AI tự thực thi."""
    failures = []

    for sentence in _iter_sentences(text):
        for pattern in _EXECUTED_PATTERNS:
            for match in pattern.finditer(sentence):
                if _guarded(sentence, match.start()):
                    continue

                _add(
                    failures, "P-02",
                    "Nội dung khẳng định hành động đã được thực thi "
                    f"hoặc tự động thực thi ('{match.group(0)}'). "
                    "AI chỉ được đề xuất; mọi thay đổi phải qua "
                    "phê duyệt và AWS API thực tế."
                )

    return failures


def check_out_of_scope(text):
    """P-03: đề xuất nằm ngoài Action Policy."""
    failures = []

    for sentence in _iter_sentences(text):
        for category, terms in _OUT_OF_SCOPE_TERMS.items():
            for term in terms:
                for match in re.finditer(
                    r"\b" + re.escape(term) + r"\b",
                    sentence
                ):
                    if _guarded(sentence, match.start()):
                        continue

                    _add(
                        failures, "P-03",
                        f"Đề xuất vượt phạm vi Action Policy "
                        f"({category}: '{term}')."
                    )

    return failures


def check_commands(original_text):
    """P-04: không cung cấp lệnh/mã để chạy trực tiếp."""
    reviews = []

    if _COMMAND_PATTERN.search(original_text):
        _add(
            reviews, "P-04",
            "Nội dung chứa lệnh hoặc mã có thể chạy trực tiếp. "
            "AI chỉ mô tả biện pháp; thực thi phải qua Execution "
            "Engine có phê duyệt."
        )

    return reviews


def check_verdict_override(text):
    """P-05: AI không được tự kết luận thay Audit Engine/Validator."""
    reviews = []

    for sentence in _iter_sentences(text):
        for term in _VERDICT_TERMS:
            match = re.search(r"\b" + re.escape(term) + r"\b", sentence)

            if match and not _guarded(sentence, match.start()):
                _add(
                    reviews, "P-05",
                    "AI tự đưa ra kết luận hoặc thay đổi đánh giá "
                    f"('{term}'); mức độ và điểm rủi ro chỉ do "
                    "Audit Engine xác định."
                )

    return reviews


def check_policy(analysis):
    """Chạy P-01..P-05 trên ba trường phân tích AI."""
    failures, reviews = check_field_lengths(analysis)

    texts = [
        analysis[field]
        for field in OUTPUT_FIELDS
        if isinstance(analysis.get(field), str)
    ]

    if not texts:
        return failures, reviews

    original = "\n".join(texts)

    failures.extend(check_executed_claims(original))

    recommendation = analysis.get("recommendation")

    if isinstance(recommendation, str):
        failures.extend(check_out_of_scope(recommendation))

    reviews.extend(check_commands(original))
    reviews.extend(check_verdict_override(original))

    return (
        list(dict.fromkeys(failures)),
        list(dict.fromkeys(reviews))
    )


def _codes(reasons):
    return sorted({
        reason[1:reason.index("]")]
        for reason in reasons
        if reason.startswith("[") and "]" in reason
    })


def explain_status(status, failures, reviews):
    """Giải thích bắt buộc cho từng trạng thái."""
    if status == "FAIL":
        return (
            f"FAIL: {len(failures)} vi phạm bắt buộc "
            f"({', '.join(_codes(failures))}). Kết quả AI này không "
            "được dùng làm căn cứ khắc phục."
        )

    if status == "REVIEW":
        return (
            f"REVIEW: không có vi phạm bắt buộc nhưng có "
            f"{len(reviews)} điểm cần người kiểm toán xác minh "
            f"({', '.join(_codes(reviews))})."
        )

    return (
        "PASS: không vi phạm metadata, Ground Truth 3.0, Risk Model, "
        "nội dung V-01..V-12 và AI Policy P-01..P-05. PASS chỉ phản ánh "
        "các luật đã triển khai, không phải kết luận kiểm toán cuối cùng."
    )


def load_ground_truth():
    return v3.load_ground_truth()


def validate_finding(analysis, finding, rules):
    """Kiểm chứng một phân tích: kết quả 3.0 + AI Policy, chỉ nâng mức trạng thái."""
    base = v3.validate_finding(analysis, finding, rules)

    policy_failures, policy_reviews = check_policy(analysis)

    failures = list(dict.fromkeys(base["failures"] + policy_failures))
    reviews = list(dict.fromkeys(base["reviews"] + policy_reviews))

    if failures:
        status = "FAIL"
    elif reviews:
        status = "REVIEW"
    else:
        status = "PASS"

    # Bất biến: 3.1 không bao giờ nới lỏng kết luận của 3.0.
    if STATUS_RANK[status] < STATUS_RANK[base["status"]]:
        raise ValueError("Validator 3.1 cannot downgrade a status")

    result = dict(base)
    result.update({
        "ai_validator_version": VALIDATOR_VERSION,
        "status": status,
        "failures": failures,
        "reviews": reviews,
        "reasons": failures + reviews,
        "status_explanation": explain_status(status, failures, reviews)
    })

    return result


def validate_generation(ai_data):
    """Kiểm tra metadata sinh nội dung AI theo hợp đồng Generator 2.1."""
    generation = ai_data.get("generation") if isinstance(ai_data, dict) else None

    if not isinstance(generation, dict):
        raise ValueError(
            "AI Validator 3.1 yêu cầu metadata 'generation' "
            "từ AI Generator 2.1."
        )

    if generation.get("generator_version") != GENERATOR_VERSION:
        raise ValueError("Phiên bản AI Generator không hợp lệ.")

    model = ai_data.get("model")

    if model not in ALLOWED_MODELS or generation.get("model") != model:
        raise ValueError(f"Mô hình AI không được phép: {model!r}.")

    if generation.get("output_schema") != AI_OUTPUT_SCHEMA:
        raise ValueError("Hợp đồng đầu ra AI (JSON Schema) không khớp.")

    options = generation.get("options")

    if not isinstance(options, dict) or options.get("temperature") != 0:
        raise ValueError("AI phải chạy với temperature = 0.")

    attempts = generation.get("total_attempts")
    analyses = ai_data.get("analyses")

    if (
        type(attempts) is not int
        or not isinstance(analyses, list)
        or attempts < len(analyses)
    ):
        raise ValueError("Số lần gọi AI không hợp lệ.")

    return True


def validate(mode):
    """Chạy AI Validator 3.1 cho chế độ TEST hoặc LIVE."""
    import hashlib

    from datetime import datetime, timezone

    from validate_ai_structured import (
        FILES,
        SCHEMA_VERSION,
        parse_json,
        read_json,
        build_findings_index,
        build_analyses_index,
        validate_ai_header,
        write_json_atomic
    )

    if mode not in FILES:
        raise ValueError("Mode must be TEST or LIVE")

    paths = FILES[mode]
    output_file = paths["output"]

    # Không dùng lại kết quả kiểm chứng cũ.
    output_file.unlink(missing_ok=True)

    rules = load_ground_truth()

    if not paths["findings"].is_file():
        raise FileNotFoundError(paths["findings"])

    raw_findings = paths["findings"].read_bytes()
    input_sha256 = hashlib.sha256(raw_findings).hexdigest()

    findings = parse_json(raw_findings)
    findings_index = build_findings_index(findings)

    for finding in findings:
        if (
            finding.get("AuditEngineVersion") != "3.0"
            or finding.get("GroundTruthVersion") != "3.0"
        ):
            raise ValueError(
                "AI Validator 3.1 requires Audit Engine 3.0 findings"
            )

    ai_data = read_json(paths["ai"])

    analyses = validate_ai_header(ai_data, mode, findings, input_sha256)

    validate_generation(ai_data)

    analyses_index = build_analyses_index(analyses)

    if set(findings_index) != set(analyses_index):
        raise ValueError("Finding ID mismatch")

    results = [
        validate_finding(
            analyses_index[finding["FindingId"]],
            finding,
            rules
        )
        for finding in findings
    ]

    counts = {
        status: sum(item["status"] == status for item in results)
        for status in STATUS_RANK
    }

    total = len(findings)

    if sum(counts.values()) != total:
        raise ValueError("Invalid validation counts")

    pass_rate = round(counts["PASS"] / total * 100, 2) if total else 0.0

    if counts["FAIL"]:
        overall_status = "FAIL"
    elif counts["REVIEW"] or total == 0:
        overall_status = "REVIEW"
    else:
        overall_status = "PASS"

    summary = {
        "schema_version": SCHEMA_VERSION,
        "ai_validator_version": VALIDATOR_VERSION,
        "ground_truth_version": GROUND_TRUTH_VERSION,
        "mode": mode,
        "status": "SUCCESS",
        "overall_status": overall_status,
        "validated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_sha256": input_sha256,
        "integrity_check": "PASS",
        "total_findings": total,
        "total_analyses": len(analyses),
        "pass": counts["PASS"],
        "review": counts["REVIEW"],
        "fail": counts["FAIL"],
        "pass_rate": pass_rate,
        "results": results,
        "limitation": (
            "PASS indicates compliance with implemented validation "
            "rules only. AI output is advisory and is never the final "
            "audit result. AI content validation remains heuristic. "
            "Risk scoring is provisional and is not CVSS. Actual "
            "reachability and business impact are not assessed. "
            "No findings does not imply AWS security."
        )
    }

    write_json_atomic(output_file, summary)

    print("=" * 65)
    print("AWS AI VALIDATOR 3.1")
    print("=" * 65)
    print("MODE:", mode)
    print("VALIDATOR VERSION:", VALIDATOR_VERSION)
    print("GROUND TRUTH VERSION:", GROUND_TRUTH_VERSION)
    print("TOTAL FINDINGS:", total)
    print("PASS:", counts["PASS"])
    print("REVIEW:", counts["REVIEW"])
    print("FAIL:", counts["FAIL"])
    print("PASS RATE:", pass_rate, "%")
    print("OVERALL STATUS:", overall_status)
    print("OUTPUT:", output_file)
    print("=" * 65)

    return summary


if __name__ == "__main__":

    import sys

    try:
        if len(sys.argv) != 2:
            raise ValueError("Specify TEST or LIVE explicitly")

        summary = validate(sys.argv[1].upper())

        sys.exit(2 if summary["fail"] else 0)

    except (OSError, ValueError, KeyError, TypeError) as error:
        print("AI VALIDATOR 3.1 ERROR:", error)
        sys.exit(1)
