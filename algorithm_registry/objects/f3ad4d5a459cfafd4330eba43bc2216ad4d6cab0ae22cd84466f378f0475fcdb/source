
"""Module kiểm chứng kết quả phân tích AI có cấu trúc (AI Validator 2.0 / 2.1).

Đọc findings từ Audit Engine và kết quả phân tích từ AI Diagnosis, kiểm tra:
- Tính toàn vẹn JSON (chống trùng lặp khóa, NaN/Infinity) và chữ ký SHA-256 đầu vào.
- Đối chiếu từng finding với Ground Truth 2.0 (SG-001..SG-009).
- Đối chiếu metadata giữa finding gốc và kết quả AI.
- Đánh giá chất lượng nội dung tiếng Việt bằng `validate_ai_content`.
Cuối cùng xuất báo cáo tổng hợp `ai_structured_validation.json` với trạng thái PASS/REVIEW/FAIL.
"""

import hashlib
import ipaddress
import json
import sys

from datetime import datetime, timezone
from pathlib import Path

from ai_content_validator import validate_ai_content
from ai_diagnosis_context import build_diagnosis_context


# ==================================================
# CẤU HÌNH AI VALIDATOR 2.0
# ==================================================

BASE_DIR = Path(__file__).resolve().parent

SCHEMA_VERSION = "2.0"

GROUND_TRUTH_FILE = (
    BASE_DIR / "ground_truth" /
    "security_ground_truth_v2.json"
)

FILES = {
    "TEST": {
        "findings": BASE_DIR / "network_audit_test_results.json",
        "ai": BASE_DIR / "results/test/ai_structured.json",
        "output": BASE_DIR / "results/test/ai_structured_validation.json"
    },
    "LIVE": {
        "findings": BASE_DIR / "results/live/network_audit_results.json",
        "ai": BASE_DIR / "results/live/ai_structured.json",
        "output": BASE_DIR / "results/live/ai_structured_validation.json"
    }
}

MODE_LABELS = {
    "TEST": "KIỂM THỬ MÔ PHỎNG (TEST)",
    "LIVE": "DỮ LIỆU AWS (LIVE)"
}

STATUS_LABELS = {
    "PASS": "ĐẠT YÊU CẦU",
    "REVIEW": "CẦN XEM XÉT",
    "FAIL": "KHÔNG ĐẠT"
}

# Ánh xạ tên trường snake_case ở đầu ra AI sang PascalCase ở finding kiểm toán.
# Anh xa truong du lieu AI voi truong du lieu kiem toan goc.
METADATA_FIELDS = {
    "finding_id": "FindingId",
    "rule_id": "RuleId",
    "group_id": "GroupId",
    "direction": "Direction",
    "protocol": "Protocol",
    "from_port": "FromPort",
    "to_port": "ToPort",
    "port": "Port",
    "service": "Service",
    "severity": "Severity",
    "risk_score": "RiskScore",
    "sources": "Sources",
    "issue": "Issue"
}

# Danh sach chin ma quy tac bao mat bat buoc.
EXPECTED_RULE_IDS = {
    f"SG-{number:03d}"
    for number in range(1, 10)
}


# ==================================================
# KIỂM TRA VÀ ĐỌC DỮ LIỆU JSON
# ==================================================

# Tu choi cac khoa JSON trung lap.
def reject_duplicate_keys(pairs):
    """Hook cho `json.loads` nhằm từ chối đối tượng JSON có khóa bị trùng lặp."""
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(
                f"Khóa JSON bị trùng lặp: {key}."
            )

        result[key] = value

    return result


# Tu choi gia tri NaN va Infinity khong hop le.
def reject_invalid_constant(value):
    """Hook cho `json.loads` nhằm từ chối hằng số không chuẩn JSON như NaN/Infinity."""
    raise ValueError(
        f"Giá trị JSON không hợp lệ: {value}."
    )


# Giai ma JSON va kiem tra cau truc du lieu nghiem ngat.
def parse_json(raw_data):
    """Giải mã bytes JSON (hỗ trợ UTF-8 BOM) với kiểm tra nghiêm ngặt khóa và hằng số."""
    return json.loads(
        raw_data.decode("utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_invalid_constant
    )


# Kiem tra su ton tai va doc noi dung file JSON.
def read_json(path):
    """Đọc và parse file JSON nghiêm ngặt từ đường dẫn `path`."""
    if not path.is_file():
        raise FileNotFoundError(
            f"Không tìm thấy file: {path}"
        )

    return parse_json(path.read_bytes())


# Ghi ket qua kiem chung thong qua file tam.
def write_json_atomic(path, data):
    """Ghi file JSON thông qua tệp tạm `.tmp` rồi replace để tránh ghi dở dang."""
    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary_file = path.with_suffix(
        path.suffix + ".tmp"
    )

    try:
        temporary_file.write_text(
            json.dumps(
                data,
                ensure_ascii=False,
                indent=4,
                allow_nan=False
            ),
            encoding="utf-8"
        )

        temporary_file.replace(path)

    finally:
        temporary_file.unlink(
            missing_ok=True
        )


# ==================================================
# KIỂM TRA GROUND TRUTH 2.0
# ==================================================

# Nap Ground Truth 2.0 va kiem tra day du chin quy tac.
def load_ground_truth():
    """Nạp và xác thực toàn vẹn bộ quy tắc Ground Truth 2.0 (đủ SG-001..SG-009)."""
    data = read_json(
        GROUND_TRUTH_FILE
    )

    if not isinstance(data, dict):
        raise ValueError(
            "Cấu trúc Ground Truth không hợp lệ."
        )

    if data.get("version") != "2.0":
        raise ValueError(
            "Yêu cầu Ground Truth phiên bản 2.0."
        )

    rules = data.get("rules")

    if not isinstance(rules, list):
        raise ValueError(
            "Danh sách quy tắc Ground Truth "
            "không hợp lệ."
        )

    # Dinh nghia cac truong bat buoc cua Ground Truth.
    required_fields = {
        "rule_id",
        "service",
        "protocol",
        "port",
        "direction",
        "public_cidrs",
        "severity",
        "risk_score",
        "expected_recommendations",
        "forbidden_recommendations"
    }

    index = {}

    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError(
                "Quy tắc Ground Truth không hợp lệ."
            )

        missing = required_fields - set(rule)

        if missing:
            raise ValueError(
                "Ground Truth thiếu trường: "
                + ", ".join(sorted(missing))
            )

        rule_id = rule["rule_id"]

        if rule_id in index:
            raise ValueError(
                f"Rule ID bị trùng lặp: {rule_id}."
            )

        if (
            type(rule["risk_score"]) is not int
            or not 0 <= rule["risk_score"] <= 100
        ):
            raise ValueError(
                f"Điểm rủi ro không hợp lệ: {rule_id}."
            )

        for field in [
            "public_cidrs",
            "expected_recommendations",
            "forbidden_recommendations"
        ]:
            if (
                not isinstance(rule[field], list)
                or not all(
                    isinstance(value, str)
                    for value in rule[field]
                )
            ):
                raise ValueError(
                    f"Ground Truth không hợp lệ: "
                    f"{rule_id} - {field}."
                )

        index[rule_id] = rule

    if set(index) != EXPECTED_RULE_IDS:
        raise ValueError(
            "Ground Truth phải chứa đầy đủ "
            "9 quy tắc từ SG-001 đến SG-009."
        )

    return index


# ==================================================
# KIỂM TRA DANH SÁCH PHÁT HIỆN
# ==================================================

# Chuan hoa va lap chi muc cac phat hien kiem toan.
def build_findings_index(findings):
    """Kiểm tra hợp lệ từng finding và lập chỉ mục theo `FindingId` duy nhất."""
    if not isinstance(findings, list):
        raise ValueError(
            "Dữ liệu kiểm toán phải là danh sách."
        )

    index = {}

    for finding in findings:
        context = build_diagnosis_context(
            finding
        )

        finding_id = context["FindingId"]

        if finding_id in index:
            raise ValueError(
                f"Finding ID bị trùng lặp: "
                f"{finding_id}."
            )

        index[finding_id] = finding

    return index


# Lap chi muc ket qua AI theo Finding ID.
def build_analyses_index(analyses):
    """Kiểm tra danh sách phân tích AI và lập chỉ mục theo `finding_id` duy nhất."""
    if not isinstance(analyses, list):
        raise ValueError(
            "Danh sách phân tích AI không hợp lệ."
        )

    index = {}

    for analysis in analyses:
        if not isinstance(analysis, dict):
            raise ValueError(
                "Phần tử phân tích AI không hợp lệ."
            )

        finding_id = analysis.get(
            "finding_id"
        )

        if (
            not isinstance(finding_id, str)
            or not finding_id.strip()
        ):
            raise ValueError(
                "Kết quả AI thiếu Finding ID."
            )

        if finding_id in index:
            raise ValueError(
                f"Finding ID của AI bị trùng lặp: "
                f"{finding_id}."
            )

        index[finding_id] = analysis

    return index


# ==================================================
# KIỂM TRA TÍNH TOÀN VẸN DỮ LIỆU AI
# ==================================================

# Kiem chung schema, che do, trang thai, SHA-256 va so luong phan tich.
def validate_ai_header(
    ai_data,
    mode,
    findings,
    input_sha256
):
    """Xác minh phần header của file kết quả AI (schema, mode, status và SHA-256 đầu vào)."""
    if not isinstance(ai_data, dict):
        raise ValueError(
            "Cấu trúc dữ liệu AI không hợp lệ."
        )

    if ai_data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            "Phiên bản dữ liệu AI không tương thích."
        )

    if ai_data.get("mode") != mode:
        raise ValueError(
            "Chế độ phân tích AI không khớp."
        )

    if ai_data.get("status") != "SUCCESS":
        raise ValueError(
            "Quá trình phân tích AI chưa thành công."
        )

    # Đối chiếu mã băm SHA-256 để đảm bảo kết quả AI được sinh từ đúng dữ liệu findings hiện tại.
    if ai_data.get("input_sha256") != input_sha256:
        raise ValueError(
            "Mã SHA-256 không khớp. "
            "Dữ liệu kiểm toán có thể đã thay đổi. "
            "Hãy chạy lại AI Diagnosis."
        )

    analyses = ai_data.get("analyses")

    if not isinstance(analyses, list):
        raise ValueError(
            "Danh sách phân tích AI không hợp lệ."
        )

    expected_counts = {
        "total_findings": len(findings),
        "total_analyses": len(analyses)
    }

    for field, expected in expected_counts.items():
        actual = ai_data.get(field)

        if (
            type(actual) is not int
            or actual != expected
        ):
            raise ValueError(
                f"Số lượng không khớp: {field}."
            )

    if len(analyses) != len(findings):
        raise ValueError(
            "Số kết quả AI không bằng "
            "số phát hiện kiểm toán."
        )

    return analyses


# ==================================================
# ĐỐI CHIẾU METADATA
# ==================================================

# Doi chieu metadata cua AI voi finding goc.
def check_metadata(analysis, finding):
    failures = []

    for ai_field, audit_field in METADATA_FIELDS.items():
        if ai_field not in analysis:
            failures.append(
                f"[M-01] AI thiếu trường: {ai_field}."
            )

            continue

        actual = analysis[ai_field]
        expected = finding[audit_field]

        if (
            type(actual) is not type(expected)
            or actual != expected
        ):
            failures.append(
                f"[M-02] Metadata không khớp: "
                f"{ai_field}."
            )

    return failures


# ==================================================
# ĐỐI CHIẾU PHÁT HIỆN VỚI GROUND TRUTH
# ==================================================

# Doi chieu giao thuc, cong, CIDR va diem rui ro voi Ground Truth.
def check_ground_truth(finding, rule):
    failures = []

    fields = {
        "RuleId": "rule_id",
        "Service": "service",
        "Direction": "direction",
        "Protocol": "protocol",
        "Port": "port",
        "Severity": "severity",
        "RiskScore": "risk_score"
    }

    for finding_field, rule_field in fields.items():
        actual = finding[finding_field]
        expected = rule[rule_field]

        if (
            type(actual) is not type(expected)
            or actual != expected
        ):
            failures.append(
                f"[G-01] {finding_field} "
                "không khớp Ground Truth."
            )

    # Chuan hoa danh sach CIDR duoc quy tac chap nhan.
    allowed_sources = {
        str(
            ipaddress.ip_network(
                source,
                strict=False
            )
        )
        for source in rule["public_cidrs"]
    }

    # Chuan hoa danh sach CIDR trong finding thuc te.
    actual_sources = {
        str(
            ipaddress.ip_network(
                source,
                strict=False
            )
        )
        for source in finding["Sources"]
    }

    if (
        not actual_sources
        or not actual_sources.issubset(
            allowed_sources
        )
    ):
        failures.append(
            "[G-02] CIDR không phù hợp "
            "với quy tắc Ground Truth."
        )

    if rule["protocol"] == "-1":
        if (
            finding["FromPort"] is not None
            or finding["ToPort"] is not None
            or finding["Port"] is not None
        ):
            failures.append(
                "[G-03] Quy tắc tất cả giao thức "
                "không được gán số cổng."
            )

    else:
        start = finding["FromPort"]
        end = finding["ToPort"]
        port = rule["port"]

        if (
            type(start) is not int
            or type(end) is not int
            or type(port) is not int
            or not 0 <= start <= port <= end <= 65535
        ):
            failures.append(
                "[G-03] Phạm vi cổng không phù hợp "
                "với quy tắc Ground Truth."
            )

    return failures


# ==================================================
# KIỂM CHỨNG TỪNG PHÁT HIỆN
# ==================================================

# Tong hop loi va canh bao de phan loai PASS, REVIEW hoac FAIL.
def validate_finding(
    analysis,
    finding,
    rules
):
    failures = []
    reviews = []
    matched_keywords = []

    rule_id = finding["RuleId"]

    failures.extend(
        check_metadata(
            analysis,
            finding
        )
    )

    rule = rules.get(rule_id)

    if rule is None:
        failures.append(
            f"[G-04] Không tìm thấy quy tắc: "
            f"{rule_id}."
        )

    else:
        failures.extend(
            check_ground_truth(
                finding,
                rule
            )
        )

        # Kiem chung noi dung nguyen nhan, rui ro va khuyen nghi cua AI.
        content_result = validate_ai_content(
            analysis,
            finding,
            rule
        )

        failures.extend(
            content_result["failures"]
        )

        reviews.extend(
            content_result["reviews"]
        )

        matched_keywords = (
            content_result["matched_keywords"]
        )

    failures = list(
        dict.fromkeys(failures)
    )

    reviews = list(
        dict.fromkeys(reviews)
    )

    if failures:
        status = "FAIL"

    elif reviews:
        status = "REVIEW"

    else:
        status = "PASS"

    return {
        "finding_id": finding["FindingId"],
        "rule_id": rule_id,
        "group_id": finding["GroupId"],
        "direction": finding["Direction"],
        "protocol": finding["Protocol"],
        "from_port": finding["FromPort"],
        "to_port": finding["ToPort"],
        "port": finding["Port"],
        "service": finding["Service"],
        "severity": finding["Severity"],
        "risk_score": finding["RiskScore"],
        "sources": finding["Sources"],
        "status": status,
        "matched_keywords": matched_keywords,
        "failures": failures,
        "reviews": reviews,
        "reasons": failures + reviews
    }


# ==================================================
# HIỂN THỊ KẾT QUẢ KIỂM CHỨNG
# ==================================================

# Hien thi chi tiet va thong ke ket qua kiem chung AI.
def print_summary(summary, output_file):
    print("=" * 60)
    print("KIỂM CHỨNG KẾT QUẢ PHÂN TÍCH AI 2.1")
    print("Chế độ:", MODE_LABELS[summary["mode"]])
    print("Ground Truth:", summary["ground_truth_version"])
    print("Tổng số phát hiện:", summary["total_findings"])
    print("Kiểm tra SHA-256: THÀNH CÔNG")
    print("=" * 60)

    for number, item in enumerate(
        summary["results"],
        start=1
    ):
        port = item["port"]

        if port is None:
            port = "Không áp dụng"

        service = item["service"]

        if service == "ALL":
            service = "Tất cả dịch vụ"

        print()
        print("-" * 60)
        print("Phát hiện số:", number)
        print("Mã quy tắc:", item["rule_id"])
        print("Finding ID:", item["finding_id"])
        print("Security Group:", item["group_id"])
        print("Dịch vụ:", service)
        print("Cổng:", port)
        print(
            "Điểm rủi ro:",
            f'{item["risk_score"]}/100'
        )

        print(
            "Kết quả:",
            item["status"],
            "-",
            STATUS_LABELS[item["status"]]
        )

        if item["reasons"]:
            print("Lý do:")

            for reason in item["reasons"]:
                print(" -", reason)

        else:
            print(
                "Lý do: Không phát hiện sai lệch "
                "theo các quy tắc kiểm chứng."
            )

    print()
    print("=" * 60)
    print("TỔNG HỢP KẾT QUẢ KIỂM CHỨNG")
    print("=" * 60)
    print("Tổng số phát hiện:", summary["total_findings"])
    print("Đạt yêu cầu (PASS):", summary["pass"])
    print("Cần xem xét (REVIEW):", summary["review"])
    print("Không đạt (FAIL):", summary["fail"])

    print(
        "Tỷ lệ đạt yêu cầu:",
        f'{summary["pass_rate"]:.2f}%'
    )

    print(
        "Kết luận:",
        STATUS_LABELS[summary["overall_status"]]
    )

    print("Đã lưu kết quả tại:", output_file)
    print("=" * 60)


# ==================================================
# HÀM KIỂM CHỨNG CHÍNH
# ==================================================

# Dieu phoi toan bo quy trinh AI Validator 2.1.
def validate(mode):
    if mode not in FILES:
        raise ValueError(
            "Chế độ phải là TEST hoặc LIVE."
        )

    paths = FILES[mode]
    output_file = paths["output"]

    # Loại bỏ báo cáo cũ để tránh sử dụng
    # nhầm kết quả từ lần kiểm chứng trước.
    output_file.unlink(
        missing_ok=True
    )

    rules = load_ground_truth()

    if not paths["findings"].is_file():
        raise FileNotFoundError(
            "Không tìm thấy dữ liệu kiểm toán: "
            f'{paths["findings"]}'
        )

    raw_findings = paths["findings"].read_bytes()

    # Tinh SHA-256 cua du lieu findings goc.
    input_sha256 = hashlib.sha256(
        raw_findings
    ).hexdigest()

    findings = parse_json(
        raw_findings
    )

    findings_index = build_findings_index(
        findings
    )

    ai_data = read_json(
        paths["ai"]
    )

    analyses = validate_ai_header(
        ai_data,
        mode,
        findings,
        input_sha256
    )

    analyses_index = build_analyses_index(
        analyses
    )

    expected_ids = set(findings_index)
    actual_ids = set(analyses_index)

    # Tim cac finding chua co ket qua phan tich AI.
    missing_ids = expected_ids - actual_ids
    # Tim cac ket qua AI khong thuoc danh sach findings goc.
    unexpected_ids = actual_ids - expected_ids

    if missing_ids or unexpected_ids:
        raise ValueError(
            "Finding ID không khớp. "
            f"Thiếu: {len(missing_ids)}; "
            f"Không xác định: {len(unexpected_ids)}."
        )

    results = []

    for finding in findings:
        finding_id = finding["FindingId"]

        analysis = analyses_index[
            finding_id
        ]

        result = validate_finding(
            analysis,
            finding,
            rules
        )

        results.append(result)

    passed = sum(
        item["status"] == "PASS"
        for item in results
    )

    reviewed = sum(
        item["status"] == "REVIEW"
        for item in results
    )

    failed = sum(
        item["status"] == "FAIL"
        for item in results
    )

    total = len(findings)

    # Tinh ty le finding vuot qua cac quy tac kiem chung.
    pass_rate = (
        passed / total * 100
        if total else 0.0
    )

    # Uu tien ket luan FAIL neu ton tai bat ky ket qua khong dat.
    if failed:
        overall_status = "FAIL"

    elif reviewed or total == 0:
        overall_status = "REVIEW"

    else:
        overall_status = "PASS"

    summary = {
        "schema_version": SCHEMA_VERSION,
        "ground_truth_version": "2.0",
        "mode": mode,
        "status": "SUCCESS",
        "overall_status": overall_status,
        "validated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "input_sha256": input_sha256,
        "integrity_check": "PASS",
        "total_findings": total,
        "total_analyses": len(analyses),
        "pass": passed,
        "review": reviewed,
        "fail": failed,
        "pass_rate": round(pass_rate, 2),
        "results": results,
        "limitation": (
            "PASS chỉ thể hiện nội dung vượt qua "
            "các quy tắc kiểm chứng đã triển khai. "
            "Không phải bằng chứng AI chính xác "
            "hoàn toàn. Các trường hợp phức tạp "
            "cần được đánh giá thủ công. "
            "Không có phát hiện không đồng nghĩa "
            "toàn bộ hạ tầng AWS an toàn."
        )
    }

    write_json_atomic(
        output_file,
        summary
    )

    print_summary(
        summary,
        output_file
    )

    return summary


# ==================================================
# ĐIỂM KHỞI CHẠY CHƯƠNG TRÌNH
# ==================================================

if __name__ == "__main__":
    try:
        mode = (
            sys.argv[1].upper()
            if len(sys.argv) > 1
            else "TEST"
        )

        summary = validate(mode)

        # Mã thoát:
        # 0: Kiểm chứng hoàn tất, không có FAIL.
        # 1: Lỗi thực thi hoặc dữ liệu đầu vào.
        # 2: Có nội dung không đạt yêu cầu.

        sys.exit(
            2 if summary["fail"] else 0
        )

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:
        print(
            "LỖI KIỂM CHỨNG AI:",
            error
        )

        sys.exit(1)
