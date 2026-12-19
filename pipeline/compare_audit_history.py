import json
import re
import sys
import uuid

from pathlib import Path
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit import audit_snapshot_integrity as integrity
import security_audit_engine as engine


BASE_DIR = Path(__file__).resolve().parent.parent

HISTORY_DIR = BASE_DIR / "results" / "history"

SCHEMA_VERSION = "2.0"

FINDINGS_FILES = integrity.FINDINGS_FILES

SEVERITIES = integrity.SEVERITIES

RUN_ID_PATTERN = (
    r"[0-9]{8}_[0-9]{6}_[0-9a-f]{8}"
)


# ==================================================
# 1. CAC HAM HO TRO
# ==================================================

# Lay thoi gian hien tai theo mui gio UTC.
def utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat()


# Kiem tra Run ID dung dinh dang quy dinh.
def validate_run_id(run_id):

    integrity.require(
        isinstance(run_id, str)
        and re.fullmatch(
            RUN_ID_PATTERN,
            run_id
        ) is not None,
        "Run ID không hợp lệ."
    )


# Ghi JSON thong qua file tam de tranh du lieu ghi do dang.
def write_json_atomic(path, data):

    path = Path(path)

    temporary = path.with_name(
        path.name
        + "."
        + uuid.uuid4().hex
        + ".tmp"
    )

    try:

        temporary.write_text(
            json.dumps(
                data,
                indent=4,
                ensure_ascii=False,
                allow_nan=False
            ),
            encoding="utf-8"
        )

        temporary.replace(path)

    finally:

        temporary.unlink(
            missing_ok=True
        )

    return path


# ==================================================
# 2. TIM KIEM SNAPSHOT 2.0
# ==================================================

# Tim kiem cac Snapshot trong thu muc lich su kiem toan.
def discover_snapshots(mode):

    integrity.validate_mode(mode)

    mode_dir = HISTORY_DIR / mode

    integrity.require(
        mode_dir.is_dir(),
        "Chưa có thư mục lịch sử kiểm toán."
    )

    candidates = []

    for folder in mode_dir.iterdir():

        if not folder.is_dir():
            continue

        if folder.is_symlink():
            continue

        if re.fullmatch(
            RUN_ID_PATTERN,
            folder.name
        ) is None:
            continue

        manifest = (
            folder / integrity.MANIFEST_NAME
        )

        summary_path = folder / "summary.json"

        # Snapshot co Manifest se duoc kiem chung,
        # ke ca khi Summary bi loi.

        if manifest.exists():

            candidates.append(folder)

            continue

        # Nhan dien Snapshot 2.0 bi thieu Manifest.

        if summary_path.is_file():

            try:

                summary = integrity.read_json(
                    summary_path
                )

            except (
                OSError,
                ValueError,
                TypeError
            ):

                raise ValueError(
                    "Không thể đọc Summary: "
                    + folder.name
                )

            if (
                isinstance(summary, dict)
                and summary.get("schema_version")
                == SCHEMA_VERSION
            ):

                candidates.append(folder)

    return sorted(
        candidates,
        key=lambda folder: folder.name
    )


# ==================================================
# 3. LUA CHON HAI PHIEN KIEM TOAN
# ==================================================

# Lua chon hai phien kiem toan cu va moi can so sanh.
def select_runs(
    mode,
    old_run_id=None,
    new_run_id=None
):

    integrity.validate_mode(mode)

    mode_dir = HISTORY_DIR / mode

    integrity.require(
        mode_dir.is_dir(),
        "Chưa có thư mục lịch sử kiểm toán."
    )

    if (
        old_run_id is None
        and new_run_id is None
    ):

        runs = discover_snapshots(mode)

        integrity.require(
            len(runs) >= 2,
            "Cần ít nhất 2 Snapshot 2.0 "
            "để thực hiện so sánh."
        )

        return runs[-2], runs[-1]

    integrity.require(
        old_run_id is not None
        and new_run_id is not None,
        "Phải cung cấp đầy đủ hai Run ID."
    )

    validate_run_id(old_run_id)

    validate_run_id(new_run_id)

    integrity.require(
        old_run_id != new_run_id,
        "Không được so sánh cùng một phiên."
    )

    old_folder = mode_dir / old_run_id

    new_folder = mode_dir / new_run_id

    for folder in [
        old_folder,
        new_folder
    ]:

        integrity.require(
            folder.is_dir()
            and not folder.is_symlink(),
            "Snapshot không tồn tại hoặc "
            "không hợp lệ: "
            + folder.name
        )

    return old_folder, new_folder


# ==================================================
# 4. DOC VA KIEM CHUNG FINDINGS
# ==================================================

# Doc danh sach phat hien bao mat tu Snapshot.
def load_findings(folder, filename):

    folder = Path(folder)

    data = integrity.read_json(
        folder / filename
    )

    integrity.require(
        isinstance(data, list),
        "Dữ liệu Findings phải là danh sách."
    )

    return data


# Kiem chung Finding ID bang cach tinh lai ma SHA-256.
def finding_key(item):

    integrity.require(
        isinstance(item, dict),
        "Finding không hợp lệ."
    )

    finding_id = item.get("FindingId")

    integrity.require(
        isinstance(finding_id, str)
        and re.fullmatch(
            r"[0-9a-f]{64}",
            finding_id
        ) is not None,
        "Finding ID không hợp lệ."
    )

    integrity.require(
        finding_id
        == engine.create_finding_id(item),
        "Finding ID không khớp nội dung."
    )

    return finding_id


# Lap chi muc Finding ID va phat hien du lieu trung lap.
def make_index(findings):

    integrity.require(
        isinstance(findings, list),
        "Danh sách Findings không hợp lệ."
    )

    index = {}

    for item in findings:

        key = finding_key(item)

        integrity.require(
            key not in index,
            "Phát hiện Finding ID trùng lặp."
        )

        index[key] = item

    return index


# ==================================================
# 5. KIEM CHUNG VA DOC SNAPSHOT
# ==================================================

# Kiem chung Manifest, Summary va Findings truoc khi so sanh.
def load_verified_snapshot(folder, mode):

    integrity.validate_mode(mode)

    folder = Path(folder)

    integrity.require(
        folder.is_dir()
        and not folder.is_symlink(),
        "Thư mục Snapshot không hợp lệ."
    )

    hashes_before = integrity.verify_manifest(
        folder,
        mode
    )

    summary = integrity.verify_snapshot(
        folder,
        mode
    )

    filename = FINDINGS_FILES[mode]

    findings = load_findings(
        folder,
        filename
    )

    index = make_index(findings)

    integrity.require(
        len(findings)
        == summary["total_findings"],
        "Số lượng Findings không khớp Summary."
    )

    integrity.require(
        integrity.sha256_file(
            folder / filename
        )
        == summary["findings_sha256"],
        "SHA-256 của Findings không khớp."
    )

    hashes_after = integrity.verify_manifest(
        folder,
        mode
    )

    integrity.require(
        hashes_before == hashes_after,
        "Snapshot thay đổi trong lúc đọc."
    )

    return {
        "folder": folder,
        "summary": summary,
        "findings": findings,
        "index": index,
        "manifest": hashes_after
    }


# ==================================================
# 6. THONG KE MUC DO RUI RO
# ==================================================

# Thong ke so luong phat hien theo muc rui ro cu.
def count_severities(findings):

    counts = {
        severity: 0
        for severity in SEVERITIES
    }

    for finding in findings:

        severity = finding.get("Severity")

        integrity.require(
            severity in counts,
            "Mức độ rủi ro không hợp lệ."
        )

        counts[severity] += 1

    return counts


# So sanh su thay doi muc do rui ro giua hai phien.
def build_severity_comparison(
    old_findings,
    new_findings,
    disappeared,
    persistent,
    new_issues
):

    old_counts = count_severities(
        old_findings
    )

    new_counts = count_severities(
        new_findings
    )

    disappeared_counts = count_severities(
        disappeared
    )

    persistent_counts = count_severities(
        persistent
    )

    new_issue_counts = count_severities(
        new_issues
    )

    result = {}

    for severity in SEVERITIES:

        result[severity] = {
            "old": old_counts[severity],
            "new": new_counts[severity],
            "change": (
                new_counts[severity]
                - old_counts[severity]
            ),
            "disappeared": (
                disappeared_counts[severity]
            ),
            "persistent": (
                persistent_counts[severity]
            ),
            "new_issues": (
                new_issue_counts[severity]
            )
        }

    return result


# ==================================================
# 7. PHAN LOAI FINDINGS
# ==================================================

# Thong ke nam muc rui ro cua Engine 3.0.
def count_calculated_severities(findings):

    counts = {
        severity: 0
        for severity in (
            "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
        )
    }

    for finding in findings:

        severity = finding["RiskClassification"]["score_severity"]

        integrity.require(
            severity in counts,
            "Invalid calculated severity"
        )

        counts[severity] += 1

    return counts


# So sanh muc do rui ro tinh toan truoc va sau.
def build_calculated_severity_comparison(
    old_findings,
    new_findings,
    disappeared,
    persistent,
    new_issues
):

    old_counts = count_calculated_severities(old_findings)
    new_counts = count_calculated_severities(new_findings)

    disappeared_counts = count_calculated_severities(disappeared)
    persistent_counts = count_calculated_severities(persistent)
    new_issue_counts = count_calculated_severities(new_issues)

    return {
        severity: {
            "old": old_counts[severity],
            "new": new_counts[severity],
            "change": new_counts[severity] - old_counts[severity],
            "disappeared": disappeared_counts[severity],
            "persistent": persistent_counts[severity],
            "new_issues": new_issue_counts[severity]
        }
        for severity in old_counts
    }


# Su dung phep hieu va phep giao tap hop Finding ID de phan loai thay doi.
def compare_findings(
    old_findings,
    new_findings
):

    old_index = make_index(
        old_findings
    )

    new_index = make_index(
        new_findings
    )

    # Chuyen Finding ID cu thanh tap hop de thuc hien phep toan tap hop.
    old_keys = set(old_index)

    # Tao tap hop Finding ID cua phien kiem toan moi.
    new_keys = set(new_index)

    # Phep hieu A - B: cac phat hien khong con xuat hien.
    disappeared_keys = (
        old_keys - new_keys
    )

    # Phep giao A va B: cac phat hien van con ton tai.
    persistent_keys = (
        old_keys & new_keys
    )

    # Phep hieu B - A: cac phat hien moi xuat hien.
    new_keys_only = (
        new_keys - old_keys
    )

    disappeared = [
        old_index[key]
        for key in sorted(disappeared_keys)
    ]

    persistent = [
        new_index[key]
        for key in sorted(persistent_keys)
    ]

    new_issues = [
        new_index[key]
        for key in sorted(new_keys_only)
    ]

    integrity.require(
        len(old_findings)
        == len(disappeared)
        + len(persistent),
        "Thống kê Findings cũ không nhất quán."
    )

    integrity.require(
        len(new_findings)
        == len(persistent)
        + len(new_issues),
        "Thống kê Findings mới không nhất quán."
    )

    return {
        "old_total": len(old_findings),
        "new_total": len(new_findings),
        "disappeared_count": len(disappeared),
        "persistent_count": len(persistent),
        "new_count": len(new_issues),
        "disappeared": disappeared,
        "persistent": persistent,
        "new_issues": new_issues
    }


# ==================================================
# 8. CANH BAO VA GIOI HAN
# ==================================================

# Tong hop cac gioi han va canh bao cua ket qua tai kiem toan.
def build_limitations(
    mode,
    old_summary,
    new_summary
):

    limitations = [
        (
            "Finding biến mất không đồng nghĩa "
            "rủi ro đã được khắc phục."
        ),
        (
            "Finding ID thay đổi có thể tạo ra "
            "một Finding biến mất và một "
            "Finding mới."
        ),
        (
            "Kết quả chỉ phản ánh phạm vi "
            "và bộ quy tắc đã kiểm toán."
        ),
        (
            "SHA-256 kiểm tra tính toàn vẹn, "
            "không xác thực độc lập nguồn gốc "
            "dữ liệu."
        ),
        (
            "Hệ thống không tự động thay đổi "
            "cấu hình AWS."
        )
    ]

    if mode == "TEST":

        limitations.append(
            "Kết quả sử dụng dữ liệu mô phỏng, "
            "không phản ánh trạng thái AWS thật."
        )

    if (
        not old_summary["outbound_complete"]
        or not new_summary["outbound_complete"]
    ):

        limitations.append(
            "Dữ liệu outbound chưa đầy đủ. "
            "Không được kết luận về toàn bộ "
            "rủi ro outbound."
        )

    if (
        old_summary["ai_overall_status"]
        != "PASS"
        or new_summary["ai_overall_status"]
        != "PASS"
    ):

        limitations.append(
            "Một hoặc cả hai phiên có nội dung "
            "AI cần xem xét hoặc không đạt. "
            "Không tự động áp dụng khuyến nghị AI."
        )

    return limitations


# ==================================================
# 9. TAO KET QUA SO SANH
# ==================================================

# Xay dung ket qua so sanh sau khi kiem tra dieu kien tuong thich.
def build_comparison(
    mode,
    old_snapshot,
    new_snapshot
):

    old_summary = old_snapshot["summary"]

    new_summary = new_snapshot["summary"]

    integrity.verify_comparable(
        old_summary,
        new_summary
    )

    engine_version = old_summary.get(
        "audit_engine_version", "2.0"
    )

    ai_validator_version = old_summary.get(
        "ai_validator_version", "2.1"
    )

    integrity.require(
        engine_version == new_summary.get(
            "audit_engine_version", "2.0"
        ),
        "Different audit engine versions"
    )

    integrity.require(
        ai_validator_version == new_summary.get(
            "ai_validator_version", "2.1"
        ),
        "Different AI validator versions"
    )

    old_findings = old_snapshot["findings"]

    new_findings = new_snapshot["findings"]

    changes = compare_findings(
        old_findings,
        new_findings
    )

    severity_comparison = (
        build_severity_comparison(
            old_findings,
            new_findings,
            changes["disappeared"],
            changes["persistent"],
            changes["new_issues"]
        )
    )

    result = {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "comparison_status": "SUCCESS",
        "integrity_check": "PASS",
        "comparability_check": "PASS",
        "compared_at_utc": utc_now(),

        "old_run": old_summary["run_id"],
        "new_run": new_summary["run_id"],

        "old_saved_at_utc": (
            old_summary["saved_at_utc"]
        ),

        "new_saved_at_utc": (
            new_summary["saved_at_utc"]
        ),

        "old_collection_id": (
            old_summary["collection_id"]
        ),

        "new_collection_id": (
            new_summary["collection_id"]
        ),

        "old_collected_at_utc": (
            old_summary["collected_at_utc"]
        ),

        "new_collected_at_utc": (
            new_summary["collected_at_utc"]
        ),

        "scope": old_summary["scope"],

        "algorithm_fingerprints": (
            old_summary["algorithm_fingerprints"]
        ),

        "old_findings_sha256": (
            old_summary["findings_sha256"]
        ),

        "new_findings_sha256": (
            new_summary["findings_sha256"]
        ),

        "old_manifest": (
            old_snapshot["manifest"]
        ),

        "new_manifest": (
            new_snapshot["manifest"]
        ),

        "old_resource_counts": (
            old_summary["resource_counts"]
        ),

        "new_resource_counts": (
            new_summary["resource_counts"]
        ),

        "old_ai_status": (
            old_summary["ai_overall_status"]
        ),

        "new_ai_status": (
            new_summary["ai_overall_status"]
        ),

        "outbound_complete": (
            old_summary["outbound_complete"]
            and new_summary["outbound_complete"]
        )
    }

    result["audit_engine_version"] = engine_version
    result["ai_validator_version"] = ai_validator_version

    # Bo sung thong ke rui ro tinh toan va ngu canh cho Engine 3.0.
    if engine_version == "3.0":

        result["calculated_severity_comparison"] = (
            build_calculated_severity_comparison(
                old_findings,
                new_findings,
                changes["disappeared"],
                changes["persistent"],
                changes["new_issues"]
            )
        )

        result["context_review_comparison"] = {
            "old": sum(
                finding["RiskClassification"]["requires_context_review"]
                for finding in old_findings
            ),
            "new": sum(
                finding["RiskClassification"]["requires_context_review"]
                for finding in new_findings
            )
        }

    result.update(changes)

    result["finding_count_change"] = (
        changes["new_total"]
        - changes["old_total"]
    )

    result["severity_comparison"] = (
        severity_comparison
    )

    result["limitations"] = build_limitations(
        mode,
        old_summary,
        new_summary
    )

    result["note"] = (
        "Disappeared không đồng nghĩa "
        "rủi ro đã được khắc phục. "
        "Cần xác minh thay đổi cấu hình."
    )

    return result


# ==================================================
# 10. HIEN THI KET QUA
# ==================================================

# Hien thi thong ke tai kiem toan tren Terminal.
def print_comparison(result, output_file):

    print("=" * 60)

    print("COMPARE AUDIT HISTORY")
    print("AUDIT ENGINE:", result["audit_engine_version"])
    print("AI VALIDATOR:", result["ai_validator_version"])

    print("=" * 60)

    print("Chế độ:", result["mode"])

    print(
        "Phiên cũ:",
        result["old_run"]
    )

    print(
        "Phiên mới:",
        result["new_run"]
    )

    print(
        "Tính toàn vẹn:",
        result["integrity_check"]
    )

    print(
        "Điều kiện so sánh:",
        result["comparability_check"]
    )

    print("-" * 60)

    print(
        "Region:",
        result["scope"]["region"]
    )

    print(
        "Account ID:",
        result["scope"]["account_id"]
        or "Không áp dụng"
    )

    print(
        "Phạm vi:",
        ", ".join(
            result["scope"]["directions"]
        )
    )

    print("-" * 60)

    print(
        "Findings trước:",
        result["old_total"]
    )

    print(
        "Findings sau:",
        result["new_total"]
    )

    print(
        "Disappeared:",
        result["disappeared_count"]
    )

    print(
        "Persistent:",
        result["persistent_count"]
    )

    print(
        "New:",
        result["new_count"]
    )

    print(
        "Thay đổi tổng Findings:",
        result["finding_count_change"]
    )

    print("-" * 60)

    print("THAY ĐỔI MỨC ĐỘ RỦI RO")

    for severity, data in (
        result["severity_comparison"].items()
    ):

        print(
            f"{severity}: "
            f"{data['old']} -> {data['new']} "
            f"({data['change']:+d})"
        )

    print("-" * 60)

    if "calculated_severity_comparison" in result:

        print("CALCULATED RISK CLASSIFICATION 3.0")

        for severity, data in (
            result["calculated_severity_comparison"].items()
        ):

            print(
                f"{severity}: "
                f"{data['old']} -> {data['new']} "
                f"({data['change']:+d})"
            )

        context = result["context_review_comparison"]

        print(
            "CONTEXT REVIEW:",
            context["old"],
            "->",
            context["new"]
        )

        print("-" * 60)

    for limitation in result["limitations"]:

        print("LƯU Ý:", limitation)

    print("-" * 60)

    print("Đã lưu:", output_file)

    print("=" * 60)


# ==================================================
# 11. THUC HIEN SO SANH
# ==================================================

# Dieu phoi toan bo quy trinh kiem chung va so sanh Snapshot.
def compare(
    mode,
    old_run_id=None,
    new_run_id=None
):

    integrity.validate_mode(mode)

    old_folder, new_folder = select_runs(
        mode,
        old_run_id,
        new_run_id
    )

    print(
        "Đang kiểm chứng Snapshot cũ..."
    )

    old_snapshot = load_verified_snapshot(
        old_folder,
        mode
    )

    print(
        "Đang kiểm chứng Snapshot mới..."
    )

    new_snapshot = load_verified_snapshot(
        new_folder,
        mode
    )

    print(
        "Đang kiểm tra điều kiện so sánh..."
    )

    integrity.verify_comparable(
        old_snapshot["summary"],
        new_snapshot["summary"]
    )

    print(
        "Đang đối chiếu Finding ID..."
    )

    result = build_comparison(
        mode,
        old_snapshot,
        new_snapshot
    )

    # Kiem tra lai hai Snapshot truoc khi
    # cong bo ket qua so sanh.

    for snapshot in [
        old_snapshot,
        new_snapshot
    ]:

        current_manifest = (
            integrity.verify_manifest(
                snapshot["folder"],
                mode
            )
        )

        integrity.require(
            current_manifest
            == snapshot["manifest"],
            "Snapshot đã thay đổi "
            "trong quá trình so sánh."
        )

    integrity.require(
        integrity.get_algorithm_fingerprints(
            result["audit_engine_version"],
            result["ai_validator_version"]
        )
        == result["algorithm_fingerprints"],
        "Thuật toán đã thay đổi "
        "trong quá trình so sánh."
    )

    output_file = (
        HISTORY_DIR
        / mode
        / "latest_comparison.json"
    )

    write_json_atomic(
        output_file,
        result
    )

    print_comparison(
        result,
        output_file
    )

    return result


# ==================================================
# 12. DIEM KHOI CHAY
# ==================================================

# Tiep nhan tham so dong lenh va khoi dong tai kiem toan.
def main():

    arguments = sys.argv[1:]

    if len(arguments) not in (0, 1, 3):

        raise ValueError(
            "Cách sử dụng: "
            "compare_audit_history.py "
            "[TEST|LIVE] "
            "[OLD_RUN_ID NEW_RUN_ID]"
        )

    mode = (
        arguments[0].upper()
        if arguments
        else "TEST"
    )

    old_run_id = (
        arguments[1]
        if len(arguments) == 3
        else None
    )

    new_run_id = (
        arguments[2]
        if len(arguments) == 3
        else None
    )

    compare(
        mode,
        old_run_id,
        new_run_id
    )


if __name__ == "__main__":

    try:

        main()

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError
    ) as error:

        print("=" * 60)

        print("COMPARE AUDIT HISTORY: FAILED")

        print("Lỗi:", error)

        print(
            "Không công bố kết quả "
            "so sánh mới."
        )

        print(
            "Kết quả so sánh cũ, nếu có, "
            "không đại diện cho lần chạy này."
        )

        print("=" * 60)

        sys.exit(1)