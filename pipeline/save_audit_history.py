import json
import shutil
import sys
import tempfile
import uuid

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit import algorithm_registry as registry
from audit import audit_snapshot_integrity as integrity
import reporting.generate_structured_report as report


BASE_DIR = Path(__file__).resolve().parent.parent

RESULTS_DIR = BASE_DIR / "results"

HISTORY_DIR = RESULTS_DIR / "history"

SCHEMA_VERSION = "2.0"


# ==================================================
# 1. CAU HINH FILE DAU VAO
# ==================================================

# Xac dinh cac file dau vao theo che do TEST hoac LIVE.
def get_source_files(mode):

    integrity.validate_mode(mode)

    folder = RESULTS_DIR / mode.lower()

    if mode == "TEST":

        raw_file = (
            BASE_DIR / "aws_network_pipeline_input.json"
        )

        findings_file = (
            BASE_DIR / "network_audit_test_results.json"
        )

    else:

        raw_file = (
            folder / "aws_network_data.json"
        )

        findings_file = (
            folder / "network_audit_results.json"
        )

    return {
        integrity.RAW_FILES[mode]: raw_file,

        integrity.FINDINGS_FILES[mode]: findings_file,

        "ai_structured.json": (
            folder / "ai_structured.json"
        ),

        "ai_structured_validation.json": (
            folder / "ai_structured_validation.json"
        )
    }


# ==================================================
# 2. TAO RUN ID
# ==================================================

# Lay thoi gian UTC.
def utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat()


# Tao ma dinh danh duy nhat cho phien kiem toan.
def create_run_id():

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S")

    unique_id = uuid.uuid4().hex[:8]

    return f"{timestamp}_{unique_id}"


# ==================================================
# 3. KIEM TRA FILE DAU VAO
# ==================================================

# Kiem tra su ton tai va tinh hop le cua file.
def validate_source_files(files):

    for name, path in files.items():

        integrity.require(
            path.is_file(),
            f"Không tìm thấy file: {path}"
        )

        integrity.require(
            not path.is_symlink(),
            f"Không hỗ trợ file liên kết: {path}"
        )

        integrity.require(
            path.stat().st_size > 0,
            f"File đầu vào rỗng: {name}"
        )


# Tinh ma bam SHA-256 cua cac file nguon.
def get_source_hashes(files):

    return {
        name: integrity.sha256_file(path)
        for name, path in files.items()
    }


# ==================================================
# 4. SAO CHEP DU LIEU SNAPSHOT
# ==================================================

# Sao chep va doi chieu tinh toan ven du lieu.
def copy_snapshot_files(files, destination):

    destination = Path(destination)

    validate_source_files(files)

    hashes_before = get_source_hashes(files)

    for name, source in files.items():

        target = destination / name

        shutil.copy2(
            source,
            target
        )

        integrity.require(
            integrity.sha256_file(target)
            == hashes_before[name],
            f"File sao chép không nhất quán: {name}"
        )

    hashes_after = get_source_hashes(files)

    integrity.require(
        hashes_before == hashes_after,
        "Dữ liệu nguồn thay đổi trong lúc sao chép."
    )

    return hashes_before


# ==================================================
# 5. TAO BAO CAO TU DU LIEU SNAPSHOT
# ==================================================

# Tao bao cao tu du lieu Snapshot.
def generate_snapshot_report(snapshot, mode):

    integrity.validate_mode(mode)

    snapshot = Path(snapshot)

    with tempfile.TemporaryDirectory(
        prefix="aws_audit_report_"
    ) as temporary:

        workspace = Path(temporary)

        report_folder = (
            workspace / "results" / mode.lower()
        )

        report_folder.mkdir(
            parents=True,
            exist_ok=True
        )

        findings_name = (
            integrity.FINDINGS_FILES[mode]
        )

        if mode == "TEST":

            findings_target = (
                workspace / findings_name
            )

        else:

            findings_target = (
                report_folder / findings_name
            )

        shutil.copy2(
            snapshot / findings_name,
            findings_target
        )

        for name in [
            "ai_structured.json",
            "ai_structured_validation.json"
        ]:

            shutil.copy2(
                snapshot / name,
                report_folder / name
            )

        # Chuyen BASE_DIR tam thoi de module bao cao
        # chi doc du lieu trong workspace.

        with patch.object(
            report,
            "BASE_DIR",
            workspace
        ):

            generated_file = report.generate_report(
                mode
            )

        generated_file = Path(
            generated_file
        )

        expected_file = (
            report_folder
            / "structured_security_report.html"
        )

        integrity.require(
            generated_file.resolve()
            == expected_file.resolve(),
            "Đường dẫn báo cáo không hợp lệ."
        )

        integrity.require(
            generated_file.is_file()
            and generated_file.stat().st_size > 0,
            "Không tạo được báo cáo Snapshot."
        )

        html_content = generated_file.read_text(
            encoding="utf-8"
        )

        findings_hash = integrity.sha256_file(
            snapshot / findings_name
        )

        integrity.require(
            findings_hash in html_content,
            "Báo cáo không chứa SHA-256 của Findings."
        )

        target = (
            snapshot
            / "structured_security_report.html"
        )

        shutil.copy2(
            generated_file,
            target
        )

        integrity.require(
            integrity.sha256_file(target)
            == integrity.sha256_file(generated_file),
            "Báo cáo sao chép không nhất quán."
        )

    return target


# ==================================================
# 6. TAO SUMMARY
# ==================================================

# Tao metadata tong hop cua phien kiem toan.
def create_summary(
    snapshot,
    mode,
    run_id,
    inspected
):

    snapshot = Path(snapshot)

    summary = dict(inspected)

    summary.update({

        "run_id": run_id,

        "saved_at_utc": utc_now(),

        "snapshot_status": "COMPLETE",

        "report_version": "2.0",

        "report_generated_from_snapshot": True,

        "files": sorted(
            integrity.expected_snapshot_files(mode)
            | {integrity.MANIFEST_NAME}
        ),

        "limitations": [

            (
                "SHA-256 kiểm tra tính nhất quán "
                "dữ liệu, không thay thế chữ ký số."
            ),

            (
                "Kết quả kiểm chứng AI không bảo đảm "
                "nội dung chính xác tuyệt đối."
            ),

            (
                "Phát hiện biến mất không đồng nghĩa "
                "rủi ro đã được khắc phục."
            ),

            (
                "Snapshot không chứng minh khả năng "
                "truy cập thực tế từ Internet."
            )
        ]
    })

    if mode == "TEST":

        summary["limitations"].append(
            "Dữ liệu TEST là dữ liệu mô phỏng, "
            "không đại diện cho AWS thực tế."
        )

    if not inspected["outbound_complete"]:

        summary["limitations"].append(
            "Dữ liệu outbound chưa đầy đủ. "
            "Không kết luận về toàn bộ rủi ro outbound."
        )

    summary_file = snapshot / "summary.json"

    temporary = snapshot / "summary.json.tmp"

    try:

        temporary.write_text(

            json.dumps(
                summary,
                ensure_ascii=False,
                indent=4,
                allow_nan=False
            ),

            encoding="utf-8"
        )

        temporary.replace(
            summary_file
        )

    finally:

        temporary.unlink(
            missing_ok=True
        )

    return summary


# ==================================================
# 7. HIEN THI KET QUA
# ==================================================

# Hien thi ket qua luu lich su.
def print_summary(summary, destination):

    severity = summary["severity_counts"]

    ai = summary["ai_status_counts"]

    scope = summary["scope"]

    resources = summary["resource_counts"]

    print("=" * 60)

    print("AUDIT HISTORY")
    print(
        "AUDIT ENGINE:",
        summary.get("audit_engine_version", "2.0")
    )

    print(
        "AI VALIDATOR:",
        summary.get("ai_validator_version", "2.1")
    )

    print("=" * 60)

    print("Chế độ:", summary["mode"])

    print("Run ID:", summary["run_id"])

    print(
        "Thời gian lưu UTC:",
        summary["saved_at_utc"]
    )

    print(
        "Trạng thái Snapshot:",
        summary["snapshot_status"]
    )

    print(
        "Tính toàn vẹn:",
        summary["integrity_check"]
    )

    print("-" * 60)

    print("Region:", scope["region"])

    print(
        "Account ID:",
        scope["account_id"]
        or "Không áp dụng"
    )

    print("Số VPC:", resources["vpcs"])

    print(
        "Số Security Group:",
        resources["security_groups"]
    )

    print(
        "Phạm vi:",
        ", ".join(scope["directions"])
    )

    print("-" * 60)

    print(
        "Tổng số phát hiện:",
        summary["total_findings"]
    )

    print("CRITICAL:", severity["CRITICAL"])

    print("HIGH:", severity["HIGH"])

    print("REVIEW:", severity["REVIEW"])

    print("INFO:", severity["INFO"])

    print("-" * 60)

    print("AI PASS:", ai["PASS"])

    print("AI REVIEW:", ai["REVIEW"])

    print("AI FAIL:", ai["FAIL"])

    print(
        "Tỷ lệ kiểm chứng AI:",
        f'{summary["ai_pass_rate"]:.2f}%'
    )

    print(
        "Kết luận AI:",
        summary["ai_overall_status"]
    )

    print("-" * 60)

    print(
        "Số file Snapshot:",
        len(summary["files"])
    )

    print("SHA-256 Manifest: PASS")

    if not summary["outbound_complete"]:

        print(
            "CẢNH BÁO: Dữ liệu outbound "
            "chưa đầy đủ."
        )

    if summary["ai_overall_status"] != "PASS":

        print(
            "CẢNH BÁO: Nội dung AI cần được "
            "kiểm tra trước khi áp dụng."
        )

    print("-" * 60)

    print(
        "Đã lưu lịch sử tại:",
        destination
    )

    print("=" * 60)


# ==================================================
# 8. HAM LUU LICH SU CHINH
# ==================================================

# Luu va kiem chung Snapshot truoc khi cong bo.
def save_history(
    mode,
    engine_version="2.0",
    ai_validator_version="2.1"
):

    integrity.validate_mode(mode)

    integrity.require(
        engine_version in registry.ENGINE_VERSIONS,
        "Unsupported audit engine version."
    )

    integrity.require(
        registry.is_supported(engine_version, ai_validator_version),
        "Unsupported engine and validator combination."
    )

    files = get_source_files(mode)

    validate_source_files(files)

    history_folder = HISTORY_DIR / mode

    history_folder.mkdir(
        parents=True,
        exist_ok=True
    )

    run_id = create_run_id()

    destination = history_folder / run_id

    integrity.require(
        not destination.exists(),
        "Run ID đã tồn tại."
    )

    # Thu muc staging nam cung filesystem
    # voi thu muc lich su chinh thuc.

    staging_root = Path(

        tempfile.mkdtemp(

            prefix=".staging_",

            dir=history_folder
        )
    )

    staging = staging_root / run_id

    try:

        staging.mkdir()

        print(
            "Đang sao chép dữ liệu kiểm toán..."
        )

        source_hashes = copy_snapshot_files(
            files,
            staging
        )

        print(
            "Đang kiểm chứng dữ liệu Snapshot..."
        )

        inspected = integrity.inspect_snapshot_data(
            staging,
            mode,
            engine_version=engine_version,
            ai_validator_version=ai_validator_version
        )

        print(
            "Đang tạo báo cáo từ Snapshot..."
        )

        generate_snapshot_report(
            staging,
            mode
        )

        # Kiem tra lai cac file du lieu
        # sau qua trinh tao bao cao.

        for name, expected_hash in (
            source_hashes.items()
        ):

            integrity.require(
                integrity.sha256_file(
                    staging / name
                ) == expected_hash,

                f"Dữ liệu Snapshot đã thay đổi: {name}"
            )

        print(
            "Đang tạo metadata phiên kiểm toán..."
        )

        create_summary(
            staging,
            mode,
            run_id,
            inspected
        )

        print(
            "Đang tạo SHA-256 Manifest..."
        )

        integrity.create_manifest(
            staging,
            mode
        )

        print(
            "Đang kiểm chứng Snapshot hoàn chỉnh..."
        )

        verified = integrity.verify_snapshot(
            staging,
            mode
        )

        integrity.require(
            get_source_hashes(files)
            == source_hashes,

            "Dữ liệu nguồn đã thay đổi "
            "trong quá trình lưu lịch sử."
        )

        integrity.require(
            not destination.exists(),
            "Thư mục lịch sử đã tồn tại."
        )

        # Cong bo Snapshot sau khi hoan tat
        # tat ca cac buoc kiem chung.

        staging.rename(
            destination
        )

    finally:

        shutil.rmtree(
            staging_root,
            ignore_errors=True
        )

    print_summary(
        verified,
        destination
    )

    return destination


# ==================================================
# 9. DIEM KHOI CHAY CHUONG TRINH
# ==================================================

if __name__ == "__main__":

    try:

        mode = (

            sys.argv[1].upper()

            if len(sys.argv) > 1

            else "TEST"
        )

        engine_version = (
            sys.argv[2]
            if len(sys.argv) > 2
            else "2.0"
        )

        ai_validator_version = (
            sys.argv[3]
            if len(sys.argv) > 3
            else "2.1"
        )

        if len(sys.argv) > 4:
            raise ValueError("Too many arguments.")

        save_history(
            mode,
            engine_version=engine_version,
            ai_validator_version=ai_validator_version
        )

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError
    ) as error:

        print("=" * 60)

        print("LỖI LƯU LỊCH SỬ KIỂM TOÁN")

        print(error)

        print(
            "Không công bố Snapshot mới "
            "nếu chưa hoàn thành kiểm chứng."
        )

        print("=" * 60)

        sys.exit(1)