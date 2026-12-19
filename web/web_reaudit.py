"""Module đối chiếu dữ liệu SQL Server với Snapshot và so sánh tái kiểm toán giữa hai phiên."""

from datetime import datetime

from audit import audit_snapshot_integrity as integrity

from database.web_database import (
    get_audit_run,
    get_comparison_findings
)

from pipeline.compare_audit_history import (
    HISTORY_DIR,
    select_runs,
    load_verified_snapshot,
    make_index,
    build_comparison,
    write_json_atomic
)


# ==================================================
# DOI CHIEU SQL SERVER VOI SNAPSHOT
# ==================================================

# Doi chieu du lieu SQL Server voi Snapshot goc.
def verify_sql_snapshot(snapshot):
    """Đối chiếu toàn bộ metadata, mốc thời gian, SHA-256 và danh sách findings giữa SQL Server và Snapshot gốc.

    Args:
        snapshot (dict): Dữ liệu snapshot đã được load_verified_snapshot kiểm chứng.

    Returns:
        list[dict]: Danh sách findings lấy từ SQL Server sau khi xác nhận khớp hoàn toàn.
    """
    summary = snapshot["summary"]

    run_id = summary["run_id"]

    engine_version = summary.get(
        "audit_engine_version", "2.0"
    )

    ai_validator_version = summary.get(
        "ai_validator_version", "2.1"
    )

    run = get_audit_run(run_id)

    data = get_comparison_findings(run_id)

    # Đối chiếu các trường siêu dữ liệu chính trong bảng dbo.AuditRuns với summary.json
    expected = {
        "RunID": run_id,
        "AuditEngineVersion": engine_version,
        "AIValidatorVersion": ai_validator_version,
        "CollectionID": summary["collection_id"],
        "AccountID": summary["scope"]["account_id"],
        "Region": summary["scope"]["region"],
        "Mode": "LIVE",
        "SnapshotStatus": "COMPLETE",
        "IntegrityStatus": "PASS",
        "TotalVPCs": summary["resource_counts"]["vpcs"],
        "TotalSecurityGroups":
            summary["resource_counts"]["security_groups"],
        "TotalFindings": summary["total_findings"],
        "FindingsSHA256": summary["findings_sha256"]
    }

    for key, value in expected.items():

        if run.get(key) != value:

            raise ValueError(
                f"SQL khong khop Snapshot: {key}"
            )

    time_fields = {
        "CollectedAt": "collected_at_utc",
        "SavedAt": "saved_at_utc"
    }

    # Chuẩn hóa hậu tố 'Z' sang '+00:00' để so sánh chính xác đối tượng datetime UTC
    for sql_key, snapshot_key in time_fields.items():

        sql_time = datetime.fromisoformat(
            run[sql_key].replace("Z", "+00:00")
        )

        snapshot_time = datetime.fromisoformat(
            summary[snapshot_key].replace(
                "Z", "+00:00"
            )
        )

        if sql_time != snapshot_time:

            raise ValueError(
                f"Thoi gian khong khop: {sql_key}"
            )

    if data.get("audit_engine_version") != engine_version:
        raise ValueError(
            "SQL audit engine version mismatch"
        )

    if data.get("ai_validator_version") != ai_validator_version:
        raise ValueError(
            "SQL AI validator version mismatch"
        )

    if data["run_id"] != run_id:

        raise ValueError(
            "Run ID khong nhat quan."
        )

    if data["findings_sha256"] != summary["findings_sha256"]:

        raise ValueError(
            "Findings SHA-256 khong nhat quan."
        )

    if data["total_findings"] != summary["total_findings"]:

        raise ValueError(
            "So luong Findings khong nhat quan."
        )

    if data["severity"] != summary["severity_counts"]:

        raise ValueError(
            "Muc do rui ro khong nhat quan."
        )

    # Lập chỉ mục findings từ SQL để đối chiếu từng bản ghi với chỉ mục của snapshot
    sql_index = make_index(
        data["findings"]
    )

    if sql_index != snapshot["index"]:

        raise ValueError(
            "Noi dung Findings SQL Server "
            "khong khop Snapshot."
        )

    return data["findings"]


# ==================================================
# TAI KIEM TOAN SU DUNG SQL SERVER
# ==================================================

# So sanh hai phien sau khi kiem chung tinh toan ven.
def compare_sql(old_run_id, new_run_id, save_result=True):
    """So sánh tái kiểm toán giữa hai phiên LIVE sau khi kiểm chứng chéo cả Snapshot và SQL Server.

    Args:
        old_run_id (str): Run ID phiên cũ (baseline).
        new_run_id (str): Run ID phiên mới.
        save_result (bool): Có ghi kết quả ra latest_comparison.json hay không.

    Returns:
        dict: Kết quả so sánh biến động findings kèm thông tin kiểm chứng nguồn dữ liệu.
    """
    mode = "LIVE"

    old_folder, new_folder = select_runs(
        mode,
        old_run_id,
        new_run_id
    )

    old_snapshot = load_verified_snapshot(
        old_folder, mode
    )

    new_snapshot = load_verified_snapshot(
        new_folder, mode
    )

    integrity.verify_comparable(
        old_snapshot["summary"],
        new_snapshot["summary"]
    )

    old_summary = old_snapshot["summary"]
    new_summary = new_snapshot["summary"]

    engine_version = old_summary.get(
        "audit_engine_version", "2.0"
    )

    ai_validator_version = old_summary.get(
        "ai_validator_version", "2.1"
    )

    # Chỉ cho phép so sánh hai phiên cùng phiên bản Audit Engine và AI Validator
    if engine_version != new_summary.get(
        "audit_engine_version", "2.0"
    ):
        raise ValueError(
            "Different audit engine versions"
        )

    if ai_validator_version != new_summary.get(
        "ai_validator_version", "2.1"
    ):
        raise ValueError(
            "Different AI validator versions"
        )

    old_findings = verify_sql_snapshot(
        old_snapshot
    )

    new_findings = verify_sql_snapshot(
        new_snapshot
    )

    old_snapshot["findings"] = old_findings

    new_snapshot["findings"] = new_findings

    result = build_comparison(
        mode,
        old_snapshot,
        new_snapshot
    )

    # Kiem tra lai Snapshot truoc khi cong bo

    for snapshot in [
        old_snapshot,
        new_snapshot
    ]:

        current_manifest = integrity.verify_manifest(
            snapshot["folder"],
            mode
        )

        if current_manifest != snapshot["manifest"]:

            raise ValueError(
                "Snapshot da thay doi."
            )

    # Xác nhận dấu vân tay thuật toán không bị sửa đổi trong lúc xử lý
    if (
        integrity.get_algorithm_fingerprints(
            engine_version,
            ai_validator_version
        )
        != result["algorithm_fingerprints"]
    ):

        raise ValueError(
            "Thuat toan kiem toan da thay doi."
        )

    result.update({

        "source": "SQL_SERVER",

        "audit_engine_version": engine_version,

        "ai_validator_version": ai_validator_version,

        "snapshot_verified": True,

        "database_consistency": "PASS",

        "old_database_consistency": "PASS",

        "new_database_consistency": "PASS"
    })

    output_file = (
        HISTORY_DIR
        / mode
        / "latest_comparison.json"
    )

    if save_result:
        write_json_atomic(
        output_file,
        result
    )

    return result
