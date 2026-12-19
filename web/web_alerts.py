"""Module sinh, truy vấn và xác nhận cảnh báo bảo mật (CRITICAL/HIGH) trong SQL Server."""

import sys

from contextlib import closing
from pathlib import Path

from audit import algorithm_registry as registry
from database.database import get_connection

from database.web_database import (
    get_audit_run,
    get_comparison_findings
)

from web.web_reaudit import verify_sql_snapshot

from pipeline.compare_audit_history import (
    load_verified_snapshot
)


BASE_DIR = Path(__file__).resolve().parent.parent

HISTORY_DIR = BASE_DIR / "results" / "history" / "LIVE"

# Chi tao canh bao cho hai muc rui ro CRITICAL va HIGH.
ALERT_SEVERITIES = {
    "CRITICAL",
    "HIGH"
}


# ==================================================
# TAO CANH BAO BAO MAT
# ==================================================

# Lay muc do va diem rui ro theo phien ban Audit Engine.
def get_alert_risk(item, engine_version):
    """Trích xuất và kiểm tra mức độ nghiêm trọng (severity) cùng điểm rủi ro từ finding theo phiên bản engine."""
    if engine_version == "3.0":

        severity = item["RiskClassification"][
            "score_severity"
        ]

        score = item["RiskAssessment"]["score"]

        allowed = {
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
            "INFO"
        }

    elif engine_version == "2.0":

        severity = item["Severity"]

        score = item["RiskScore"]

        allowed = {
            "CRITICAL",
            "HIGH",
            "REVIEW",
            "INFO"
        }

    else:

        raise ValueError(
            "Unsupported audit engine version."
        )

    if severity not in allowed:

        raise ValueError(
            "Invalid alert severity."
        )

    if type(score) is not int or not 0 <= score <= 100:

        raise ValueError(
            "Invalid alert risk score."
        )

    return severity, score


# Kiem chung Snapshot va tao canh bao CRITICAL hoac HIGH chua ton tai.
def generate_alerts(run_id):
    """Kiểm chứng snapshot và dữ liệu SQL của phiên kiểm toán rồi tạo cảnh báo CRITICAL/HIGH chưa tồn tại.

    Args:
        run_id (str): Mã định danh phiên kiểm toán.

    Returns:
        dict: Thống kê tổng số finding, số cảnh báo đủ điều kiện, số tạo mới và số đã tồn tại.
    """
    run = get_audit_run(run_id)

    snapshot = load_verified_snapshot(
        HISTORY_DIR / run_id,
        "LIVE"
    )

    # Đối chiếu dữ liệu SQL Server với snapshot gốc trước khi phát sinh cảnh báo
    # Doi chieu findings trong SQL Server voi Snapshot goc.
    findings = verify_sql_snapshot(snapshot)

    engine_version = run["AuditEngineVersion"]

    validator_version = run["AIValidatorVersion"]

    if not registry.is_supported(
        engine_version,
        validator_version
    ):

        raise ValueError(
            "Unsupported audit version combination."
        )

    # Khoi tao danh sach phat hien du dieu kien tao canh bao.
    candidates = []

    critical_count = 0
    high_count = 0

    for item in findings:

        severity, score = get_alert_risk(
            item,
            engine_version
        )

        if severity == "CRITICAL":
            critical_count += 1

        elif severity == "HIGH":
            high_count += 1

        # Loc cac phat hien co muc do rui ro can canh bao.
        if severity in ALERT_SEVERITIES:
            candidates.append(item)

    # Với Engine 2.0, đối chiếu lại số lượng CRITICAL/HIGH với cột thống kê của bảng AuditRuns
    if engine_version == "2.0":

        if (
            critical_count != run["CriticalCount"]
            or high_count != run["HighCount"]
        ):

            raise ValueError(
                "Legacy alert counts are inconsistent."
            )

    expected_count = critical_count + high_count

    if len(candidates) != expected_count:

        raise ValueError(
            "So luong canh bao khong nhat quan."
        )

    created_count = 0
    existing_count = 0

    with closing(get_connection()) as connection:

        connection.autocommit = False

        try:

            with closing(connection.cursor()) as cursor:

                for item in candidates:

                    severity, risk_score = get_alert_risk(
                        item,
                        engine_version
                    )

                    finding_id = item["FindingId"]

                    service = item["Service"]

                    port = item["Port"]

                    group_id = item["GroupId"]

                    group_name = item["GroupName"]

                    sources = ", ".join(
                        item["Sources"]
                    )

                    port_text = (
                        str(port)
                        if port is not None
                        else "Tất cả"
                    )

                    title = (
                        f"[{severity}] "
                        f"{service} - Port {port_text}"
                    )

                    # Xac dinh co so danh gia rui ro theo phien ban Engine.
                    risk_basis = (
                        "Calculated risk model (PROVISIONAL)"
                        if engine_version == "3.0"
                        else "Legacy rule-based risk"
                    )

                    message = (
                        f"Audit Engine: {engine_version}\n"
                        f"AI Validator: {validator_version}\n"
                        f"Risk basis: {risk_basis}\n"
                        f"Security Group: {group_name}\n"
                        f"Group ID: {group_id}\n"
                        f"VPC ID: {item['VpcId']}\n"
                        f"Hướng: {item['Direction']}\n"
                        f"Giao thức: {item['Protocol']}\n"
                        f"Cổng: {port_text}\n"
                        f"Nguồn truy cập: {sources}\n"
                        f"Điểm rủi ro: {risk_score}/100\n"
                        f"Phát hiện: {item['Issue']}"
                    )

                    # Khóa bản ghi (UPDLOCK, HOLDLOCK) để đảm bảo idempotent, tránh chèn trùng khi chạy đồng thời
                    cursor.execute(
                        """
                        SELECT AlertID
                        FROM dbo.SecurityAlerts
                            WITH (UPDLOCK, HOLDLOCK)
                        WHERE RunID = ?
                          AND FindingID = ?
                        """,
                        (run_id, finding_id)
                    )

                    if cursor.fetchone() is not None:

                        existing_count += 1

                        continue

                    cursor.execute(
                        """
                        INSERT INTO dbo.SecurityAlerts (
                            RunID,
                            FindingID,
                            Severity,
                            AlertTitle,
                            AlertMessage,
                            Status
                        )
                        VALUES (?, ?, ?, ?, ?, 'NEW')
                        """,
                        (
                            run_id,
                            finding_id,
                            severity,
                            title,
                            message
                        )
                    )

                    # Tang bo dem sau khi chen canh bao moi.
                    created_count += 1

            connection.commit()

        except Exception:

            connection.rollback()

            raise

    return {

        "status": "SUCCESS",

        "source": "SQL_SERVER",

        "run_id": run_id,

        "total_findings": len(findings),

        "eligible_alerts": len(candidates),

        "audit_engine_version": engine_version,

        "ai_validator_version": validator_version,

        "snapshot_verified": True,

        "database_consistency": "PASS",

        "risk_basis": (
            "CALCULATED"
            if engine_version == "3.0"
            else "LEGACY"
        ),

        "critical_count": critical_count,

        "high_count": high_count,

        "created_count": created_count,

        "existing_count": existing_count
    }


# ==================================================

# ==================================================
# TRUY VAN DANH SACH CANH BAO
# ==================================================

# Truy van danh sach canh bao va thong ke trang thai.
def get_alerts():
    """Truy vấn toàn bộ cảnh báo từ SQL Server, ưu tiên trạng thái NEW và mức CRITICAL lên đầu."""
    with closing(get_connection()) as connection:

        with closing(connection.cursor()) as cursor:

            # Sắp xếp ưu tiên NEW trước ACKNOWLEDGED, CRITICAL trước HIGH, sau đó mới nhất trước
            cursor.execute("""
                SELECT
                    a.AlertID,
                    a.RunID,
                    a.FindingID,
                    a.Severity,
                    a.AlertTitle,
                    a.AlertMessage,
                    a.Status,
                    CONVERT(varchar(40), a.CreatedAt, 127),
                    CONVERT(varchar(40), a.AcknowledgedAt, 127),
                    r.AuditEngineVersion,
                    r.AIValidatorVersion
                FROM dbo.SecurityAlerts AS a
                LEFT JOIN dbo.AuditRuns AS r
                    ON a.RunID = r.RunID
                ORDER BY
                    CASE
                        WHEN a.Status = 'NEW' THEN 0
                        ELSE 1
                    END,
                    CASE
                        WHEN a.Severity = 'CRITICAL' THEN 0
                        ELSE 1
                    END,
                    a.CreatedAt DESC,
                    a.AlertID DESC
            """)

            alerts = []

            for row in cursor.fetchall():

                alerts.append({
                    "alert_id": row[0],
                    "run_id": row[1],
                    "finding_id": row[2],
                    "severity": row[3],
                    "title": row[4],
                    "message": row[5],
                    "status": row[6],
                    "created_at": row[7],
                    "acknowledged_at": row[8],
                    "audit_engine_version": row[9],
                    "ai_validator_version": row[10]
                })

    return {

        "source": "SQL_SERVER",

        "total_alerts": len(alerts),

        "critical_count": sum(
            item["severity"] == "CRITICAL"
            for item in alerts
        ),

        "high_count": sum(
            item["severity"] == "HIGH"
            for item in alerts
        ),

        "new_count": sum(
            item["status"] == "NEW"
            for item in alerts
        ),

        "acknowledged_count": sum(
            item["status"] == "ACKNOWLEDGED"
            for item in alerts
        ),

        "alerts": alerts
    }


# ==================================================
# XAC NHAN DA DOC CANH BAO
# ==================================================

# Cap nhat trang thai canh bao tu NEW sang ACKNOWLEDGED.
def acknowledge_alert(alert_id):
    """Chuyển trạng thái một cảnh báo từ NEW sang ACKNOWLEDGED theo giao dịch an toàn."""
    if type(alert_id) is not int or alert_id <= 0:

        raise ValueError(
            "Alert ID không hợp lệ."
        )

    with closing(get_connection()) as connection:

        connection.autocommit = False

        try:

            with closing(connection.cursor()) as cursor:

                # Khóa dòng cảnh báo trong transaction trước khi kiểm tra trạng thái chuyển đổi
                cursor.execute("""
                    SELECT Status
                    FROM dbo.SecurityAlerts
                        WITH (UPDLOCK, HOLDLOCK)
                    WHERE AlertID = ?
                """, (alert_id,))

                row = cursor.fetchone()

                if row is None:

                    raise ValueError(
                        "Không tìm thấy cảnh báo."
                    )

                # Kiem tra canh bao da duoc xac nhan truoc do hay chua.
                already_acknowledged = (
                    row[0] == "ACKNOWLEDGED"
                )

                if not already_acknowledged:

                    if row[0] != "NEW":

                        raise ValueError(
                            "Trạng thái cảnh báo không hợp lệ."
                        )

                    cursor.execute("""
                        UPDATE dbo.SecurityAlerts
                        SET
                            Status = 'ACKNOWLEDGED',
                            AcknowledgedAt = SYSUTCDATETIME()
                        WHERE AlertID = ?
                          AND Status = 'NEW'
                    """, (alert_id,))

                    if cursor.rowcount != 1:

                        raise RuntimeError(
                            "Không thể cập nhật cảnh báo."
                        )

            connection.commit()

        except Exception:

            connection.rollback()

            raise

    return {

        "alert_id": alert_id,

        "status": "ACKNOWLEDGED",

        "already_acknowledged": already_acknowledged
    }

# CHAY MODULE DOC LAP
# ==================================================

if __name__ == "__main__":

    try:

        if len(sys.argv) != 2:

            raise ValueError(
                "Can cung cap Run ID."
            )

        result = generate_alerts(sys.argv[1])

        print("=" * 50)
        print("AWS SECURITY ALERTS")
        print("=" * 50)

        for key, value in result.items():

            print(f"{key}: {value}")

    except Exception as error:

        print("ERROR:", error)

        raise SystemExit(1)