"""Module nhập dữ liệu Snapshot kiểm toán LIVE vào SQL Server kèm kiểm chứng tính toàn vẹn và đối soát sau khi chèn."""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import json
import re
import sys

from pathlib import Path

from database.database import get_connection
from audit import algorithm_registry as registry
from audit.audit_snapshot_integrity import verify_snapshot


BASE_DIR = Path(__file__).resolve().parent.parent
HISTORY_DIR = BASE_DIR / "results" / "history" / "LIVE"

RUN_ID_PATTERN = r"[0-9]{8}_[0-9]{6}_[0-9a-f]{8}"


# Doc du lieu Snapshot voi ma hoa UTF-8.
def read_json(path):
    """Đọc tệp JSON với mã hóa UTF-8 (hỗ trợ BOM)."""
    with open(path, "r", encoding="utf-8-sig") as file:
        return json.load(file)


# Chuyen du lieu Python thanh chuoi JSON de luu vao SQL Server.
def to_json(data):
    """Tuần tự hóa dữ liệu sang chuỗi JSON chuẩn UTF-8, không cho phép NaN/Infinity."""
    return json.dumps(
        data,
        ensure_ascii=False,
        default=str,
        allow_nan=False
    )


# Chen ban ghi bang cau lenh SQL tham so hoa.
def insert_row(cursor, table, columns, values):
    """Chèn một bản ghi vào bảng SQL Server bằng câu lệnh tham số hóa."""
    column_names = ", ".join(
        f"[{column}]" for column in columns
    )

    placeholders = ", ".join(
        "?" for _ in columns
    )

    sql = (
        f"INSERT INTO dbo.[{table}] "
        f"({column_names}) "
        f"VALUES ({placeholders})"
    )

    cursor.execute(sql, tuple(values))


# Kiem chung va nhap Snapshot vao SQL Server trong mot transaction.
def import_snapshot(folder):
    """Kiểm chứng toàn vẹn và nhập toàn bộ một Snapshot vào SQL Server trong một transaction nguyên tử.

    Args:
        folder (Path): Đường dẫn thư mục snapshot (tên thư mục là Run ID).

    Returns:
        bool: True nếu nhập mới thành công, False nếu RunID đã tồn tại trong SQL Server.
    """
    run_id = folder.name

    # Kiem chung Snapshot truoc khi nhap
    # Chi nhap du lieu sau khi Snapshot vuot qua kiem chung.
    summary = verify_snapshot(folder, "LIVE")

    engine_version = summary.get(
        "audit_engine_version", "2.0"
    )

    ai_validator_version = summary.get(
        "ai_validator_version", "2.1"
    )

    if not registry.is_supported(
        engine_version,
        ai_validator_version
    ):
        raise ValueError(
            "Unsupported engine and validator combination"
        )

    aws_data = read_json(
        folder / "aws_network_data.json"
    )

    findings = read_json(
        folder / "network_audit_results.json"
    )

    ai_data = read_json(
        folder / "ai_structured.json"
    )

    validation = read_json(
        folder / "ai_structured_validation.json"
    )

    severity = summary["severity_counts"]
    ai_counts = summary["ai_status_counts"]
    resources = summary["resource_counts"]

    # Lap chi muc ket qua kiem chung AI theo Finding ID.
    validation_index = {
        item["finding_id"]: item
        for item in validation["results"]
    }

    connection = get_connection()

    try:

        cursor = connection.cursor()

        # Tự động rollback toàn bộ transaction nếu SQL Server phát sinh lỗi runtime
        # Yeu cau SQL Server huy transaction khi gap loi runtime phu hop.
        cursor.execute("SET XACT_ABORT ON")

        # Khóa kiểm tra trùng lặp RunID trước khi bắt đầu chèn dữ liệu
        cursor.execute(
            """
            SELECT RunID
            FROM dbo.AuditRuns WITH (UPDLOCK, HOLDLOCK)
            WHERE RunID = ?
            """,
            run_id
        )

        if cursor.fetchone() is not None:

            connection.rollback()

            print("SKIP - Da ton tai:", run_id)

            return False

        # =====================================
        # 1. AUDIT RUNS
        # =====================================

        insert_row(
            cursor,
            "AuditRuns",
            [
                "RunID",
                "CollectionID",
                "AccountID",
                "Region",
                "Mode",
                "CollectedAt",
                "SavedAt",
                "TotalVPCs",
                "TotalSecurityGroups",
                "TotalFindings",
                "CriticalCount",
                "HighCount",
                "ReviewCount",
                "InfoCount",
                "AIPassCount",
                "AIReviewCount",
                "AIFailCount",
                "AIPassRate",
                "AIOverallStatus",
                "IntegrityStatus",
                "SnapshotStatus",
                "FindingsSHA256",
                "AuditEngineVersion",
                "AIValidatorVersion"
            ],
            [
                run_id,
                summary["collection_id"],
                summary["scope"]["account_id"],
                summary["scope"]["region"],
                summary["mode"],
                summary["collected_at_utc"],
                summary["saved_at_utc"],
                resources["vpcs"],
                resources["security_groups"],
                summary["total_findings"],
                severity["CRITICAL"],
                severity["HIGH"],
                severity["REVIEW"],
                severity["INFO"],
                ai_counts["PASS"],
                ai_counts["REVIEW"],
                ai_counts["FAIL"],
                summary["ai_pass_rate"],
                summary["ai_overall_status"],
                summary["integrity_check"],
                summary["snapshot_status"],
                summary["findings_sha256"],
                engine_version,
                ai_validator_version
            ]
        )

        # =====================================
        # 2. VPCS
        # =====================================

        # Luu thong tin VPC va du lieu JSON goc.
        for vpc in aws_data["vpcs"]:

            tags = {
                tag["Key"]: tag["Value"]
                for tag in vpc.get("Tags", [])
            }

            insert_row(
                cursor,
                "VPCs",
                [
                    "RunID",
                    "VpcID",
                    "VpcName",
                    "CidrBlock",
                    "State",
                    "IsDefault",
                    "RawData"
                ],
                [
                    run_id,
                    vpc["VpcId"],
                    tags.get("Name"),
                    vpc["CidrBlock"],
                    vpc["State"],
                    vpc["IsDefault"],
                    to_json(vpc)
                ]
            )

        # =====================================
        # 3. SECURITY GROUPS
        # =====================================

        # Luu Security Group cung cac quy tac inbound va outbound.
        for sg in aws_data["security_groups"]:

            insert_row(
                cursor,
                "SecurityGroups",
                [
                    "RunID",
                    "GroupID",
                    "VpcID",
                    "GroupName",
                    "Description",
                    "InboundRules",
                    "OutboundRules",
                    "RawData"
                ],
                [
                    run_id,
                    sg["GroupId"],
                    sg["VpcId"],
                    sg["GroupName"],
                    sg.get("Description"),
                    to_json(sg["IpPermissions"]),
                    to_json(sg["IpPermissionsEgress"]),
                    to_json(sg)
                ]
            )

        # =====================================
        # 4. AUDIT FINDINGS
        # =====================================

        for finding in findings:

            ground_truth_version = None
            calculated_score = None
            calculated_severity = None
            requires_review = None
            audit_details = None

            # Với Engine 3.0, trích xuất và xác thực thêm các trường điểm rủi ro và chi tiết Ground Truth v3
            if engine_version == "3.0":

                if finding["AuditEngineVersion"] != engine_version:
                    raise ValueError("Finding engine version mismatch")

                ground_truth_version = finding["GroundTruthVersion"]

                if ground_truth_version != "3.0":
                    raise ValueError("Ground Truth version mismatch")

                assessment = finding["RiskAssessment"]
                classification = finding["RiskClassification"]

                calculated_score = assessment["score"]
                calculated_severity = classification["score_severity"]
                requires_review = classification["requires_context_review"]

                if (
                    type(calculated_score) is not int
                    or not 0 <= calculated_score <= 100
                ):
                    raise ValueError("Invalid calculated risk score")

                if classification["score"] != calculated_score:
                    raise ValueError("Risk score mismatch")

                if calculated_severity not in (
                    "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
                ):
                    raise ValueError("Invalid calculated severity")

                if type(requires_review) is not bool:
                    raise ValueError("Invalid context review flag")

                # Danh sach truong mo rong cua Engine 3.0 can luu.
                detail_fields = (
                    "AuditEngineVersion",
                    "GroundTruthVersion",
                    "RuleName",
                    "DetectionEvidence",
                    "SecurityObjective",
                    "RiskPolicy",
                    "RiskAssessment",
                    "RiskClassification",
                    "PotentialImpact",
                    "RemediationSteps",
                    "VerificationCriteria",
                    "Limitations",
                    "References"
                )

                audit_details = to_json({
                    field: finding[field]
                    for field in detail_fields
                })

            insert_row(
                cursor,
                "AuditFindings",
                [
                    "RunID",
                    "FindingID",
                    "RuleID",
                    "GroupID",
                    "VpcID",
                    "Direction",
                    "Protocol",
                    "FromPort",
                    "ToPort",
                    "Port",
                    "Service",
                    "Severity",
                    "RiskScore",
                    "Sources",
                    "Issue",
                    "GroundTruthVersion",
                    "CalculatedRiskScore",
                    "CalculatedSeverity",
                    "RequiresContextReview",
                    "AuditDetails"
                ],
                [
                    run_id,
                    finding["FindingId"],
                    finding["RuleId"],
                    finding["GroupId"],
                    finding["VpcId"],
                    finding["Direction"],
                    finding["Protocol"],
                    finding["FromPort"],
                    finding["ToPort"],
                    finding["Port"],
                    finding["Service"],
                    finding["Severity"],
                    finding["RiskScore"],
                    to_json(finding["Sources"]),
                    finding["Issue"],
                    ground_truth_version,
                    calculated_score,
                    calculated_severity,
                    requires_review,
                    audit_details
                ]
            )

        # =====================================
        # 5. AI ANALYSES
        # =====================================

        # Luu noi dung phan tich AI kem trang thai kiem chung.
        for analysis in ai_data["analyses"]:

            finding_id = analysis["finding_id"]

            check = validation_index[finding_id]

            insert_row(
                cursor,
                "AIAnalyses",
                [
                    "RunID",
                    "FindingID",
                    "ModelName",
                    "Cause",
                    "Risk",
                    "Recommendation",
                    "ValidationStatus",
                    "ValidationReasons"
                ],
                [
                    run_id,
                    finding_id,
                    ai_data["model"],
                    analysis["cause"],
                    analysis["risk"],
                    analysis["recommendation"],
                    check["status"],
                    to_json(check["reasons"])
                ]
            )

        # =====================================
        # KIEM TRA SO LUONG TRUOC KHI COMMIT
        # =====================================

        # Xac dinh so luong ban ghi mong doi truoc khi commit.
        expected_counts = {
            "AuditRuns": 1,
            "VPCs": resources["vpcs"],
            "SecurityGroups": resources["security_groups"],
            "AuditFindings": summary["total_findings"],
            "AIAnalyses": summary["total_findings"]
        }

        for table, expected in expected_counts.items():

            cursor.execute(
                f"SELECT COUNT(*) FROM dbo.[{table}] "
                "WHERE RunID = ?",
                run_id
            )

            actual = cursor.fetchone()[0]

            if actual != expected:

                raise ValueError(
                    f"{table}: expected={expected}, "
                    f"actual={actual}"
                )

        # Đọc lại metadata phiên bản và AuditDetails từ SQL để xác nhận không bị sai lệch/cắt xén trước khi commit
        cursor.execute(
            """
            SELECT
                AuditEngineVersion,
                AIValidatorVersion
            FROM dbo.AuditRuns
            WHERE RunID = ?
            """,
            run_id
        )

        stored_versions = cursor.fetchone()

        if stored_versions is None:
            raise ValueError("Stored audit run not found")

        if tuple(stored_versions) != (
            engine_version,
            ai_validator_version
        ):
            raise ValueError("Stored engine or validator version mismatch")

        cursor.execute(
            """
            SELECT
                FindingID,
                GroundTruthVersion,
                CalculatedRiskScore,
                CalculatedSeverity,
                RequiresContextReview,
                AuditDetails
            FROM dbo.AuditFindings
            WHERE RunID = ?
            """,
            run_id
        )

        stored = {
            row[0].strip(): row
            for row in cursor.fetchall()
        }

        for finding in findings:

            row = stored[finding["FindingId"]]

            if engine_version == "3.0":

                expected = (
                    finding["GroundTruthVersion"],
                    finding["RiskAssessment"]["score"],
                    finding["RiskClassification"]["score_severity"],
                    finding["RiskClassification"]["requires_context_review"]
                )

                if tuple(row[1:5]) != expected:
                    raise ValueError("Stored risk data mismatch")

                details = json.loads(row[5])

                expected_details = {
                    field: finding[field]
                    for field in detail_fields
                }

                if details != expected_details:
                    raise ValueError("Stored audit details mismatch")

            else:

                if any(value is not None for value in row[1:]):
                    raise ValueError("Legacy finding data mismatch")

        # Xac nhan transaction sau khi hoan tat cac buoc doi soat.
        connection.commit()

        print("ENGINE VERSION:", engine_version)
        print("AI VALIDATOR VERSION:", ai_validator_version)
        print("STORED VERSION METADATA: PASS")
        print("STORED AUDIT DETAILS: PASS")
        print("SUCCESS:", run_id)
        print("  VPCs:", resources["vpcs"])
        print("  Security Groups:", resources["security_groups"])
        print("  Findings:", len(findings))
        print("  AI Analyses:", len(ai_data["analyses"]))

        return True

    except Exception:

        connection.rollback()

        raise

    finally:

        connection.close()


# Quet lich su va nhap cac Snapshot chua ton tai trong co so du lieu.
def main():
    """Quét thư mục HISTORY_DIR và nhập toàn bộ các Snapshot chuẩn 2.0 chưa có trong SQL Server."""
    imported = 0
    skipped = 0
    failed = 0
    legacy = 0

    print("=" * 55)
    print("IMPORT AWS SNAPSHOTS TO SQL SERVER")
    print("=" * 55)

    for folder in sorted(HISTORY_DIR.iterdir()):

        if not folder.is_dir() or folder.is_symlink():
            continue

        if not re.fullmatch(RUN_ID_PATTERN, folder.name):
            continue

        try:

            summary = read_json(folder / "summary.json")

            if summary.get("schema_version") != "2.0":

                legacy += 1

                print("LEGACY - Bo qua:", folder.name)

                continue

            if import_snapshot(folder):
                imported += 1
            else:
                skipped += 1

        except Exception as error:

            failed += 1

            print("ERROR:", folder.name)
            print("  ", error)

    print("=" * 55)
    print("Imported:", imported)
    print("Skipped:", skipped)
    print("Legacy:", legacy)
    print("Failed:", failed)
    print("=" * 55)

    return 1 if failed else 0


if __name__ == "__main__":

    sys.exit(main())
