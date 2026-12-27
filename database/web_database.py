"""Module truy vấn dữ liệu kiểm toán từ SQL Server phục vụ giao diện web và kiểm chứng nhất quán."""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import re
import json

from contextlib import closing

from audit import algorithm_registry as registry
from database.database import get_connection


RUN_ID_PATTERN = re.compile(
    r"[0-9]{8}_[0-9]{6}_[0-9a-f]{8}"
)


# ==================================================
# TRUY VAN SQL SERVER
# ==================================================

# Thuc thi truy van SQL tham so hoa va chuyen ket qua thanh danh sach dictionary.
def query_rows(sql, params=()):
    """Thực thi câu truy vấn SELECT tham số hóa và trả về danh sách dict theo tên cột."""
    with closing(get_connection()) as connection:

        with closing(connection.cursor()) as cursor:

            cursor.execute(sql, tuple(params))

            columns = [
                column[0]
                for column in cursor.description
            ]

            return [
                dict(zip(columns, row))
                for row in cursor.fetchall()
            ]


# ==================================================
# KIEM TRA RUN ID
# ==================================================

# Kiem tra dinh dang ma phien kiem toan.
def validate_run_id(run_id):
    """Kiểm tra Run ID khớp định dạng chuẩn YYYYMMDD_HHMMSS_xxxxxxxx."""
    if (
        not isinstance(run_id, str)
        or not RUN_ID_PATTERN.fullmatch(run_id)
    ):

        raise ValueError(
            "Run ID không hợp lệ."
        )


# ==================================================
# DOC THONG TIN PHIEN KIEM TOAN
# ==================================================

# Doc metadata va kiem tra trang thai phien kiem toan trong SQL Server.
def get_audit_run(run_id):
    """Truy vấn metadata một phiên kiểm toán LIVE từ dbo.AuditRuns và kiểm tra trạng thái đạt chuẩn."""
    validate_run_id(run_id)

    # Định dạng ngày giờ ISO-8601 (style 127) để đồng nhất khi so sánh với Snapshot JSON
    rows = query_rows(
        """
        SELECT
            RunID,
            CollectionID,
            AccountID,
            Region,
            Mode,

            CONVERT(
                varchar(40), CollectedAt, 127
            ) AS CollectedAt,

            CONVERT(
                varchar(40), SavedAt, 127
            ) AS SavedAt,

            TotalVPCs,
            TotalSecurityGroups,
            TotalFindings,
            CriticalCount,
            HighCount,
            ReviewCount,
            InfoCount,
            AIPassCount,
            AIReviewCount,
            AIFailCount,
            AIPassRate,
            AIOverallStatus,
            IntegrityStatus,
            SnapshotStatus,
            FindingsSHA256,
            AuditEngineVersion,
            AIValidatorVersion

        FROM dbo.AuditRuns

        WHERE RunID = ?
          AND Mode = 'LIVE'
        """,
        (run_id,)
    )

    if len(rows) != 1:

        raise ValueError(
            "Không tìm thấy phiên kiểm toán "
            "trong SQL Server."
        )

    run = rows[0]

    versions = (
        run["AuditEngineVersion"],
        run["AIValidatorVersion"]
    )

    if versions not in registry.SUPPORTED_COMBINATIONS:
        raise ValueError(
            "Unsupported engine and validator combination"
        )

    if (
        run["IntegrityStatus"] != "PASS"
        or run["SnapshotStatus"] != "COMPLETE"
    ):

        raise ValueError(
            "Phiên kiểm toán chưa đạt yêu cầu."
        )

    return run


# ==================================================
# DU LIEU DASHBOARD
# ==================================================

# Tong hop tai nguyen, muc rui ro va ket qua AI cho Dashboard.
def get_dashboard_data(run_id):
    """Tổng hợp số liệu tài nguyên, mức độ rủi ro và thống kê AI cho trang Dashboard."""
    run = get_audit_run(run_id)

    severity = {
        "CRITICAL": run["CriticalCount"],
        "HIGH": run["HighCount"],
        "REVIEW": run["ReviewCount"],
        "INFO": run["InfoCount"]
    }

    if sum(severity.values()) != run["TotalFindings"]:

        raise ValueError(
            "Số lượng phát hiện không nhất quán."
        )

    ai_total = (
        run["AIPassCount"]
        + run["AIReviewCount"]
        + run["AIFailCount"]
    )

    if ai_total != run["TotalFindings"]:

        raise ValueError(
            "Số lượng phân tích AI không nhất quán."
        )

    # Khoi tao thong ke rui ro mo rong cho Engine 3.0.
    calculated_severity = None
    context_review_count = None
    risk_score_average = None
    risk_score_max = None

    # Với Engine 3.0, tổng hợp thêm phân bố CalculatedSeverity và điểm rủi ro từ AuditFindings
    if run["AuditEngineVersion"] == "3.0":

        rows = query_rows(
            """
            SELECT
                CalculatedRiskScore,
                CalculatedSeverity,
                RequiresContextReview
            FROM dbo.AuditFindings
            WHERE RunID = ?
            """,
            (run_id,)
        )

        if len(rows) != run["TotalFindings"]:
            raise ValueError(
                "Calculated finding count mismatch"
            )

        calculated_severity = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }

        context_review_count = 0
        # Luu cac diem rui ro de tinh trung binh va gia tri lon nhat.
        scores = []

        for row in rows:

            score = row["CalculatedRiskScore"]
            level = row["CalculatedSeverity"]
            review = row["RequiresContextReview"]

            if (
                type(score) is not int
                or not 0 <= score <= 100
            ):
                raise ValueError(
                    "Invalid calculated risk score"
                )

            if level not in calculated_severity:
                raise ValueError(
                    "Invalid calculated severity"
                )

            if review not in (True, False):
                raise ValueError(
                    "Invalid context review status"
                )

            calculated_severity[level] += 1
            context_review_count += int(review)
            scores.append(score)

        if sum(calculated_severity.values()) != run["TotalFindings"]:
            raise ValueError(
                "Calculated severity count mismatch"
            )

        if scores:
            risk_score_average = round(
                sum(scores) / len(scores), 2
            )
            risk_score_max = max(scores)

    return {

        "mode": "LIVE",

        "source": "SQL_SERVER",

        "run_id": run["RunID"],

        "audit_engine_version": run["AuditEngineVersion"],
        "ai_validator_version": run["AIValidatorVersion"],

        "region": run["Region"],

        "collected_at": run["CollectedAt"],

        "integrity": run["IntegrityStatus"],

        "resources": {

            "vpcs": run["TotalVPCs"],

            "security_groups":
                run["TotalSecurityGroups"]
        },

        "audit": {

            "total_findings":
                run["TotalFindings"],

            "severity": severity,

            "calculated_severity":
                calculated_severity,

            "context_review_count":
                context_review_count,

            "risk_score_average":
                risk_score_average,

            "risk_score_max":
                risk_score_max
        },

        "ai": {

            "pass": run["AIPassCount"],

            "review": run["AIReviewCount"],

            "fail": run["AIFailCount"],

            "pass_rate": float(
                run["AIPassRate"]
            ),

            "overall_status":
                run["AIOverallStatus"]
        }
    }

# ==================================================
# DU LIEU TAI NGUYEN AWS
# ==================================================

# Doc va kiem tra tinh nhat quan cua VPC va Security Group.
def get_resources_data(run_id):

    run = get_audit_run(run_id)

    vpc_rows = query_rows(
        """
        SELECT VpcID, RawData
        FROM dbo.VPCs
        WHERE RunID = ?
        ORDER BY VpcID
        """,
        (run_id,)
    )

    sg_rows = query_rows(
        """
        SELECT GroupID, VpcID, RawData
        FROM dbo.SecurityGroups
        WHERE RunID = ?
        ORDER BY GroupID
        """,
        (run_id,)
    )

    vpcs = []

    for row in vpc_rows:

        item = json.loads(row["RawData"])

        if item["VpcId"] != row["VpcID"]:

            raise ValueError(
                "VpcID không nhất quán."
            )

        vpcs.append(item)

    security_groups = []

    for row in sg_rows:

        item = json.loads(row["RawData"])

        if (
            item["GroupId"] != row["GroupID"]
            or item["VpcId"] != row["VpcID"]
        ):

            raise ValueError(
                "Security Group không nhất quán."
            )

        security_groups.append(item)

    if len(vpcs) != run["TotalVPCs"]:

        raise ValueError(
            "Số lượng VPC không nhất quán."
        )

    if len(security_groups) != run["TotalSecurityGroups"]:

        raise ValueError(
            "Số lượng Security Group không nhất quán."
        )

    # Lap tap hop VPC ID de kiem tra quan he voi Security Group.
    vpc_ids = {
        item["VpcId"]
        for item in vpcs
    }

    for item in security_groups:

        if item["VpcId"] not in vpc_ids:

            raise ValueError(
                "Security Group không thuộc VPC "
                "trong phiên kiểm toán."
            )

    return {

        "mode": "LIVE",

        "source": "SQL_SERVER",

        "run_id": run["RunID"],

        "audit_engine_version": run["AuditEngineVersion"],
        "ai_validator_version": run["AIValidatorVersion"],

        "region": run["Region"],

        "collected_at": run["CollectedAt"],

        "integrity": run["IntegrityStatus"],

        "total_vpcs": len(vpcs),

        "total_security_groups": len(
            security_groups
        ),

        "vpcs": vpcs,

        "security_groups": security_groups
    }
# ==================================================
# DU LIEU PHAT HIEN BAO MAT VA CHAN DOAN AI
# ==================================================

# Ket hop phat hien bao mat voi ket qua chan doan va kiem chung AI.
def get_findings_data(run_id):

    import json

    run = get_audit_run(run_id)

    rows = query_rows(
        """
        SELECT
            f.FindingID,
            f.RuleID,
            f.GroupID,
            s.GroupName,
            f.VpcID,
            f.Direction,
            f.Protocol,
            f.Port,
            f.FromPort,
            f.ToPort,
            f.Service,
            f.Severity,
            f.RiskScore,
            f.Sources,
            f.Issue,
            f.GroundTruthVersion,
            f.CalculatedRiskScore,
            f.CalculatedSeverity,
            f.RequiresContextReview,
            f.AuditDetails,

            a.ModelName,
            a.Cause,
            a.Risk,
            a.Recommendation,
            a.ValidationStatus,
            a.ValidationReasons

        FROM dbo.AuditFindings AS f

        INNER JOIN dbo.SecurityGroups AS s
            ON f.RunID = s.RunID
            AND f.GroupID = s.GroupID

        INNER JOIN dbo.AIAnalyses AS a
            ON f.RunID = a.RunID
            AND f.FindingID = a.FindingID

        WHERE f.RunID = ?

        ORDER BY
            f.RiskScore DESC,
            f.GroupID,
            f.FindingID
        """,
        (run_id,)
    )

    if len(rows) != run["TotalFindings"]:

        raise ValueError(
            "So luong phat hien SQL Server "
            "khong nhat quan."
        )

    results = []
    # Theo doi Finding ID de phat hien ban ghi trung lap.
    finding_ids = set()
    models = set()

    status_counts = {
        "PASS": 0,
        "REVIEW": 0,
        "FAIL": 0
    }

    for row in rows:

        finding_id = row["FindingID"]

        if finding_id in finding_ids:
            raise ValueError("Finding ID bi trung lap.")

        finding_ids.add(finding_id)

        models.add(row["ModelName"])

        status = row["ValidationStatus"]

        if status not in status_counts:
            raise ValueError(
                "Trang thai kiem chung AI khong hop le."
            )

        status_counts[status] += 1

        sources = json.loads(row["Sources"])

        reasons = json.loads(
            row["ValidationReasons"]
        )

        if not isinstance(sources, list):
            raise ValueError("Sources khong hop le.")

        if not isinstance(reasons, list):
            raise ValueError(
                "ValidationReasons khong hop le."
            )

        ground_truth_version = row["GroundTruthVersion"]
        calculated_score = row["CalculatedRiskScore"]
        calculated_severity = row["CalculatedSeverity"]
        context_review = row["RequiresContextReview"]
        audit_details = None

        if run["AuditEngineVersion"] == "3.0":

            if ground_truth_version != "3.0":
                raise ValueError(
                    "Invalid Ground Truth version"
                )

            if (
                type(calculated_score) is not int
                or not 0 <= calculated_score <= 100
            ):
                raise ValueError(
                    "Invalid calculated risk score"
                )

            if calculated_severity not in (
                "CRITICAL", "HIGH", "MEDIUM",
                "LOW", "INFO"
            ):
                raise ValueError(
                    "Invalid calculated severity"
                )

            if context_review not in (True, False):
                raise ValueError(
                    "Invalid context review status"
                )

            if not row["AuditDetails"]:
                raise ValueError(
                    "Missing audit details"
                )

            audit_details = json.loads(
                row["AuditDetails"]
            )

            if not isinstance(audit_details, dict):
                raise ValueError(
                    "Invalid audit details structure"
                )

            context_review = bool(context_review)

        elif run["AuditEngineVersion"] == "2.0":

            if any(value is not None for value in (
                ground_truth_version,
                calculated_score,
                calculated_severity,
                context_review,
                row["AuditDetails"]
            )):
                raise ValueError(
                    "Unexpected Engine 3.0 data in legacy run"
                )

        results.append({

            "finding_id": finding_id,

            "rule_id": row["RuleID"],

            "group_id": row["GroupID"],

            "group_name": row["GroupName"],

            "vpc_id": row["VpcID"],

            "direction": row["Direction"],

            "protocol": row["Protocol"],

            "port": row["Port"],

            "from_port": row["FromPort"],

            "to_port": row["ToPort"],

            "service": row["Service"],

            "severity": row["Severity"],

            "risk_score": row["RiskScore"],

            "ground_truth_version": ground_truth_version,

            "calculated_risk_score": calculated_score,

            "calculated_severity": calculated_severity,

            "requires_context_review": context_review,

            "audit_details": audit_details,

            "sources": sources,

            "issue": row["Issue"],

            "ai": {

                "cause": row["Cause"],

                "risk": row["Risk"],

                "recommendation":
                    row["Recommendation"],

                "status": status,

                "reasons": reasons
            }
        })

    expected_counts = {
        "PASS": run["AIPassCount"],
        "REVIEW": run["AIReviewCount"],
        "FAIL": run["AIFailCount"]
    }

    if status_counts != expected_counts:

        raise ValueError(
            "Ket qua kiem chung AI khong nhat quan."
        )

    if len(models) > 1:

        raise ValueError(
            "Phat hien nhieu mo hinh AI "
            "trong cung mot phien."
        )

    return {

        "mode": "LIVE",

        "source": "SQL_SERVER",

        "run_id": run["RunID"],

        "audit_engine_version": run["AuditEngineVersion"],
        "ai_validator_version": run["AIValidatorVersion"],

        "integrity": run["IntegrityStatus"],

        "model": next(iter(models), None),

        "total_findings": len(results),

        "ai_pass": status_counts["PASS"],

        "ai_review": status_counts["REVIEW"],

        "ai_fail": status_counts["FAIL"],

        "ai_pass_rate": float(
            run["AIPassRate"]
        ),

        "findings": results
    }
# ==================================================
# LICH SU KIEM TOAN TU SQL SERVER
# ==================================================

# Lay danh sach lich su kiem toan LIVE tu SQL Server.
def get_history_data():

    rows = query_rows(
        """
        SELECT RunID
        FROM dbo.AuditRuns
        WHERE Mode = 'LIVE'
        ORDER BY SavedAt DESC, RunID DESC
        """
    )

    snapshots = []

    for row in rows:

        run = get_audit_run(row["RunID"])

        snapshots.append({

            "run_id": run["RunID"],

        "audit_engine_version": run["AuditEngineVersion"],
        "ai_validator_version": run["AIValidatorVersion"],

            "source": "SQL_SERVER",

            "schema_version": "2.0",

            "snapshot_status": run["SnapshotStatus"],

            "integrity": run["IntegrityStatus"],

            "region": run["Region"],

            "saved_at": run["SavedAt"],

            "collected_at": run["CollectedAt"],

            "total_vpcs": run["TotalVPCs"],

            "total_security_groups":
                run["TotalSecurityGroups"],

            "total_findings": run["TotalFindings"],

            "severity": {

                "CRITICAL": run["CriticalCount"],
                "HIGH": run["HighCount"],
                "REVIEW": run["ReviewCount"],
                "INFO": run["InfoCount"]
            },

            "ai": {

                "PASS": run["AIPassCount"],
                "REVIEW": run["AIReviewCount"],
                "FAIL": run["AIFailCount"]
            },

            "ai_pass_rate": float(
                run["AIPassRate"]
            ),

            "ai_overall_status":
                run["AIOverallStatus"]
        })

    return snapshots
# ==================================================
# DU LIEU FINDINGS PHUC VU TAI KIEM TOAN
# ==================================================

# Khoi phuc cau truc finding goc tu SQL de phuc vu tai kiem toan.
def get_comparison_findings(run_id):

    import json

    from pipeline.compare_audit_history import (
        make_index,
        count_severities
    )

    run = get_audit_run(run_id)

    rows = query_rows(
        """
        SELECT
            f.FindingID,
            f.RuleID,
            f.GroupID,
            s.GroupName,
            f.VpcID,
            f.Direction,
            f.Protocol,
            f.FromPort,
            f.ToPort,
            f.Port,
            f.Service,
            f.Severity,
            f.RiskScore,
            f.Sources,
            f.Issue,
            f.GroundTruthVersion,
            f.CalculatedRiskScore,
            f.CalculatedSeverity,
            f.RequiresContextReview,
            f.AuditDetails

        FROM dbo.AuditFindings AS f

        INNER JOIN dbo.SecurityGroups AS s
            ON f.RunID = s.RunID
            AND f.GroupID = s.GroupID

        WHERE f.RunID = ?

        ORDER BY f.FindingID
        """,
        (run_id,)
    )

    findings = []

    for row in rows:

        sources = json.loads(row["Sources"])

        if not isinstance(sources, list):
            raise ValueError(
                "Sources khong hop le."
            )

        finding = {
            "FindingId": row["FindingID"],
            "RuleId": row["RuleID"],
            "GroupId": row["GroupID"],
            "GroupName": row["GroupName"],
            "VpcId": row["VpcID"],
            "Direction": row["Direction"],
            "Protocol": row["Protocol"],
            "FromPort": row["FromPort"],
            "ToPort": row["ToPort"],
            "Port": row["Port"],
            "Service": row["Service"],
            "Severity": row["Severity"],
            "RiskScore": row["RiskScore"],
            "Sources": sources,
            "Issue": row["Issue"]
        }

        engine_version = run["AuditEngineVersion"]

        extended_values = (
            row["GroundTruthVersion"],
            row["CalculatedRiskScore"],
            row["CalculatedSeverity"],
            row["RequiresContextReview"],
            row["AuditDetails"]
        )

        if engine_version == "3.0":

            if row["GroundTruthVersion"] != "3.0":
                raise ValueError(
                    "Invalid Ground Truth version"
                )

            score = row["CalculatedRiskScore"]

            if type(score) is not int or not 0 <= score <= 100:
                raise ValueError(
                    "Invalid calculated risk score"
                )

            severity = row["CalculatedSeverity"]

            if severity not in (
                "CRITICAL", "HIGH", "MEDIUM",
                "LOW", "INFO"
            ):
                raise ValueError(
                    "Invalid calculated severity"
                )

            context_review = row["RequiresContextReview"]

            if context_review not in (True, False):
                raise ValueError(
                    "Invalid context review status"
                )

            if not row["AuditDetails"]:
                raise ValueError(
                    "Missing audit details"
                )

            details = json.loads(row["AuditDetails"])

            # Dinh nghia day du cac truong chi tiet cua Engine 3.0.
            expected_fields = {
                "AuditEngineVersion",
                "GroundTruthVersion",
                "DetectionEvidence",
                "Limitations",
                "PotentialImpact",
                "References",
                "RemediationSteps",
                "RiskAssessment",
                "RiskClassification",
                "RiskPolicy",
                "RuleName",
                "SecurityObjective",
                "VerificationCriteria"
            }

            if not isinstance(details, dict):
                raise ValueError(
                    "Invalid audit details structure"
                )

            if set(details) != expected_fields:
                raise ValueError(
                    "Audit details fields mismatch"
                )

            if details["AuditEngineVersion"] != engine_version:
                raise ValueError(
                    "Audit engine version mismatch"
                )

            if details["GroundTruthVersion"] != row["GroundTruthVersion"]:
                raise ValueError(
                    "Ground Truth version mismatch"
                )

            assessment = details["RiskAssessment"]
            classification = details["RiskClassification"]

            if not isinstance(assessment, dict):
                raise ValueError(
                    "Invalid risk assessment"
                )

            if not isinstance(classification, dict):
                raise ValueError(
                    "Invalid risk classification"
                )

            if (
                type(assessment.get("score")) is not int
                or assessment["score"] != score
            ):
                raise ValueError(
                    "Calculated risk score mismatch"
                )

            if classification.get("score_severity") != severity:
                raise ValueError(
                    "Calculated severity mismatch"
                )

            review = classification.get(
                "requires_context_review"
            )

            if (
                type(review) is not bool
                or review != bool(context_review)
            ):
                raise ValueError(
                    "Context review mismatch"
                )

            if set(finding) & set(details):
                raise ValueError(
                    "Audit details overwrite base fields"
                )

            # Khoi phuc cac truong mo rong cua finding tu AuditDetails.
            finding.update(details)

        elif engine_version == "2.0":

            if any(
                value is not None
                for value in extended_values
            ):
                raise ValueError(
                    "Unexpected V3 data in legacy run"
                )

        else:

            raise ValueError(
                "Unsupported audit engine version"
            )

        findings.append(finding)

    if len(findings) != run["TotalFindings"]:

        raise ValueError(
            "So luong Findings khong nhat quan."
        )

    # Kiem chung Finding ID va trung lap
    make_index(findings)

    severity = count_severities(findings)

    expected_severity = {
        "CRITICAL": run["CriticalCount"],
        "HIGH": run["HighCount"],
        "REVIEW": run["ReviewCount"],
        "INFO": run["InfoCount"]
    }

    if severity != expected_severity:

        raise ValueError(
            "Thong ke rui ro khong nhat quan."
        )

    return {
        "mode": "LIVE",
        "source": "SQL_SERVER",
        "run_id": run["RunID"],

        "audit_engine_version": run["AuditEngineVersion"],
        "ai_validator_version": run["AIValidatorVersion"],
        "total_findings": len(findings),
        "findings_sha256": run["FindingsSHA256"],
        "severity": severity,
        "findings": findings
    }