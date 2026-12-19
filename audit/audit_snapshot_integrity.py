import sys
import hashlib
import ipaddress
import json
import re

from pathlib import Path
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import importlib

import security_audit_engine as engine
import validate_ai_structured as validator

from audit import algorithm_registry as registry


BASE_DIR = Path(__file__).resolve().parent.parent

SCHEMA_VERSION = "2.0"

MANIFEST_NAME = "SHA256SUMS.txt"

RESOURCE_TYPES = [
    "VPC",
    "SECURITY_GROUP"
]

SEVERITIES = [
    "CRITICAL",
    "HIGH",
    "REVIEW",
    "INFO"
]

AI_STATUSES = [
    "PASS",
    "REVIEW",
    "FAIL"
]

RAW_FILES = {
    "TEST": "aws_network_pipeline_input.json",
    "LIVE": "aws_network_data.json"
}

FINDINGS_FILES = {
    "TEST": "network_audit_test_results.json",
    "LIVE": "network_audit_results.json"
}


# ==================================================
# 1. HAM KIEM TRA CO BAN
# ==================================================

def require(condition, message):

    if not condition:
        raise ValueError(message)


def validate_mode(mode):

    require(
        mode in ("TEST", "LIVE"),
        "Chế độ phải là TEST hoặc LIVE."
    )


def canonical_json(data):

    return json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False
    )


def read_json(path):

    path = Path(path)

    require(
        path.is_file(),
        f"Không tìm thấy file: {path}"
    )

    require(
        path.stat().st_size > 0,
        f"File rỗng: {path}"
    )

    return validator.parse_json(
        path.read_bytes()
    )


def sha256_file(path):

    path = Path(path)

    require(
        path.is_file(),
        f"Không tìm thấy file: {path}"
    )

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for block in iter(
            lambda: file.read(65536),
            b""
        ):
            digest.update(block)

    return digest.hexdigest()


def parse_utc(value):

    require(
        isinstance(value, str),
        "Thời gian phải là chuỗi."
    )

    result = datetime.fromisoformat(value)

    require(
        result.utcoffset() == timedelta(0),
        "Thời gian phải sử dụng UTC."
    )

    return result


# ==================================================
# 2. KIEM TRA DANH SACH TAI NGUYEN
# ==================================================

def validate_resources(resources, id_field):

    require(
        isinstance(resources, list),
        f"Danh sách tài nguyên không hợp lệ: {id_field}"
    )

    seen_ids = set()

    for resource in resources:

        require(
            isinstance(resource, dict),
            "Phần tử tài nguyên không hợp lệ."
        )

        resource_id = resource.get(id_field)

        require(
            isinstance(resource_id, str)
            and bool(resource_id.strip()),
            f"Thiếu định danh tài nguyên: {id_field}"
        )

        require(
            resource_id not in seen_ids,
            f"Trùng định danh tài nguyên: {resource_id}"
        )

        seen_ids.add(resource_id)

    return seen_ids


# ==================================================
# 3. KIEM TRA QUY TAC SECURITY GROUP
# ==================================================

def validate_permission(permission):

    require(
        isinstance(permission, dict),
        "Quy tắc Security Group không hợp lệ."
    )

    protocol = permission.get("IpProtocol")

    require(
        isinstance(protocol, str)
        and bool(protocol.strip()),
        "Thiếu giao thức mạng."
    )

    normalized = engine.normalize_protocol(
        protocol
    )

    if normalized in ("tcp", "udp"):

        start = permission.get("FromPort")
        end = permission.get("ToPort")

        require(
            type(start) is int
            and type(end) is int
            and 0 <= start <= end <= 65535,
            "Phạm vi cổng không hợp lệ."
        )

    elif normalized == "-1":

        require(
            permission.get("FromPort") is None
            and permission.get("ToPort") is None,
            "Quy tắc tất cả giao thức không được gán cổng."
        )

    range_fields = [
        ("IpRanges", "CidrIp", 4),
        ("Ipv6Ranges", "CidrIpv6", 6)
    ]

    for field, cidr_field, version in range_fields:

        ranges = permission.get(field, [])

        require(
            isinstance(ranges, list),
            f"Danh sách CIDR không hợp lệ: {field}"
        )

        for item in ranges:

            require(
                isinstance(item, dict),
                "Phần tử CIDR không hợp lệ."
            )

            cidr = item.get(cidr_field)

            require(
                isinstance(cidr, str)
                and bool(cidr.strip()),
                f"Thiếu CIDR: {cidr_field}"
            )

            network = ipaddress.ip_network(
                cidr,
                strict=False
            )

            require(
                network.version == version,
                f"Phiên bản IP không phù hợp: {cidr}"
            )


def validate_security_groups(
    security_groups,
    vpc_ids,
    mode
):

    outbound_complete = True

    for group in security_groups:

        group_id = group["GroupId"]

        require(
            isinstance(group.get("GroupName"), str)
            and bool(group["GroupName"].strip()),
            f"Thiếu GroupName: {group_id}"
        )

        require(
            isinstance(group.get("VpcId"), str)
            and group["VpcId"] in vpc_ids,
            f"VPC không hợp lệ: {group_id}"
        )

        require(
            "IpPermissions" in group,
            f"Thiếu dữ liệu inbound: {group_id}"
        )

        if "IpPermissionsEgress" not in group:

            outbound_complete = False

            require(
                mode == "TEST",
                f"Thiếu dữ liệu outbound LIVE: {group_id}"
            )

        for field in [
            "IpPermissions",
            "IpPermissionsEgress"
        ]:

            permissions = group.get(field, [])

            require(
                isinstance(permissions, list),
                f"Danh sách quy tắc không hợp lệ: {field}"
            )

            for permission in permissions:

                validate_permission(permission)

    return outbound_complete


# ==================================================
# 4. KIEM TRA PHAM VI KIEM TOAN
# ==================================================

def validate_raw_data(data, mode):

    validate_mode(mode)

    require(
        isinstance(data, dict),
        "Dữ liệu cấu hình gốc không hợp lệ."
    )

    expected_type = (
        "SIMULATED_TEST"
        if mode == "TEST"
        else "LIVE_AWS"
    )

    require(
        data.get("data_type") == expected_type,
        "Loại dữ liệu không khớp chế độ kiểm toán."
    )

    region = data.get("region")

    require(
        isinstance(region, str)
        and bool(region.strip()),
        "Thiếu AWS Region."
    )

    vpcs = data.get("vpcs")
    security_groups = data.get("security_groups")

    vpc_ids = validate_resources(
        vpcs,
        "VpcId"
    )

    validate_resources(
        security_groups,
        "GroupId"
    )

    outbound_complete = validate_security_groups(
        security_groups,
        vpc_ids,
        mode
    )

    counts = {
        "vpcs": len(vpcs),
        "security_groups": len(security_groups)
    }

    directions = ["inbound"]

    if outbound_complete:
        directions.append("outbound")

    if mode == "TEST":

        scope = {
            "data_type": "SIMULATED_TEST",
            "dataset_id": "aws_network_pipeline_test",
            "account_id": None,
            "region": region,
            "resource_types": RESOURCE_TYPES.copy(),
            "filters": [],
            "directions": directions,
            "pagination_complete": None
        }

        return {
            "scope": scope,
            "resource_counts": counts,
            "collection_id": None,
            "collection_status": "SIMULATED",
            "collected_at_utc": None,
            "outbound_complete": outbound_complete
        }

    # Kiem tra metadata LIVE 2.0

    require(
        data.get("schema_version") == SCHEMA_VERSION,
        "Phiên bản dữ liệu LIVE không hợp lệ."
    )

    require(
        data.get("collection_status") == "SUCCESS",
        "Quá trình thu thập AWS chưa thành công."
    )

    account_id = data.get("account_id")

    require(
        isinstance(account_id, str)
        and re.fullmatch(r"[0-9]{12}", account_id)
        is not None,
        "AWS Account ID không hợp lệ."
    )

    collection_id = data.get("collection_id")

    require(
        isinstance(collection_id, str)
        and re.fullmatch(
            r"[0-9a-f]{32}",
            collection_id
        ) is not None,
        "Collection ID không hợp lệ."
    )

    started = parse_utc(
        data.get("collection_started_at_utc")
    )

    finished = parse_utc(
        data.get("collected_at")
    )

    require(
        started <= finished,
        "Thời gian thu thập không hợp lệ."
    )

    source_scope = data.get("scope")

    require(
        isinstance(source_scope, dict),
        "Thiếu metadata phạm vi AWS."
    )

    require(
        source_scope.get("account_id") == account_id,
        "Account ID trong phạm vi không khớp."
    )

    require(
        source_scope.get("region") == region,
        "Region trong phạm vi không khớp."
    )

    require(
        source_scope.get("resource_types")
        == RESOURCE_TYPES,
        "Loại tài nguyên kiểm toán không phù hợp."
    )

    require(
        source_scope.get("filters") == [],
        "Phạm vi có bộ lọc chưa được hỗ trợ."
    )

    require(
        source_scope.get("pagination_complete") is True,
        "Quá trình phân trang chưa hoàn tất."
    )

    require(
        source_scope.get("access_mode") == "READ_ONLY",
        "Chế độ thu thập không hợp lệ."
    )

    actual_counts = data.get("resource_counts")

    require(
        isinstance(actual_counts, dict)
        and canonical_json(actual_counts)
        == canonical_json(counts),
        "Số lượng tài nguyên không khớp."
    )

    scope = {
        "data_type": "LIVE_AWS",
        "dataset_id": None,
        "account_id": account_id,
        "region": region,
        "resource_types": RESOURCE_TYPES.copy(),
        "filters": [],
        "directions": directions,
        "pagination_complete": True
    }

    return {
        "scope": scope,
        "resource_counts": counts,
        "collection_id": collection_id,
        "collection_status": "SUCCESS",
        "collected_at_utc": data["collected_at"],
        "outbound_complete": outbound_complete
    }


# ==================================================
# 5. KIEM CHUNG FINDINGS
# ==================================================

def verify_findings(raw_data, findings, engine_version="2.0"):

    if engine_version == "2.0":
        selected_engine = engine

    elif engine_version == "3.0":
        from audit import security_audit_engine_v3
        selected_engine = security_audit_engine_v3

    else:
        raise ValueError("Unsupported audit engine version")

    actual_index = validator.build_findings_index(
        findings
    )

    for finding in findings:

        require(
            finding["FindingId"]
            == engine.create_finding_id(finding),
            "Invalid Finding ID."
        )

    expected_findings = selected_engine.audit_security_groups(
        raw_data["security_groups"]
    )

    expected_index = validator.build_findings_index(
        expected_findings
    )

    require(
        set(actual_index) == set(expected_index),
        "Finding IDs do not match original configuration."
    )

    for finding_id, expected in expected_index.items():

        actual = actual_index[finding_id]

        require(
            canonical_json(actual)
            == canonical_json(expected),
            f"Finding content mismatch: {finding_id}"
        )

    return actual_index


# ==================================================
# 6. KIEM CHUNG LAI NOI DUNG AI
# ==================================================


def verify_ai_data(
    mode,
    findings,
    ai_data,
    validation_data,
    findings_sha256,
    ai_validator_version="2.1"
):

    validate_mode(mode)

    require(
        ai_validator_version in registry.VALIDATOR_VERSIONS,
        "Unsupported AI Validator version."
    )

    active_validator = importlib.import_module(
        registry.VALIDATOR_MODULES[ai_validator_version]
    )

    ground_truth_version = registry.ai_ground_truth_version(
        ai_validator_version
    )

    findings_index = validator.build_findings_index(
        findings
    )

    analyses = validator.validate_ai_header(
        ai_data,
        mode,
        findings,
        findings_sha256
    )

    analyses_index = validator.build_analyses_index(
        analyses
    )

    require(
        set(findings_index) == set(analyses_index),
        "Finding ID của AI không khớp."
    )

    require(
        isinstance(validation_data, dict),
        "Dữ liệu Validator không hợp lệ."
    )

    expected_header = {
        "schema_version": SCHEMA_VERSION,
        "ground_truth_version": ground_truth_version,
        "mode": mode,
        "status": "SUCCESS",
        "integrity_check": "PASS",
        "input_sha256": findings_sha256
    }

    if ai_validator_version in registry.V3_VALIDATOR_VERSIONS:

        expected_header["ai_validator_version"] = (
            ai_validator_version
        )

    else:

        require(
            validation_data.get(
                "ai_validator_version", "2.1"
            ) == "2.1",
            "AI Validator version mismatch."
        )

    for field, expected in expected_header.items():

        require(
            validation_data.get(field) == expected,
            f"Metadata Validator không khớp: {field}"
        )

    parse_utc(
        validation_data.get("validated_at_utc")
    )

    generation_check = getattr(
        active_validator,
        "validate_generation",
        None
    )

    if generation_check is not None:
        generation_check(ai_data)

    rules = active_validator.load_ground_truth()

    recalculated = {}

    for finding_id, finding in findings_index.items():

        analysis = analyses_index[finding_id]

        result = active_validator.validate_finding(
            analysis,
            finding,
            rules
        )

        recalculated[finding_id] = result

    saved_results = validation_data.get("results")

    require(
        isinstance(saved_results, list),
        "Danh sách kết quả Validator không hợp lệ."
    )

    saved_index = validator.build_analyses_index(
        saved_results
    )

    require(
        set(saved_index) == set(recalculated),
        "Finding ID của Validator không khớp."
    )

    for finding_id, expected in recalculated.items():

        require(
            canonical_json(saved_index[finding_id])
            == canonical_json(expected),
            f"Kết quả kiểm chứng AI không khớp: {finding_id}"
        )

    counts = {
        status: sum(
            result["status"] == status
            for result in recalculated.values()
        )
        for status in AI_STATUSES
    }

    total = len(findings)

    pass_rate = round(
        counts["PASS"] / total * 100,
        2
    ) if total else 0.0

    if counts["FAIL"]:

        overall_status = "FAIL"

    elif counts["REVIEW"] or total == 0:

        overall_status = "REVIEW"

    else:

        overall_status = "PASS"

    expected_counts = {
        "total_findings": total,
        "total_analyses": len(analyses),
        "pass": counts["PASS"],
        "review": counts["REVIEW"],
        "fail": counts["FAIL"]
    }

    for field, expected in expected_counts.items():

        actual = validation_data.get(field)

        require(
            type(actual) is int
            and actual == expected,
            f"Thống kê Validator không khớp: {field}"
        )

    actual_rate = validation_data.get("pass_rate")

    require(
        type(actual_rate) in (int, float)
        and actual_rate == pass_rate,
        "Tỷ lệ kiểm chứng AI không khớp."
    )

    require(
        validation_data.get("overall_status")
        == overall_status,
        "Trạng thái kiểm chứng AI không khớp."
    )

    return {
        "status_counts": counts,
        "pass_rate": pass_rate,
        "overall_status": overall_status
    }



# ==================================================
# 7. MA BAM THUAT TOAN VA BO QUY TAC
# ==================================================


def get_algorithm_fingerprints(
    engine_version="2.0",
    ai_validator_version="2.1"
):
    """Tinh SHA-256 cua cac file thuat toan theo danh muc trong algorithm_registry."""

    return registry.get_current_fingerprints(
        engine_version,
        ai_validator_version
    )


# ==================================================
# 8. DANH SACH FILE SNAPSHOT
# ==================================================

def expected_snapshot_files(mode):

    validate_mode(mode)

    return {
        RAW_FILES[mode],
        FINDINGS_FILES[mode],
        "ai_structured.json",
        "ai_structured_validation.json",
        "structured_security_report.html",
        "summary.json"
    }


# ==================================================
# 9. TAO SHA256 MANIFEST
# ==================================================

def create_manifest(folder, mode):

    folder = Path(folder)

    expected_files = expected_snapshot_files(
        mode
    )

    lines = []

    for name in sorted(expected_files):

        path = folder / name

        require(
            path.is_file()
            and not path.is_symlink(),
            f"File Snapshot không hợp lệ: {name}"
        )

        require(
            path.stat().st_size > 0,
            f"File Snapshot rỗng: {name}"
        )

        digest = sha256_file(path)

        lines.append(
            f"{digest}  {name}"
        )

    manifest = folder / MANIFEST_NAME

    temporary = folder / (
        MANIFEST_NAME + ".tmp"
    )

    try:

        temporary.write_text(
            "\n".join(lines) + "\n",
            encoding="utf-8"
        )

        temporary.replace(manifest)

    finally:

        temporary.unlink(
            missing_ok=True
        )

    return manifest


# ==================================================
# 10. KIEM CHUNG SHA256 MANIFEST
# ==================================================

def verify_manifest(folder, mode):

    folder = Path(folder)

    expected_files = expected_snapshot_files(
        mode
    )

    manifest = folder / MANIFEST_NAME

    require(
        manifest.is_file()
        and not manifest.is_symlink(),
        "Thiếu SHA256SUMS.txt hợp lệ."
    )

    actual_names = {
        path.name
        for path in folder.iterdir()
    }

    require(
        actual_names
        == expected_files | {MANIFEST_NAME},
        "Danh sách file Snapshot không khớp."
    )

    recorded = {}

    for line in manifest.read_text(
        encoding="utf-8"
    ).splitlines():

        match = re.fullmatch(
            r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)",
            line
        )

        require(
            match is not None,
            "Dòng SHA-256 không hợp lệ."
        )

        digest, name = match.groups()

        require(
            name in expected_files,
            f"File không được phép: {name}"
        )

        require(
            name not in recorded,
            f"File bị trùng trong Manifest: {name}"
        )

        recorded[name] = digest

    require(
        set(recorded) == expected_files,
        "Manifest thiếu file bắt buộc."
    )

    for name, expected_hash in recorded.items():

        path = folder / name

        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size > 0,
            f"File Snapshot không hợp lệ: {name}"
        )

        require(
            sha256_file(path) == expected_hash,
            f"SHA-256 không khớp: {name}"
        )

    return recorded


# ==================================================
# 11. KIEM CHUNG NOI DUNG SNAPSHOT
# ==================================================

def inspect_snapshot_data(
    folder,
    mode,
    engine_version="2.0",
    ai_validator_version="2.1"
):

    validate_mode(mode)

    folder = Path(folder)

    fingerprints_before = (
        get_algorithm_fingerprints(
            engine_version,
            ai_validator_version
        )
    )

    raw_path = folder / RAW_FILES[mode]

    findings_path = (
        folder / FINDINGS_FILES[mode]
    )

    raw_data = read_json(raw_path)

    raw_findings = findings_path.read_bytes()

    findings = validator.parse_json(
        raw_findings
    )

    findings_sha256 = hashlib.sha256(
        raw_findings
    ).hexdigest()

    ai_data = read_json(
        folder / "ai_structured.json"
    )

    validation_data = read_json(
        folder / "ai_structured_validation.json"
    )

    scope_data = validate_raw_data(
        raw_data,
        mode
    )

    verify_findings(
        raw_data,
        findings,
        engine_version
    )

    ai_result = verify_ai_data(
        mode,
        findings,
        ai_data,
        validation_data,
        findings_sha256,
        ai_validator_version=ai_validator_version
    )

    severity_counts = {
        severity: sum(
            finding["Severity"] == severity
            for finding in findings
        )
        for severity in SEVERITIES
    }

    fingerprints_after = (
        get_algorithm_fingerprints(
            engine_version,
            ai_validator_version
        )
    )

    require(
        fingerprints_before == fingerprints_after,
        "Thuật toán hoặc bộ quy tắc đã thay đổi."
    )

    inspected = {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "integrity_check": "PASS",
        "scope": scope_data["scope"],
        "resource_counts": (
            scope_data["resource_counts"]
        ),
        "collection_id": (
            scope_data["collection_id"]
        ),
        "collection_status": (
            scope_data["collection_status"]
        ),
        "collected_at_utc": (
            scope_data["collected_at_utc"]
        ),
        "outbound_complete": (
            scope_data["outbound_complete"]
        ),
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "ai_status_counts": (
            ai_result["status_counts"]
        ),
        "ai_pass_rate": ai_result["pass_rate"],
        "ai_overall_status": (
            ai_result["overall_status"]
        ),
        "findings_sha256": findings_sha256,
        "algorithm_fingerprints": (
            fingerprints_after
        )
    }

    if engine_version == "3.0":
        inspected["audit_engine_version"] = "3.0"

    if ai_validator_version in registry.V3_VALIDATOR_VERSIONS:
        inspected["ai_validator_version"] = (
            ai_validator_version
        )

    return inspected



# ==================================================
# 12. KIEM CHUNG SNAPSHOT DA LUU
# ==================================================



# Kiem tra phien ban thuat toan truoc khi replay Snapshot
def verify_snapshot_algorithm(
    summary,
    engine_version,
    ai_validator_version
):

    from audit import algorithm_registry as registry

    fingerprints = summary.get(
        "algorithm_fingerprints"
    )

    if fingerprints is None:
        raise ValueError(
            "Metadata Snapshot khong khop: "
            "algorithm_fingerprints "
            "[LEGACY_NO_FINGERPRINT]"
        )

    registry.validate_fingerprints(
        engine_version,
        ai_validator_version,
        fingerprints
    )

    current = get_algorithm_fingerprints(
        engine_version,
        ai_validator_version
    )

    # Snapshot hien tai khong phu thuoc kho lich su
    if current == fingerprints:
        return "CURRENT"

    # Chi tra cuu ma nguon, khong thuc thi ban sao luu
    try:

        resolved = registry.resolve_algorithm(
            engine_version,
            ai_validator_version,
            fingerprints
        )

    except (ValueError, OSError) as exc:

        raise ValueError(
            "algorithm_fingerprints "
            "[REGISTRY_ERROR]: " + str(exc)
        ) from exc

    status = resolved["status"]

    if status == "ARCHIVED":

        raise ValueError(
            "algorithm_fingerprints "
            "[REPLAY_REQUIRED]: "
            + resolved["group_id"]
        )

    if status == "UNAVAILABLE":

        raise ValueError(
            "algorithm_fingerprints "
            "[UNVERIFIABLE]: "
            + ", ".join(resolved["missing_files"])
        )

    if status == "ARCHIVE_INVALID":

        raise ValueError(
            "algorithm_fingerprints "
            "[ARCHIVE_INVALID]: "
            + ", ".join(
                sorted(resolved["invalid_files"])
            )
        )

    # Khong tiep tuc neu thuat toan thay doi luc kiem tra
    raise ValueError(
        "algorithm_fingerprints "
        "[ALGORITHM_STATE_CHANGED]"
    )


def verify_snapshot(folder, mode):

    validate_mode(mode)

    folder = Path(folder)

    hashes_before = verify_manifest(
        folder,
        mode
    )

    summary = read_json(
        folder / "summary.json"
    )

    require(
        isinstance(summary, dict),
        "Summary không hợp lệ."
    )

    require(
        summary.get("run_id") == folder.name,
        "Run ID không khớp thư mục Snapshot."
    )

    parse_utc(
        summary.get("saved_at_utc")
    )

    require(
        summary.get("snapshot_status") == "COMPLETE",
        "Snapshot chưa hoàn chỉnh."
    )

    engine_version = summary.get(
        "audit_engine_version", "2.0"
    )

    require(
        engine_version in registry.ENGINE_VERSIONS,
        "Unsupported audit engine version."
    )

    ai_validator_version = summary.get(
        "ai_validator_version", "2.1"
    )

    require(
        ai_validator_version in registry.VALIDATOR_VERSIONS,
        "Unsupported AI Validator version."
    )

    require(
        registry.is_supported(
            engine_version,
            ai_validator_version
        ),
        "Unsupported engine and validator combination."
    )

    verify_snapshot_algorithm(
        summary,
        engine_version,
        ai_validator_version
    )

    inspected = inspect_snapshot_data(
        folder,
        mode,
        engine_version=engine_version,
        ai_validator_version=ai_validator_version
    )

    for field, expected in inspected.items():

        require(
            field in summary
            and canonical_json(summary[field])
            == canonical_json(expected),
            f"Metadata Snapshot không khớp: {field}"
        )

    hashes_after = verify_manifest(
        folder,
        mode
    )

    require(
        hashes_before == hashes_after,
        "Snapshot đã thay đổi trong lúc kiểm chứng."
    )

    return summary


# ==================================================
# 13. KIEM TRA KHA NANG SO SANH
# ==================================================

def verify_comparable(old_summary, new_summary):

    require(
        old_summary.get("mode")
        == new_summary.get("mode"),
        "Không được so sánh TEST với LIVE."
    )

    mode = old_summary.get("mode")

    validate_mode(mode)

    old_version = old_summary.get(
        "audit_engine_version", "2.0"
    )

    new_version = new_summary.get(
        "audit_engine_version", "2.0"
    )

    require(
        old_version in registry.ENGINE_VERSIONS
        and new_version in registry.ENGINE_VERSIONS,
        "Unsupported audit engine version."
    )

    require(
        old_version == new_version,
        "Audit engine versions are incompatible."
    )

    for summary in [
        old_summary,
        new_summary
    ]:

        require(
            summary.get("schema_version")
            == SCHEMA_VERSION,
            "Phiên bản Snapshot không tương thích."
        )

        require(
            summary.get("snapshot_status")
            == "COMPLETE",
            "Snapshot chưa hoàn chỉnh."
        )

        require(
            summary.get("integrity_check")
            == "PASS",
            "Snapshot chưa đạt kiểm tra toàn vẹn."
        )

    require(
        old_summary.get("run_id")
        != new_summary.get("run_id"),
        "Không được so sánh cùng một phiên."
    )

    old_time = parse_utc(
        old_summary.get("saved_at_utc")
    )

    new_time = parse_utc(
        new_summary.get("saved_at_utc")
    )

    require(
        old_time < new_time,
        "Thứ tự thời gian Snapshot không hợp lệ."
    )

    require(
        canonical_json(old_summary.get("scope"))
        == canonical_json(new_summary.get("scope")),
        "Phạm vi kiểm toán không khớp."
    )

    require(
        canonical_json(
            old_summary.get("algorithm_fingerprints")
        )
        == canonical_json(
            new_summary.get("algorithm_fingerprints")
        ),
        "Thuật toán hoặc bộ quy tắc không tương thích."
    )

    if mode == "LIVE":

        require(
            old_summary.get("collection_status")
            == "SUCCESS"
            and new_summary.get("collection_status")
            == "SUCCESS",
            "Dữ liệu LIVE chưa thu thập thành công."
        )

        require(
            old_summary.get("collection_id")
            != new_summary.get("collection_id"),
            "Hai Snapshot sử dụng cùng dữ liệu thu thập."
        )

        old_collected = parse_utc(
            old_summary.get("collected_at_utc")
        )

        new_collected = parse_utc(
            new_summary.get("collected_at_utc")
        )

        require(
            old_collected < new_collected,
            "Thứ tự thu thập AWS không hợp lệ."
        )

    return True


# ==================================================
# 14. DIEM KHOI CHAY
# ==================================================

if __name__ == "__main__":

    print("=" * 60)
    print("AUDIT SNAPSHOT INTEGRITY 2.0")
    print("=" * 60)

    fingerprints = get_algorithm_fingerprints()

    for name, digest in fingerprints.items():

        print(name + ":")
        print(digest)

    print("=" * 60)
    print("Khởi tạo module thành công.")