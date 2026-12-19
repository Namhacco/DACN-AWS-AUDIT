"""Module thu thập trạng thái kết nối AWS, Ollama AI, Ground Truth và cấu hình hệ thống."""

import platform
import json

from audit.risk_scoring import MODEL_VERSION
from audit.risk_classification import CLASSIFICATION_VERSION

from ai.validate_ai_structured_v31 import (
    VALIDATOR_VERSION,
    GROUND_TRUTH_VERSION
)

from web.web_scheduler import (
    SCHEDULED_ENGINE_VERSION,
    SCHEDULED_VALIDATOR_VERSION
)
import boto3
import requests

from pathlib import Path
from datetime import datetime, timezone
from importlib.metadata import version
from urllib.parse import urlsplit

from botocore.config import Config

from aws_management import aws_session

from audit.run_live_audit import REGION

from ai.ai_structured_analysis import (
    MODEL,
    OLLAMA_URL
)


BASE_DIR = Path(__file__).resolve().parent.parent

SYSTEM_VERSION = "3.0"

GROUND_TRUTH_FILE = (
    BASE_DIR
    / "ground_truth"
    / "security_ground_truth_v3.json"
)


# ==========================================
# KIEM TRA KET NOI AWS
# ==========================================

def check_aws_connection():
    """Kiểm tra kết nối và xác thực AWS thông qua STS GetCallerIdentity (timeout ngắn)."""
    try:

        # Kiem tra bang Audit identity cua du an, khong dung profile default.
        session = aws_session.create_session("audit")

        sts = session.client(
            "sts",
            config=Config(
                connect_timeout=5,
                read_timeout=5,
                retries={"total_max_attempts": 1}
            )
        )

        identity = sts.get_caller_identity()

        # Sai tai khoan / sai identity => bao loi, khong bao CONNECTED.
        aws_session.require_identity(identity, "audit")

        return {
            "status": "CONNECTED",
            "region": REGION,
            "account_id": identity["Account"],
            "message": "Xác thực AWS STS thành công."
        }

    except Exception:

        return {
            "status": "ERROR",
            "region": REGION,
            "message": "Không thể xác thực với AWS STS."
        }


# ==========================================
# KIEM TRA OLLAMA VA MODEL AI
# ==========================================

def check_ollama_connection():
    """Kiểm tra dịch vụ Ollama cục bộ và xác nhận mô hình AI đã được nạp hay chưa."""
    try:

        parsed = urlsplit(OLLAMA_URL)

        tags_url = (
            f"{parsed.scheme}://"
            f"{parsed.netloc}/api/tags"
        )

        response = requests.get(
            tags_url,
            timeout=5
        )

        response.raise_for_status()

        data = response.json()

        models = [
            item["name"]
            for item in data.get("models", [])
        ]

        model_available = MODEL in models

        return {
            "status": "CONNECTED",
            "model": MODEL,
            "model_available": model_available,
            "message": (
                "Ollama và mô hình AI đã sẵn sàng."
                if model_available
                else "Ollama hoạt động nhưng thiếu mô hình AI."
            )
        }

    except Exception:

        return {
            "status": "ERROR",
            "model": MODEL,
            "model_available": False,
            "message": "Không thể kết nối Ollama."
        }


# ==========================================
# THONG TIN CAI DAT HE THONG
# ==========================================

def get_ground_truth_status():
    """Kiểm tra sự tồn tại, phiên bản và đủ 9 rule chuẩn (SG-001..SG-009) của tệp Ground Truth."""
    exists = GROUND_TRUTH_FILE.is_file()

    result = {
        "version": None,
        "file_exists": exists,
        "version_valid": False,
        "status": "ERROR",
        "rule_count": 0,
        "risk_model_status": None
    }

    if not exists:
        return result

    try:

        data = json.loads(
            GROUND_TRUTH_FILE.read_text(
                encoding="utf-8-sig"
            )
        )

        rules = data.get("rules", [])

        if not isinstance(rules, list):
            return result

        result["version"] = data.get("version")

        result["rule_count"] = len(rules)

        result["risk_model_status"] = (
            data.get("risk_policy_status")
        )

        result["version_valid"] = (
            result["version"] == "3.0"
            and result["version"] == GROUND_TRUTH_VERSION
        )

        # Đối chiếu tập Rule ID chuẩn SG-001 đến SG-009
        expected_ids = {
            f"SG-{number:03d}"
            for number in range(1, 10)
        }

        actual_ids = {
            rule.get("rule_id")
            for rule in rules
            if isinstance(rule, dict)
        }

        if (
            result["version_valid"]
            and len(rules) == 9
            and actual_ids == expected_ids
            and all(
                isinstance(rule, dict)
                for rule in rules
            )
        ):

            result["status"] = "PASS"

    except (
        OSError,
        UnicodeError,
        ValueError,
        TypeError,
        AttributeError
    ):

        result["status"] = "ERROR"

    return result


def get_system_settings():
    """Tổng hợp thông tin môi trường, phiên bản thuật toán và trạng thái kết nối của hệ thống."""
    return {

        "system": {
            "name": "AWS Security Audit System",
            "version": SYSTEM_VERSION,
            "python_version": platform.python_version(),
            "flask_version": version("flask"),
            "boto3_version": version("boto3"),
            "operating_system": platform.system(),
            "mode": "LIVE",
            "access_mode": "READ_ONLY",
            "automatic_remediation": False
        },

        "aws": check_aws_connection(),

        "ai": check_ollama_connection(),

        "ground_truth": get_ground_truth_status(),

        "algorithms": {

            "audit_engine_version": "3.0",

            "audit_ground_truth_version": "3.0",

            "ai_validator_version": VALIDATOR_VERSION,

            "ai_ground_truth_version":
                GROUND_TRUTH_VERSION,

            "risk_scoring_model_version":
                MODEL_VERSION,

            "risk_classification_version":
                CLASSIFICATION_VERSION,

            "risk_model_status": "PROVISIONAL",

            "scheduled_engine_version":
                SCHEDULED_ENGINE_VERSION,

            "scheduled_validator_version":
                SCHEDULED_VALIDATOR_VERSION
        },

        "checked_at": datetime.now(
            timezone.utc
        ).isoformat()

    }