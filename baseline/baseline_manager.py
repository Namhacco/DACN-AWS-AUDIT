import json
from pathlib import Path

import boto3

from aws_management import config as aws_config

from jsonschema import Draft202012Validator, FormatChecker


# Phien ban cua Baseline Manager
MANAGER_VERSION = "1.0"
SCHEMA_VERSION = "1.0"

# Duong dan cua du an
BASE_DIR = Path(__file__).resolve().parents[1]
SCHEMA_PATH = BASE_DIR / "baseline" / "baseline_schema.json"
BASELINE_DIR = BASE_DIR / "data" / "baselines"

# Pham vi AWS lay tu cau hinh tap trung cua du an (khong dung profile default).
AWS_ACCOUNT_ID = aws_config.AWS_ACCOUNT_ID
AWS_REGION = aws_config.AWS_REGION
AWS_PROFILE = aws_config.AWS_AUDIT_PROFILE

# Baseline chi duoc thu thap bang Audit identity (read-only).
AUDITOR_ARN = aws_config.expected_arn("audit")

LAB_SECURITY_GROUP_ID = "sg-087e28661b6edf339"
LAB_SECURITY_GROUP_NAME = "dacn-drift-lab-sg"
LAB_VPC_ID = "vpc-006ac5dce705ddc3e"


# Lop loi rieng cho Baseline Manager
class BaselineError(Exception):
    pass


class BaselineScopeError(BaselineError):
    pass


class BaselineValidationError(BaselineError):
    pass


# Quan ly cau hinh Baseline

from functools import wraps
from inspect import signature

from baseline.baseline_repository_lock import (
    RepositoryLockError,
    RepositoryLockTimeout,
    repository_lock
)


def _repository_guard(method):

    method_signature = signature(method)

    @wraps(method)
    def guarded(self, *args, **kwargs):

        bound = method_signature.bind(
            self, *args, **kwargs
        )

        bound.apply_defaults()

        storage = bound.arguments["storage_dir"]

        if storage is None:
            storage = BASELINE_DIR

        try:

            with repository_lock(
                storage,
                timeout=30.0
            ) as repository:

                bound.arguments["storage_dir"] = repository

                return method(
                    *bound.args,
                    **bound.kwargs
                )

        except RepositoryLockTimeout as exc:

            raise BaselineError(
                "Baseline repository lock timed out"
            ) from exc

        except RepositoryLockError as exc:

            raise BaselineError(
                "Baseline repository lock failed"
            ) from exc

    return guarded


class BaselineManager:

    def __init__(self):

        self.schema_path = SCHEMA_PATH
        self.baseline_dir = BASELINE_DIR

        if not self.schema_path.is_file():
            raise BaselineError("Baseline schema not found")

        if not self.baseline_dir.is_dir():
            raise BaselineError("Baseline directory not found")

        self.schema = json.loads(
            self.schema_path.read_text(encoding="utf-8")
        )

        Draft202012Validator.check_schema(self.schema)

        self.format_checker = FormatChecker()

        # Tu choi khoi tao neu thieu bo kiem tra dinh dang
        for required_format in ("date-time", "uuid"):

            if required_format not in self.format_checker.checkers:
                raise BaselineValidationError(
                    f"Missing format checker: {required_format}"
                )

        self.schema_validator = Draft202012Validator(
            self.schema,
            format_checker=self.format_checker
        )

        # Chua ket noi AWS khi khoi tao
        self.session = None
        self.ec2 = None
        self.identity = None

    def connect_aws(self):

        # Xoa trang thai ket noi cu
        self.session = None
        self.ec2 = None
        self.identity = None

        # Su dung profile kiem toan, khong dung profile khac
        session = boto3.Session(
            profile_name=AWS_PROFILE,
            region_name=AWS_REGION
        )

        sts = session.client(
            "sts",
            region_name=AWS_REGION
        )

        identity = sts.get_caller_identity()

        # Kiem tra tai khoan AWS
        if identity.get("Account") != AWS_ACCOUNT_ID:
            raise BaselineScopeError(
                "Unexpected AWS account"
            )

        # Kiem tra dung danh tinh Audit Service
        if identity.get("Arn") != AUDITOR_ARN:
            raise BaselineScopeError(
                "Unexpected AWS identity"
            )

        ec2 = session.client(
            "ec2",
            region_name=AWS_REGION
        )

        if ec2.meta.region_name != AWS_REGION:
            raise BaselineScopeError(
                "Unexpected AWS region"
            )

        self.session = session
        self.ec2 = ec2
        self.identity = identity

        return {
            "account_id": identity["Account"],
            "identity_arn": identity["Arn"],
            "region": ec2.meta.region_name,
            "profile": AWS_PROFILE
        }

    def validate_schema(self, baseline):

        # Kiem tra cau truc du lieu Baseline
        errors = list(
            self.schema_validator.iter_errors(baseline)
        )

        if errors:

            messages = []

            for error in errors:

                path = ".".join(
                    map(str, error.absolute_path)
                ) or "$"

                messages.append(
                    f"{path}: {error.message}"
                )

            raise BaselineValidationError(
                "; ".join(messages)
            )

        return True


    def collect_security_group(
        self,
        security_group_id=LAB_SECURITY_GROUP_ID
    ):

        # Chi cho phep thu thap Security Group Lab
        if security_group_id != LAB_SECURITY_GROUP_ID:
            raise BaselineScopeError(
                "Security Group outside allowed scope"
            )

        # Xac minh lai danh tinh AWS
        identity = self.connect_aws()

        from datetime import datetime, timezone

        started_at = datetime.now(
            timezone.utc
        ).isoformat()

        # Thu thap thong tin Security Group
        response = self.ec2.describe_security_groups(
            GroupIds=[security_group_id]
        )

        groups = response.get("SecurityGroups", [])

        if len(groups) != 1:
            raise BaselineError(
                "Expected exactly one Security Group"
            )

        group = groups[0]

        # Xac minh pham vi tai nguyen
        expected = {
            "GroupId": LAB_SECURITY_GROUP_ID,
            "GroupName": LAB_SECURITY_GROUP_NAME,
            "VpcId": LAB_VPC_ID,
            "OwnerId": AWS_ACCOUNT_ID
        }

        for field, value in expected.items():

            if group.get(field) != value:
                raise BaselineScopeError(
                    f"Unexpected Security Group field: {field}"
                )

        # Kiem tra cac tag quan ly Lab
        tags = {
            tag["Key"]: tag["Value"]
            for tag in group.get("Tags", [])
        }

        expected_tags = {
            "Name": LAB_SECURITY_GROUP_NAME,
            "Project": "DACN",
            "Environment": "Lab"
        }

        for key, value in expected_tags.items():

            if tags.get(key) != value:
                raise BaselineScopeError(
                    f"Unexpected Security Group tag: {key}"
                )

        # Thu thap rule bang paginator
        rules = []

        paginator = self.ec2.get_paginator(
            "describe_security_group_rules"
        )

        for page in paginator.paginate(
            Filters=[
                {
                    "Name": "group-id",
                    "Values": [security_group_id]
                }
            ]
        ):

            for rule in page.get(
                "SecurityGroupRules", []
            ):

                if rule.get("GroupId") != security_group_id:
                    raise BaselineScopeError(
                        "Unexpected rule Security Group"
                    )

                if rule.get("GroupOwnerId") != AWS_ACCOUNT_ID:
                    raise BaselineScopeError(
                        "Unexpected rule owner"
                    )

                rules.append(rule)

        # Kiem tra ID cua cac rule
        rule_ids = [
            rule.get("SecurityGroupRuleId")
            for rule in rules
        ]

        if any(not rule_id for rule_id in rule_ids):
            raise BaselineError(
                "Missing Security Group rule ID"
            )

        if len(rule_ids) != len(set(rule_ids)):
            raise BaselineError(
                "Duplicate Security Group rule ID"
            )

        # Thu thap network interface dang su dung SG
        interfaces = []

        paginator = self.ec2.get_paginator(
            "describe_network_interfaces"
        )

        for page in paginator.paginate(
            Filters=[
                {
                    "Name": "group-id",
                    "Values": [security_group_id]
                }
            ]
        ):

            for interface in page.get(
                "NetworkInterfaces", []
            ):

                interfaces.append({
                    "network_interface_id":
                        interface.get("NetworkInterfaceId"),
                    "status":
                        interface.get("Status"),
                    "interface_type":
                        interface.get("InterfaceType"),
                    "vpc_id":
                        interface.get("VpcId")
                })

        # Dem so luong rule theo huong
        inbound_count = sum(
            rule.get("IsEgress") is False
            for rule in rules
        )

        outbound_count = sum(
            rule.get("IsEgress") is True
            for rule in rules
        )

        if inbound_count + outbound_count != len(rules):
            raise BaselineError(
                "Invalid rule direction"
            )

        completed_at = datetime.now(
            timezone.utc
        ).isoformat()

        # Tra ve du lieu tho, chua tao Baseline
        return {
            "manager_version": MANAGER_VERSION,
            "collection_mode": "LIVE_AWS",
            "account_id": identity["account_id"],
            "region": identity["region"],
            "identity_arn": identity["identity_arn"],
            "profile": identity["profile"],
            "collection_started_at": started_at,
            "collection_completed_at": completed_at,
            "resource_type": "SECURITY_GROUP",
            "resource_id": security_group_id,
            "resource_name": group["GroupName"],
            "vpc_id": group["VpcId"],
            "description": group.get("Description", ""),
            "tags": tags,
            "inbound_count": inbound_count,
            "outbound_count": outbound_count,
            "total_rules": len(rules),
            "attached_interface_count": len(interfaces),
            "attached_interfaces": interfaces,
            "raw_rules": rules
        }


    def normalize_rule(self, raw_rule):

        import ipaddress
        import re

        # Kiem tra kieu du lieu dau vao
        if not isinstance(raw_rule, dict):
            raise BaselineValidationError(
                "Raw rule must be a dictionary"
            )

        # Kiem tra huong cua rule
        is_egress = raw_rule.get("IsEgress")

        if type(is_egress) is not bool:
            raise BaselineValidationError(
                "Invalid rule direction"
            )

        direction = (
            "OUTBOUND" if is_egress else "INBOUND"
        )

        # Chuan hoa giao thuc
        protocol = raw_rule.get("IpProtocol")

        if not isinstance(protocol, str):
            raise BaselineValidationError(
                "Invalid protocol type"
            )

        protocol = protocol.strip().lower()

        protocol_aliases = {
            "6": "tcp",
            "17": "udp",
            "1": "icmp",
            "58": "icmpv6"
        }

        protocol = protocol_aliases.get(
            protocol, protocol
        )

        supported_protocols = {
            "tcp", "udp", "icmp", "icmpv6", "-1"
        }

        if protocol not in supported_protocols:
            raise BaselineValidationError(
                f"Unsupported protocol: {protocol}"
            )

        from_port = raw_rule.get("FromPort")
        to_port = raw_rule.get("ToPort")

        # Kiem tra TCP va UDP
        if protocol in ("tcp", "udp"):

            if (
                type(from_port) is not int
                or type(to_port) is not int
            ):
                raise BaselineValidationError(
                    "TCP/UDP ports must be integers"
                )

            if not (
                0 <= from_port <= to_port <= 65535
            ):
                raise BaselineValidationError(
                    "Invalid TCP/UDP port range"
                )

        # ICMP su dung type va code thay cho port
        elif protocol in ("icmp", "icmpv6"):

            if protocol == "icmpv6" and (
                from_port is None and to_port is None
            ):
                from_port = -1
                to_port = -1

            if (
                type(from_port) is not int
                or type(to_port) is not int
            ):
                raise BaselineValidationError(
                    "Invalid ICMP type or code"
                )

            if not (
                -1 <= from_port <= 255
                and -1 <= to_port <= 255
            ):
                raise BaselineValidationError(
                    "ICMP type/code out of range"
                )

            if from_port == -1 and to_port != -1:
                raise BaselineValidationError(
                    "All ICMP types require all codes"
                )

        # Giao thuc ALL khong su dung port
        else:

            from_port = None
            to_port = None

        # Xac dinh nguon hoac dich cua rule
        targets = []

        if "CidrIpv4" in raw_rule:
            targets.append((
                "CIDR_IPV4",
                raw_rule["CidrIpv4"]
            ))

        if "CidrIpv6" in raw_rule:
            targets.append((
                "CIDR_IPV6",
                raw_rule["CidrIpv6"]
            ))

        if "ReferencedGroupInfo" in raw_rule:

            reference = raw_rule["ReferencedGroupInfo"]

            if not isinstance(reference, dict):
                raise BaselineValidationError(
                    "Invalid referenced group"
                )

            targets.append((
                "SECURITY_GROUP",
                reference.get("GroupId")
            ))

        if "PrefixListId" in raw_rule:
            targets.append((
                "PREFIX_LIST",
                raw_rule["PrefixListId"]
            ))

        # Moi rule chi duoc co mot loai target
        if len(targets) != 1:
            raise BaselineValidationError(
                "Expected exactly one rule target"
            )

        target_type, target_value = targets[0]

        if (
            not isinstance(target_value, str)
            or not target_value.strip()
        ):
            raise BaselineValidationError(
                "Invalid rule target value"
            )

        target_value = target_value.strip()

        # Chuan hoa CIDR IPv4 va IPv6
        if target_type in ("CIDR_IPV4", "CIDR_IPV6"):

            if "/" not in target_value:
                raise BaselineValidationError(
                    "CIDR prefix length is required"
                )

            try:
                network = ipaddress.ip_network(
                    target_value,
                    strict=False
                )

            except ValueError as exc:
                raise BaselineValidationError(
                    "Invalid CIDR value"
                ) from exc

            expected_version = (
                4 if target_type == "CIDR_IPV4" else 6
            )

            if network.version != expected_version:
                raise BaselineValidationError(
                    "CIDR address family mismatch"
                )

            target_value = str(network)

        # Kiem tra ID cua Security Group tham chieu
        elif target_type == "SECURITY_GROUP":

            if not re.fullmatch(
                r"sg-(?:[0-9a-f]{8}|[0-9a-f]{17})",
                target_value
            ):
                raise BaselineValidationError(
                    "Invalid referenced Security Group ID"
                )

        # Kiem tra Prefix List ID
        elif target_type == "PREFIX_LIST":

            if not re.fullmatch(
                r"pl-(?:[0-9a-f]{8}|[0-9a-f]{17})",
                target_value
            ):
                raise BaselineValidationError(
                    "Invalid Prefix List ID"
                )

        # Kiem tra AWS Rule ID
        rule_id = raw_rule.get("SecurityGroupRuleId")

        if (
            not isinstance(rule_id, str)
            or not re.fullmatch(
                r"sgr-[0-9a-f]{17}",
                rule_id
            )
        ):
            raise BaselineValidationError(
                "Invalid AWS Security Group rule ID"
            )

        description = raw_rule.get("Description", "")

        if description is None:
            description = ""

        if not isinstance(description, str):
            raise BaselineValidationError(
                "Invalid rule description"
            )

        # Tra ve cau truc theo Baseline Schema
        return {
            "direction": direction,
            "protocol": protocol,
            "from_port": from_port,
            "to_port": to_port,
            "target_type": target_type,
            "target_value": target_value,
            "description": description,
            "aws_rule_id": rule_id
        }

    @staticmethod
    def rule_identity(rule):

        # Khong dung description va AWS Rule ID
        # de xac dinh noi dung bao mat cua rule
        return (
            rule["direction"],
            rule["protocol"],
            rule["from_port"],
            rule["to_port"],
            rule["target_type"],
            rule["target_value"]
        )

    def normalize_rules(self, raw_rules):

        if not isinstance(raw_rules, list):
            raise BaselineValidationError(
                "Raw rules must be a list"
            )

        normalized = []
        identities = set()
        rule_ids = set()

        for raw_rule in raw_rules:

            rule = self.normalize_rule(raw_rule)

            identity = self.rule_identity(rule)
            rule_id = rule["aws_rule_id"]

            # Phat hien rule trung noi dung
            if identity in identities:
                raise BaselineValidationError(
                    "Duplicate semantic rule"
                )

            # Phat hien AWS Rule ID trung lap
            if rule_id in rule_ids:
                raise BaselineValidationError(
                    "Duplicate AWS rule ID"
                )

            identities.add(identity)
            rule_ids.add(rule_id)

            normalized.append(rule)

        # Sap xep de ket qua khong phu thuoc thu tu AWS
        normalized.sort(
            key=lambda rule: (
                rule["direction"],
                rule["protocol"],
                -2 if rule["from_port"] is None
                else rule["from_port"],
                -2 if rule["to_port"] is None
                else rule["to_port"],
                rule["target_type"],
                rule["target_value"],
                rule["aws_rule_id"]
            )
        )

        return normalized


    def create_draft(
        self,
        collected_data,
        baseline_name,
        created_by
    ):

        from datetime import datetime, timezone
        from uuid import uuid4

        # Kiem tra du lieu dau vao
        if not isinstance(collected_data, dict):
            raise BaselineValidationError(
                "Collected data must be a dictionary"
            )

        if (
            not isinstance(baseline_name, str)
            or not baseline_name.strip()
        ):
            raise BaselineValidationError(
                "Baseline name is required"
            )

        if (
            not isinstance(created_by, str)
            or not created_by.strip()
        ):
            raise BaselineValidationError(
                "Creator identity is required"
            )

        baseline_name = baseline_name.strip()
        created_by = created_by.strip()

        # Kiem tra pham vi du lieu thu thap
        expected_scope = {
            "manager_version": MANAGER_VERSION,
            "collection_mode": "LIVE_AWS",
            "account_id": AWS_ACCOUNT_ID,
            "region": AWS_REGION,
            "identity_arn": AUDITOR_ARN,
            "profile": AWS_PROFILE,
            "resource_type": "SECURITY_GROUP",
            "resource_id": LAB_SECURITY_GROUP_ID,
            "resource_name": LAB_SECURITY_GROUP_NAME,
            "vpc_id": LAB_VPC_ID
        }

        for field, expected in expected_scope.items():

            if collected_data.get(field) != expected:
                raise BaselineScopeError(
                    f"Unexpected collection field: {field}"
                )

        # Kiem tra tag cua moi truong Lab
        tags = collected_data.get("tags")

        if not isinstance(tags, dict):
            raise BaselineValidationError(
                "Invalid Lab tags"
            )

        expected_tags = {
            "Name": LAB_SECURITY_GROUP_NAME,
            "Project": "DACN",
            "Environment": "Lab"
        }

        for key, value in expected_tags.items():

            if tags.get(key) != value:
                raise BaselineScopeError(
                    f"Unexpected Lab tag: {key}"
                )

        # Chi tao Baseline cho Lab chua gan tai nguyen
        interface_count = collected_data.get(
            "attached_interface_count"
        )

        if (
            type(interface_count) is not int
            or interface_count != 0
            or collected_data.get(
                "attached_interfaces"
            ) != []
        ):
            raise BaselineScopeError(
                "Lab Security Group has attached interfaces "
                "or invalid attachment evidence"
            )

        # Kiem tra thoi gian thu thap
        try:

            started = datetime.fromisoformat(
                collected_data["collection_started_at"]
            )

            completed = datetime.fromisoformat(
                collected_data["collection_completed_at"]
            )

            now = datetime.now(timezone.utc)

            if (
                started.utcoffset() is None
                or completed.utcoffset() is None
                or completed < started
                or completed > now
            ):
                raise ValueError(
                    "Invalid collection time range"
                )

        except (KeyError, TypeError, ValueError) as exc:

            raise BaselineValidationError(
                "Invalid collection timestamps"
            ) from exc

        # Kiem tra danh sach rule
        raw_rules = collected_data.get("raw_rules")

        if not isinstance(raw_rules, list):
            raise BaselineValidationError(
                "Missing or invalid raw rules"
            )

        for raw_rule in raw_rules:

            if not isinstance(raw_rule, dict):
                raise BaselineValidationError(
                    "Invalid raw rule"
                )

            if (
                raw_rule.get("GroupId")
                != LAB_SECURITY_GROUP_ID
            ):
                raise BaselineScopeError(
                    "Rule outside Lab Security Group"
                )

            if (
                raw_rule.get("GroupOwnerId")
                != AWS_ACCOUNT_ID
            ):
                raise BaselineScopeError(
                    "Unexpected rule owner"
                )

        # Chuan hoa cau hinh AWS
        rules = self.normalize_rules(raw_rules)

        inbound_count = sum(
            rule["direction"] == "INBOUND"
            for rule in rules
        )

        outbound_count = sum(
            rule["direction"] == "OUTBOUND"
            for rule in rules
        )

        expected_counts = {
            "total_rules": len(rules),
            "inbound_count": inbound_count,
            "outbound_count": outbound_count
        }

        for field, expected in expected_counts.items():

            actual = collected_data.get(field)

            if type(actual) is not int or actual != expected:
                raise BaselineValidationError(
                    f"Invalid collection count: {field}"
                )

        # Tao Baseline DRAFT phien ban dau tien
        baseline = {
            "schema_version": SCHEMA_VERSION,
            "baseline_id": str(uuid4()),
            "baseline_name": baseline_name,
            "version": 1,
            "previous_version": None,
            "account_id": AWS_ACCOUNT_ID,
            "region": AWS_REGION,
            "resource_type": "SECURITY_GROUP",
            "resource_id": LAB_SECURITY_GROUP_ID,
            "resource_name": LAB_SECURITY_GROUP_NAME,
            "vpc_id": LAB_VPC_ID,
            "rules": rules,
            "created_by": created_by,
            "created_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "approved_by": None,
            "approved_at": None,
            "status": "DRAFT",
            "auto_remediation": False,

            # Gia tri tam truoc khi tinh SHA256
            "content_sha256": "0" * 64
        }

        # Kiem tra cau truc Baseline
        self.validate_schema(baseline)

        # Tinh hash noi dung Baseline
        baseline["content_sha256"] = (
            self.calculate_content_hash(baseline)
        )

        # Kiem chung lai truoc khi tra ve
        if not self.verify_content_hash(baseline):
            raise BaselineValidationError(
                "Generated Baseline hash verification failed"
            )

        # Chi tra ve du lieu trong bo nho
        # Chua luu file, chua phe duyet
        return baseline


    def canonicalize_baseline(self, baseline):

        import json
        from copy import deepcopy

        # Kiem tra cau truc truoc khi tinh hash
        if not isinstance(baseline, dict):
            raise BaselineValidationError(
                "Baseline must be a dictionary"
            )

        self.validate_schema(baseline)

        # Khong thay doi du lieu goc
        payload = deepcopy(baseline)

        # Loai bo truong hash khoi noi dung tinh hash
        payload.pop("content_sha256")

        # Chuan hoa thu tu danh sach rule
        payload["rules"] = sorted(
            payload["rules"],
            key=lambda rule: json.dumps(
                rule,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False
            )
        )

        # Tao JSON co thu tu va dinh dang xac dinh
        try:

            canonical = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False
            )

            return canonical.encode("utf-8")

        except (TypeError, ValueError) as exc:

            raise BaselineValidationError(
                "Baseline canonicalization failed"
            ) from exc

    def calculate_content_hash(self, baseline):

        import hashlib

        # Tinh SHA256 tu noi dung da chuan hoa
        canonical = self.canonicalize_baseline(
            baseline
        )

        return hashlib.sha256(
            canonical
        ).hexdigest()

    def verify_content_hash(self, baseline):

        import hmac
        import re

        # Tu choi du lieu khong hop le
        if not isinstance(baseline, dict):
            return False

        stored_hash = baseline.get(
            "content_sha256"
        )

        if (
            not isinstance(stored_hash, str)
            or not re.fullmatch(
                r"[0-9a-f]{64}",
                stored_hash
            )
        ):
            return False

        # Tu choi hash giu cho
        if stored_hash == "0" * 64:
            return False

        # Tinh lai hash tu noi dung hien tai
        try:

            calculated_hash = (
                self.calculate_content_hash(
                    baseline
                )
            )

        except BaselineValidationError:
            return False

        # So sanh hash da luu va hash tinh lai
        return hmac.compare_digest(
            stored_hash,
            calculated_hash
        )


    def validate_storage_baseline(self, baseline):

        # Kiem tra cau truc va tinh toan ven
        self.validate_schema(baseline)

        if not self.verify_content_hash(baseline):
            raise BaselineValidationError(
                "Baseline content hash mismatch"
            )

        # Kiem tra pham vi tai nguyen Lab
        expected_scope = {
            "account_id": AWS_ACCOUNT_ID,
            "region": AWS_REGION,
            "resource_type": "SECURITY_GROUP",
            "resource_id": LAB_SECURITY_GROUP_ID,
            "resource_name": LAB_SECURITY_GROUP_NAME,
            "vpc_id": LAB_VPC_ID
        }

        for field, expected in expected_scope.items():

            if baseline.get(field) != expected:
                raise BaselineScopeError(
                    f"Unexpected Baseline field: {field}"
                )

        # Giai doan hien tai chi luu Baseline DRAFT
        if baseline["status"] != "DRAFT":
            raise BaselineValidationError(
                "Only DRAFT storage is currently supported"
            )

        if baseline["auto_remediation"] is not False:
            raise BaselineValidationError(
                "Auto remediation must be disabled"
            )

        # Chua trien khai quan ly phien ban
        # Kiem tra quan he giua cac phien ban
        version = baseline["version"]
        previous = baseline["previous_version"]

        if type(version) is not int or version < 1:
            raise BaselineValidationError(
                "Invalid Baseline version"
            )

        if version == 1:

            if previous is not None:
                raise BaselineValidationError(
                    "Initial version must not have a predecessor"
                )

        else:

            if (
                type(previous) is not int
                or previous != version - 1
            ):
                raise BaselineValidationError(
                    "Invalid Baseline predecessor"
                )


        # Kiem tra rule trung lap ve mat ngu nghia
        identities = set()
        rule_ids = set()

        for rule in baseline["rules"]:

            identity = self.rule_identity(rule)

            if identity in identities:
                raise BaselineValidationError(
                    "Duplicate semantic rule"
                )

            identities.add(identity)

            rule_id = rule.get("aws_rule_id")

            if rule_id is not None:

                if rule_id in rule_ids:
                    raise BaselineValidationError(
                        "Duplicate AWS rule ID"
                    )

                rule_ids.add(rule_id)

        return True

    def get_baseline_path(
        self,
        baseline_id,
        version=1,
        storage_dir=None
    ):

        from pathlib import Path
        from uuid import UUID

        # Kiem tra UUID de ngan path traversal
        if not isinstance(baseline_id, str):
            raise BaselineValidationError(
                "Invalid Baseline ID type"
            )

        try:

            parsed_id = UUID(baseline_id)

        except (ValueError, TypeError) as exc:

            raise BaselineValidationError(
                "Invalid Baseline UUID"
            ) from exc

        if str(parsed_id) != baseline_id:
            raise BaselineValidationError(
                "Baseline UUID must use canonical format"
            )

        # Kiem tra version
        if type(version) is not int or version < 1:
            raise BaselineValidationError(
                "Invalid Baseline version"
            )

        # Thu muc mac dinh cua project
        if storage_dir is None:

            directory = (
                Path(__file__).resolve().parents[1]
                / "data"
                / "baselines"
            )

        else:

            # Cho phep thu muc rieng khi kiem thu
            directory = Path(storage_dir)

        directory = directory.resolve()

        if not directory.is_dir():
            raise BaselineValidationError(
                "Baseline storage directory does not exist"
            )

        filename = (
            f"{baseline_id}_v{version}.json"
        )

        path = directory / filename

        # Tu choi symbolic link
        if path.is_symlink():
            raise BaselineValidationError(
                "Symbolic links are not allowed"
            )

        if path.resolve().parent != directory:
            raise BaselineValidationError(
                "Invalid Baseline storage path"
            )

        return path

    @_repository_guard
    def save_baseline(
        self,
        baseline,
        storage_dir=None
    ):

        import json
        import os
        import tempfile
        from copy import deepcopy

        # Tao ban sao de bao ve du lieu dau vao
        candidate = deepcopy(baseline)

        self.validate_storage_baseline(candidate)

        path = self.get_baseline_path(
            candidate["baseline_id"],
            candidate["version"],
            storage_dir
        )

        # Khong ghi de Baseline da ton tai
        if path.exists():
            raise BaselineValidationError(
                "Baseline file already exists"
            )

        # Kiem tra lich su truoc khi luu
        latest = self.get_latest_version(
            candidate["baseline_id"],
            storage_dir
        )

        expected_version = (
            1 if latest is None else latest + 1
        )

        if candidate["version"] != expected_version:
            raise BaselineValidationError(
                "Baseline must be saved in sequential order"
            )

        if latest is not None:

            previous = self.load_baseline(
                candidate["baseline_id"],
                latest,
                storage_dir
            )

            immutable_fields = (
                "baseline_id",
                "schema_version",
                "account_id",
                "region",
                "resource_type",
                "resource_id",
                "resource_name",
                "vpc_id"
            )

            for field in immutable_fields:

                if candidate[field] != previous[field]:
                    raise BaselineValidationError(
                        "Version scope mismatch: " + field
                    )

        payload = (
            json.dumps(
                candidate,
                indent=4,
                ensure_ascii=False,
                allow_nan=False
            ) + "\n"
        ).encode("utf-8")

        # Gioi han kich thuoc file
        if len(payload) > 5 * 1024 * 1024:
            raise BaselineValidationError(
                "Baseline file exceeds size limit"
            )

        temp_path = None

        try:

            # Ghi vao file tam cung thu muc
            with tempfile.NamedTemporaryFile(
                mode="wb",
                prefix=".baseline_",
                suffix=".tmp",
                dir=path.parent,
                delete=False
            ) as file:

                from pathlib import Path

                temp_path = Path(file.name)

                file.write(payload)
                file.flush()
                os.fsync(file.fileno())

            # Kiem tra noi dung file tam
            if temp_path.read_bytes() != payload:
                raise BaselineValidationError(
                    "Temporary file verification failed"
                )

            # Tao file dich ma khong ghi de
            # Hard link se that bai neu dich da ton tai
            os.link(temp_path, path)

        except FileExistsError as exc:

            raise BaselineValidationError(
                "Baseline file already exists"
            ) from exc

        except OSError as exc:

            raise BaselineValidationError(
                f"Baseline storage failed: {exc}"
            ) from exc

        finally:

            # Don dep file tam
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

        # Doc va kiem chung lai sau khi luu
        saved = self.load_baseline(
            candidate["baseline_id"],
            candidate["version"],
            storage_dir
        )

        if saved != candidate:
            raise BaselineValidationError(
                "Saved Baseline verification failed"
            )

        return path

    @_repository_guard
    def load_baseline(
        self,
        baseline_id,
        version=1,
        storage_dir=None
    ):

        import json

        path = self.get_baseline_path(
            baseline_id,
            version,
            storage_dir
        )

        if not path.is_file():
            raise BaselineValidationError(
                "Baseline file not found"
            )

        # Tu choi JSON co key trung lap
        def unique_object(pairs):

            result = {}

            for key, value in pairs:

                if key in result:
                    raise BaselineValidationError(
                        f"Duplicate JSON key: {key}"
                    )

                result[key] = value

            return result

        # Tu choi NaN va Infinity
        def reject_constant(value):

            raise BaselineValidationError(
                f"Invalid JSON constant: {value}"
            )

        try:

            # Doc file voi gioi han kich thuoc
            with path.open("rb") as file:

                content = file.read(
                    5 * 1024 * 1024 + 1
                )

            if len(content) > 5 * 1024 * 1024:
                raise BaselineValidationError(
                    "Baseline file exceeds size limit"
                )

            baseline = json.loads(
                content.decode("utf-8"),
                object_pairs_hook=unique_object,
                parse_constant=reject_constant
            )

        except (
            OSError,
            UnicodeError,
            ValueError,
            RecursionError
        ) as exc:

            raise BaselineValidationError(
                f"Invalid Baseline file: {exc}"
            ) from exc

        # Kiem tra schema, hash va pham vi
        self.validate_storage_baseline(baseline)

        # Noi dung phai khop voi ten file
        if baseline["baseline_id"] != baseline_id:
            raise BaselineValidationError(
                "Baseline ID does not match filename"
            )

        if baseline["version"] != version:
            raise BaselineValidationError(
                "Baseline version does not match filename"
            )

        return baseline



    @_repository_guard
    def list_baseline_versions(
        self,
        baseline_id,
        storage_dir=None
    ):

        import re

        # Xac dinh thu muc va kiem tra UUID
        reference = self.get_baseline_path(
            baseline_id,
            1,
            storage_dir
        )

        directory = reference.parent

        pattern = re.compile(
            re.escape(baseline_id)
            + r"_v([1-9][0-9]*)[.]json"
        )

        versions = []

        # Tim cac file thuoc cung Baseline ID
        for path in directory.iterdir():

            if not path.name.startswith(
                baseline_id + "_v"
            ):
                continue

            match = pattern.fullmatch(path.name)

            if match is None:
                raise BaselineValidationError(
                    "Invalid Baseline version filename"
                )

            if path.is_symlink() or not path.is_file():
                raise BaselineValidationError(
                    "Invalid Baseline version file"
                )

            try:

                version = int(match.group(1))

            except ValueError as exc:

                raise BaselineValidationError(
                    "Invalid Baseline version number"
                ) from exc

            # Kiem tra lai duong dan
            expected_path = self.get_baseline_path(
                baseline_id,
                version,
                directory
            )

            if path != expected_path:
                raise BaselineValidationError(
                    "Baseline version path mismatch"
                )

            versions.append(version)

        # Sap xep theo gia tri so
        versions.sort()

        if len(versions) != len(set(versions)):
            raise BaselineValidationError(
                "Duplicate Baseline versions"
            )

        return versions

    @_repository_guard
    def validate_version_chain(
        self,
        baseline_id,
        storage_dir=None
    ):

        versions = self.list_baseline_versions(
            baseline_id,
            storage_dir
        )

        # Khong co phien ban nao
        if not versions:
            return True

        # Kiem tra chuoi phien ban lien tuc
        for expected, actual in enumerate(
            versions,
            start=1
        ):

            if actual != expected:
                raise BaselineValidationError(
                    "Missing Baseline version: "
                    + str(expected)
                )

        previous = None

        for version in versions:

            # Doc va kiem tra Schema, hash, scope
            current = self.load_baseline(
                baseline_id,
                version,
                storage_dir
            )

            if current["version"] != version:
                raise BaselineValidationError(
                    "Baseline version mismatch"
                )

            if previous is None:

                if current["previous_version"] is not None:
                    raise BaselineValidationError(
                        "Initial version has a predecessor"
                    )

            else:

                if (
                    current["previous_version"]
                    != previous["version"]
                ):
                    raise BaselineValidationError(
                        "Broken Baseline version chain"
                    )

                # Pham vi tai nguyen khong duoc thay doi
                immutable_fields = (
                    "baseline_id",
                    "schema_version",
                    "account_id",
                    "region",
                    "resource_type",
                    "resource_id",
                    "resource_name",
                    "vpc_id"
                )

                for field in immutable_fields:

                    if current[field] != previous[field]:
                        raise BaselineValidationError(
                            "Version scope mismatch: "
                            + field
                        )

            previous = current

        # Phat hien thay doi danh sach trong luc doc
        if self.list_baseline_versions(
            baseline_id,
            storage_dir
        ) != versions:

            raise BaselineValidationError(
                "Baseline history changed during validation"
            )

        return True

    @_repository_guard
    def get_latest_version(
        self,
        baseline_id,
        storage_dir=None
    ):

        # Chi tra ve phien ban moi nhat
        # sau khi kiem tra lich su
        versions = self.list_baseline_versions(
            baseline_id,
            storage_dir
        )

        self.validate_version_chain(
            baseline_id,
            storage_dir
        )

        if self.list_baseline_versions(
            baseline_id,
            storage_dir
        ) != versions:

            raise BaselineValidationError(
                "Baseline history changed during lookup"
            )

        if not versions:
            return None

        return versions[-1]



    @_repository_guard
    def create_next_version(
        self,
        baseline_id,
        proposed_rules,
        created_by,
        storage_dir=None
    ):

        from copy import deepcopy
        from datetime import datetime, timezone

        # Kiem tra nguoi tao phien ban
        if (
            not isinstance(created_by, str)
            or not created_by.strip()
        ):
            raise BaselineValidationError(
                "Creator identity is required"
            )

        # Khong tu dong lay cau hinh AWS
        if not isinstance(proposed_rules, list):
            raise BaselineValidationError(
                "Proposed rules must be a list"
            )

        for rule in proposed_rules:

            if not isinstance(rule, dict):
                raise BaselineValidationError(
                    "Invalid proposed rule"
                )

        # Kiem tra lich su Baseline
        latest = self.get_latest_version(
            baseline_id,
            storage_dir
        )

        if latest is None:
            raise BaselineValidationError(
                "Initial Baseline version does not exist"
            )

        previous = self.load_baseline(
            baseline_id,
            latest,
            storage_dir
        )

        candidate = deepcopy(previous)

        candidate["version"] = latest + 1
        candidate["previous_version"] = latest
        candidate["rules"] = deepcopy(proposed_rules)
        candidate["created_by"] = created_by.strip()

        candidate["created_at"] = datetime.now(
            timezone.utc
        ).isoformat()

        # Phien ban moi luon la ban nhap
        candidate["status"] = "DRAFT"
        candidate["approved_by"] = None
        candidate["approved_at"] = None
        candidate["auto_remediation"] = False

        # Tinh lai hash
        candidate["content_sha256"] = "0" * 64

        self.validate_schema(candidate)

        candidate["content_sha256"] = (
            self.calculate_content_hash(candidate)
        )

        self.validate_storage_baseline(candidate)

        # Kiem tra lich su khong thay doi
        if self.get_latest_version(
            baseline_id,
            storage_dir
        ) != latest:

            raise BaselineValidationError(
                "Baseline history changed during creation"
            )

        return candidate


    @_repository_guard
    def approve_baseline(
        self,
        baseline_id,
        version,
        approved_by,
        approver_role,
        expected_draft_hash,
        storage_dir=None
    ):

        import hmac
        import re
        from copy import deepcopy
        from datetime import datetime, timezone

        # Kiem tra vai tro tu tang xac thuc
        if approver_role != "ADMIN":
            raise BaselineValidationError(
                "Administrator role required"
            )

        # Kiem tra danh tinh nguoi phe duyet
        if (
            not isinstance(approved_by, str)
            or not approved_by.strip()
        ):
            raise BaselineValidationError(
                "Approver identity is required"
            )

        # Kiem tra phien ban
        if type(version) is not int or version < 1:
            raise BaselineValidationError(
                "Invalid approval version"
            )

        # Kiem tra hash cua ban da duoc xem xet
        if (
            not isinstance(expected_draft_hash, str)
            or not re.fullmatch(
                r"[0-9a-f]{64}",
                expected_draft_hash
            )
            or expected_draft_hash == "0" * 64
        ):
            raise BaselineValidationError(
                "Invalid expected draft hash"
            )

        # Kiem tra chuoi lich su
        latest = self.get_latest_version(
            baseline_id,
            storage_dir
        )

        if latest is None:
            raise BaselineValidationError(
                "Baseline history does not exist"
            )

        # Chi phe duyet phien ban moi nhat
        if version != latest:
            raise BaselineValidationError(
                "Only the latest draft can be approved"
            )

        # Doc ban DRAFT da luu
        draft = self.load_baseline(
            baseline_id,
            version,
            storage_dir
        )

        self.validate_storage_baseline(draft)

        if draft["status"] != "DRAFT":
            raise BaselineValidationError(
                "Only DRAFT baseline can be approved"
            )

        # Khong phe duyet noi dung khac ban da xem
        if not hmac.compare_digest(
            draft["content_sha256"],
            expected_draft_hash
        ):
            raise BaselineValidationError(
                "Reviewed draft hash mismatch"
            )

        # Kiem tra thoi gian tao
        try:

            created_at = datetime.fromisoformat(
                draft["created_at"].replace(
                    "Z", "+00:00"
                )
            )

        except (TypeError, ValueError) as exc:

            raise BaselineValidationError(
                "Invalid draft creation timestamp"
            ) from exc

        if created_at.utcoffset() is None:
            raise BaselineValidationError(
                "Creation timestamp requires timezone"
            )

        now = datetime.now(timezone.utc)

        if created_at > now:
            raise BaselineValidationError(
                "Draft creation timestamp is in the future"
            )

        # Tao ban sao, khong sua DRAFT goc
        approved = deepcopy(draft)

        approved["status"] = "APPROVED"
        approved["approved_by"] = approved_by.strip()
        approved["approved_at"] = now.isoformat()

        # Khong tu dong bat remediation
        approved["auto_remediation"] = False

        # Tinh lai hash cho ban APPROVED
        approved["content_sha256"] = "0" * 64

        self.validate_schema(approved)

        approved["content_sha256"] = (
            self.calculate_content_hash(approved)
        )

        self.validate_schema(approved)

        if not self.verify_content_hash(approved):
            raise BaselineValidationError(
                "Approved baseline hash verification failed"
            )

        # Chi cho phep thay doi cac truong phe duyet
        allowed_changes = {
            "status",
            "approved_by",
            "approved_at",
            "content_sha256"
        }

        for field in draft:

            if field not in allowed_changes:

                if approved[field] != draft[field]:
                    raise BaselineValidationError(
                        "Unexpected approval change: " + field
                    )

        # Kiem tra lai lich su truoc khi tra ket qua
        if self.get_latest_version(
            baseline_id,
            storage_dir
        ) != version:

            raise BaselineValidationError(
                "Baseline history changed during approval"
            )

        current = self.load_baseline(
            baseline_id,
            version,
            storage_dir
        )

        if current != draft:
            raise BaselineValidationError(
                "Draft changed during approval"
            )

        # Chi tra ve ban sao APPROVED
        # Chua luu file va chua kich hoat Baseline
        return approved


    def get_approval_path(
        self,
        baseline_id,
        version,
        storage_dir=None
    ):

        from pathlib import Path

        # Tai su dung kiem tra UUID va version
        draft_path = Path(
            self.get_baseline_path(
                baseline_id,
                version,
                storage_dir
            )
        )

        repository = draft_path.parent.resolve()
        approval_dir = repository / "approvals"

        if approval_dir.is_symlink():
            raise BaselineValidationError(
                "Approval directory must not be a symbolic link"
            )

        if approval_dir.exists() and not approval_dir.is_dir():
            raise BaselineValidationError(
                "Invalid approval directory"
            )

        if approval_dir.resolve().parent != repository:
            raise BaselineValidationError(
                "Invalid approval storage scope"
            )

        path = approval_dir / (
            f"{baseline_id}_v{version}_approval.json"
        )

        if path.is_symlink():
            raise BaselineValidationError(
                "Approval file must not be a symbolic link"
            )

        return path


    @_repository_guard
    def validate_approval_evidence(
        self,
        evidence,
        storage_dir=None
    ):

        import json
        import uuid
        import hashlib
        import hmac
        import re
        from copy import deepcopy
        from datetime import datetime, timezone

        required = {
            "approval_schema_version",
            "approval_id",
            "baseline_id",
            "version",
            "draft_sha256",
            "approved_sha256",
            "approved_by",
            "approved_at",
            "approved_baseline",
            "evidence_sha256"
        }

        # Kiem tra cau truc bang chung
        if not isinstance(evidence, dict):
            raise BaselineValidationError(
                "Approval evidence must be a dictionary"
            )

        if set(evidence) != required:
            raise BaselineValidationError(
                "Invalid approval evidence fields"
            )

        if evidence["approval_schema_version"] != "1.0":
            raise BaselineValidationError(
                "Unsupported approval schema version"
            )

        # Kiem tra Approval UUID
        try:

            approval_id = evidence["approval_id"]

            if str(uuid.UUID(approval_id)) != approval_id:
                raise ValueError("Non-canonical UUID")

        except (ValueError, TypeError, AttributeError) as exc:

            raise BaselineValidationError(
                "Invalid approval ID"
            ) from exc

        # Kiem tra dinh dang hash
        for field in (
            "draft_sha256",
            "approved_sha256",
            "evidence_sha256"
        ):

            value = evidence[field]

            if (
                not isinstance(value, str)
                or not re.fullmatch(r"[0-9a-f]{64}", value)
                or value == "0" * 64
            ):
                raise BaselineValidationError(
                    "Invalid approval hash: " + field
                )

        # Kiem tra hash cua toan bo bang chung
        payload = deepcopy(evidence)
        payload.pop("evidence_sha256")

        try:

            canonical = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False
            ).encode("utf-8")

        except (TypeError, ValueError) as exc:

            raise BaselineValidationError(
                "Invalid approval evidence content"
            ) from exc

        calculated = hashlib.sha256(
            canonical
        ).hexdigest()

        if not hmac.compare_digest(
            calculated,
            evidence["evidence_sha256"]
        ):
            raise BaselineValidationError(
                "Approval evidence hash mismatch"
            )

        baseline_id = evidence["baseline_id"]
        version = evidence["version"]

        # Kiem tra duong dan va chuoi lich su
        self.get_approval_path(
            baseline_id,
            version,
            storage_dir
        )

        latest = self.get_latest_version(
            baseline_id,
            storage_dir
        )

        if latest is None or version > latest:
            raise BaselineValidationError(
                "Approval references missing version"
            )

        # Doc DRAFT goc
        draft = self.load_baseline(
            baseline_id,
            version,
            storage_dir
        )

        self.validate_storage_baseline(draft)

        if draft["content_sha256"] != evidence["draft_sha256"]:
            raise BaselineValidationError(
                "Original draft hash mismatch"
            )

        # Kiem tra ban APPROVED
        approved = evidence["approved_baseline"]

        self.validate_schema(approved)

        if approved["status"] != "APPROVED":
            raise BaselineValidationError(
                "Approved status required"
            )

        if approved["auto_remediation"] is not False:
            raise BaselineValidationError(
                "Auto remediation must remain disabled"
            )

        if not self.verify_content_hash(approved):
            raise BaselineValidationError(
                "Approved content hash mismatch"
            )

        if (
            approved["content_sha256"]
            != evidence["approved_sha256"]
        ):
            raise BaselineValidationError(
                "Approved evidence hash mismatch"
            )

        # Kiem tra metadata phe duyet
        for field in (
            "baseline_id",
            "version",
            "approved_by",
            "approved_at"
        ):

            if approved[field] != evidence[field]:
                raise BaselineValidationError(
                    "Approval metadata mismatch: " + field
                )

        if (
            not isinstance(approved["approved_by"], str)
            or not approved["approved_by"].strip()
        ):
            raise BaselineValidationError(
                "Invalid approver identity"
            )

        # Khong cho phep thay doi cau hinh DRAFT
        allowed_changes = {
            "status",
            "approved_by",
            "approved_at",
            "content_sha256"
        }

        for field in draft:

            if field not in allowed_changes:

                if approved[field] != draft[field]:
                    raise BaselineValidationError(
                        "Unexpected approved field: " + field
                    )

        # Kiem tra thu tu thoi gian
        try:

            created_at = datetime.fromisoformat(
                draft["created_at"].replace("Z", "+00:00")
            )

            approved_at = datetime.fromisoformat(
                approved["approved_at"].replace("Z", "+00:00")
            )

            if (
                created_at.utcoffset() is None
                or approved_at.utcoffset() is None
            ):
                raise ValueError("Timezone required")

            if not (
                created_at <= approved_at
                <= datetime.now(timezone.utc)
            ):
                raise ValueError("Invalid approval time")

        except (TypeError, ValueError) as exc:

            raise BaselineValidationError(
                "Invalid approval timestamp"
            ) from exc

        return True


    @_repository_guard
    def save_approval(
        self,
        baseline_id,
        version,
        approved_by,
        approver_role,
        expected_draft_hash,
        storage_dir=None
    ):

        import os
        import json
        import uuid
        import hashlib
        import tempfile

        # Phe duyet lai tu DRAFT da luu
        # Khong nhan ban APPROVED tu client
        approved = self.approve_baseline(
            baseline_id=baseline_id,
            version=version,
            approved_by=approved_by,
            approver_role=approver_role,
            expected_draft_hash=expected_draft_hash,
            storage_dir=storage_dir
        )

        path = self.get_approval_path(
            baseline_id,
            version,
            storage_dir
        )

        # Khong ghi de bang chung da ton tai
        if path.exists():
            raise BaselineValidationError(
                "Approval evidence already exists"
            )

        evidence = {
            "approval_schema_version": "1.0",
            "approval_id": str(uuid.uuid4()),
            "baseline_id": baseline_id,
            "version": version,
            "draft_sha256": expected_draft_hash,
            "approved_sha256": approved["content_sha256"],
            "approved_by": approved["approved_by"],
            "approved_at": approved["approved_at"],
            "approved_baseline": approved
        }

        canonical = json.dumps(
            evidence,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False
        ).encode("utf-8")

        evidence["evidence_sha256"] = hashlib.sha256(
            canonical
        ).hexdigest()

        # Xac minh bang chung truoc khi luu
        self.validate_approval_evidence(
            evidence,
            storage_dir
        )

        payload = json.dumps(
            evidence,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        ).encode("utf-8")

        if len(payload) > 5 * 1024 * 1024:
            raise BaselineValidationError(
                "Approval evidence exceeds file size limit"
            )

        path.parent.mkdir(
            parents=False,
            exist_ok=True
        )

        # Kiem tra lai duong dan
        path = self.get_approval_path(
            baseline_id,
            version,
            storage_dir
        )

        temporary = None

        try:

            # Ghi file tam trong cung thu muc
            with tempfile.NamedTemporaryFile(
                mode="wb",
                prefix=".approval_",
                suffix=".tmp",
                dir=path.parent,
                delete=False
            ) as file:

                from pathlib import Path

                temporary = Path(file.name)

                file.write(payload)
                file.flush()
                os.fsync(file.fileno())

            if temporary.read_bytes() != payload:
                raise BaselineValidationError(
                    "Temporary approval verification failed"
                )

            # Kiem tra lai phien ban va DRAFT
            if self.get_latest_version(
                baseline_id,
                storage_dir
            ) != version:
                raise BaselineValidationError(
                    "Baseline history changed before saving"
                )

            self.validate_approval_evidence(
                evidence,
                storage_dir
            )

            # Tao file dich ma khong ghi de
            # Yeu cau filesystem ho tro hard link
            try:

                os.link(temporary, path)

            except FileExistsError as exc:

                raise BaselineValidationError(
                    "Approval evidence already exists"
                ) from exc

        except OSError as exc:

            raise BaselineValidationError(
                "Approval storage failed"
            ) from exc

        finally:

            if temporary is not None:
                temporary.unlink(missing_ok=True)

        return path


    @_repository_guard
    def load_approval(
        self,
        baseline_id,
        version,
        storage_dir=None
    ):

        import json

        # Xac dinh duong dan hop le
        path = self.get_approval_path(
            baseline_id,
            version,
            storage_dir
        )

        if not path.is_file():
            raise BaselineValidationError(
                "Approval evidence file not found"
            )

        if path.is_symlink():
            raise BaselineValidationError(
                "Symbolic link approval file is forbidden"
            )

        if path.resolve().parent != path.parent.resolve():
            raise BaselineValidationError(
                "Invalid approval file scope"
            )

        # Tu choi JSON co key trung lap
        def reject_duplicate_keys(pairs):

            result = {}

            for key, value in pairs:

                if key in result:
                    raise BaselineValidationError(
                        "Duplicate JSON key: " + key
                    )

                result[key] = value

            return result

        # Tu choi NaN va Infinity
        def reject_constant(value):

            raise BaselineValidationError(
                "Invalid JSON constant: " + value
            )

        max_size = 5 * 1024 * 1024

        try:

            if path.stat().st_size > max_size:
                raise BaselineValidationError(
                    "Approval evidence exceeds file size limit"
                )

            # Gioi han so byte doc tu file
            with path.open("rb") as file:
                raw = file.read(max_size + 1)

            if len(raw) > max_size:
                raise BaselineValidationError(
                    "Approval evidence exceeds file size limit"
                )

            evidence = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=reject_duplicate_keys,
                parse_constant=reject_constant
            )

        except (
            OSError,
            UnicodeError,
            ValueError,
            RecursionError
        ) as exc:

            raise BaselineValidationError(
                "Cannot read approval evidence"
            ) from exc

        if not isinstance(evidence, dict):
            raise BaselineValidationError(
                "Approval evidence must be a dictionary"
            )

        # Kiem tra danh tinh trong file va ten file
        if evidence.get("baseline_id") != baseline_id:
            raise BaselineValidationError(
                "Approval filename identity mismatch"
            )

        if (
            type(evidence.get("version")) is not int
            or evidence["version"] != version
        ):
            raise BaselineValidationError(
                "Approval filename version mismatch"
            )

        # Xac minh Schema, hash va DRAFT goc
        self.validate_approval_evidence(
            evidence,
            storage_dir
        )

        # Phat hien thay doi file trong luc kiem tra
        try:

            with path.open("rb") as file:
                current = file.read(max_size + 1)

            if current != raw:
                raise BaselineValidationError(
                    "Approval evidence changed during loading"
                )

        except OSError as exc:

            raise BaselineValidationError(
                "Cannot recheck approval evidence"
            ) from exc

        return evidence


    @_repository_guard
    def list_approved_versions(
        self,
        baseline_id,
        storage_dir=None
    ):

        import re

        # Xac minh UUID va repository
        sample_path = self.get_approval_path(
            baseline_id,
            1,
            storage_dir
        )

        approval_dir = sample_path.parent

        # Kiem tra toan bo chuoi DRAFT
        draft_versions = self.list_baseline_versions(
            baseline_id,
            storage_dir
        )

        if not self.validate_version_chain(
            baseline_id,
            storage_dir
        ):
            raise BaselineValidationError(
                "Invalid baseline version chain"
            )

        if not approval_dir.exists():
            return []

        pattern = re.compile(
            re.escape(baseline_id)
            + r"_v([1-9][0-9]*)_approval[.]json"
        )

        prefix = baseline_id + "_v"

        def discover():

            versions = []

            for path in approval_dir.iterdir():

                if not path.name.startswith(prefix):
                    continue

                match = pattern.fullmatch(path.name)

                if match is None:
                    raise BaselineValidationError(
                        "Invalid approval filename: "
                        + path.name
                    )

                if path.is_symlink() or not path.is_file():
                    raise BaselineValidationError(
                        "Invalid approval file"
                    )

                try:

                    version = int(match.group(1))

                except ValueError as exc:

                    raise BaselineValidationError(
                        "Invalid approval version"
                    ) from exc

                if version not in draft_versions:
                    raise BaselineValidationError(
                        "Approval references missing draft version"
                    )

                versions.append(version)

            return sorted(versions)

        try:

            versions = discover()

            # Khong bo qua bang chung bi hong
            for version in versions:

                self.load_approval(
                    baseline_id,
                    version,
                    storage_dir
                )

            if discover() != versions:
                raise BaselineValidationError(
                    "Approval history changed during validation"
                )

            if self.list_baseline_versions(
                baseline_id,
                storage_dir
            ) != draft_versions:
                raise BaselineValidationError(
                    "Draft history changed during validation"
                )

        except OSError as exc:

            raise BaselineValidationError(
                "Cannot inspect approval repository"
            ) from exc

        return versions


    @_repository_guard
    def get_latest_approved_version(
        self,
        baseline_id,
        storage_dir=None
    ):

        versions = self.list_approved_versions(
            baseline_id,
            storage_dir
        )

        if not versions:
            return None

        return versions[-1]


    @_repository_guard
    def get_approved_baseline(
        self,
        baseline_id,
        version=None,
        storage_dir=None
    ):

        from copy import deepcopy

        # Neu khong chi dinh version,
        # chon version duoc phe duyet moi nhat
        if version is None:

            version = self.get_latest_approved_version(
                baseline_id,
                storage_dir
            )

            if version is None:
                raise BaselineValidationError(
                    "No approved baseline available"
                )

        # Chi tra ve Baseline da duoc xac minh
        evidence = self.load_approval(
            baseline_id,
            version,
            storage_dir
        )

        approved = evidence["approved_baseline"]

        if approved["status"] != "APPROVED":
            raise BaselineValidationError(
                "Approved baseline required"
            )

        if approved["auto_remediation"] is not False:
            raise BaselineValidationError(
                "Unexpected auto remediation state"
            )

        return deepcopy(approved)





