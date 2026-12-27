"""Action Policy – danh mục (allowlist) các hành động AWS mà Execution Engine được phép làm.

Mỗi hành động khai báo:
- quyền ứng dụng cần có (MANAGE_*), loại tài nguyên, mức rủi ro (LOW/MEDIUM/HIGH),
- các trường tham số và cách kiểm tra chặt,
- `execute(ec2, params, ctx)`: gọi đúng một nhóm AWS API thực tế,
- `verify(ec2, params, result)`: đọc lại AWS (read-after-write) để xác nhận trạng thái.

Không có hành động nào ngoài danh mục này: AI hay người dùng không thể yêu cầu API tùy ý.
"""

import ipaddress
import re
import time

from dataclasses import dataclass, field

from botocore.exceptions import ClientError

from aws_management import config


MANAGED_TAG = {"Key": "ManagedBy", "Value": "DACN-AWS-SAS"}

RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}

PUBLIC_CIDRS = frozenset({"0.0.0.0/0", "::/0"})

# Dải công khai rộng hơn mức này bị coi như mở ra Internet (vd. 0.0.0.0/1 + 128.0.0.0/1 = toàn bộ IPv4).
MIN_PUBLIC_PREFIX = {4: 16, 6: 32}


def is_public_cidr(cidr):
    """True nếu là toàn bộ Internet hoặc một dải công khai quá rộng; dải nội bộ thì không."""
    network = ipaddress.ip_network(cidr)
    return cidr in PUBLIC_CIDRS or (
        not network.is_private and network.prefixlen < MIN_PUBLIC_PREFIX[network.version]
    )

# Có thể patch trong unit test để không phải chờ thật.
SLEEP = time.sleep
VERIFY_ATTEMPTS = 6
VERIFY_DELAY = 2.0


class ActionValidationError(ValueError):
    """Tham số yêu cầu không hợp lệ."""


class ExecutionFailure(RuntimeError):
    """AWS API báo thành công nhưng kết quả không như mong đợi (không được báo SUCCESS)."""


# ==================================================
# KIỂM TRA THAM SỐ
# ==================================================

ID_PATTERNS = {
    "vpc_id": r"vpc-[0-9a-f]{8,17}",
    "subnet_id": r"subnet-[0-9a-f]{8,17}",
    "group_id": r"sg-[0-9a-f]{8,17}",
    "route_table_id": r"rtb-[0-9a-f]{8,17}",
    "network_acl_id": r"acl-[0-9a-f]{8,17}",
    "internet_gateway_id": r"igw-[0-9a-f]{8,17}",
    "nat_gateway_id": r"nat-[0-9a-f]{8,17}",
    "allocation_id": r"eipalloc-[0-9a-f]{8,17}",
    "network_interface_id": r"eni-[0-9a-f]{8,17}",
    "association_id": r"rtbassoc-[0-9a-f]{8,17}",
    "route_target_id": r"(?:igw|nat)-[0-9a-f]{8,17}",
    "resource_id": r"(?:vpc|subnet|sg|rtb|acl|igw|nat|eipalloc|eni)-[0-9a-f]{8,17}"
}

AZ_PATTERN = re.compile(r"[a-z]{2}-[a-z]+-[0-9][a-z]")
NAME_PATTERN = re.compile(r"[\w .:/=+\-@]{1,128}", re.UNICODE)
# Ký tự AWS cho phép trong GroupName/Description của Security Group.
SG_TEXT_PATTERN = re.compile(r"[A-Za-z0-9 ._\-:/()#,@\[\]+=&;{}!$*]{1,255}")
TAG_KEY_PATTERN = re.compile(r"[\w .:/=+\-@]{1,128}", re.UNICODE)

PROTOCOLS = {"tcp": "6", "udp": "17", "icmp": "1", "-1": "-1"}


def _cidr(value, label, version=None):
    if not isinstance(value, str):
        raise ActionValidationError(f"{label} phải là CIDR.")

    try:
        network = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as error:
        raise ActionValidationError(f"{label} không hợp lệ: {value!r}.") from error

    if version and network.version != version:
        raise ActionValidationError(f"{label} phải là IPv{version}.")

    return str(network)


def _int(value, label, low, high):
    if type(value) is str and re.fullmatch(r"-?\d{1,6}", value.strip()):
        value = int(value)

    if type(value) is not int or not low <= value <= high:
        raise ActionValidationError(f"{label} phải là số nguyên trong [{low}, {high}].")

    return value


def _bool(value, label):
    if isinstance(value, bool):
        return value

    if value in ("true", "false"):
        return value == "true"

    raise ActionValidationError(f"{label} phải là true/false.")


def _text(value, label, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value.strip()):
        raise ActionValidationError(f"{label} chứa ký tự không hợp lệ hoặc quá dài.")

    return value.strip()


@dataclass(frozen=True)
class Field:
    name: str
    kind: str
    label: str
    required: bool = True
    choices: tuple = ()


def validate_field(spec, value):
    kind = spec.kind

    if kind in ID_PATTERNS:
        if not isinstance(value, str) or not re.fullmatch(ID_PATTERNS[kind], value.strip()):
            raise ActionValidationError(f"{spec.label} không đúng định dạng AWS ID.")
        return value.strip()

    if kind == "cidr4":
        return _cidr(value, spec.label, 4)

    if kind == "cidr":
        return _cidr(value, spec.label)

    if kind == "port":
        return _int(value, spec.label, -1, 65535)

    if kind == "rule_number":
        return _int(value, spec.label, 1, 32766)

    if kind == "bool":
        return _bool(value, spec.label)

    if kind == "choice":
        if value not in spec.choices:
            raise ActionValidationError(f"{spec.label} phải thuộc {list(spec.choices)}.")
        return value

    if kind == "name":
        return _text(value, spec.label, NAME_PATTERN)

    if kind == "sg_text":
        return _text(value, spec.label, SG_TEXT_PATTERN)

    if kind == "tag_key":
        value = _text(value, spec.label, TAG_KEY_PATTERN)
        if value.lower().startswith("aws:"):
            raise ActionValidationError("Không được sửa tag hệ thống aws:*.")
        return value

    if kind == "az":
        if not isinstance(value, str) or not AZ_PATTERN.fullmatch(value):
            raise ActionValidationError(f"{spec.label} không hợp lệ.")
        return value

    raise ActionValidationError(f"Kiểu tham số không hỗ trợ: {kind}")


# ==================================================
# ĐỊNH NGHĨA HÀNH ĐỘNG
# ==================================================

@dataclass(frozen=True)
class Action:
    code: str
    label: str
    category: str
    resource_type: str
    permission: str
    risk: str
    fields: tuple
    resource_field: str | None
    execute: object
    verify: object
    extra_check: object = None
    risk_fn: object = None
    description: str = ""
    long_running: bool = False

    def field_names(self):
        return {spec.name for spec in self.fields}


def _tag_spec(resource_type, ctx, name=None):
    tags = [MANAGED_TAG, {"Key": "DACN-ChangeRequest", "Value": ctx["request_uid"]}]

    if name:
        tags.append({"Key": "Name", "Value": name})

    return [{"ResourceType": resource_type, "Tags": tags}]


def poll(check):
    """Đọc lại AWS nhiều lần (eventual consistency). Trả (ok, observed)."""
    observed = None

    for attempt in range(VERIFY_ATTEMPTS):
        ok, observed = check()

        if ok:
            return True, observed

        if attempt < VERIFY_ATTEMPTS - 1:
            SLEEP(VERIFY_DELAY)

    return False, observed


def _not_found(error):
    code = error.response.get("Error", {}).get("Code", "")
    return code.endswith(".NotFound") or code.endswith("NotFound")


def _absent(describe):
    """True nếu describe báo NotFound hoặc trả danh sách rỗng."""
    try:
        return len(describe()) == 0
    except ClientError as error:
        if _not_found(error):
            return True
        raise


def _ip_permission(params):
    protocol = params["protocol"]
    cidr = params["cidr"]
    perm = {"IpProtocol": protocol}

    if protocol != "-1":
        perm["FromPort"] = params["from_port"]
        perm["ToPort"] = params["to_port"]

    entry_key, cidr_key = (
        ("Ipv6Ranges", "CidrIpv6")
        if ipaddress.ip_network(cidr).version == 6
        else ("IpRanges", "CidrIp")
    )
    entry = {cidr_key: cidr}

    if params.get("description"):
        entry["Description"] = params["description"]

    perm[entry_key] = [entry]
    return perm


def _sg_rule_present(ec2, params, egress):
    rules = []
    paginator = ec2.get_paginator("describe_security_group_rules")

    for page in paginator.paginate(
        Filters=[{"Name": "group-id", "Values": [params["group_id"]]}]
    ):
        rules.extend(page.get("SecurityGroupRules", []))

    protocol = params["protocol"]

    for rule in rules:
        if rule.get("IsEgress") != egress:
            continue
        if rule.get("IpProtocol") != protocol:
            continue
        if (rule.get("CidrIpv4") or rule.get("CidrIpv6")) != params["cidr"]:
            continue
        if protocol != "-1" and (
            rule.get("FromPort") != params["from_port"]
            or rule.get("ToPort") != params["to_port"]
        ):
            continue
        return True, {"security_group_rule_id": rule.get("SecurityGroupRuleId")}

    return False, {"matching_rule": None}


def _sg_rule_fields():
    return (
        Field("group_id", "group_id", "Security Group ID"),
        Field("protocol", "choice", "Giao thức", choices=("tcp", "udp", "icmp", "-1")),
        Field("from_port", "port", "Từ cổng", required=False),
        Field("to_port", "port", "Đến cổng", required=False),
        Field("cidr", "cidr", "CIDR nguồn/đích"),
        Field("description", "sg_text", "Mô tả rule", required=False)
    )


def _check_sg_ports(params):
    if params["protocol"] == "-1":
        params.pop("from_port", None)
        params.pop("to_port", None)
        return

    if "from_port" not in params or "to_port" not in params:
        raise ActionValidationError("TCP/UDP/ICMP cần from_port và to_port.")

    if params["protocol"] in ("tcp", "udp"):
        if not 0 <= params["from_port"] <= params["to_port"] <= 65535:
            raise ActionValidationError("Dải cổng không hợp lệ.")


def _sg_authorize(egress):
    def execute(ec2, params, ctx):
        api = (
            ec2.authorize_security_group_egress
            if egress else ec2.authorize_security_group_ingress
        )
        response = api(GroupId=params["group_id"], IpPermissions=[_ip_permission(params)])

        if response.get("Return") is False:
            raise ExecutionFailure("AWS không xác nhận thêm rule.")

        return {"rule_ids": [r.get("SecurityGroupRuleId") for r in response.get("SecurityGroupRules", [])]}

    def verify(ec2, params, result):
        return poll(lambda: _sg_rule_present(ec2, params, egress))

    return execute, verify


def _sg_revoke(egress):
    def execute(ec2, params, ctx):
        api = (
            ec2.revoke_security_group_egress
            if egress else ec2.revoke_security_group_ingress
        )
        response = api(GroupId=params["group_id"], IpPermissions=[_ip_permission(params)])

        # AWS trả Return=True kể cả khi rule không tồn tại (UnknownIpPermissions).
        if response.get("UnknownIpPermissions"):
            raise ExecutionFailure("Rule cần thu hồi không tồn tại trên AWS.")

        if response.get("Return") is not True:
            raise ExecutionFailure("AWS không xác nhận thu hồi rule.")

        return {"revoked": True}

    def verify(ec2, params, result):
        def check():
            present, observed = _sg_rule_present(ec2, params, egress)
            return (not present), observed

        return poll(check)

    return execute, verify


def _sg_risk(params):
    return "HIGH" if is_public_cidr(params["cidr"]) else "MEDIUM"


# ---------- VPC ----------

def _vpc_create(ec2, params, ctx):
    vpc = ec2.create_vpc(
        CidrBlock=params["cidr"],
        TagSpecifications=_tag_spec("vpc", ctx, params.get("name"))
    )["Vpc"]
    return {"vpc_id": vpc["VpcId"]}


def _vpc_create_verify(ec2, params, result):
    def check():
        vpcs = ec2.describe_vpcs(VpcIds=[result["vpc_id"]])["Vpcs"]
        ok = bool(vpcs) and vpcs[0].get("State") == "available" and vpcs[0].get("CidrBlock") == params["cidr"]
        return ok, {"state": vpcs[0].get("State") if vpcs else None}

    return poll(check)


def _vpc_delete(ec2, params, ctx):
    ec2.delete_vpc(VpcId=params["vpc_id"])
    return {"deleted": params["vpc_id"]}


def _vpc_delete_verify(ec2, params, result):
    return poll(lambda: (
        _absent(lambda: ec2.describe_vpcs(VpcIds=[params["vpc_id"]])["Vpcs"]),
        {"vpc_id": params["vpc_id"]}
    ))


def _vpc_dns(ec2, params, ctx):
    key = {"hostnames": "EnableDnsHostnames", "support": "EnableDnsSupport"}[params["attribute"]]
    ec2.modify_vpc_attribute(VpcId=params["vpc_id"], **{key: {"Value": params["enabled"]}})
    return {"attribute": key}


def _vpc_dns_verify(ec2, params, result):
    key = result["attribute"]
    attribute = key[0].lower() + key[1:]

    def check():
        value = ec2.describe_vpc_attribute(VpcId=params["vpc_id"], Attribute=attribute)[key]["Value"]
        return value == params["enabled"], {attribute: value}

    return poll(check)


# ---------- Subnet ----------

def _subnet_create(ec2, params, ctx):
    kwargs = dict(
        VpcId=params["vpc_id"],
        CidrBlock=params["cidr"],
        TagSpecifications=_tag_spec("subnet", ctx, params.get("name"))
    )

    if params.get("availability_zone"):
        kwargs["AvailabilityZone"] = params["availability_zone"]

    return {"subnet_id": ec2.create_subnet(**kwargs)["Subnet"]["SubnetId"]}


def _subnet_create_verify(ec2, params, result):
    def check():
        subnets = ec2.describe_subnets(SubnetIds=[result["subnet_id"]])["Subnets"]
        ok = (
            bool(subnets)
            and subnets[0].get("State") == "available"
            and subnets[0].get("VpcId") == params["vpc_id"]
            and subnets[0].get("CidrBlock") == params["cidr"]
        )
        return ok, {"state": subnets[0].get("State") if subnets else None}

    return poll(check)


def _subnet_delete(ec2, params, ctx):
    ec2.delete_subnet(SubnetId=params["subnet_id"])
    return {"deleted": params["subnet_id"]}


def _subnet_delete_verify(ec2, params, result):
    return poll(lambda: (
        _absent(lambda: ec2.describe_subnets(SubnetIds=[params["subnet_id"]])["Subnets"]),
        {"subnet_id": params["subnet_id"]}
    ))


def _subnet_public(ec2, params, ctx):
    ec2.modify_subnet_attribute(
        SubnetId=params["subnet_id"],
        MapPublicIpOnLaunch={"Value": params["enabled"]}
    )
    return {}


def _subnet_public_verify(ec2, params, result):
    def check():
        subnet = ec2.describe_subnets(SubnetIds=[params["subnet_id"]])["Subnets"][0]
        value = subnet.get("MapPublicIpOnLaunch")
        return value == params["enabled"], {"map_public_ip_on_launch": value}

    return poll(check)


# ---------- Route Table ----------

def _rt_describe(ec2, route_table_id):
    return ec2.describe_route_tables(RouteTableIds=[route_table_id])["RouteTables"]


def _rt_create(ec2, params, ctx):
    table = ec2.create_route_table(
        VpcId=params["vpc_id"],
        TagSpecifications=_tag_spec("route-table", ctx, params.get("name"))
    )["RouteTable"]
    return {"route_table_id": table["RouteTableId"]}


def _rt_create_verify(ec2, params, result):
    return poll(lambda: (
        bool(_rt_describe(ec2, result["route_table_id"])),
        {"route_table_id": result["route_table_id"]}
    ))


def _rt_delete(ec2, params, ctx):
    ec2.delete_route_table(RouteTableId=params["route_table_id"])
    return {"deleted": params["route_table_id"]}


def _rt_delete_verify(ec2, params, result):
    return poll(lambda: (
        _absent(lambda: _rt_describe(ec2, params["route_table_id"])),
        {"route_table_id": params["route_table_id"]}
    ))


def _route_target_key(target):
    return "GatewayId" if target.startswith("igw-") else "NatGatewayId"


def _route_create(ec2, params, ctx):
    target = params["target_id"]
    ec2.create_route(
        RouteTableId=params["route_table_id"],
        DestinationCidrBlock=params["destination_cidr"],
        **{_route_target_key(target): target}
    )
    return {}


def _find_route(ec2, params):
    tables = _rt_describe(ec2, params["route_table_id"])
    for route in (tables[0].get("Routes", []) if tables else []):
        if route.get("DestinationCidrBlock") == params["destination_cidr"]:
            return route
    return None


def _route_create_verify(ec2, params, result):
    def check():
        route = _find_route(ec2, params)
        target = route and (route.get("GatewayId") or route.get("NatGatewayId"))
        ok = bool(route) and target == params["target_id"] and route.get("State") == "active"
        return ok, {"route": route}

    return poll(check)


def _route_delete(ec2, params, ctx):
    ec2.delete_route(
        RouteTableId=params["route_table_id"],
        DestinationCidrBlock=params["destination_cidr"]
    )
    return {}


def _route_delete_verify(ec2, params, result):
    return poll(lambda: (_find_route(ec2, params) is None, {"destination": params["destination_cidr"]}))


def _rt_associate(ec2, params, ctx):
    association = ec2.associate_route_table(
        RouteTableId=params["route_table_id"],
        SubnetId=params["subnet_id"]
    )["AssociationId"]
    return {"association_id": association}


def _rt_associate_verify(ec2, params, result):
    def check():
        tables = _rt_describe(ec2, params["route_table_id"])
        subnets = [a.get("SubnetId") for a in (tables[0].get("Associations", []) if tables else [])]
        return params["subnet_id"] in subnets, {"subnets": subnets}

    return poll(check)


def _rt_disassociate(ec2, params, ctx):
    ec2.disassociate_route_table(AssociationId=params["association_id"])
    return {}


def _rt_disassociate_verify(ec2, params, result):
    def check():
        tables = ec2.describe_route_tables(Filters=[{
            "Name": "association.route-table-association-id",
            "Values": [params["association_id"]]
        }])["RouteTables"]
        return not tables, {"remaining": len(tables)}

    return poll(check)


# ---------- Security Group ----------

def _sg_create(ec2, params, ctx):
    group = ec2.create_security_group(
        GroupName=params["group_name"],
        Description=params["description"],
        VpcId=params["vpc_id"],
        TagSpecifications=_tag_spec("security-group", ctx)
    )
    return {"group_id": group["GroupId"]}


def _sg_create_verify(ec2, params, result):
    def check():
        groups = ec2.describe_security_groups(GroupIds=[result["group_id"]])["SecurityGroups"]
        ok = bool(groups) and groups[0].get("VpcId") == params["vpc_id"]
        return ok, {"group_id": result["group_id"]}

    return poll(check)


def _sg_delete(ec2, params, ctx):
    ec2.delete_security_group(GroupId=params["group_id"])
    return {"deleted": params["group_id"]}


def _sg_delete_verify(ec2, params, result):
    return poll(lambda: (
        _absent(lambda: ec2.describe_security_groups(GroupIds=[params["group_id"]])["SecurityGroups"]),
        {"group_id": params["group_id"]}
    ))


# ---------- Network ACL ----------

def _nacl_entries(ec2, params):
    acls = ec2.describe_network_acls(NetworkAclIds=[params["network_acl_id"]])["NetworkAcls"]
    return acls[0].get("Entries", []) if acls else []


def _nacl_entry_present(ec2, params):
    for entry in _nacl_entries(ec2, params):
        if entry.get("RuleNumber") == params["rule_number"] and entry.get("Egress") == params["egress"]:
            return entry
    return None


def _nacl_check(params):
    if params["protocol"] in ("tcp", "udp"):
        if "from_port" not in params or "to_port" not in params:
            raise ActionValidationError("TCP/UDP cần from_port và to_port.")
        if not 0 <= params["from_port"] <= params["to_port"] <= 65535:
            raise ActionValidationError("Dải cổng không hợp lệ.")
    else:
        params.pop("from_port", None)
        params.pop("to_port", None)


def _nacl_create(ec2, params, ctx):
    kwargs = dict(
        NetworkAclId=params["network_acl_id"],
        RuleNumber=params["rule_number"],
        Protocol=PROTOCOLS[params["protocol"]],
        RuleAction=params["rule_action"],
        Egress=params["egress"],
        CidrBlock=params["cidr"]
    )

    if params["protocol"] in ("tcp", "udp"):
        kwargs["PortRange"] = {"From": params["from_port"], "To": params["to_port"]}

    if params["protocol"] == "icmp":
        kwargs["IcmpTypeCode"] = {"Type": -1, "Code": -1}

    ec2.create_network_acl_entry(**kwargs)
    return {}


def _nacl_create_verify(ec2, params, result):
    def check():
        entry = _nacl_entry_present(ec2, params)
        ok = (
            entry is not None
            and entry.get("RuleAction") == params["rule_action"]
            and entry.get("CidrBlock") == params["cidr"]
            and entry.get("Protocol") == PROTOCOLS[params["protocol"]]
        )
        return ok, {"entry": entry}

    return poll(check)


def _nacl_delete(ec2, params, ctx):
    ec2.delete_network_acl_entry(
        NetworkAclId=params["network_acl_id"],
        RuleNumber=params["rule_number"],
        Egress=params["egress"]
    )
    return {}


def _nacl_delete_verify(ec2, params, result):
    return poll(lambda: (_nacl_entry_present(ec2, params) is None, {"rule_number": params["rule_number"]}))


def _nacl_associate(ec2, params, ctx):
    acls = ec2.describe_network_acls(Filters=[{
        "Name": "association.subnet-id", "Values": [params["subnet_id"]]
    }])["NetworkAcls"]

    association = next(
        (
            a["NetworkAclAssociationId"]
            for acl in acls for a in acl.get("Associations", [])
            if a.get("SubnetId") == params["subnet_id"]
        ),
        None
    )

    if association is None:
        raise ExecutionFailure("Không tìm thấy liên kết NACL hiện tại của subnet.")

    new_id = ec2.replace_network_acl_association(
        AssociationId=association, NetworkAclId=params["network_acl_id"]
    )["NewAssociationId"]
    return {"previous_association_id": association, "association_id": new_id}


def _nacl_associate_verify(ec2, params, result):
    def check():
        acls = ec2.describe_network_acls(Filters=[{
            "Name": "association.subnet-id", "Values": [params["subnet_id"]]
        }])["NetworkAcls"]
        current = [acl["NetworkAclId"] for acl in acls]
        return current == [params["network_acl_id"]], {"network_acls": current}

    return poll(check)


# ---------- Internet / NAT Gateway ----------

def _igw_describe(ec2, igw_id):
    return ec2.describe_internet_gateways(InternetGatewayIds=[igw_id])["InternetGateways"]


def _igw_create(ec2, params, ctx):
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec("internet-gateway", ctx, params.get("name"))
    )["InternetGateway"]
    return {"internet_gateway_id": igw["InternetGatewayId"]}


def _igw_create_verify(ec2, params, result):
    return poll(lambda: (
        bool(_igw_describe(ec2, result["internet_gateway_id"])),
        {"internet_gateway_id": result["internet_gateway_id"]}
    ))


def _igw_attach(ec2, params, ctx):
    ec2.attach_internet_gateway(InternetGatewayId=params["internet_gateway_id"], VpcId=params["vpc_id"])
    return {}


def _igw_attachment(ec2, params):
    igws = _igw_describe(ec2, params["internet_gateway_id"])
    return [a for a in (igws[0].get("Attachments", []) if igws else []) if a.get("VpcId") == params["vpc_id"]]


def _igw_attach_verify(ec2, params, result):
    def check():
        attachments = _igw_attachment(ec2, params)
        ok = bool(attachments) and attachments[0].get("State") in ("available", "attached")
        return ok, {"attachments": attachments}

    return poll(check)


def _igw_detach(ec2, params, ctx):
    ec2.detach_internet_gateway(InternetGatewayId=params["internet_gateway_id"], VpcId=params["vpc_id"])
    return {}


def _igw_detach_verify(ec2, params, result):
    return poll(lambda: (not _igw_attachment(ec2, params), {"vpc_id": params["vpc_id"]}))


def _igw_delete(ec2, params, ctx):
    ec2.delete_internet_gateway(InternetGatewayId=params["internet_gateway_id"])
    return {"deleted": params["internet_gateway_id"]}


def _igw_delete_verify(ec2, params, result):
    return poll(lambda: (
        _absent(lambda: _igw_describe(ec2, params["internet_gateway_id"])),
        {"internet_gateway_id": params["internet_gateway_id"]}
    ))


def _nat_create(ec2, params, ctx):
    nat = ec2.create_nat_gateway(
        SubnetId=params["subnet_id"],
        AllocationId=params["allocation_id"],
        ClientToken=ctx["request_uid"],
        TagSpecifications=_tag_spec("natgateway", ctx, params.get("name"))
    )["NatGateway"]
    return {"nat_gateway_id": nat["NatGatewayId"]}


def _nat_state(ec2, nat_id):
    nats = ec2.describe_nat_gateways(NatGatewayIds=[nat_id])["NatGateways"]
    return nats[0].get("State") if nats else None


def _nat_wait(ec2, nat_id, target):
    # NAT Gateway cần vài phút: chờ tối đa ~5 phút, không báo SUCCESS nếu chưa đạt.
    state = None
    for _ in range(30):
        state = _nat_state(ec2, nat_id)
        if state == target or state == "failed":
            break
        SLEEP(10)
    return state == target, {"state": state}


def _nat_create_verify(ec2, params, result):
    return _nat_wait(ec2, result["nat_gateway_id"], "available")


def _nat_delete(ec2, params, ctx):
    ec2.delete_nat_gateway(NatGatewayId=params["nat_gateway_id"])
    return {}


def _nat_delete_verify(ec2, params, result):
    return _nat_wait(ec2, params["nat_gateway_id"], "deleted")


# ---------- Elastic IP ----------

def _eip_describe(ec2, allocation_id):
    return ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]


def _eip_allocate(ec2, params, ctx):
    address = ec2.allocate_address(
        Domain="vpc",
        TagSpecifications=_tag_spec("elastic-ip", ctx, params.get("name"))
    )
    return {"allocation_id": address["AllocationId"], "public_ip": address.get("PublicIp")}


def _eip_allocate_verify(ec2, params, result):
    return poll(lambda: (bool(_eip_describe(ec2, result["allocation_id"])), {"allocation_id": result["allocation_id"]}))


def _eip_associate(ec2, params, ctx):
    association = ec2.associate_address(
        AllocationId=params["allocation_id"],
        NetworkInterfaceId=params["network_interface_id"],
        AllowReassociation=False
    )["AssociationId"]
    return {"association_id": association}


def _eip_associate_verify(ec2, params, result):
    def check():
        addresses = _eip_describe(ec2, params["allocation_id"])
        eni = addresses[0].get("NetworkInterfaceId") if addresses else None
        return eni == params["network_interface_id"], {"network_interface_id": eni}

    return poll(check)


def _eip_disassociate(ec2, params, ctx):
    addresses = _eip_describe(ec2, params["allocation_id"])
    association = addresses[0].get("AssociationId") if addresses else None

    if not association:
        raise ExecutionFailure("Elastic IP hiện không được gắn với tài nguyên nào.")

    ec2.disassociate_address(AssociationId=association)
    return {"association_id": association}


def _eip_disassociate_verify(ec2, params, result):
    def check():
        addresses = _eip_describe(ec2, params["allocation_id"])
        association = addresses[0].get("AssociationId") if addresses else None
        return association is None, {"association_id": association}

    return poll(check)


def _eip_release(ec2, params, ctx):
    ec2.release_address(AllocationId=params["allocation_id"])
    return {"released": params["allocation_id"]}


def _eip_release_verify(ec2, params, result):
    return poll(lambda: (
        _absent(lambda: _eip_describe(ec2, params["allocation_id"])),
        {"allocation_id": params["allocation_id"]}
    ))


# ---------- Tags ----------

def _tag_set(ec2, params, ctx):
    ec2.create_tags(
        Resources=[params["resource_id"]],
        Tags=[{"Key": params["key"], "Value": params["value"]}]
    )
    return {}


def _tag_set_verify(ec2, params, result):
    def check():
        tags = ec2.describe_tags(Filters=[
            {"Name": "resource-id", "Values": [params["resource_id"]]},
            {"Name": "key", "Values": [params["key"]]}
        ])["Tags"]
        value = tags[0].get("Value") if tags else None
        return value == params["value"], {"value": value}

    return poll(check)


# ==================================================
# DANH MỤC
# ==================================================

def _name_field():
    return Field("name", "name", "Tên (tag Name)", required=False)


CATALOG = {action.code: action for action in (
    Action("VPC_CREATE", "Tạo VPC", "VPC", "vpc", "MANAGE_VPC", "MEDIUM",
           (Field("cidr", "cidr4", "CIDR IPv4"), _name_field()),
           None, _vpc_create, _vpc_create_verify),
    Action("VPC_SET_DNS", "Bật/tắt DNS của VPC", "VPC", "vpc", "MANAGE_VPC", "MEDIUM",
           (Field("vpc_id", "vpc_id", "VPC ID"),
            Field("attribute", "choice", "Thuộc tính", choices=("hostnames", "support")),
            Field("enabled", "bool", "Bật")),
           "vpc_id", _vpc_dns, _vpc_dns_verify),
    Action("VPC_DELETE", "Xóa VPC", "VPC", "vpc", "MANAGE_VPC", "HIGH",
           (Field("vpc_id", "vpc_id", "VPC ID"),),
           "vpc_id", _vpc_delete, _vpc_delete_verify),

    Action("SUBNET_CREATE", "Tạo Subnet", "Subnet", "subnet", "MANAGE_SUBNETS", "MEDIUM",
           (Field("vpc_id", "vpc_id", "VPC ID"), Field("cidr", "cidr4", "CIDR IPv4"),
            Field("availability_zone", "az", "Availability Zone", required=False), _name_field()),
           "vpc_id", _subnet_create, _subnet_create_verify),
    Action("SUBNET_SET_PUBLIC_IP", "Bật/tắt tự gán Public IP", "Subnet", "subnet", "MANAGE_SUBNETS", "MEDIUM",
           (Field("subnet_id", "subnet_id", "Subnet ID"), Field("enabled", "bool", "Bật")),
           "subnet_id", _subnet_public, _subnet_public_verify,
           risk_fn=lambda p: "HIGH" if p["enabled"] else "MEDIUM"),
    Action("SUBNET_DELETE", "Xóa Subnet", "Subnet", "subnet", "MANAGE_SUBNETS", "HIGH",
           (Field("subnet_id", "subnet_id", "Subnet ID"),),
           "subnet_id", _subnet_delete, _subnet_delete_verify),

    Action("RT_CREATE", "Tạo Route Table", "Route Table", "route_table", "MANAGE_ROUTE_TABLES", "MEDIUM",
           (Field("vpc_id", "vpc_id", "VPC ID"), _name_field()),
           "vpc_id", _rt_create, _rt_create_verify),
    Action("RT_CREATE_ROUTE", "Thêm Route", "Route Table", "route_table", "MANAGE_ROUTE_TABLES", "HIGH",
           (Field("route_table_id", "route_table_id", "Route Table ID"),
            Field("destination_cidr", "cidr4", "CIDR đích"),
            Field("target_id", "route_target_id", "Đích (igw-/nat-)")),
           "route_table_id", _route_create, _route_create_verify),
    Action("RT_DELETE_ROUTE", "Xóa Route", "Route Table", "route_table", "MANAGE_ROUTE_TABLES", "HIGH",
           (Field("route_table_id", "route_table_id", "Route Table ID"),
            Field("destination_cidr", "cidr4", "CIDR đích")),
           "route_table_id", _route_delete, _route_delete_verify),
    Action("RT_ASSOCIATE", "Gắn Subnet vào Route Table", "Route Table", "route_table", "MANAGE_ROUTE_TABLES", "HIGH",
           (Field("route_table_id", "route_table_id", "Route Table ID"),
            Field("subnet_id", "subnet_id", "Subnet ID")),
           "route_table_id", _rt_associate, _rt_associate_verify),
    Action("RT_DISASSOCIATE", "Gỡ Subnet khỏi Route Table", "Route Table", "route_table", "MANAGE_ROUTE_TABLES", "HIGH",
           (Field("route_table_id", "route_table_id", "Route Table ID"),
            Field("association_id", "association_id", "Association ID")),
           "route_table_id", _rt_disassociate, _rt_disassociate_verify),
    Action("RT_DELETE", "Xóa Route Table", "Route Table", "route_table", "MANAGE_ROUTE_TABLES", "HIGH",
           (Field("route_table_id", "route_table_id", "Route Table ID"),),
           "route_table_id", _rt_delete, _rt_delete_verify),

    Action("SG_CREATE", "Tạo Security Group", "Security Group", "security_group", "MANAGE_SECURITY_GROUPS", "MEDIUM",
           (Field("vpc_id", "vpc_id", "VPC ID"), Field("group_name", "sg_text", "Tên nhóm"),
            Field("description", "sg_text", "Mô tả")),
           "vpc_id", _sg_create, _sg_create_verify),
    Action("SG_AUTHORIZE_INGRESS", "Thêm Inbound Rule", "Security Group", "security_group", "MANAGE_SECURITY_GROUPS", "MEDIUM",
           _sg_rule_fields(), "group_id", *_sg_authorize(False), extra_check=_check_sg_ports, risk_fn=_sg_risk),
    Action("SG_AUTHORIZE_EGRESS", "Thêm Outbound Rule", "Security Group", "security_group", "MANAGE_SECURITY_GROUPS", "MEDIUM",
           _sg_rule_fields(), "group_id", *_sg_authorize(True), extra_check=_check_sg_ports, risk_fn=_sg_risk),
    Action("SG_REVOKE_INGRESS", "Thu hồi Inbound Rule", "Security Group", "security_group", "MANAGE_SECURITY_GROUPS", "MEDIUM",
           _sg_rule_fields(), "group_id", *_sg_revoke(False), extra_check=_check_sg_ports),
    Action("SG_REVOKE_EGRESS", "Thu hồi Outbound Rule", "Security Group", "security_group", "MANAGE_SECURITY_GROUPS", "MEDIUM",
           _sg_rule_fields(), "group_id", *_sg_revoke(True), extra_check=_check_sg_ports),
    Action("SG_DELETE", "Xóa Security Group", "Security Group", "security_group", "MANAGE_SECURITY_GROUPS", "HIGH",
           (Field("group_id", "group_id", "Security Group ID"),),
           "group_id", _sg_delete, _sg_delete_verify),

    Action("NACL_CREATE_ENTRY", "Thêm NACL Rule", "Network ACL", "network_acl", "MANAGE_NETWORK_ACL", "HIGH",
           (Field("network_acl_id", "network_acl_id", "Network ACL ID"),
            Field("rule_number", "rule_number", "Số thứ tự rule"),
            Field("egress", "bool", "Outbound"),
            Field("protocol", "choice", "Giao thức", choices=("tcp", "udp", "icmp", "-1")),
            Field("rule_action", "choice", "Hành động", choices=("allow", "deny")),
            Field("cidr", "cidr4", "CIDR"),
            Field("from_port", "port", "Từ cổng", required=False),
            Field("to_port", "port", "Đến cổng", required=False)),
           "network_acl_id", _nacl_create, _nacl_create_verify, extra_check=_nacl_check),
    Action("NACL_DELETE_ENTRY", "Xóa NACL Rule", "Network ACL", "network_acl", "MANAGE_NETWORK_ACL", "HIGH",
           (Field("network_acl_id", "network_acl_id", "Network ACL ID"),
            Field("rule_number", "rule_number", "Số thứ tự rule"),
            Field("egress", "bool", "Outbound")),
           "network_acl_id", _nacl_delete, _nacl_delete_verify),
    Action("NACL_ASSOCIATE_SUBNET", "Gắn Subnet vào NACL", "Network ACL", "network_acl", "MANAGE_NETWORK_ACL", "HIGH",
           (Field("network_acl_id", "network_acl_id", "Network ACL ID"),
            Field("subnet_id", "subnet_id", "Subnet ID")),
           "network_acl_id", _nacl_associate, _nacl_associate_verify),

    Action("IGW_CREATE", "Tạo Internet Gateway", "Gateway", "internet_gateway", "MANAGE_GATEWAYS", "MEDIUM",
           (_name_field(),), None, _igw_create, _igw_create_verify),
    Action("IGW_ATTACH", "Attach Internet Gateway", "Gateway", "internet_gateway", "MANAGE_GATEWAYS", "HIGH",
           (Field("internet_gateway_id", "internet_gateway_id", "Internet Gateway ID"),
            Field("vpc_id", "vpc_id", "VPC ID")),
           "internet_gateway_id", _igw_attach, _igw_attach_verify),
    Action("IGW_DETACH", "Detach Internet Gateway", "Gateway", "internet_gateway", "MANAGE_GATEWAYS", "HIGH",
           (Field("internet_gateway_id", "internet_gateway_id", "Internet Gateway ID"),
            Field("vpc_id", "vpc_id", "VPC ID")),
           "internet_gateway_id", _igw_detach, _igw_detach_verify),
    Action("IGW_DELETE", "Xóa Internet Gateway", "Gateway", "internet_gateway", "MANAGE_GATEWAYS", "HIGH",
           (Field("internet_gateway_id", "internet_gateway_id", "Internet Gateway ID"),),
           "internet_gateway_id", _igw_delete, _igw_delete_verify),
    Action("NAT_CREATE", "Tạo NAT Gateway (có phí)", "Gateway", "nat_gateway", "MANAGE_GATEWAYS", "HIGH",
           (Field("subnet_id", "subnet_id", "Subnet ID (public)"),
            Field("allocation_id", "allocation_id", "Elastic IP Allocation ID"), _name_field()),
           "subnet_id", _nat_create, _nat_create_verify, long_running=True),
    Action("NAT_DELETE", "Xóa NAT Gateway", "Gateway", "nat_gateway", "MANAGE_GATEWAYS", "HIGH",
           (Field("nat_gateway_id", "nat_gateway_id", "NAT Gateway ID"),),
           "nat_gateway_id", _nat_delete, _nat_delete_verify, long_running=True),

    Action("EIP_ALLOCATE", "Cấp Elastic IP (có phí)", "Elastic IP", "elastic_ip", "MANAGE_ELASTIC_IP", "MEDIUM",
           (_name_field(),), None, _eip_allocate, _eip_allocate_verify),
    Action("EIP_ASSOCIATE", "Gắn Elastic IP", "Elastic IP", "elastic_ip", "MANAGE_ELASTIC_IP", "HIGH",
           (Field("allocation_id", "allocation_id", "Allocation ID"),
            Field("network_interface_id", "network_interface_id", "Network Interface ID")),
           "allocation_id", _eip_associate, _eip_associate_verify),
    Action("EIP_DISASSOCIATE", "Gỡ Elastic IP", "Elastic IP", "elastic_ip", "MANAGE_ELASTIC_IP", "HIGH",
           (Field("allocation_id", "allocation_id", "Allocation ID"),),
           "allocation_id", _eip_disassociate, _eip_disassociate_verify),
    Action("EIP_RELEASE", "Release Elastic IP", "Elastic IP", "elastic_ip", "MANAGE_ELASTIC_IP", "HIGH",
           (Field("allocation_id", "allocation_id", "Allocation ID"),),
           "allocation_id", _eip_release, _eip_release_verify),

    Action("TAG_SET", "Gắn/cập nhật Tag", "Tag", "tag", "MANAGE_AWS_TAGS", "LOW",
           (Field("resource_id", "resource_id", "Resource ID"),
            Field("key", "tag_key", "Khóa"),
            Field("value", "name", "Giá trị")),
           "resource_id", _tag_set, _tag_set_verify),
)}


# Loai thao tac dung cho pham vi quyen "Action Type" (form cap quyen chon theo loai nay).
ACTION_VERBS = ("CREATE", "MODIFY", "DELETE", "ASSOCIATE", "DISASSOCIATE")


def action_verb(action):
    """Loai thao tac cua hanh dong: tao, sua, xoa, gan, go."""
    code = action.code

    if code.endswith("_CREATE") or code == "EIP_ALLOCATE":
        return "CREATE"
    if code.endswith("_DELETE") or code.endswith("_RELEASE"):
        return "DELETE"
    if "DISASSOCIATE" in code or code.endswith("_DETACH"):
        return "DISASSOCIATE"
    if "ASSOCIATE" in code or code.endswith("_ATTACH"):
        return "ASSOCIATE"
    return "MODIFY"


def resource_types():
    """Cac gia tri Resource Type hop le (dung trong pham vi quyen)."""
    return sorted({action.resource_type for action in CATALOG.values()})


def is_enabled(action):
    return action.code in config.ENABLED_ACTIONS


def get_action(code):
    action = CATALOG.get(code)

    if action is None:
        raise ActionValidationError("Hành động không nằm trong Action Policy.")

    if not is_enabled(action):
        raise ActionValidationError(
            f"Hành động {action.label} đã tắt trên hệ thống này."
        )

    return action


def validate_params(action, payload):
    """Kiểm tra và chuẩn hóa tham số; từ chối khóa lạ."""
    if not isinstance(payload, dict):
        raise ActionValidationError("Tham số phải là object JSON.")

    unknown = set(payload) - action.field_names()

    if unknown:
        raise ActionValidationError(f"Tham số không được phép: {sorted(unknown)}")

    params = {}

    for spec in action.fields:
        value = payload.get(spec.name)

        if value is None or value == "":
            if spec.required:
                raise ActionValidationError(f"Thiếu tham số: {spec.label}.")
            continue

        params[spec.name] = validate_field(spec, value)

    if action.extra_check:
        action.extra_check(params)

    return params


def risk_level(action, params):
    risk = action.risk_fn(params) if action.risk_fn else action.risk
    return max(risk, action.risk, key=RISK_ORDER.__getitem__)


def resource_id(action, params):
    return params.get(action.resource_field) if action.resource_field else None


def catalog_for_ui(allowed=lambda action: True):
    """Mô tả form cho UI (không chứa logic thực thi)."""
    return [
        {
            "code": action.code,
            "label": action.label,
            "category": action.category,
            "resource_type": action.resource_type,
            "resource_field": action.resource_field,
            "permission": action.permission,
            "risk": action.risk,
            "long_running": action.long_running,
            "fields": [
                {"name": f.name, "kind": f.kind, "label": f.label,
                 "required": f.required, "choices": list(f.choices)}
                for f in action.fields
            ]
        }
        for action in CATALOG.values()
        if is_enabled(action) and allowed(action)
    ]
