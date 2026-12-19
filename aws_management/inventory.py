"""Live Inventory 3.0 – thu thập tài nguyên mạng AWS bằng Audit identity (READ ONLY).

- Chỉ dùng profile `aws-audit` đã xác minh STS (đúng Account + IAM identity).
- Dùng paginator khi API hỗ trợ; retry/backoff chuẩn của AWS SDK (BOTO_CONFIG).
- Mỗi loại tài nguyên có trạng thái riêng: OK | ACCESS_DENIED | ERROR.
  Thiếu quyền ở một loại không làm hỏng các loại khác, và KHÔNG được coi là "0 tài nguyên".
- Không ghi bất kỳ thay đổi nào lên AWS.
"""

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError

from aws_management import aws_session


# loại tài nguyên -> (API describe, khóa kết quả)
RESOURCE_APIS = {
    "vpcs": ("describe_vpcs", "Vpcs"),
    "subnets": ("describe_subnets", "Subnets"),
    "route_tables": ("describe_route_tables", "RouteTables"),
    "security_groups": ("describe_security_groups", "SecurityGroups"),
    "security_group_rules": ("describe_security_group_rules", "SecurityGroupRules"),
    "network_acls": ("describe_network_acls", "NetworkAcls"),
    "internet_gateways": ("describe_internet_gateways", "InternetGateways"),
    "nat_gateways": ("describe_nat_gateways", "NatGateways"),
    "elastic_ips": ("describe_addresses", "Addresses"),
    "network_interfaces": ("describe_network_interfaces", "NetworkInterfaces")
}

RESOURCE_LABELS = {
    "vpcs": "VPC",
    "subnets": "Subnet",
    "route_tables": "Route Table",
    "security_groups": "Security Group",
    "security_group_rules": "Security Group Rule",
    "network_acls": "Network ACL",
    "internet_gateways": "Internet Gateway",
    "nat_gateways": "NAT Gateway",
    "elastic_ips": "Elastic IP",
    "network_interfaces": "Network Interface"
}

MAX_ITEMS_PER_TYPE = 5000


def _name(item):
    for tag in item.get("Tags") or []:
        if tag.get("Key") == "Name":
            return tag.get("Value")
    return None


def _tags(item):
    return {
        tag["Key"]: tag.get("Value", "")
        for tag in item.get("Tags") or item.get("TagSet") or []
        if "Key" in tag
    }


def _rule(entry):
    return {
        "protocol": entry.get("IpProtocol"),
        "from_port": entry.get("FromPort"),
        "to_port": entry.get("ToPort"),
        "ipv4": [r.get("CidrIp") for r in entry.get("IpRanges", [])],
        "ipv6": [r.get("CidrIpv6") for r in entry.get("Ipv6Ranges", [])],
        "groups": [g.get("GroupId") for g in entry.get("UserIdGroupPairs", [])],
        "prefix_lists": [p.get("PrefixListId") for p in entry.get("PrefixListIds", [])]
    }


NORMALIZERS = {
    "vpcs": lambda v: {
        "id": v["VpcId"], "name": _name(v), "cidr": v.get("CidrBlock"),
        "state": v.get("State"), "is_default": v.get("IsDefault", False),
        "tags": _tags(v)
    },
    "subnets": lambda s: {
        "id": s["SubnetId"], "name": _name(s), "vpc_id": s.get("VpcId"),
        "cidr": s.get("CidrBlock"), "az": s.get("AvailabilityZone"),
        "map_public_ip": s.get("MapPublicIpOnLaunch", False),
        "available_ips": s.get("AvailableIpAddressCount"),
        "state": s.get("State"), "tags": _tags(s)
    },
    "route_tables": lambda r: {
        "id": r["RouteTableId"], "name": _name(r), "vpc_id": r.get("VpcId"),
        "main": any(a.get("Main") for a in r.get("Associations", [])),
        "subnets": [a["SubnetId"] for a in r.get("Associations", []) if a.get("SubnetId")],
        "associations": [
            {"id": a.get("RouteTableAssociationId"), "subnet_id": a.get("SubnetId"), "main": a.get("Main", False)}
            for a in r.get("Associations", [])
        ],
        "routes": [
            {
                "destination": x.get("DestinationCidrBlock")
                or x.get("DestinationIpv6CidrBlock")
                or x.get("DestinationPrefixListId"),
                "target": x.get("GatewayId") or x.get("NatGatewayId")
                or x.get("NetworkInterfaceId") or x.get("VpcPeeringConnectionId")
                or x.get("TransitGatewayId") or x.get("InstanceId"),
                "state": x.get("State"), "origin": x.get("Origin")
            }
            for x in r.get("Routes", [])
        ],
        "tags": _tags(r)
    },
    "security_groups": lambda g: {
        "id": g["GroupId"], "name": g.get("GroupName"), "vpc_id": g.get("VpcId"),
        "description": g.get("Description"),
        "inbound": [_rule(e) for e in g.get("IpPermissions", [])],
        "outbound": [_rule(e) for e in g.get("IpPermissionsEgress", [])],
        "tags": _tags(g)
    },
    "security_group_rules": lambda r: {
        "id": r["SecurityGroupRuleId"], "group_id": r.get("GroupId"),
        "egress": r.get("IsEgress", False), "protocol": r.get("IpProtocol"),
        "from_port": r.get("FromPort"), "to_port": r.get("ToPort"),
        "cidr": r.get("CidrIpv4") or r.get("CidrIpv6"),
        "referenced_group": (r.get("ReferencedGroupInfo") or {}).get("GroupId"),
        "description": r.get("Description")
    },
    "network_acls": lambda n: {
        "id": n["NetworkAclId"], "name": _name(n), "vpc_id": n.get("VpcId"),
        "is_default": n.get("IsDefault", False),
        "subnets": [a["SubnetId"] for a in n.get("Associations", []) if a.get("SubnetId")],
        "entries": [
            {
                "rule_number": e.get("RuleNumber"), "egress": e.get("Egress"),
                "protocol": e.get("Protocol"), "action": e.get("RuleAction"),
                "cidr": e.get("CidrBlock") or e.get("Ipv6CidrBlock"),
                "ports": e.get("PortRange")
            }
            for e in n.get("Entries", [])
        ],
        "tags": _tags(n)
    },
    "internet_gateways": lambda i: {
        "id": i["InternetGatewayId"], "name": _name(i),
        "attachments": [
            {"vpc_id": a.get("VpcId"), "state": a.get("State")}
            for a in i.get("Attachments", [])
        ],
        "tags": _tags(i)
    },
    "nat_gateways": lambda n: {
        "id": n["NatGatewayId"], "name": _name(n), "vpc_id": n.get("VpcId"),
        "subnet_id": n.get("SubnetId"), "state": n.get("State"),
        "connectivity": n.get("ConnectivityType"),
        "public_ips": [a.get("PublicIp") for a in n.get("NatGatewayAddresses", [])],
        "tags": _tags(n)
    },
    "elastic_ips": lambda a: {
        "id": a.get("AllocationId"), "public_ip": a.get("PublicIp"),
        "association_id": a.get("AssociationId"),
        "network_interface_id": a.get("NetworkInterfaceId"),
        "instance_id": a.get("InstanceId"), "domain": a.get("Domain"),
        "tags": _tags(a)
    },
    "network_interfaces": lambda e: {
        "id": e["NetworkInterfaceId"], "vpc_id": e.get("VpcId"),
        "subnet_id": e.get("SubnetId"), "status": e.get("Status"),
        "type": e.get("InterfaceType"), "private_ip": e.get("PrivateIpAddress"),
        "public_ip": (e.get("Association") or {}).get("PublicIp"),
        "groups": [g.get("GroupId") for g in e.get("Groups", [])],
        "description": e.get("Description")
    }
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def describe_all(client, operation, key):
    """Gọi API describe có phân trang; trả về toàn bộ phần tử."""
    items = []

    if client.can_paginate(operation):
        pages = client.get_paginator(operation).paginate()
    else:
        pages = [getattr(client, operation)()]

    for page in pages:
        batch = page.get(key, [])

        if not isinstance(batch, list):
            raise ValueError(f"Phản hồi {operation} không hợp lệ.")

        items.extend(batch)

        if len(items) > MAX_ITEMS_PER_TYPE:
            raise ValueError(f"{operation} vượt quá {MAX_ITEMS_PER_TYPE} phần tử.")

    return items


def collect_type(client, resource_type):
    """Thu thập một loại tài nguyên; lỗi quyền/lỗi API được ghi nhận, không raise."""
    operation, key = RESOURCE_APIS[resource_type]

    try:
        raw = describe_all(client, operation, key)

    except (ClientError, BotoCoreError, ValueError) as error:
        code = aws_session.error_code(error)

        return {
            "label": RESOURCE_LABELS[resource_type],
            "status": "ACCESS_DENIED" if aws_session.is_access_denied(error) else "ERROR",
            "error_code": code,
            "count": None,
            "items": []
        }

    items = [NORMALIZERS[resource_type](item) for item in raw]
    items.sort(key=lambda item: str(item.get("id")))

    return {
        "label": RESOURCE_LABELS[resource_type],
        "status": "OK",
        "error_code": None,
        "count": len(items),
        "items": items
    }


def collect_inventory(resource_types=None, session_provider=None):
    """Thu thập inventory mạng. Sai Account/identity => AwsScopeError (không thu thập)."""
    types = list(resource_types or RESOURCE_APIS)

    unknown = set(types) - set(RESOURCE_APIS)

    if unknown:
        raise ValueError(f"Loại tài nguyên không hỗ trợ: {sorted(unknown)}")

    provider = session_provider or aws_session.verified_session
    session, identity = provider("audit")
    client = aws_session.ec2_client(session)

    started = utc_now()
    resources = {t: collect_type(client, t) for t in types}

    return {
        "schema_version": "3.0",
        "read_only": True,
        "account_id": identity["account_id"],
        "region": identity["region"],
        "identity_arn": identity["identity_arn"],
        "collection_started_at": started,
        "collection_completed_at": utc_now(),
        "complete": all(item["status"] == "OK" for item in resources.values()),
        "missing_permissions": sorted(
            RESOURCE_APIS[t][0]
            for t, item in resources.items()
            if item["status"] == "ACCESS_DENIED"
        ),
        "resources": resources
    }
