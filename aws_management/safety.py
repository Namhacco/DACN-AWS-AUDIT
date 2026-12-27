"""Safety Check – cảnh báo/chặn yêu cầu thay đổi AWS sai trước khi phê duyệt và thực thi.

Kết quả gồm các mục {code, level, message}:
- BLOCK: vi phạm chính sách hoặc sai phạm vi -> KHÔNG được phê duyệt/thực thi, kể cả ADMIN.
- WARN : rủi ro cần người duyệt xác nhận đã đọc (acknowledge) trước khi phê duyệt.
- INFO : thông tin tham khảo.
Ngoại lệ: khi ADMIN bật Chế độ demo (safety_mode), DEMO_RELAXED_CODES chỉ còn là WARN.

Trạng thái hiện tại được đọc bằng Audit identity (READ ONLY). Nếu không đọc được
(thiếu quyền Describe), hệ thống KHÔNG giả định là an toàn mà sinh cảnh báo STATE_UNVERIFIED.
Safety Check chạy lại ở bước tạo, phê duyệt và ngay trước khi thực thi.
"""

import ipaddress

from botocore.exceptions import BotoCoreError, ClientError

from aws_management import actions as A
from aws_management import aws_session
from aws_management import config
from aws_management import safety_mode


# Cổng quản trị / cơ sở dữ liệu không bao giờ được mở ra Internet.
SENSITIVE_PORTS = {
    22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB",
    1433: "SQL Server", 1521: "Oracle", 2375: "Docker API", 2379: "etcd",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana",
    5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB"
}

# Khoảng cổng rộng hơn mức này ra Internet bị coi là mở quá rộng.
MAX_PUBLIC_PORT_SPAN = 10

# Luật được chuyển BLOCK -> WARN khi Chế độ demo đang bật (chỉ rule Security Group mở ra Internet).
DEMO_RELAXED_CODES = frozenset({"PUBLIC_ALL_TRAFFIC", "PUBLIC_SENSITIVE_PORT", "PUBLIC_WIDE_PORT_RANGE"})

COSTLY_ACTIONS = {"NAT_CREATE", "EIP_ALLOCATE"}

# AWS chỉ cho phép subnet IPv4 có kích thước từ /16 đến /28.
SUBNET_PREFIX_RANGE = (16, 28)


class StateUnavailable(Exception):
    """Không đọc được trạng thái hiện tại (thiếu quyền hoặc lỗi API)."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class StateReader:
    """Đọc trạng thái tài nguyên qua Audit identity (READ ONLY)."""

    LOOKUPS = {
        "vpc": ("describe_vpcs", "VpcIds", "Vpcs"),
        "subnet": ("describe_subnets", "SubnetIds", "Subnets"),
        "security_group": ("describe_security_groups", "GroupIds", "SecurityGroups"),
        "route_table": ("describe_route_tables", "RouteTableIds", "RouteTables"),
        "network_acl": ("describe_network_acls", "NetworkAclIds", "NetworkAcls"),
        "internet_gateway": ("describe_internet_gateways", "InternetGatewayIds", "InternetGateways"),
        "nat_gateway": ("describe_nat_gateways", "NatGatewayIds", "NatGateways"),
        "elastic_ip": ("describe_addresses", "AllocationIds", "Addresses"),
        "network_interface": ("describe_network_interfaces", "NetworkInterfaceIds", "NetworkInterfaces")
    }

    def __init__(self, client):
        self.client = client
        self.cache = {}

    def _call(self, operation, **kwargs):
        try:
            return getattr(self.client, operation)(**kwargs)
        except ClientError as error:
            code = aws_session.error_code(error)
            if code.endswith("NotFound") or code.endswith(".Malformed"):
                return None
            raise StateUnavailable(code) from error
        except BotoCoreError as error:
            raise StateUnavailable(type(error).__name__) from error

    def get(self, kind, resource_id):
        key = (kind, resource_id)

        if key not in self.cache:
            operation, id_key, result_key = self.LOOKUPS[kind]
            response = self._call(operation, **{id_key: [resource_id]})
            items = (response or {}).get(result_key, [])
            # NAT đã xóa vẫn còn hiển thị với State=deleted.
            if kind == "nat_gateway":
                items = [i for i in items if i.get("State") not in ("deleted", "failed")]
            self.cache[key] = items[0] if items else None

        return self.cache[key]

    def filtered(self, operation, result_key, name, value):
        response = self._call(operation, Filters=[{"Name": name, "Values": [value]}])
        return (response or {}).get(result_key, [])


def audit_state_reader():
    session, _identity = aws_session.verified_session("audit")
    return StateReader(aws_session.ec2_client(session))


# ==================================================
# KIỂM TRA
# ==================================================

class Report:

    def __init__(self):
        self.items = []

    def add(self, level, code, message):
        self.items.append({"level": level, "code": code, "message": message})

    def block(self, code, message):
        self.add("BLOCK", code, message)

    def warn(self, code, message):
        self.add("WARN", code, message)

    def info(self, code, message):
        self.add("INFO", code, message)


# Tham số -> loại tài nguyên phải tồn tại trước khi thực thi.
EXISTENCE_FIELDS = {
    "vpc_id": "vpc",
    "subnet_id": "subnet",
    "group_id": "security_group",
    "route_table_id": "route_table",
    "network_acl_id": "network_acl",
    "internet_gateway_id": "internet_gateway",
    "nat_gateway_id": "nat_gateway",
    "allocation_id": "elastic_ip",
    "network_interface_id": "network_interface"
}

RESOURCE_PREFIX_KIND = {
    "vpc": "vpc", "subnet": "subnet", "sg": "security_group", "rtb": "route_table",
    "acl": "network_acl", "igw": "internet_gateway", "nat": "nat_gateway",
    "eipalloc": "elastic_ip", "eni": "network_interface"
}


def _same_vpc(report, reader, params):
    """Các tài nguyên trong một yêu cầu phải cùng VPC."""
    vpcs = {}

    for field_name, kind in (("subnet_id", "subnet"), ("route_table_id", "route_table"),
                             ("network_acl_id", "network_acl"), ("group_id", "security_group")):
        if field_name in params:
            state = reader.get(kind, params[field_name])
            if state and state.get("VpcId"):
                vpcs[field_name] = state["VpcId"]

    if "vpc_id" in params and vpcs:
        vpcs["vpc_id"] = params["vpc_id"]

    if len(set(vpcs.values())) > 1:
        report.block("CROSS_VPC", f"Tài nguyên thuộc nhiều VPC khác nhau: {vpcs}.")


def _check_existence(report, reader, action, params):

    if action.code == "TAG_SET":
        prefix = params["resource_id"].split("-")[0]
        if reader.get(RESOURCE_PREFIX_KIND[prefix], params["resource_id"]) is None:
            report.block("RESOURCE_NOT_FOUND", f"Không tìm thấy {params['resource_id']} trong account/region.")
        return

    for field_name, kind in EXISTENCE_FIELDS.items():
        if field_name in params:
            if reader.get(kind, params[field_name]) is None:
                report.block(
                    "RESOURCE_NOT_FOUND",
                    f"Không tìm thấy {params[field_name]} trong account "
                    f"{config.AWS_ACCOUNT_ID} / {config.AWS_REGION}."
                )


def _apply_demo_mode(report):
    """Chế độ demo: BLOCK mở ra Internet -> WARN, người duyệt vẫn phải xác nhận từng cảnh báo."""
    relaxed = [i for i in report.items if i["level"] == "BLOCK" and i["code"] in DEMO_RELAXED_CODES]
    if relaxed and safety_mode.is_active():
        for item in relaxed:
            item["level"] = "WARN"
            item["message"] += " (Chế độ demo đang bật: chỉ cảnh báo, hãy thu hồi rule sau khi demo.)"


def _check_security_group_rule(report, action, params):
    if not action.code.startswith("SG_AUTHORIZE"):
        return

    cidr = params["cidr"]

    network = ipaddress.ip_network(cidr)

    if network.version == 4 and network.prefixlen >= 8 and network.network_address.packed[0] == 0:
        report.warn(
            "UNUSABLE_CIDR",
            f"{cidr} không phải địa chỉ của máy nào trên Internet nên rule này không cho ai kết nối. "
            "IP cá nhân có dạng 203.0.113.5/32; toàn bộ Internet là 0.0.0.0/0."
        )
        return

    if not A.is_public_cidr(cidr):
        return

    if params["protocol"] == "-1":
        report.block("PUBLIC_ALL_TRAFFIC", f"Không được mở toàn bộ lưu lượng cho {cidr}.")
        return

    if params["protocol"] == "icmp":
        report.warn("PUBLIC_ICMP", f"Mở ICMP cho {cidr}.")
        return

    low, high = params["from_port"], params["to_port"]

    exposed = sorted(name for port, name in SENSITIVE_PORTS.items() if low <= port <= high)

    if exposed and action.code == "SG_AUTHORIZE_INGRESS":
        report.block(
            "PUBLIC_SENSITIVE_PORT",
            f"Không được mở cổng quản trị/CSDL ({', '.join(exposed)}) cho {cidr}."
        )
    elif high - low + 1 > MAX_PUBLIC_PORT_SPAN and action.code == "SG_AUTHORIZE_INGRESS":
        report.block("PUBLIC_WIDE_PORT_RANGE", f"Dải cổng {low}-{high} mở cho {cidr} quá rộng.")
    else:
        report.warn("PUBLIC_EXPOSURE", f"Rule mở cổng {low}-{high} cho {cidr} (Internet).")


def vpc_cidrs(vpc):
    """Các dải IPv4 đang gắn với VPC (CIDR chính + CIDR phụ)."""
    blocks = [
        item.get("CidrBlock") for item in vpc.get("CidrBlockAssociationSet", [])
        if item.get("CidrBlock")
        and (item.get("CidrBlockState") or {}).get("State", "associated") == "associated"
    ]
    if not blocks and vpc.get("CidrBlock"):
        blocks = [vpc["CidrBlock"]]
    return [ipaddress.ip_network(block) for block in dict.fromkeys(blocks)]


def subnet_cidr_problems(cidr, vpc_blocks, existing):
    """Lý do CIDR subnet không hợp lệ trong VPC: list (code, message). Rỗng = hợp lệ.

    existing: list (subnet_id, cidr) các subnet đang có trong VPC.
    """
    network = ipaddress.ip_network(cidr)
    problems = []
    low, high = SUBNET_PREFIX_RANGE

    if not low <= network.prefixlen <= high:
        problems.append((
            "SUBNET_SIZE",
            f"Subnet /{network.prefixlen} không hợp lệ: AWS chỉ cho phép từ /{low} đến /{high}."
        ))

    if vpc_blocks and not any(network.subnet_of(block) for block in vpc_blocks):
        problems.append((
            "SUBNET_OUTSIDE_VPC",
            f"CIDR {cidr} nằm ngoài dải của VPC ({', '.join(map(str, vpc_blocks))})."
        ))

    for subnet_id, other in existing:
        if other and network.overlaps(ipaddress.ip_network(other)):
            problems.append((
                "SUBNET_OVERLAP",
                f"CIDR {cidr} trùng/chồng lên subnet {subnet_id} ({other})."
            ))

    return problems


def existing_subnets(reader, vpc_id):
    return [
        (item.get("SubnetId"), item.get("CidrBlock"))
        for item in reader.filtered("describe_subnets", "Subnets", "vpc-id", vpc_id)
    ]


def _check_subnet_cidr(report, reader, action, params):
    if action.code != "SUBNET_CREATE":
        return

    vpc = reader.get("vpc", params["vpc_id"]) if reader is not None else None

    if vpc is None:
        # Không có trạng thái VPC (không đọc được / không tồn tại): vẫn kiểm tra kích thước.
        problems = subnet_cidr_problems(params["cidr"], [], [])
    else:
        problems = subnet_cidr_problems(
            params["cidr"], vpc_cidrs(vpc), existing_subnets(reader, params["vpc_id"])
        )

    for code, message in problems:
        report.block(code, message)


def _rule_matches(entry, params):
    if entry.get("IpProtocol") != params["protocol"]:
        return False
    if params["protocol"] != "-1" and (
        entry.get("FromPort") != params["from_port"] or entry.get("ToPort") != params["to_port"]
    ):
        return False
    cidrs = [r.get("CidrIp") for r in entry.get("IpRanges", [])]
    cidrs += [r.get("CidrIpv6") for r in entry.get("Ipv6Ranges", [])]
    return params["cidr"] in cidrs


def _open_egress_covers(entry, params):
    """True nếu rule Outbound đang có đã mở lưu lượng của yêu cầu ra toàn bộ Internet."""
    public = "::/0" if ":" in params["cidr"] else "0.0.0.0/0"
    cidrs = [r.get("CidrIp") for r in entry.get("IpRanges", [])]
    cidrs += [r.get("CidrIpv6") for r in entry.get("Ipv6Ranges", [])]
    if public not in cidrs:
        return False
    if entry.get("IpProtocol") == "-1":
        return True
    return (
        params["protocol"] in ("tcp", "udp") and entry.get("IpProtocol") == params["protocol"]
        and entry.get("FromPort", 65536) <= params["from_port"]
        and params["to_port"] <= entry.get("ToPort", -1)
    )


def _check_protected(report, reader, action, params):
    code = action.code

    if code.startswith("SG_REVOKE") or code.startswith("SG_AUTHORIZE"):
        group = reader.get("security_group", params["group_id"])
        if group:
            key = "IpPermissionsEgress" if code.endswith("EGRESS") else "IpPermissions"
            exists = any(_rule_matches(entry, params) for entry in group.get(key, []))
            if code.startswith("SG_REVOKE") and not exists:
                report.block("RULE_NOT_FOUND", "Rule cần thu hồi không tồn tại trên Security Group.")
            if code.startswith("SG_AUTHORIZE") and exists:
                report.block("RULE_EXISTS", "Rule này đã tồn tại trên Security Group.")
            if code == "SG_AUTHORIZE_EGRESS" and params["cidr"] not in A.PUBLIC_CIDRS \
                    and any(_open_egress_covers(entry, params) for entry in group.get(key, [])):
                report.info(
                    "EGRESS_ALREADY_OPEN",
                    "Security Group đang có rule Outbound mở lưu lượng này ra toàn bộ Internet, nên thêm rule hẹp "
                    "chưa giới hạn được gì. Muốn giới hạn thật, phải thu hồi rule mở rộng đó bằng yêu cầu riêng."
                )

    if code == "VPC_DELETE":
        vpc = reader.get("vpc", params["vpc_id"])
        if vpc and vpc.get("IsDefault"):
            report.block("DEFAULT_VPC", "Không được xóa Default VPC.")
        subnets = reader.filtered("describe_subnets", "Subnets", "vpc-id", params["vpc_id"])
        groups = [g for g in reader.filtered("describe_security_groups", "SecurityGroups", "vpc-id", params["vpc_id"])
                  if g.get("GroupName") != "default"]
        if subnets or groups:
            report.warn(
                "VPC_HAS_DEPENDENCIES",
                f"VPC còn {len(subnets)} subnet và {len(groups)} security group; AWS sẽ từ chối xóa "
                "cho tới khi gỡ hết phụ thuộc."
            )

    if code == "SG_DELETE":
        group = reader.get("security_group", params["group_id"])
        if group and group.get("GroupName") == "default":
            report.block("DEFAULT_SECURITY_GROUP", "Không được xóa Security Group 'default'.")
        enis = reader.filtered("describe_network_interfaces", "NetworkInterfaces", "group-id", params["group_id"])
        if enis:
            report.warn("SG_IN_USE", f"Security Group đang gắn với {len(enis)} network interface.")

    if code == "SUBNET_DELETE":
        enis = reader.filtered("describe_network_interfaces", "NetworkInterfaces", "subnet-id", params["subnet_id"])
        if enis:
            report.warn("SUBNET_IN_USE", f"Subnet đang có {len(enis)} network interface.")

    if code == "RT_DELETE":
        table = reader.get("route_table", params["route_table_id"])
        if table and any(a.get("Main") for a in table.get("Associations", [])):
            report.block("MAIN_ROUTE_TABLE", "Không được xóa Main Route Table của VPC.")

    if code in ("RT_CREATE_ROUTE", "RT_DELETE_ROUTE"):
        table = reader.get("route_table", params["route_table_id"])
        if table:
            for route in table.get("Routes", []):
                if route.get("DestinationCidrBlock") == params["destination_cidr"]:
                    if route.get("Origin") == "CreateRouteTable" or route.get("GatewayId") == "local":
                        report.block("LOCAL_ROUTE", "Không được sửa route local của VPC.")
                    elif code == "RT_CREATE_ROUTE":
                        report.block("ROUTE_EXISTS", "Route với CIDR đích này đã tồn tại.")
        if params["destination_cidr"] == "0.0.0.0/0":
            report.warn("DEFAULT_ROUTE", "Thay đổi default route (0.0.0.0/0) ảnh hưởng toàn bộ lưu lượng ra Internet.")

    if code in ("NACL_CREATE_ENTRY", "NACL_DELETE_ENTRY"):
        acl = reader.get("network_acl", params["network_acl_id"])
        if acl:
            existing = [e for e in acl.get("Entries", [])
                        if e.get("RuleNumber") == params["rule_number"] and e.get("Egress") == params["egress"]]
            if code == "NACL_CREATE_ENTRY" and existing:
                report.block("NACL_RULE_EXISTS", f"Rule số {params['rule_number']} đã tồn tại.")
            if code == "NACL_DELETE_ENTRY" and not existing:
                report.block("NACL_RULE_NOT_FOUND", f"Không có rule số {params['rule_number']}.")
            if acl.get("IsDefault"):
                report.warn("DEFAULT_NACL", "Đang thay đổi Default Network ACL của VPC.")
        if code == "NACL_CREATE_ENTRY" and params["rule_action"] == "allow" and params["cidr"] == "0.0.0.0/0":
            ports = (params.get("from_port"), params.get("to_port"))
            if params["protocol"] == "-1" or (
                ports[0] is not None and any(ports[0] <= p <= ports[1] for p in SENSITIVE_PORTS)
                and not params["egress"]
            ):
                report.block("NACL_PUBLIC_SENSITIVE", "Không được cho phép cổng nhạy cảm/toàn bộ lưu lượng từ Internet.")

    if code == "IGW_DETACH":
        report.warn("SERVICE_DISRUPTION", "Detach Internet Gateway làm mất kết nối Internet của VPC.")

    if code in ("EIP_RELEASE", "EIP_DISASSOCIATE"):
        address = reader.get("elastic_ip", params["allocation_id"])
        if address and address.get("AssociationId"):
            report.warn("EIP_IN_USE", f"Elastic IP {address.get('PublicIp')} đang được sử dụng.")

    if code == "SUBNET_SET_PUBLIC_IP" and params["enabled"]:
        report.warn("PUBLIC_SUBNET", "Instance mới trong subnet sẽ tự nhận Public IP.")


def run_safety_check(action, params, *, source="MANUAL", reader=None, requester_id=None,
                     approver_id=None, account_id=None, region=None):
    """Chạy toàn bộ kiểm tra; trả {result, risk, items}."""
    report = Report()
    risk = A.risk_level(action, params)

    if account_id is not None and account_id != config.AWS_ACCOUNT_ID:
        report.block("WRONG_ACCOUNT", "Yêu cầu không thuộc AWS Account của dự án.")

    if region is not None and region != config.AWS_REGION:
        report.block("WRONG_REGION", f"Chỉ được thao tác tại region {config.AWS_REGION}.")

    _check_security_group_rule(report, action, params)
    _apply_demo_mode(report)

    if reader is None:
        _check_subnet_cidr(report, None, action, params)
        report.warn("STATE_UNVERIFIED", "Không đọc được trạng thái hiện tại của AWS.")
    else:
        try:
            _check_existence(report, reader, action, params)
            _same_vpc(report, reader, params)
            _check_subnet_cidr(report, reader, action, params)
            _check_protected(report, reader, action, params)
        except StateUnavailable as error:
            report.warn(
                "STATE_UNVERIFIED",
                f"Audit identity không đọc được trạng thái hiện tại ({error.code}); "
                "không thể xác nhận tài nguyên tồn tại/an toàn."
            )

    if risk == "HIGH":
        report.warn("HIGH_RISK", "Hành động rủi ro cao: có thể gián đoạn dịch vụ hoặc mở rộng truy cập.")

    if action.code in COSTLY_ACTIONS:
        report.warn("COST", "Tài nguyên này phát sinh chi phí AWS theo giờ.")

    if source == "AI":
        report.warn("AI_SUGGESTED", "Yêu cầu do AI đề xuất (tham số lấy từ dữ liệu kiểm toán) – cần đối chiếu.")

    if approver_id is not None and approver_id == requester_id:
        report.warn("SELF_APPROVAL", "Người duyệt cũng là người tạo yêu cầu (tự phê duyệt).")

    levels = {item["level"] for item in report.items}

    return {
        "result": "BLOCK" if "BLOCK" in levels else ("WARN" if "WARN" in levels else "PASS"),
        "risk": risk,
        "items": report.items
    }


def warning_codes(report):
    return sorted({item["code"] for item in report["items"] if item["level"] == "WARN"})


def blocked(report):
    return report["result"] == "BLOCK"
