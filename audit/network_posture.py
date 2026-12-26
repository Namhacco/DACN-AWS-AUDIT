"""Quét cấu hình các tài nguyên mạng ngoài rule Security Group (chỉ đọc, xác định, không dùng AI).

Đầu vào là phần "resources" của aws_management.inventory.collect_inventory(). Audit Engine 3.0 và
Ground Truth 3.0 (SG-001..SG-009) có fingerprint trong Algorithm Registry nên không bị sửa:
bộ luật này chạy riêng và không tham gia điểm rủi ro, baseline hay snapshot của Engine 3.0.

Mỗi finding có thể kèm "fix": hành động trong Action Policy + tham số do backend tính.
Chỗ không có cách sửa tự động an toàn thì fix = None và nêu hướng xử lý bằng tay.
"""

import hashlib
import ipaddress
import json


SENSITIVE_PORTS = {22: "SSH", 1433: "SQL Server", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL"}
PUBLIC = ("0.0.0.0/0", "::/0")
# Rule NACL mở nhiều cổng hơn mức này có thể đang phục vụ lưu lượng khác: không tự đề xuất xóa.
MAX_FIX_PORT_SPAN = 10

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

# Mã luật -> (tên, các loại tài nguyên phải đọc được thì luật mới kết luận).
RULES = {
    "VPC-001": ("VPC không sử dụng", ("vpcs", "subnets", "security_groups", "route_tables",
                                      "network_acls", "internet_gateways", "nat_gateways")),
    "SUBNET-001": ("Subnet tự gán Public IP", ("subnets",)),
    "RT-001": ("Route trỏ tới đích không còn tồn tại (blackhole)", ("route_tables",)),
    "RT-002": ("Route Table chính mở ra Internet", ("route_tables", "subnets")),
    "NACL-001": ("Network ACL mở cổng nhạy cảm từ Internet", ("network_acls",)),
    "IGW-001": ("Internet Gateway không gắn VPC", ("internet_gateways",)),
    "NAT-001": ("NAT Gateway không có route sử dụng", ("nat_gateways", "route_tables")),
    "EIP-001": ("Elastic IP không sử dụng", ("elastic_ips",)),
    "SG-UNUSED": ("Security Group không sử dụng", ("security_groups", "network_interfaces")),
}


def _finding(rule_id, severity, resource_type, resource_id, detail, impact, fix=None, manual=None, key=""):
    identity = json.dumps([rule_id, resource_id, key, fix and fix["parameters"]], sort_keys=True)
    return {
        "finding_id": hashlib.sha256(identity.encode("utf-8")).hexdigest(),
        "rule_id": rule_id,
        "rule_name": RULES[rule_id][0],
        "severity": severity,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "detail": detail,
        "impact": impact,
        "fix": fix,
        "manual": manual,
    }


def _fix(action_type, parameters, summary, effect):
    return {"action_type": action_type, "parameters": parameters, "summary": summary, "effect": effect}


def _vpcs(data):
    for vpc in data["vpcs"]:
        vpc_id = vpc["id"]
        in_vpc = lambda kind: [i for i in data[kind] if i.get("vpc_id") == vpc_id]
        if (
            vpc.get("is_default") or in_vpc("subnets")
            or any(g.get("name") != "default" for g in in_vpc("security_groups"))
            or any(not t.get("main") for t in in_vpc("route_tables"))
            or any(not n.get("is_default") for n in in_vpc("network_acls"))
            or any(n.get("state") != "deleted" for n in in_vpc("nat_gateways"))
            or any(a.get("vpc_id") == vpc_id for i in data["internet_gateways"] for a in i["attachments"])
        ):
            continue
        yield _finding(
            "VPC-001", "LOW", "vpc", vpc_id,
            f"VPC {vpc_id} ({vpc.get('cidr')}) không có subnet, Security Group riêng hay gateway nào.",
            "Tài nguyên thừa làm khó quản lý và dễ bị dùng nhầm.",
            _fix("VPC_DELETE", {"vpc_id": vpc_id}, f"Xóa VPC {vpc_id}.",
                 "VPC bị xóa hẳn, không khôi phục được; hiện không có subnet nào bên trong.")
        )


def _subnets(data):
    for subnet in data["subnets"]:
        if subnet.get("map_public_ip"):
            subnet_id = subnet["id"]
            yield _finding(
                "SUBNET-001", "MEDIUM", "subnet", subnet_id,
                f"Subnet {subnet_id} ({subnet.get('cidr')}) tự gán Public IP cho máy mới.",
                "Máy tạo mới có thể bị đưa ra Internet ngoài ý muốn.",
                _fix("SUBNET_SET_PUBLIC_IP", {"subnet_id": subnet_id, "enabled": False},
                     f"Tắt tự gán Public IP trên subnet {subnet_id}.",
                     "Máy tạo mới không tự nhận Public IP; máy đang chạy giữ nguyên.")
            )


def _is_ipv4(value):
    try:
        return ipaddress.ip_network(value or "").version == 4
    except ValueError:
        return False


def _route_tables(data):
    for table in data["route_tables"]:
        table_id = table["id"]
        for route in table["routes"]:
            destination = route.get("destination")
            if route.get("state") == "blackhole":
                fix = None
                if route.get("origin") == "CreateRoute" and _is_ipv4(destination):
                    fix = _fix("RT_DELETE_ROUTE", {"route_table_id": table_id, "destination_cidr": destination},
                               f"Xóa route {destination} khỏi {table_id}.",
                               "Lưu lượng tới đích này vốn đang bị rơi; sau khi xóa sẽ theo route khác nếu có.")
                yield _finding(
                    "RT-001", "MEDIUM", "route_table", table_id,
                    f"Route {destination} của {table_id} trỏ tới {route.get('target') or 'đích đã bị xóa'} "
                    "và ở trạng thái blackhole.",
                    "Lưu lượng tới đích này bị mất.", fix,
                    None if fix else f"Xóa hoặc trỏ lại route này của {table_id} trên AWS Console.", key=str(destination)
                )


def _main_routes(data):
    for table in data["route_tables"]:
        opened = [r for r in table["routes"] if r.get("destination") in PUBLIC
                  and str(r.get("target") or "").startswith("igw-") and r.get("state") == "active"]
        if not table.get("main") or not opened:
            continue
        explicit = {s for t in data["route_tables"] for s in t["subnets"]}
        implicit = [s["id"] for s in data["subnets"]
                    if s.get("vpc_id") == table.get("vpc_id") and s["id"] not in explicit]
        yield _finding(
            "RT-002", "MEDIUM" if implicit else "LOW", "route_table", table["id"],
            f"Route Table chính {table['id']} có route ra Internet qua {opened[0]['target']}; "
            f"{len(implicit)} subnet đang dùng ngầm bảng này.",
            "Subnet mới không gắn Route Table riêng sẽ mặc định là subnet công khai.",
            manual=f"Bảng {table['id']}: tạo Route Table riêng cho subnet công khai, gắn các subnet cần Internet vào đó, "
                   "rồi mới xóa route Internet khỏi bảng chính. Không tự động xóa vì có thể làm mất kết nối."
        )


def _entry_ports(entry):
    """Khoảng cổng TCP mà rule NACL áp dụng; None nếu rule không áp dụng cho TCP."""
    protocol = str(entry.get("protocol"))
    if protocol == "-1":
        return 0, 65535
    if protocol not in ("6", "tcp"):
        return None
    ports = entry.get("ports") or {}
    return ports.get("From", 0), ports.get("To", 65535)


def _network_acls(data):
    for acl in data["network_acls"]:
        # NACL mặc định của AWS luôn cho phép tất cả; Security Group mới là lớp lọc chính.
        if acl.get("is_default"):
            continue
        inbound = sorted((e for e in acl["entries"] if not e.get("egress")), key=lambda e: e["rule_number"])
        for cidr in PUBLIC:
            decided = set()
            for entry in inbound:
                span = _entry_ports(entry)
                if entry.get("cidr") != cidr or span is None:
                    continue
                low, high = span
                # NACL xét theo số thứ tự: rule khớp đầu tiên quyết định.
                ports = [p for p in SENSITIVE_PORTS if low <= p <= high and p not in decided]
                decided.update(ports)
                if entry.get("action") != "allow" or not ports:
                    continue
                number = entry["rule_number"]
                names = ", ".join(f"{SENSITIVE_PORTS[p]} ({p})" for p in ports)
                fix = None
                if high - low + 1 <= MAX_FIX_PORT_SPAN and str(entry.get("protocol")) != "-1":
                    fix = _fix("NACL_DELETE_ENTRY",
                               {"network_acl_id": acl["id"], "rule_number": number, "egress": False},
                               f"Xóa rule inbound số {number} của {acl['id']}.",
                               f"Rule này không còn cho phép cổng {low}-{high} từ {cidr}; "
                               "nguồn hợp lệ cần rule riêng hẹp hơn.")
                yield _finding(
                    "NACL-001", "HIGH" if fix else "MEDIUM", "network_acl", acl["id"],
                    f"Rule inbound số {number} của {acl['id']} cho phép {names} từ {cidr}.",
                    "Lớp lọc của subnet không chặn truy cập cổng quản trị/CSDL từ Internet.", fix,
                    None if fix else f"{acl['id']}: rule {number} mở dải cổng rộng, có thể đang phục vụ lưu lượng trả về: thêm rule deny "
                                     "cho cổng nhạy cảm với số thứ tự nhỏ hơn, hoặc thu hẹp rule bằng tay.",
                    key=f"{number}|{cidr}"
                )


def _internet_gateways(data):
    for gateway in data["internet_gateways"]:
        if not gateway["attachments"]:
            yield _finding(
                "IGW-001", "LOW", "internet_gateway", gateway["id"],
                f"Internet Gateway {gateway['id']} không gắn với VPC nào.",
                "Tài nguyên thừa, có thể bị gắn nhầm vào VPC nội bộ.",
                _fix("IGW_DELETE", {"internet_gateway_id": gateway["id"]},
                     f"Xóa Internet Gateway {gateway['id']}.",
                     "Không VPC nào mất kết nối vì gateway đang không được gắn.")
            )


def _nat_gateways(data):
    targets = {r.get("target") for t in data["route_tables"] for r in t["routes"]}
    for nat in data["nat_gateways"]:
        if nat.get("state") == "available" and nat["id"] not in targets:
            yield _finding(
                "NAT-001", "MEDIUM", "nat_gateway", nat["id"],
                f"NAT Gateway {nat['id']} đang chạy nhưng không có route nào trỏ tới.",
                "Phát sinh chi phí theo giờ mà không phục vụ lưu lượng.",
                _fix("NAT_DELETE", {"nat_gateway_id": nat["id"]}, f"Xóa NAT Gateway {nat['id']}.",
                     "Ngừng tính phí NAT; Elastic IP đi kèm vẫn còn và cần xử lý riêng.")
            )


def _elastic_ips(data):
    for address in data["elastic_ips"]:
        if address.get("id") and not address.get("association_id"):
            yield _finding(
                "EIP-001", "MEDIUM", "elastic_ip", address["id"],
                f"Elastic IP {address.get('public_ip')} ({address['id']}) không gắn với tài nguyên nào.",
                "Phát sinh chi phí và giữ một địa chỉ công khai không dùng.",
                _fix("EIP_RELEASE", {"allocation_id": address["id"]}, f"Trả lại Elastic IP {address['id']}.",
                     "Địa chỉ IP này bị trả lại AWS và thường không lấy lại được.")
            )


def _security_groups(data):
    used = {g for eni in data["network_interfaces"] for g in eni.get("groups", [])}
    for group in data["security_groups"]:
        used |= {g for rule in group["inbound"] + group["outbound"]
                 for g in rule.get("groups", []) if g != group["id"]}
    for group in data["security_groups"]:
        if group.get("name") != "default" and group["id"] not in used:
            yield _finding(
                "SG-UNUSED", "LOW", "security_group", group["id"],
                f"Security Group {group['id']} ({group.get('name')}) không gắn với network interface nào.",
                "Nhóm thừa có thể bị gắn nhầm cùng các rule cũ của nó.",
                _fix("SG_DELETE", {"group_id": group["id"]}, f"Xóa Security Group {group['id']}.",
                     "Nhóm và toàn bộ rule của nó bị xóa, không khôi phục được.")
            )


CHECKS = {
    "VPC-001": _vpcs, "SUBNET-001": _subnets, "RT-001": _route_tables, "RT-002": _main_routes,
    "NACL-001": _network_acls, "IGW-001": _internet_gateways, "NAT-001": _nat_gateways,
    "EIP-001": _elastic_ips, "SG-UNUSED": _security_groups,
}


def scan(resources):
    """Trả {findings, checked, skipped}. Thiếu dữ liệu -> luật vào skipped, không coi là đạt."""
    data = {kind: item["items"] for kind, item in resources.items() if item["status"] == "OK"}
    findings, checked, skipped = [], [], []

    for rule_id, check in CHECKS.items():
        name, needs = RULES[rule_id]
        missing = [kind for kind in needs if kind not in data]
        if missing:
            skipped.append({"rule_id": rule_id, "rule_name": name, "missing": missing})
            continue
        checked.append({"rule_id": rule_id, "rule_name": name})
        findings += check(data)

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["rule_id"], f["resource_id"]))
    return {"findings": findings, "checked": checked, "skipped": skipped}
