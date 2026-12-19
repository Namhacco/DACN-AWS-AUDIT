
"""
Engine kiểm toán bảo mật mạng AWS Security Group phiên bản 2.0.

Thực hiện đối chiếu các quy tắc inbound (IpPermissions) và outbound (IpPermissionsEgress)
của Security Group với bộ quy tắc chuẩn Ground Truth v2.0 (`security_ground_truth_v2.json`),
chuẩn hóa giao thức, phát hiện dải CIDR công khai (prefixlen == 0) và sinh FindingId
tất định bằng hàm băm SHA-256 để phục vụ đối chiếu lịch sử giữa các lần chạy.
"""

# Th? vi?n x? l? d? li?u v? b? quy t?c b?o m?t ??nh d?ng JSON.
import json
# Th? vi?n t?o m? b?m SHA-256 cho ??nh danh ph?t hi?n b?o m?t.
import hashlib
# Th? vi?n ph?n t?ch ??a ch? IP v? d?i m?ng CIDR.
import ipaddress
# H? tr? qu?n l? ???ng d?n t?p v? th? m?c.
from pathlib import Path

# X?c ??nh th? m?c ch?a module; package audit s? thi?t l?p l?i ???ng d?n g?c khi import.
BASE_DIR = Path(__file__).resolve().parent

# ???ng d?n ??n b? quy t?c chu?n b?o m?t phi?n b?n 2.0.
GROUND_TRUTH_FILE = (
    BASE_DIR / "ground_truth" /
    "security_ground_truth_v2.json"
)


# Mô tả chi tiết bằng tiếng Việt cho từng mã quy tắc trong Ground Truth
# ?nh x? m? quy t?c v?i n?i dung m? t? ph?t hi?n b?o m?t b?ng ti?ng Vi?t.
ISSUE_DESCRIPTIONS = {
    # Ki?m tra nguy c? m? c?ng qu?n tr? t? xa SSH.
    "SG-001": (
        "Quy tắc SSH cho phép lưu lượng đi vào "
        "từ mọi địa chỉ IP nguồn thuộc dải CIDR công khai."
    ),

    # Ki?m tra nguy c? m? c?ng ?i?u khi?n t? xa RDP.
    "SG-002": (
        "Quy tắc RDP cho phép lưu lượng đi vào "
        "từ mọi địa chỉ IP nguồn thuộc dải CIDR công khai."
    ),

    # Ki?m tra quy t?c inbound cho ph?p t?t c? giao th?c.
    "SG-003": (
        "Quy tắc cho phép tất cả giao thức "
        "và lưu lượng đi vào từ mọi địa chỉ IP "
        "thuộc dải CIDR công khai."
    ),

    # Ki?m tra nguy c? truy c?p d?ch v? c? s? d? li?u MySQL.
    "SG-004": (
        "Quy tắc MySQL cho phép lưu lượng đi vào "
        "từ mọi địa chỉ IP nguồn thuộc dải CIDR công khai."
    ),

    # Ki?m tra nguy c? truy c?p d?ch v? c? s? d? li?u PostgreSQL.
    "SG-005": (
        "Quy tắc PostgreSQL cho phép lưu lượng đi vào "
        "từ mọi địa chỉ IP nguồn thuộc dải CIDR công khai."
    ),

    # Ki?m tra nguy c? truy c?p d?ch v? Microsoft SQL Server.
    "SG-006": (
        "Quy tắc Microsoft SQL Server cho phép "
        "lưu lượng đi vào từ mọi địa chỉ IP nguồn "
        "thuộc dải CIDR công khai."
    ),

    # Ki?m tra c?u h?nh HTTP c?ng khai v? nhu c?u cung c?p d?ch v?.
    "SG-007": (
        "Quy tắc HTTP cho phép lưu lượng đi vào "
        "từ mọi địa chỉ IP nguồn thuộc dải CIDR công khai. "
        "Cần đánh giá nhu cầu cung cấp dịch vụ công khai."
    ),

    # Ki?m tra c?u h?nh HTTPS c?ng khai v? nhu c?u cung c?p d?ch v?.
    "SG-008": (
        "Quy tắc HTTPS cho phép lưu lượng đi vào "
        "từ mọi địa chỉ IP nguồn thuộc dải CIDR công khai. "
        "Cần đánh giá nhu cầu cung cấp dịch vụ công khai."
    ),

    # Ki?m tra quy t?c outbound cho ph?p t?t c? giao th?c ??n m?i ??a ch?.
    "SG-009": (
        "Quy tắc cho phép tất cả giao thức "
        "và lưu lượng đi ra đến mọi địa chỉ IP đích "
        "thuộc dải CIDR công khai. "
        "Cần đánh giá nhu cầu kết nối thực tế."
    )
}


# H?m ??c v? ki?m tra phi?n b?n b? quy t?c chu?n.
def load_ground_truth():
    """Đọc và xác thực phiên bản 2.0 của tệp quy tắc chuẩn Ground Truth."""
    # ??c n?i dung t?p Ground Truth v? chuy?n th?nh ??i t??ng Python.
    data = json.loads(
        GROUND_TRUTH_FILE.read_text(
            encoding="utf-8-sig"
        )
    )

    # Ng?n s? d?ng b? quy t?c kh?ng t??ng th?ch v?i Engine 2.0.
    if data.get("version") != "2.0":
        raise ValueError(
            "Phiên bản bộ quy tắc chuẩn không hợp lệ"
        )

    # Tr? v? danh s?ch quy t?c d?ng trong qu? tr?nh ki?m to?n.
    return data["rules"]


# H?m chu?n h?a t?n v? s? hi?u giao th?c m?ng.
def normalize_protocol(protocol):
    """Chuẩn hóa tên/số hiệu giao thức AWS (ví dụ: '6' -> 'tcp', '17' -> 'udp')."""
    # Chuy?n giao th?c th?nh chu?i ch? th??ng ?? th?ng nh?t c?ch ??i chi?u.
    protocol = str(protocol).lower()

    # S? hi?u giao th?c IP 6 t??ng ?ng v?i TCP.
    if protocol == "6":
        return "tcp"

    # S? hi?u giao th?c IP 17 t??ng ?ng v?i UDP.
    if protocol == "17":
        return "udp"

    # Gi? nguy?n gi? tr? ?? chu?n h?a ??i v?i c?c giao th?c c?n l?i.
    return protocol


# H?m x?c ??nh c?c d?i CIDR cho ph?p to?n b? kh?ng gian ??a ch? IP.
def get_public_sources(permission):
    """
    Trích xuất các dải CIDR mở hoàn toàn ra Internet (prefixlen == 0, tức 0.0.0.0/0 hoặc ::/0)
    từ cả IpRanges (IPv4) và Ipv6Ranges (IPv6) của một quy tắc.
    """
    # S? d?ng t?p h?p ?? t? ??ng lo?i b? c?c CIDR tr?ng l?p.
    sources = set()

    # Khai b?o c?c tr??ng ch?a ??a ch? IPv4 v? IPv6 trong d? li?u AWS.
    fields = [
        ("IpRanges", "CidrIp"),
        ("Ipv6Ranges", "CidrIpv6")
    ]

    # Duy?t l?n l??t c?u tr?c ??a ch? c?a hai phi?n b?n IP.
    for range_field, cidr_field in fields:
        # Duy?t t?ng ph?n t? ??a ch? thu?c quy t?c Security Group.
        for item in permission.get(range_field, []):
            # Tr?ch xu?t gi? tr? CIDR t? ph?n t? hi?n t?i.
            cidr = item.get(cidr_field)

            # B? qua ph?n t? kh?ng ch?a gi? tr? CIDR.
            if not cidr:
                continue

            # Ph?n t?ch v? chu?n h?a ??a ch? m?ng CIDR.
            network = ipaddress.ip_network(
                cidr, strict=False
            )

            # prefixlen == 0 đại diện cho toàn bộ không gian địa chỉ IPv4 hoặc IPv6
            # ?? d?i ti?n t? b?ng 0 bi?u th? to?n b? kh?ng gian ??a ch? IP.
            if network.prefixlen == 0:
                # L?u CIDR c?ng khai ?? ???c chu?n h?a v?o t?p k?t qu?.
                sources.add(str(network))

    # S?p x?p k?t qu? ?? duy tr? th? t? nh?t qu?n gi?a c?c l?n ki?m to?n.
    return sorted(sources)


# H?m ??i chi?u quy t?c th?c t? v?i ti?u ch? c?a Ground Truth.
def matches_rule(permission, rule, direction):
    """
    Kiểm tra một quy tắc Security Group có khớp với tiêu chí chiều, giao thức và cổng của rule Ground Truth không.
    """
    # Lo?i b? quy t?c kh?ng kh?p chi?u l?u l??ng inbound ho?c outbound.
    if rule["direction"] != direction:
        return False

    protocol = normalize_protocol(
        permission.get("IpProtocol", "")
    )

    # L?y giao th?c y?u c?u t? b? quy t?c chu?n.
    expected_protocol = rule["protocol"]

    # Ch? ti?p t?c khi giao th?c th?c t? kh?p giao th?c y?u c?u.
    if protocol != expected_protocol:
        return False

    # Giao thức "-1" (tất cả giao thức) không gắn cổng cụ thể nên khớp ngay
    # Quy t?c t?t c? giao th?c kh?ng c?n ki?m tra kho?ng c?ng.
    if expected_protocol == "-1":
        return True

    # L?y s? hi?u c?ng d?ch v? c?n ki?m to?n.
    port = rule["port"]

    # L?y c?ng b?t ??u trong c?u h?nh Security Group.
    start = permission.get("FromPort")
    # L?y c?ng k?t th?c trong c?u h?nh Security Group.
    end = permission.get("ToPort")

    # Kh?ng x?c nh?n kh?p c?ng n?u thi?u m?t ??u c?a kho?ng c?ng.
    if start is None or end is None:
        return False

    # Ki?m tra c?ng d?ch v? c? n?m trong kho?ng c?ng ???c cho ph?p hay kh?ng.
    return start <= port <= end


# H?m t?o ??nh danh t?t ??nh ph?c v? ??i chi?u k?t qu? ki?m to?n.
def create_finding_id(finding):
    """
    Tạo mã định danh FindingId duy nhất và tất định bằng SHA-256 trên 8 trường nhận dạng cốt lõi.
    """
    # T?p h?p t?m tr??ng nh?n d?ng c?t l?i c?a m?t ph?t hi?n b?o m?t.
    identity = {
        "GroupId": finding["GroupId"],
        "VpcId": finding["VpcId"],
        "RuleId": finding["RuleId"],
        "Direction": finding["Direction"],
        "Protocol": finding["Protocol"],
        "FromPort": finding["FromPort"],
        "ToPort": finding["ToPort"],
        "Sources": finding["Sources"]
    }

    # sort_keys=True bảo đảm chuỗi JSON chuẩn hóa luôn giống nhau giữa các lần chạy
    # Tu?n t? h?a d? li?u nh?n d?ng th?nh chu?i JSON c? th? t? kh?a ?n ??nh.
    raw = json.dumps(
        identity,
        sort_keys=True,
        ensure_ascii=False
    )

    # T?nh SHA-256 ?? t?o ??nh danh d?ng chu?i th?p l?c ph?n.
    return hashlib.sha256(
        raw.encode("utf-8")
    ).hexdigest()


# H?m x?y d?ng ??i t??ng k?t qu? ki?m to?n t? quy t?c ?? kh?p.
def build_finding(
    security_group,
    permission,
    rule,
    direction,
    sources
):
    """Khởi tạo đối tượng finding hoàn chỉnh kèm FindingId cho một quy tắc vi phạm."""
    protocol = normalize_protocol(
        permission.get("IpProtocol", "")
    )

    # ??ng g?i th?ng tin t?i nguy?n, c?u h?nh m?ng v? k?t qu? ??nh gi?.
    finding = {
        # M? quy t?c chu?n ???c s? d?ng ?? ph?t hi?n sai l?ch.
        "RuleId": rule["rule_id"],
        # ??nh danh Security Group ch?a c?u h?nh ???c ph?t hi?n.
        "GroupId": security_group.get("GroupId"),
        # T?n Security Group ph?c v? hi?n th? v? tra c?u.
        "GroupName": security_group.get("GroupName"),
        # ??nh danh VPC ch?a Security Group.
        "VpcId": security_group.get("VpcId"),
        # Chi?u l?u l??ng m?ng c?a ph?t hi?n.
        "Direction": direction,
        # Giao th?c m?ng sau khi ???c chu?n h?a.
        "Protocol": protocol,
        # C?ng b?t ??u c?a quy t?c th?c t?.
        "FromPort": permission.get("FromPort"),
        # C?ng k?t th?c c?a quy t?c th?c t?.
        "ToPort": permission.get("ToPort"),
        # C?ng d?ch v? ???c ??nh ngh?a trong Ground Truth.
        "Port": rule["port"],
        # T?n d?ch v? m?ng li?n quan ??n ph?t hi?n.
        "Service": rule["service"],
        # M?c ?? nghi?m tr?ng c? ??nh theo Ground Truth phi?n b?n 2.0.
        "Severity": rule["severity"],
        # ?i?m r?i ro c? ??nh ???c khai b?o trong b? quy t?c chu?n.
        "RiskScore": rule["risk_score"],
        # Danh s?ch CIDR th?c t? kh?p v?i ti?u ch? ki?m to?n.
        "Sources": sources,
        # N?i dung m? t? ph?t hi?n t??ng ?ng v?i m? quy t?c.
        "Issue": ISSUE_DESCRIPTIONS[rule["rule_id"]]
    }

    # T?o m? nh?n d?ng sau khi ?? t?p h?p ??y ?? th?ng tin ph?t hi?n.
    finding["FindingId"] = create_finding_id(
        finding
    )

    # Tr? v? ??i t??ng ph?t hi?n b?o m?t ho?n ch?nh.
    return finding


# Thu?t to?n ch?nh ki?m to?n c?u h?nh c?a danh s?ch Security Group.
def audit_security_groups(security_groups):
    """
    Quét toàn bộ danh sách Security Group theo cả chiều inbound và outbound để trả về các findings không trùng lặp.

    Tham số:
        security_groups (list[dict]): Danh sách Security Group theo định dạng AWS EC2.

    Trả về:
        list[dict]: Danh sách các phát hiện bảo mật đã khử trùng lặp theo FindingId.
    """
    rules = load_ground_truth()

    # Kh?i t?o danh s?ch l?u c?c ph?t hi?n b?o m?t.
    findings = []
    # L?u c?c FindingId ?? x? l? ?? tr?nh k?t qu? tr?ng l?p.
    seen_ids = set()

    # ?nh x? chi?u l?u l??ng v?i tr??ng d? li?u t??ng ?ng c?a AWS.
    directions = [
        ("inbound", "IpPermissions"),
        ("outbound", "IpPermissionsEgress")
    ]

    # B??c 1: Duy?t l?n l??t t?ng Security Group c?n ki?m to?n.
    for security_group in security_groups:
        # B??c 2: Ki?m tra c? quy t?c inbound v? outbound.
        for direction, field in directions:
            # L?y danh s?ch quy t?c c?a chi?u l?u l??ng hi?n t?i.
            permissions = security_group.get(
                field, []
            )

            # B??c 3: Ph?n t?ch t?ng quy t?c m?ng c?a Security Group.
            for permission in permissions:
                # X?c ??nh c?c CIDR m? to?n b? kh?ng gian ??a ch? IP.
                public_sources = get_public_sources(
                    permission
                )

                # Bỏ qua các quy tắc không mở ra dải công khai 0.0.0.0/0 hoặc ::/0
                # B? qua quy t?c kh?ng ch?a CIDR c?ng khai thu?c ph?m vi ki?m to?n.
                if not public_sources:
                    continue

                # B??c 4: ??i chi?u c?u h?nh th?c t? v?i t?ng quy t?c Ground Truth.
                for rule in rules:
                    # Ki?m tra s? ph? h?p v? chi?u l?u l??ng, giao th?c v? c?ng.
                    if not matches_rule(
                        permission,
                        rule,
                        direction
                    ):
                        continue

                    # Giao giữa dải công khai thực tế và dải CIDR quy tắc quan tâm
                    # B??c 5: T?m giao gi?a t?p CIDR th?c t? v? t?p CIDR trong Ground Truth.
                    sources = sorted(
                        set(public_sources)
                        & set(rule["public_cidrs"])
                    )

                    # B? qua n?u kh?ng t?n t?i CIDR th?a m?n ti?u ch? ki?m to?n.
                    if not sources:
                        continue

                    # B??c 6: X?y d?ng k?t qu? khi c?u h?nh kh?p ??y ?? ti?u ch?.
                    finding = build_finding(
                        security_group,
                        permission,
                        rule,
                        direction,
                        sources
                    )

                    # L?y ??nh danh c?a ph?t hi?n v?a ???c t?o.
                    finding_id = finding["FindingId"]

                    # B??c 7: Ki?m tra ph?t hi?n ?? t?n t?i trong k?t qu? hay ch?a.
                    if finding_id in seen_ids:
                        continue

                    # ??nh d?u ??nh danh ?? ???c x? l?.
                    seen_ids.add(finding_id)
                    # Th?m ph?t hi?n kh?ng tr?ng l?p v?o danh s?ch k?t qu?.
                    findings.append(finding)

    # B??c 8: Tr? v? to?n b? ph?t hi?n ?? chuy?n sang c?c ph?n h? ti?p theo.
    return findings


# ?i?m kh?i ch?y tr?c ti?p ?? ki?m tra kh? n?ng n?p b? quy t?c.
if __name__ == "__main__":
    rules = load_ground_truth()

    print("===== BỘ KIỂM TOÁN BẢO MẬT 2.0 =====")
    print("Phiên bản bộ quy tắc chuẩn: 2.0")
    print("Số quy tắc đã tải:", len(rules))
    print("Khởi tạo bộ kiểm toán thành công")
