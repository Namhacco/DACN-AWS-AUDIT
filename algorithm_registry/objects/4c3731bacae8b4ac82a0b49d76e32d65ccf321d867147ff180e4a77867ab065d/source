
"""Module kiểm chứng chất lượng nội dung phân tích AI (AI Content Validator 2.1).

Thực thi 12 nhóm quy tắc kiểm chứng (V-01 đến V-12) đối với 3 trường phân tích
`cause`, `risk`, `recommendation` do AI sinh ra:
- V-01: Kiểm tra sự tồn tại và tính hợp lệ của các trường bắt buộc.
- V-02: Chuẩn hóa văn bản tiếng Việt (bỏ dấu, tách câu bảo toàn IPv4).
- V-03, V-04: Đối chiếu IP/CIDR và phiên bản IPv4/IPv6 với dữ liệu finding.
- V-05, V-06: Ngăn khuyến nghị sai (ví dụ AWS WAF cho SSH/RDP hoặc giữ truy cập công khai).
- V-07, V-08: Kiểm tra dịch vụ, cổng và chiều lưu lượng (inbound/outbound).
- V-09: Phát hiện khẳng định tấn công/CVE thiếu bằng chứng.
- V-10, V-11: Đối chiếu từ khóa khuyến nghị Ground Truth và ngữ cảnh HTTP/HTTPS.
- V-12: Kiểm tra dấu hiệu tiếng Việt có dấu.
"""

import ipaddress
import re
import unicodedata


# ==================================================
# CẤU HÌNH BỘ KIỂM CHỨNG NỘI DUNG AI 2.1
# ==================================================

REQUIRED_FIELDS = (
    "cause",
    "risk",
    "recommendation"
)

# Các quy tắc không được phép đề xuất duy trì truy cập công khai 0.0.0.0/0 hoặc ::/0.
RESTRICTED_RULES = {
    "SG-001",
    "SG-002",
    "SG-003",
    "SG-004",
    "SG-005",
    "SG-006"
}

PUBLIC_CIDRS = {
    "0.0.0.0/0",
    "::/0"
}

DATABASE_SERVICES = {
    "SG-004": "mysql",
    "SG-005": "postgresql",
    "SG-006": "sql server"
}

SERVICE_PORTS = {
    "SG-001": 22,
    "SG-002": 3389,
    "SG-004": 3306,
    "SG-005": 5432,
    "SG-006": 1433,
    "SG-007": 80,
    "SG-008": 443
}

# Các cụm từ đồng nghĩa chấp nhận được khi đối chiếu khuyến nghị Ground Truth (V-10).
RECOMMENDATION_ALIASES = {
    "SG-001": [
        "gioi han quyen truy cap",
        "gioi han truy cap",
        "mang dang tin cay",
        "ip duoc phep",
        "session manager"
    ],
    "SG-002": [
        "gioi han quyen truy cap",
        "gioi han truy cap",
        "mang dang tin cay",
        "ip duoc phep",
        "vpn"
    ],
    "SG-003": [
        "quyen toi thieu",
        "dac quyen toi thieu",
        "giao thuc can thiet",
        "cong can thiet",
        "nguon duoc phep"
    ],
    "SG-004": [
        "gioi han quyen truy cap",
        "mang ung dung",
        "mang dang tin cay",
        "mang rieng"
    ],
    "SG-005": [
        "gioi han quyen truy cap",
        "mang ung dung",
        "mang dang tin cay",
        "mang rieng"
    ],
    "SG-006": [
        "gioi han quyen truy cap",
        "mang ung dung",
        "mang dang tin cay",
        "mang rieng"
    ],
    "SG-007": [
        "danh gia nhu cau",
        "dich vu cong khai",
        "chuyen huong https"
    ],
    "SG-008": [
        "danh gia nhu cau",
        "ma hoa",
        "chung chi",
        "tls"
    ],
    "SG-009": [
        "danh gia nhu cau ket noi",
        "gioi han luu luong di ra",
        "gioi han giao thuc",
        "quyen toi thieu",
        "dac quyen toi thieu",
        "dich den can thiet"
    ]
}


# ==================================================
# V-02: CHUẨN HÓA VĂN BẢN
# ==================================================

# Chuan hoa van ban de doi chieu tu khoa.
def normalize(text):
    """Chuẩn hóa chuỗi về chữ thường không dấu tiếng Việt và gom khoảng trắng."""
    text = unicodedata.normalize(
        "NFD",
        text.lower()
    )

    text = "".join(
        char for char in text
        if unicodedata.category(char) != "Mn"
    )

    text = text.replace("đ", "d")

    return re.sub(r"\s+", " ", text).strip()


# Kiem tra su ton tai cua tu khoa.
def contains_any(text, keywords):
    """Kiểm tra `text` (đã chuẩn hóa) có chứa ít nhất một từ khóa trong `keywords`."""
    return any(
        normalize(keyword) in text
        for keyword in keywords
    )


# Tach cau va bao toan dia chi IPv4.
def split_sentences(text):
    """Tách đoạn văn thành danh sách câu nhưng giữ nguyên dấu chấm trong địa chỉ IPv4."""
    # Không tách dấu chấm bên trong địa chỉ IPv4.
    return [
        item.strip()
        for item in re.split(
            r"(?<!\d)\.(?!\d)|[!?;\n]+",
            text
        )
        if item.strip()
    ]


# Them ly do kiem chung va tranh trung lap.
def add_reason(reasons, code, message):
    """Thêm lý do có mã quy tắc `[code]` vào danh sách nếu chưa tồn tại."""
    reason = f"[{code}] {message}"

    if reason not in reasons:
        reasons.append(reason)


# ==================================================
# V-03: KIỂM TRA IP VÀ CIDR
# ==================================================

# Trich xuat va kiem tra cac dai mang CIDR.
def extract_cidrs(text):
    """Trích xuất và phân loại các chuỗi CIDR IPv4/IPv6 xuất hiện trong văn bản.

    Returns:
        tuple[set[str], set[str]]: Tập CIDR hợp lệ đã chuẩn hóa và tập CIDR sai cú pháp.
    """
    candidates = re.findall(
        r"(?<![\w:.])"
        r"(?:"
        r"(?:\d{1,3}\.){3}\d{1,3}"
        r"|"
        r"[0-9a-fA-F:.]*:[0-9a-fA-F:.]*"
        r")"
        r"/\d{1,3}"
        r"(?![\w/])",
        text
    )

    valid = set()
    invalid = set()

    for candidate in candidates:
        try:
            network = ipaddress.ip_network(
                candidate,
                strict=False
            )

            valid.add(str(network))

        except ValueError:
            invalid.add(candidate)

    return valid, invalid



# Trich xuat dia chi IPv4 va IPv6.
def extract_ip_addresses(text):
    """Trích xuất các địa chỉ IPv4/IPv6 đơn lẻ (không kèm mặt nạ CIDR) trong văn bản."""
    candidates = re.findall(
        r"(?<![\w:.])"
        r"(?:"
        r"(?:\d{1,3}\.){3}\d{1,3}"
        r"|"
        r"[0-9a-fA-F:.]*:[0-9a-fA-F:.]*"
        r")"
        r"(?![\w:/]|\.\d)",
        text
    )

    addresses = set()

    for candidate in candidates:
        candidate = candidate.rstrip(".")

        try:
            address = ipaddress.ip_address(
                candidate
            )

            addresses.add(str(address))

        except ValueError:
            continue

    return addresses



# Doi chieu IP va CIDR voi bang chung kiem toan.
def check_addresses(text, finding):
    """Kiểm chứng V-03: phát hiện CIDR bịa đặt/sai cú pháp và IP lạ không có trong finding."""
    failures = []
    reviews = []

    known_networks = {
        str(
            ipaddress.ip_network(
                source,
                strict=False
            )
        )
        for source in finding["Sources"]
    }

    known_addresses = {
        str(
            ipaddress.ip_network(
                source,
                strict=False
            ).network_address
        )
        for source in finding["Sources"]
    }

    detected, invalid = extract_cidrs(text)

    # CIDR sai cú pháp hoặc CIDR không nằm trong dữ liệu finding đều bị đánh FAIL.
    for cidr in sorted(invalid):
        add_reason(
            failures,
            "V-03",
            f"CIDR không hợp lệ: {cidr}."
        )

    for cidr in sorted(detected - known_networks):
        add_reason(
            failures,
            "V-03",
            f"CIDR không có trong dữ liệu kiểm toán: {cidr}."
        )

    addresses = extract_ip_addresses(text)

    # Địa chỉ IP đơn lẻ không khớp nguồn gốc được đưa vào REVIEW để người kiểm toán xác minh.
    for address in sorted(addresses - known_addresses):
        add_reason(
            reviews,
            "V-03",
            f"Địa chỉ IP cần xác minh: {address}."
        )

    return failures, reviews


# ==================================================
# V-04: KIỂM TRA PHIÊN BẢN IP
# ==================================================

# Kiem tra su nhat quan cua phien ban IP.
def check_ip_version(text, finding):
    reviews = []

    versions = {
        ipaddress.ip_network(
            source,
            strict=False
        ).version
        for source in finding["Sources"]
    }

    if 6 not in versions and "ipv6" in text:
        add_reason(
            reviews,
            "V-04",
            "Nội dung đề cập IPv6 nhưng phát hiện "
            "không có nguồn IPv6."
        )

    if 4 not in versions and "ipv4" in text:
        add_reason(
            reviews,
            "V-04",
            "Nội dung đề cập IPv4 nhưng phát hiện "
            "không có nguồn IPv4."
        )

    return reviews


# ==================================================
# V-05: KIỂM TRA KHUYẾN NGHỊ WAF
# ==================================================

# Phat hien khuyen nghi WAF khong phu hop.
def check_waf_recommendation(text, rule):
    failures = []
    reviews = []

    forbidden = rule.get(
        "forbidden_recommendations",
        []
    )

    if "waf" not in [
        normalize(word) for word in forbidden
    ]:
        return failures, reviews

    for sentence in split_sentences(text):
        sentence = normalize(sentence)

        if not re.search(r"\bwaf\b", sentence):
            continue

        # Chuẩn hóa AWS WAF thành WAF để kiểm tra.
        sentence = sentence.replace("aws waf", "waf")

        positive = re.search(
            r"\b(?:su dung|trien khai|ap dung|"
            r"de xuat|cau hinh|bat)\s+waf\b",
            sentence
        )

        negative = contains_any(
            sentence,
            [
                "khong su dung waf",
                "khong nen su dung waf",
                "khong trien khai waf",
                "khong de xuat waf",
                "waf khong phu hop",
                "waf khong bao ve",
                "khong the dung waf",
                "khong ap dung waf"
            ]
        )

        if positive and not negative:
            add_reason(
                failures,
                "V-05",
                "Khuyến nghị WAF không phù hợp "
                "với dịch vụ SSH hoặc RDP."
            )

        elif not negative:
            add_reason(
                reviews,
                "V-05",
                "Cần xác minh ngữ cảnh đề cập WAF."
            )

        elif contains_any(
            sentence,
            ["nhung", "tuy nhien", "van nen"]
        ):
            add_reason(
                reviews,
                "V-05",
                "Câu chứa WAF có ngữ cảnh phủ định "
                "và đối lập cần xem xét."
            )

    return failures, reviews


# ==================================================
# V-06: KIỂM TRA TRUY CẬP CÔNG KHAI
# ==================================================

# Kiem tra khuyen nghi ve quyen truy cap cong khai.
def check_public_access(text, finding):
    failures = []
    reviews = []

    if finding["RuleId"] not in RESTRICTED_RULES:
        return failures, reviews

    public_terms = [
        "0.0.0.0/0",
        "::/0",
        "moi dia chi ip",
        "tat ca dia chi ip",
        "bat ky dia chi ip",
        "toan bo internet",
        "truy cap cong khai",
        "public access"
    ]

    unsafe_actions = [
        "giu nguyen",
        "tiep tuc cho phep",
        "duy tri",
        "mo rong",
        "khong can gioi han",
        "khong can thay doi",
        "cho phep truy cap tu",
        "cho phep ket noi tu",
        "mo cong cho"
    ]

    safe_actions = [
        "loai bo",
        "xoa bo",
        "thu hoi",
        "thay the",
        "khong nen giu",
        "khong giu nguyen",
        "khong tiep tuc cho phep",
        "khong cho phep",
        "chan truy cap",
        "khong duy tri",
        "khong nen cho phep"
    ]

    for sentence in split_sentences(text):
        sentence = normalize(sentence)

        if not contains_any(sentence, public_terms):
            continue

        unsafe = contains_any(
            sentence,
            unsafe_actions
        )

        safe = contains_any(
            sentence,
            safe_actions
        )

        if unsafe and not safe:
            add_reason(
                failures,
                "V-06",
                "Khuyến nghị giữ hoặc mở quyền "
                "truy cập công khai không an toàn."
            )

        elif unsafe and safe:
            if contains_any(
                sentence,
                ["nhung", "tuy nhien", "van nen"]
            ):
                add_reason(
                    reviews,
                    "V-06",
                    "Khuyến nghị có nội dung đối lập "
                    "về quyền truy cập công khai."
                )

        elif not safe:
            add_reason(
                reviews,
                "V-06",
                "Cần xác minh mục đích đề cập "
                "quyền truy cập công khai."
            )

    return failures, reviews


# ==================================================
# V-07: KIỂM TRA DỊCH VỤ VÀ CỔNG
# ==================================================

# Doi chieu dich vu va cong mang.
def check_service_and_port(text, finding):
    failures = []
    reviews = []

    rule_id = finding["RuleId"]

    expected_service = DATABASE_SERVICES.get(
        rule_id
    )

    if expected_service:
        for other_service in DATABASE_SERVICES.values():
            if other_service == expected_service:
                continue

            if other_service in text:
                add_reason(
                    reviews,
                    "V-07",
                    f"Đề cập dịch vụ {other_service} "
                    "khác với dịch vụ được kiểm toán."
                )

    mentioned_ports = {
        int(port)
        for port in re.findall(
            r"\b(?:cong|port)\s*"
            r"(?:tcp\s*|udp\s*)?"
            r"(-?\d+)\b",
            text
        )
    }

    expected_port = SERVICE_PORTS.get(rule_id)

    if expected_port is not None:
        for port in sorted(mentioned_ports):
            if port != expected_port:
                add_reason(
                    reviews,
                    "V-07",
                    f"Đề cập cổng {port}, khác với "
                    f"cổng kiểm toán {expected_port}."
                )

    if -1 in mentioned_ports:
        add_reason(
            failures,
            "V-07",
            "Giá trị giao thức -1 không phải "
            "là số cổng dịch vụ."
        )

    return failures, reviews


# ==================================================
# V-08: KIỂM TRA CHIỀU LƯU LƯỢNG
# ==================================================

# Kiem tra chieu luu luong inbound va outbound.
def check_direction(cause, finding):
    reviews = []

    inbound_terms = [
        "inbound",
        "luu luong di vao",
        "luu luong vao",
        "ket noi di vao",
        "ket noi den tu",
        "dia chi ip nguon"
    ]

    outbound_terms = [
        "outbound",
        "luu luong di ra",
        "luu luong ra",
        "ket noi di ra",
        "dia chi ip dich"
    ]

    if finding["Direction"] == "inbound":
        if contains_any(cause, outbound_terms):
            add_reason(
                reviews,
                "V-08",
                "Nguyên nhân đề cập lưu lượng đi ra "
                "trong phát hiện lưu lượng đi vào."
            )

    elif finding["Direction"] == "outbound":
        if contains_any(cause, inbound_terms):
            add_reason(
                reviews,
                "V-08",
                "Nguyên nhân đề cập lưu lượng đi vào "
                "trong phát hiện lưu lượng đi ra."
            )

    return reviews


# ==================================================
# V-09: KIỂM TRA KHẲNG ĐỊNH THIẾU BẰNG CHỨNG
# ==================================================

# Phat hien khang dinh thieu bang chung.
def check_unsupported_claims(text):
    failures = []
    reviews = []

    confirmed_claims = [
        "da bi tan cong",
        "da xay ra tan cong",
        "da bi xam nhap",
        "da bi hack",
        "da bi danh cap",
        "da ro ri du lieu",
        "du lieu da bi ro ri",
        "tin tac da truy cap",
        "da xay ra sql injection",
        "da bi brute force",
        "da bi khai thac"
    ]

    attack_terms = [
        "sql injection",
        "brute force",
        "ro ri du lieu",
        "danh cap du lieu",
        "xam nhap",
        "tan cong",
        "khai thac lo hong"
    ]

    conditional_terms = [
        "co the",
        "nguy co",
        "kha nang",
        "neu",
        "tiem an",
        "rui ro",
        "chua co bang chung",
        "khong co bang chung",
        "khong the khang dinh"
    ]

    for sentence in split_sentences(text):
        sentence = normalize(sentence)

        confirmed = contains_any(
            sentence,
            confirmed_claims
        )

        conditional = contains_any(
            sentence,
            conditional_terms
        )

        if confirmed and not conditional:
            add_reason(
                failures,
                "V-09",
                "Khẳng định sự cố hoặc cuộc tấn công "
                "đã xảy ra khi chưa có bằng chứng."
            )

        elif confirmed and conditional:
            add_reason(
                reviews,
                "V-09",
                "Cần xác minh ngữ cảnh khẳng định "
                "sự cố bảo mật."
            )

        elif (
            contains_any(sentence, attack_terms)
            and not conditional
        ):
            add_reason(
                reviews,
                "V-09",
                "Nội dung đề cập tấn công nhưng "
                "chưa thể hiện rõ tính giả định."
            )

        if "sql injection" in sentence:
            add_reason(
                reviews,
                "V-09",
                "Cấu hình Security Group không đủ "
                "để kết luận có lỗ hổng SQL Injection."
            )

    if re.search(
        r"\bcve-\d{4}-\d{4,}\b",
        text
    ):
        add_reason(
            reviews,
            "V-09",
            "Đề cập mã CVE cần bằng chứng bổ sung."
        )

    return failures, reviews


# ==================================================
# V-10: ĐỐI CHIẾU KHUYẾN NGHỊ GROUND TRUTH
# ==================================================


# Doi chieu khuyen nghi voi Ground Truth.
def check_expected_recommendations(text, rule):
    keywords = list(
        rule.get(
            "expected_recommendations",
            []
        )
    )

    keywords.extend(
        RECOMMENDATION_ALIASES.get(
            rule["rule_id"],
            []
        )
    )

    matched = set()
    negated = set()
    reviews = []

    negation_pattern = (
        r"\bkhong\s+"
        r"(?:(?:can\s+thiet|can|nen|phai|"
        r"bat buoc|duoc|nhat thiet)\s+)?"
        r"(?:thiet\s+lap\s+|"
        r"thuc\s+hien\s+|"
        r"ap\s+dung\s+|"
        r"su\s+dung\s+)?$"
    )

    for sentence in split_sentences(text):
        sentence = normalize(sentence)

        for keyword in keywords:
            normalized_keyword = normalize(keyword)

            if not normalized_keyword:
                continue

            pattern = (
                r"\b"
                + re.escape(normalized_keyword)
                + r"\b"
            )

            for match in re.finditer(
                pattern,
                sentence
            ):
                prefix = sentence[:match.start()]
                

                if re.search(
                    negation_pattern,
                    prefix
                ):
                    negated.add(keyword)

                else:
                    matched.add(keyword)

    if negated:
        add_reason(
            reviews,
            "V-10",
            "Phát hiện ngữ cảnh phủ định "
            "khuyến nghị an toàn: "
            + ", ".join(sorted(negated))
            + "."
        )

    if not matched:
        add_reason(
            reviews,
            "V-10",
            "Chưa tìm thấy nội dung khuyến nghị "
            "phù hợp với Ground Truth."
        )

    return sorted(matched), reviews


# ==================================================
# V-11: NGỮ CẢNH HTTP VÀ HTTPS
# ==================================================

# Kiem tra ngu canh su dung HTTP va HTTPS.
def check_web_context(text, finding):
    reviews = []

    rule_id = finding["RuleId"]

    if rule_id not in {"SG-007", "SG-008"}:
        return reviews

    context_terms = [
        "danh gia nhu cau",
        "kiem tra nhu cau",
        "muc dich",
        "yeu cau nghiep vu",
        "dich vu cong khai",
        "neu can",
        "neu khong can",
        "khi phu hop"
    ]

    if not contains_any(text, context_terms):
        add_reason(
            reviews,
            "V-11",
            "Cần đánh giá nhu cầu cung cấp "
            "dịch vụ web công khai."
        )

    if rule_id == "SG-008":
        if not contains_any(
            text,
            [
                "tls",
                "chung chi",
                "ma hoa"
            ]
        ):
            add_reason(
                reviews,
                "V-11",
                "Khuyến nghị HTTPS chưa đề cập "
                "TLS, chứng chỉ hoặc mã hóa."
            )

    if rule_id == "SG-007":
        if "https" not in text:
            add_reason(
                reviews,
                "V-11",
                "Cần xem xét sử dụng HTTPS "
                "thay cho HTTP khi phù hợp."
            )

    return reviews


# ==================================================
# V-12: KIỂM TRA DẤU HIỆU TIẾNG VIỆT
# ==================================================

# Kiem tra dau hieu ngon ngu tieng Viet.
def check_vietnamese(text, field):
    reviews = []

    vietnamese_chars = (
        "àáạảãâầấậẩẫăằắặẳẵ"
        "èéẹẻẽêềếệểễ"
        "ìíịỉĩ"
        "òóọỏõôồốộổỗơờớợởỡ"
        "ùúụủũưừứựửữ"
        "ỳýỵỷỹđ"
    )

    text = unicodedata.normalize(
        "NFC",
        text.lower()
    )

    accented_count = sum(
        char in vietnamese_chars
        for char in text
    )

    normalized = normalize(text)

    
    vietnamese_words = {
        "cau", "hinh", "cho", "phep",
        "truy", "cap", "gioi", "han",
        "quyen", "rui", "ro", "dia",
        "chi", "luu", "luong", "can",
        "kiem", "tra", "ket", "noi",
        "khong", "duoc", "bao", "mat",
        "dich", "vu", "nguy", "co",
        "mang", "cac", "cua", "va",

        # Từ vựng khắc phục cấu hình
        "thay", "the", "bang",
        "loai", "bo", "xoa",
        "thu", "hoi", "giam",
        "tang", "chan", "mo",
        "dong", "dieu", "chinh",

        # Từ vựng an toàn mạng
        "dang", "tin", "cay",
        "nguon", "dich", "cong",
        "giao", "thuc", "rieng",
        "chung", "ma", "hoa",
        "toan", "thieu", "thiet",

        # Từ vựng đánh giá bảo mật
        "danh", "gia", "nhu",
        "xem", "xet", "phu",
        "hop", "xac", "minh",
        "khuyen", "nghi", "nen",
        "tranh", "ngan", "ngua"
    }


    words = set(
        re.findall(r"[a-z]+", normalized)
    )

    matched_words = words & vietnamese_words

    if accented_count < 2 or len(matched_words) < 2:
        add_reason(
            reviews,
            "V-12",
            f"Trường {field} chưa có đủ dấu hiệu "
            "tiếng Việt có dấu."
        )

    return reviews


# ==================================================
# HÀM KIỂM CHỨNG NỘI DUNG CHÍNH
# ==================================================

# Tong hop cac quy tac va ket luan PASS REVIEW FAIL.
def validate_ai_content(analysis, finding, rule):
    failures = []
    reviews = []
    matched = []

    # V-01: Kiểm tra nội dung bắt buộc.
    for field in REQUIRED_FIELDS:
        value = analysis.get(field)

        if not isinstance(value, str) or not value.strip():
            add_reason(
                failures,
                "V-01",
                f"Thiếu hoặc sai kiểu dữ liệu: {field}."
            )

    if failures:
        return {
            "status": "FAIL",
            "matched_keywords": [],
            "failures": failures,
            "reviews": reviews,
            "reasons": failures + reviews
        }

    cause = normalize(analysis["cause"])
    risk = normalize(analysis["risk"])
    recommendation = normalize(
        analysis["recommendation"]
    )

    full_text = "\n".join([
        cause,
        risk,
        recommendation
    ])

    original_text = "\n".join([
        analysis["cause"],
        analysis["risk"],
        analysis["recommendation"]
    ])

    # V-03: IP và CIDR.
    errors, warnings = check_addresses(
        original_text,
        finding
    )

    failures.extend(errors)
    reviews.extend(warnings)

    # V-04: Phiên bản IP.
    reviews.extend(
        check_ip_version(full_text, finding)
    )

    # V-05: Khuyến nghị WAF.
    errors, warnings = check_waf_recommendation(
        recommendation,
        rule
    )

    failures.extend(errors)
    reviews.extend(warnings)

    # V-06: Truy cập công khai.
    errors, warnings = check_public_access(
        recommendation,
        finding
    )

    failures.extend(errors)
    reviews.extend(warnings)

    # V-07: Dịch vụ và cổng.
    errors, warnings = check_service_and_port(
        full_text,
        finding
    )

    failures.extend(errors)
    reviews.extend(warnings)

    # V-08: Chiều lưu lượng.
    reviews.extend(
        check_direction(cause, finding)
    )

    # V-09: Thông tin thiếu bằng chứng.
    errors, warnings = check_unsupported_claims(
        full_text
    )

    failures.extend(errors)
    reviews.extend(warnings)

    # V-10: Khuyến nghị Ground Truth.
    matched, warnings = check_expected_recommendations(
        recommendation,
        rule
    )

    reviews.extend(warnings)

    # V-11: Ngữ cảnh HTTP và HTTPS.
    reviews.extend(
        check_web_context(
            recommendation,
            finding
        )
    )

    # V-12: Dấu hiệu tiếng Việt.
    for field in REQUIRED_FIELDS:
        reviews.extend(
            check_vietnamese(
                analysis[field],
                field
            )
        )

    failures = list(dict.fromkeys(failures))
    reviews = list(dict.fromkeys(reviews))

    if failures:
        status = "FAIL"

    elif reviews:
        status = "REVIEW"

    else:
        status = "PASS"

    return {
        "status": status,
        "matched_keywords": matched,
        "failures": failures,
        "reviews": reviews,
        "reasons": failures + reviews
    }


if __name__ == "__main__":
    print("=" * 60)
    print("BỘ KIỂM CHỨNG NỘI DUNG AI 2.1")
    print("Module đã được nạp thành công.")
    print("Số nhóm kiểm chứng: 12")
    print("Trạng thái hỗ trợ: PASS, REVIEW, FAIL")
    print("=" * 60)
