"""AI đề xuất phương án sửa cho yêu cầu thay đổi bị Safety Check chặn/cảnh báo.

Phạm vi: Tạo Subnet (CIDR) và thêm rule Inbound/Outbound của Security Group.

Nguyên tắc (giữ đúng quy định DACN về AI):
- AI KHÔNG gọi AWS, KHÔNG tự tạo lệnh AWS và KHÔNG thực thi.
- Backend tự tính sẵn các phương án hợp lệ (đã qua Action Policy + Safety Check, không rộng hơn
  yêu cầu gốc). AI chỉ CHỌN một phương án trong danh sách đó và GIẢI THÍCH bằng tiếng Việt,
  vì model nhỏ (qwen2.5:3b) dễ tính sai địa chỉ IP nếu tự sinh CIDR.
- Đầu ra bị kiểm tra (validate_output): sai số thứ tự, giải thích quá ngắn/dài, nhắc tới địa chỉ IP
  không có trong dữ liệu đầu vào, không nêu đúng CIDR của phương án đã chọn, hoặc chứa lệnh
  -> bị loại. Không có phương án hợp lệ thì báo lỗi, không tự "chọn giùm".
- temperature = 0, seed cố định để tái lập; thử lại tối đa 1 lần với seed khác.
"""

import hashlib
import json
import re

import requests


MODEL = "qwen2.5:3b"
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
REQUEST_TIMEOUT = 120
SEEDS = (42, 43, 44, 45, 46)

MODEL_OPTIONS = {
    "temperature": 0,
    "top_k": 1,
    "num_predict": 700,
    "num_ctx": 4096,
    "repeat_penalty": 1.1,
}

# Mẫu trả lời cố định: AI viết 3 mục; "Các bước thực hiện" và "Cách kiểm tra lại" do hệ thống
# sinh từ tham số thật (aws_management/proposals.implementation_plan) để luôn chính xác.
SECTIONS = (
    ("cause", "Nguyên nhân", 30, 600),
    ("solution", "Phương án cụ thể", 30, 700),
    ("impact", "Ảnh hưởng cần lưu ý", 20, 600),
)

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {"option": {"type": "integer"}, **{key: {"type": "string"} for key, *_ in SECTIONS}},
    "required": ["option"] + [key for key, *_ in SECTIONS],
}

# Tổng độ dài cho phép của toàn bộ phần AI viết.
MIN_EXPLANATION = sum(low for *_, low, _high in SECTIONS)
MAX_EXPLANATION = sum(high for *_, high in SECTIONS)

# IPv4 hoặc CIDR IPv4; dấu chấm cuối câu không làm mất phần /prefix.
ADDRESS_PATTERN = re.compile(r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?!\w)(?!\.\d)")
COMMAND_PATTERN = re.compile(r"aws\s+ec2|boto3|```|authorize-security-group|create-subnet", re.I)


class ProposalAIError(RuntimeError):
    """AI không hoạt động hoặc không đưa ra được phương án hợp lệ."""

    def __init__(self, message, status_code=502):
        super().__init__(message)
        self.status_code = status_code


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def build_prompt(case):
    """case: action_label, action_type, original, problems, context, options[{summary}],
    rejected[{summary, reason}], feedback."""
    lines = [
        "Bạn là trợ lý bảo mật mạng AWS. Một yêu cầu thay đổi bị Safety Check chặn hoặc cảnh báo.",
        "Nhiệm vụ: CHỌN ĐÚNG MỘT phương án trong danh sách 'Các phương án hợp lệ' và giải thích bằng tiếng Việt.",
        "Không tự nghĩ ra phương án hoặc địa chỉ IP khác, không viết lệnh AWS.",
        "",
        f"Yêu cầu gốc: {case['action_label']} ({case['action_type']})",
        f"Tham số gốc: {_json(case['original'])}",
        "Vấn đề Safety Check phát hiện:",
    ]
    lines += [f"- {text}" for text in case["problems"]]

    if case.get("context"):
        lines.append("Hạ tầng hiện tại (đọc từ AWS):")
        lines += [f"- {text}" for text in case["context"]]

    if case.get("rejected"):
        lines.append("Phương án ĐÃ BỊ ADMIN TỪ CHỐI (không chọn lại hướng này nếu trái ý ADMIN):")
        lines += [f"- {item['summary']} | Lý do: {item['reason']}" for item in case["rejected"]]

    if case.get("feedback"):
        lines.append(f"Yêu cầu của ADMIN cho lần đề xuất này: {case['feedback']}")

    lines.append("")
    lines.append("Các phương án hợp lệ (đã qua Safety Check):")
    for index, option in enumerate(case["options"], 1):
        lines.append(f"{index}. [{option['key']}] {option['summary']}")
        if option.get("effect"):
            lines.append(f"   Hiệu lực: {option['effect']}")

    lines += ["", "Quy tắc bắt buộc cho mọi mục (cause, solution, impact):"]
    if case["action_type"] == "SUBNET_CREATE":
        lines.append("- Subnet không có cổng hay giao thức: không nói về cổng, TCP, UDP, ICMP.")
        lines.append("- Nêu đúng kích thước /prefix của phương án; AWS giữ 5 địa chỉ trong mỗi subnet.")
    else:
        egress = case["action_type"].endswith("EGRESS")
        protocol = case["original"]["protocol"]
        lines.append(f"- Đây là rule {'Outbound (lưu lượng đi ra)' if egress else 'Inbound (lưu lượng đi vào)'}; "
                     "không dùng chiều ngược lại.")
        lines.append("- Outbound: CIDR là ĐÍCH. Máy trong Security Group kết nối RA tới máy đích trong CIDR đó. "
                     "Không viết CIDR/subnet là nơi được phép đi ra, không viết 'từ Internet'."
                     if egress else
                     "- Inbound: CIDR là NGUỒN. Máy nguồn trong CIDR đó kết nối VÀO máy trong Security Group.")
        lines.append("- Mục impact: diễn đạt lại dòng 'Hiệu lực' của phương án đã chọn.")
        lines.append("- Phương án ghi 'toàn bộ VPC' là cả VPC; phương án ghi 'chỉ subnet' mới là một subnet.")
        if protocol == "-1":
            lines.append("- Rule áp dụng toàn bộ giao thức (-1): không nêu cổng cụ thể.")
        else:
            lines.append(f"- Chỉ nói giao thức {protocol.upper()} và cổng "
                         f"{case['original']['from_port']}-{case['original']['to_port']}.")
    lines.append("- 0.0.0.0/0 và ::/0 là toàn bộ Internet, không phải VPC hay subnet.")
    lines.append("- Dải nội bộ (VPC/subnet) không phải Internet: không mô tả phương án là công khai.")

    lines += [
        "",
        "Trả về JSON đúng mẫu:",
        '{"option": <số thứ tự phương án>,',
        ' "cause": "<1-2 câu: vì sao yêu cầu gốc sai hoặc không an toàn, dựa trên vấn đề Safety Check>",',
        ' "solution": "<1-3 câu: phương án đã chọn, BẮT BUỘC ghi đúng CIDR trong [ ] của phương án đó,'
        ' nói rõ là cả VPC hay một subnet' + ('' if case["action_type"] == "SUBNET_CREATE"
                                               else ', chiều, giao thức và cổng') + '>",',
        ' "impact": "<1-2 câu: ảnh hưởng ADMIN cần lưu ý sau khi áp dụng>"}',
        "Nếu ADMIN có yêu cầu riêng, chọn phương án đáp ứng yêu cầu đó.",
    ]

    return "\n".join(lines)


def _addresses(text):
    return set(ADDRESS_PATTERN.findall(text or ""))


def _known_addresses(prompt):
    # Địa chỉ được phép nhắc: mọi IP/CIDR trong dữ liệu đầu vào, kể cả phần địa chỉ không kèm /prefix.
    known = _addresses(prompt)
    return known | {item.split("/")[0] for item in known}


# ==================================================
# LUẬT KIỂM TRA ĐẦU RA AI (PA-01..PA-10, PA-12, PA-13; PA-11 nằm ở aws_management/proposals.py)
# Mỗi lỗi bắt đầu bằng mã luật, ví dụ "[PA-05] ...", để tra cứu trong ai/ai_rules_overview.py.
# ==================================================

PROTOCOL_PATTERN = re.compile(r"\b(tcp|udp|icmp)\b", re.I)
PORT_PATTERN = re.compile(r"(?:cổng|port)\s*(\d{1,5})(?:\s*[-–]\s*(\d{1,5}))?", re.I)
PREFIX_PATTERN = re.compile(r"(?<![\d./])/(\d{1,2})\b")
HOSTS_PATTERN = re.compile(r"(?<![\d./])(\d[\d.,]*)\s*địa chỉ", re.I)

INBOUND_TERMS = ("inbound", "chiều vào", "lưu lượng vào", "lưu lượng đi vào", "truy cập vào từ", "từ internet")
OUTBOUND_TERMS = ("outbound", "chiều ra", "lưu lượng ra", "lưu lượng đi ra", "egress")
PUBLIC_TERMS = ("internet", "công khai", "0.0.0.0/0", "::/0", "mọi địa chỉ", "tất cả các ip",
                "tất cả ip", "bất kỳ ip", "bất kỳ địa chỉ")
# Câu nhắc phương án cùng từ "Internet" chỉ hợp lệ khi đang so sánh/thu hẹp, không khẳng định mở công khai.
CONTRAST_TERMS = ("thay vì", "thay cho", "không ", "giảm", "hạn chế", "chặn", "thu hẹp",
                  "loại bỏ", "tránh", "ngăn", "thay thế")
ORIGINAL_TERMS = ("yêu cầu gốc", "ban đầu", "trước đây")
GRANT_TERMS = ("được phép", "cho phép", "mở ", "truy cập được", "có thể kết nối", "có thể truy cập", "kết nối được")
# Outbound: CIDR là ĐÍCH; "chỉ máy trong subnet/VPC mới được..." là hiểu nhầm CIDR thành nguồn.
SOURCE_CLAIM = re.compile(
    r"chỉ (?:có |cho )?(?:phép )?(?:các |những )?máy(?: chủ| tính)? (?:trong|thuộc|từ) "
    r"(?:toàn bộ |cả )?(?:subnet|vpc|dải)", re.I)
CLAUSE_SPLIT = re.compile(r"(?<=[.!?;,])\s+")
VPC_WIDE_TERMS = ("toàn bộ vpc", "cả vpc", "toàn vpc")
VPC_PART_TERMS = ("một phần của vpc", "một phần vpc", "một subnet", "subnet cụ thể", "subnet ứng dụng")
PREFIX_REQUEST = re.compile(r"/(\d{1,2})\b")


def _network(text):
    import ipaddress
    return ipaddress.ip_network(text, strict=False)


def _subnet_rules(explanation, case, chosen):
    """PA-08, PA-09 cho Tạo Subnet."""
    errors = []
    original = _network(case["original"]["cidr"])
    picked = _network(chosen["cidr"])
    lower = explanation.lower()

    if PORT_PATTERN.search(explanation) or PROTOCOL_PATTERN.search(explanation):
        errors.append("[PA-08] Subnet không có cổng/giao thức; giải thích không được nói về cổng hay TCP/UDP/ICMP.")

    allowed = {picked.prefixlen, original.prefixlen}
    allowed |= {_network(block).prefixlen for block in case.get("vpc_cidrs", [])}
    if "SUBNET_SIZE" in case.get("problem_codes", ()):
        allowed |= {16, 28}
    wrong = sorted({int(n) for n in PREFIX_PATTERN.findall(explanation)} - allowed)
    if wrong:
        errors.append(f"[PA-09] Kích thước /{', /'.join(map(str, wrong))} không khớp phương án /{picked.prefixlen}.")

    # 5 = số địa chỉ AWS giữ lại trong mỗi subnet.
    hosts = {5, picked.num_addresses, picked.num_addresses - 5, original.num_addresses, original.num_addresses - 5}
    for raw in HOSTS_PATTERN.findall(explanation):
        number = int(re.sub(r"[.,]", "", raw) or 0)
        if number not in hosts:
            errors.append(
                f"[PA-09] Số địa chỉ {raw} sai: {picked} có {picked.num_addresses} địa chỉ "
                f"({picked.num_addresses - 5} dùng được, AWS giữ 5)."
            )
            break

    if picked.prefixlen != original.prefixlen and "cùng kích thước" in lower:
        errors.append(f"[PA-09] Phương án /{picked.prefixlen} khác kích thước yêu cầu /{original.prefixlen}, "
                      "không được nói là cùng kích thước.")

    return errors


def _rule_rules(explanation, case, chosen):
    """PA-07, PA-08 cho rule Inbound/Outbound."""
    errors = []
    lower = explanation.lower()
    egress = case["action_type"].endswith("EGRESS")
    wrong_terms = INBOUND_TERMS if egress else OUTBOUND_TERMS
    found = [term for term in wrong_terms if term in lower]
    if found:
        errors.append(
            f"[PA-07] Rule là {'Outbound' if egress else 'Inbound'} nhưng giải thích dùng chiều ngược lại "
            f"({', '.join(found)})."
        )

    if egress and not found:
        from_key = re.search(r"từ (?:cidr |dải |subnet |vpc )?\[?" + re.escape(str(_network(chosen["cidr"]))), lower)
        claim = SOURCE_CLAIM.search(explanation) or from_key
        if claim:
            errors.append("[PA-07] Rule Outbound: CIDR là ĐÍCH mà máy trong Security Group kết nối tới, "
                          f"không phải nguồn (\"{claim.group(0)}\").")

    protocol = chosen["protocol"]
    if protocol != "-1":
        others = sorted({p.upper() for p in PROTOCOL_PATTERN.findall(explanation)} - {protocol.upper()})
        if others:
            errors.append(f"[PA-08] Rule dùng {protocol.upper()} nhưng giải thích nói {', '.join(others)}.")
        low, high = chosen.get("from_port"), chosen.get("to_port")
        for start, stop in PORT_PATTERN.findall(explanation):
            first, last = int(start), int(stop or start)
            if low is not None and not (low <= first <= last <= high):
                errors.append(f"[PA-08] Cổng {start}{'-' + stop if stop else ''} không thuộc rule "
                              f"({low}-{high}).")
                break
    elif PORT_PATTERN.search(explanation):
        errors.append("[PA-08] Rule áp dụng toàn bộ lưu lượng (-1), không có cổng cụ thể.")

    return errors


def _public_claim_rule(explanation, case, chosen):
    """PA-10: phương án là dải nội bộ thì không được mô tả là mở công khai / cho phép ra Internet.

    Xét từng vế câu; bỏ qua vế nói về yêu cầu gốc hoặc vế so sánh/thu hẹp ("thay vì", "giảm"...).
    """
    picked = _network(chosen["cidr"])
    if picked.prefixlen == 0 or picked.is_global:
        return []
    key = str(picked)
    original = case["original"].get("cidr", "")
    for clause in CLAUSE_SPLIT.split(explanation):
        lower = clause.lower()
        if any(t in lower for t in CONTRAST_TERMS + ORIGINAL_TERMS) or (original and original in clause):
            continue
        public = any(t in lower for t in PUBLIC_TERMS)
        if public and (key in clause or any(t in lower for t in GRANT_TERMS)):
            return [f"[PA-10] {key} là dải nội bộ nhưng giải thích mô tả như mở/cho phép ra Internet: "
                    f"\"{clause.strip()[:120]}\"."]
    return []


def feedback_match(action_type, feedback, option):
    """True/False: phương án có đáp ứng yêu cầu đo được của ADMIN không; None nếu ý kiến không đo được.

    Đo được: "subnet" (rule chỉ mở cho một subnet) và "/NN" (kích thước subnet muốn tạo).
    """
    feedback = (feedback or "").lower()
    if action_type == "SUBNET_CREATE":
        wanted = {int(n) for n in PREFIX_REQUEST.findall(feedback)}
        return _network(option["key"]).prefixlen in wanted if wanted else None
    if "subnet" in feedback:
        return option.get("scope") == "subnet"
    return None


def _feedback_rule(case, picked):
    """PA-13: ADMIN đã nêu yêu cầu (chỉ subnet, kích thước /NN) và có phương án đáp ứng thì phải chọn nó."""
    match = lambda o: feedback_match(case["action_type"], case.get("feedback"), o)
    if match(picked) is False and any(match(o) for o in case["options"]):
        return [f"[PA-13] Phương án {picked['key']} chưa đáp ứng ý kiến ADMIN "
                f"(\"{(case.get('feedback') or '')[:80]}\"), trong khi có phương án đáp ứng."]
    return []


def _scope_rule(explanation, case, picked, focus=""):
    """PA-12: mô tả đúng phạm vi: 0.0.0.0/0 là Internet; phương án là cả VPC hay một subnet.

    focus = mục Phương án cụ thể + Ảnh hưởng (không xét mục Nguyên nhân vì có thể nhắc lại ý ADMIN).
    """
    for clause in CLAUSE_SPLIT.split(explanation):
        lower = clause.lower()
        if ("0.0.0.0/0" in clause or "::/0" in clause) and "thay vì" not in lower \
                and any(t in lower for t in ("vpc", "nội bộ", "subnet")):
            return ["[PA-12] 0.0.0.0/0 (::/0) là toàn bộ Internet, không phải VPC/subnet/dải nội bộ."]

    scope = picked.get("scope")
    if scope not in ("vpc", "subnet"):
        return []
    key = picked["key"]
    for clause in CLAUSE_SPLIT.split(explanation):
        lower = clause.lower()
        if key not in clause:
            continue
        if scope == "vpc" and "subnet" in lower and "vpc" not in lower:
            return [f"[PA-12] {key} là dải của cả VPC, không phải một subnet "
                    "(muốn một subnet thì chọn phương án ghi 'chỉ subnet')."]
        if scope == "subnet" and any(t in lower for t in VPC_WIDE_TERMS):
            return [f"[PA-12] {key} chỉ là một subnet, không phải toàn bộ VPC."]
    if scope == "vpc":
        for clause in CLAUSE_SPLIT.split(focus):
            lower = clause.lower()
            if any(t in lower for t in VPC_PART_TERMS) and not any(t in lower for t in CONTRAST_TERMS):
                return [f"[PA-12] {key} mở cho cả VPC, không được mô tả là một phần VPC/một subnet: "
                        f"\"{clause.strip()[:120]}\"."]
    return []


def compose(sections):
    """Văn bản lưu trữ của phần AI viết: mỗi mục một dòng "Tên mục: nội dung"."""
    return "\n".join(f"{label}: {' '.join(sections[key].split())}" for key, label, *_ in SECTIONS)


def parse(text):
    """Ngược lại compose(); phương án cũ (một đoạn văn) trả về trong mục solution."""
    sections = {}
    for line in (text or "").splitlines():
        for key, label, *_ in SECTIONS:
            if line.startswith(label + ": "):
                sections[key] = line[len(label) + 2:]
    return sections if sections else {"solution": (text or "").strip()}


def validate_output(output, case, prompt):
    """Danh sách lỗi của đầu ra AI (rỗng = hợp lệ). Mỗi lỗi mang mã luật [PA-xx]."""
    errors = []
    fields = [key for key, *_ in SECTIONS]

    if not isinstance(output, dict):
        return [f"[PA-01] Đầu ra không phải JSON object đúng mẫu {{option, {', '.join(fields)}}}."]

    missing = [key for key in fields if not isinstance(output.get(key), str)]
    if missing:
        return [f"[PA-01] Thiếu mục bắt buộc: {', '.join(missing)}."]

    option = output.get("option")
    if type(option) is not int or not 1 <= option <= len(case["options"]):
        errors.append(f"[PA-02] Số thứ tự phương án phải trong 1..{len(case['options'])}.")

    for key, label, low, high in SECTIONS:
        if not low <= len(output[key].strip()) <= high:
            errors.append(f"[PA-03] Mục '{label}' phải dài {low}-{high} ký tự.")

    explanation = " ".join(output[key].strip() for key in fields)

    if COMMAND_PATTERN.search(explanation):
        errors.append("[PA-04] Câu trả lời không được chứa lệnh AWS/mã nguồn.")

    unknown = sorted(_addresses(explanation) - _known_addresses(prompt))
    if unknown:
        errors.append(f"[PA-05] Câu trả lời nhắc tới địa chỉ không có trong dữ liệu: {', '.join(unknown)}.")

    if errors:
        return errors

    # Mục "Phương án cụ thể" phải nêu đúng CIDR của phương án đã chọn, không nói về phương án khác.
    picked = case["options"][option - 1]
    solution = output["solution"]
    others = [o["key"] for o in case["options"] if o["key"] != picked["key"] and o["key"] in solution]
    if picked["key"] not in solution:
        errors.append(f"[PA-06] Mục 'Phương án cụ thể' phải ghi đúng CIDR đã chọn {picked['key']}.")
    elif others:
        errors.append(f"[PA-06] Mục 'Phương án cụ thể' nói thêm {', '.join(others)} không phải phương án đã chọn.")

    chosen = picked.get("params")
    if chosen:
        if case["action_type"] == "SUBNET_CREATE":
            errors += _subnet_rules(explanation, case, chosen)
        else:
            errors += _rule_rules(explanation, case, chosen)
        errors += _public_claim_rule(explanation, case, chosen)
        errors += _scope_rule(explanation, case, picked, output["solution"] + " " + output["impact"])
    errors += _feedback_rule(case, picked)

    return errors


def call_ollama(prompt, seed):
    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "prompt": prompt,
                "stream": False,
                "format": OUTPUT_SCHEMA,
                "keep_alive": "10m",
                "options": {**MODEL_OPTIONS, "seed": seed},
            },
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        data = response.json()
    except (requests.RequestException, ValueError) as error:
        raise ProposalAIError(
            f"AI (Ollama {MODEL}) không hoạt động hoặc phản hồi lỗi: {type(error).__name__}.", 503
        ) from error

    if not isinstance(data, dict) or data.get("done") is not True or data.get("done_reason") == "length":
        return None

    try:
        return json.loads(data.get("response") or "")
    except ValueError:
        return None


def generate(case, call=None):
    """Gọi AI và trả {option_index (0-based), sections, explanation, model, prompt_sha256, seed}."""
    call = call or call_ollama
    base_prompt = build_prompt(case)
    prompt = base_prompt
    problems = []

    for seed in SEEDS:
        output = call(prompt, seed)
        errors = validate_output(output, case, base_prompt) if output is not None else ["Phản hồi không phải JSON hợp lệ."]
        if not errors:
            sections = {key: " ".join(output[key].split()) for key, *_ in SECTIONS}
            return {
                "option_index": output["option"] - 1,
                "sections": sections,
                "explanation": compose(sections),
                "model": MODEL,
                "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                "seed": seed,
            }
        problems.append(f"seed {seed}: {' '.join(errors)}")
        # temperature 0 cho cùng kết quả nếu prompt giữ nguyên -> nêu lỗi để AI tự sửa ở lần sau.
        prompt = base_prompt + "\n\nCâu trả lời trước bị loại vì: " + " ".join(errors) + " Hãy trả lời lại cho đúng."

    raise ProposalAIError(
        "AI chưa đưa ra được phương án hợp lệ (" + "; ".join(problems) + "). "
        "Hãy thử lại hoặc tự sửa bằng tay."
    )
