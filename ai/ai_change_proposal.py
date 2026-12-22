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
SEEDS = (42, 43)

MODEL_OPTIONS = {
    "temperature": 0,
    "top_k": 1,
    "num_predict": 400,
    "num_ctx": 4096,
    "repeat_penalty": 1.1,
}

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "option": {"type": "integer"},
        "explanation": {"type": "string"},
    },
    "required": ["option", "explanation"],
}

MIN_EXPLANATION = 40
MAX_EXPLANATION = 1500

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
    lines += [f"{index}. [{option['key']}] {option['summary']}" for index, option in enumerate(case["options"], 1)]

    lines += [
        "",
        'Trả về JSON: {"option": <số thứ tự phương án>, "explanation": "<2-4 câu>"}.',
        "explanation phải nêu: vì sao yêu cầu gốc không hợp lệ/không an toàn, phương án đã chọn khắc phục thế nào"
        " (ghi đúng CIDR của phương án đã chọn), và ảnh hưởng ADMIN cần lưu ý.",
    ]

    return "\n".join(lines)


def _addresses(text):
    return set(ADDRESS_PATTERN.findall(text or ""))


def _known_addresses(prompt):
    # Địa chỉ được phép nhắc: mọi IP/CIDR trong dữ liệu đầu vào, kể cả phần địa chỉ không kèm /prefix.
    known = _addresses(prompt)
    return known | {item.split("/")[0] for item in known}


def validate_output(output, case, prompt):
    """Danh sách lỗi của đầu ra AI (rỗng = hợp lệ)."""
    errors = []

    if not isinstance(output, dict):
        return ["Đầu ra không phải JSON object."]

    option = output.get("option")
    explanation = output.get("explanation")

    if type(option) is not int or not 1 <= option <= len(case["options"]):
        errors.append(f"Số thứ tự phương án phải trong 1..{len(case['options'])}.")

    if not isinstance(explanation, str):
        return errors + ["Thiếu phần giải thích."]

    explanation = explanation.strip()

    if not MIN_EXPLANATION <= len(explanation) <= MAX_EXPLANATION:
        errors.append(f"Giải thích phải dài {MIN_EXPLANATION}-{MAX_EXPLANATION} ký tự.")

    if COMMAND_PATTERN.search(explanation):
        errors.append("Giải thích không được chứa lệnh AWS/mã nguồn.")

    unknown = sorted(_addresses(explanation) - _known_addresses(prompt))
    if unknown:
        errors.append(f"Giải thích nhắc tới địa chỉ không có trong dữ liệu: {', '.join(unknown)}.")

    if not errors:
        # Giải thích phải khớp phương án đã chọn: không được mô tả CIDR của phương án khác.
        chosen = case["options"][option - 1]["key"]
        others = [o["key"] for o in case["options"] if o["key"] != chosen and o["key"] in explanation]
        if others and chosen not in explanation:
            errors.append(
                f"Giải thích nói về {', '.join(others)} nhưng phương án đã chọn là {chosen}."
            )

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
    """Gọi AI và trả {option_index (0-based), explanation, model, prompt_sha256, seed}."""
    call = call or call_ollama
    base_prompt = build_prompt(case)
    prompt = base_prompt
    problems = []

    for seed in SEEDS:
        output = call(prompt, seed)
        errors = validate_output(output, case, base_prompt) if output is not None else ["Phản hồi không phải JSON hợp lệ."]
        if not errors:
            return {
                "option_index": output["option"] - 1,
                "explanation": output["explanation"].strip(),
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
