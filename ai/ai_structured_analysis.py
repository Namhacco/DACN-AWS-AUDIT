"""AI Generator 2.1 – phân tích finding bằng Ollama (qwen2.5:3b) có hợp đồng đầu ra.

Nguyên tắc:
- AI chỉ đọc finding đã được Audit Engine chuẩn hóa và trả về ĐÚNG ba trường văn bản
  `cause`, `risk`, `recommendation`. AI không gọi AWS API, không đổi Severity/RiskScore,
  không quyết định PASS/FAIL (việc đó thuộc AI Validator).
- Đầu ra bị ép theo JSON Schema (`format` = schema) do AI Validator 3.1 định nghĩa;
  phản hồi vẫn được kiểm tra lại phía Python (không tin tuyệt đối vào model).
- temperature = 0, seed cố định để tái lập; retry có giới hạn khi JSON sai/bị cắt/timeout.
- Ollama không chạy hoặc thiếu model => dừng ngay, không tạo kết quả giả.
- Ghi file nguyên tử kèm SHA-256 dữ liệu gốc và metadata `generation` để kiểm toán.
"""

import sys as _sys
from pathlib import Path as _Path

# Thêm thư mục gốc dự án vào sys.path khi chạy trực tiếp trong gói ai/.
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import hashlib
import json
import sys
import requests

from pathlib import Path
from datetime import datetime, timezone

from ai.ai_diagnosis_context import (
    build_diagnosis_context
)

from ai.ai_diagnosis_prompt import (
    generate_diagnosis_prompt
)

from ai.validate_ai_structured_v31 import (
    AI_OUTPUT_SCHEMA,
    ALLOWED_MODELS,
    GENERATOR_VERSION,
    MAX_FIELD_LENGTH,
    MIN_FIELD_LENGTH,
    OUTPUT_FIELDS
)


BASE_DIR = Path(__file__).resolve().parent.parent

MODEL = "qwen2.5:3b"

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_URL = OLLAMA_BASE_URL + "/api/generate"
OLLAMA_TAGS_URL = OLLAMA_BASE_URL + "/api/tags"

SCHEMA_VERSION = "2.0"

# Tham số sinh cố định: tái lập được và đủ ngữ cảnh cho prompt (~2.5k token).
BASE_SEED = 42

MODEL_OPTIONS = {
    "temperature": 0,
    "top_k": 1,
    "num_predict": 768,
    "num_ctx": 4096,
    "repeat_penalty": 1.1
}

REQUEST_TIMEOUT = 180
PREFLIGHT_TIMEOUT = 5

# Tổng số lần gọi tối đa cho MỘT finding (1 lần đầu + 1 lần thử lại).
MAX_ATTEMPTS = 2

if MODEL not in ALLOWED_MODELS:
    raise RuntimeError("MODEL không nằm trong danh sách được AI Validator cho phép.")


class OllamaUnavailableError(RuntimeError):
    """Ollama không chạy hoặc chưa có model được phép."""

# Ánh xạ đường dẫn file đầu vào (findings) và đầu ra (ai_structured) theo chế độ.
FILES = {
    "TEST": {
        "input": BASE_DIR / "network_audit_test_results.json",
        "output": BASE_DIR / "results/test/ai_structured.json"
    },
    "LIVE": {
        "input": BASE_DIR / "results/live/network_audit_results.json",
        "output": BASE_DIR / "results/live/ai_structured.json"
    }
}


# Bảng chuyển đổi tên chế độ hiển thị
MODE_LABELS = {
    "TEST": "KIỂM THỬ MÔ PHỎNG (TEST)",
    "LIVE": "DỮ LIỆU AWS (LIVE)"
}


# Kiem tra cau truc JSON do mo hinh AI tra ve.
def parse_ai_response(raw):
    """Giải mã và kiểm tra phản hồi JSON từ Ollama phải có đúng 3 trường không rỗng.

    Args:
        raw (str): Chuỗi JSON thô do trường `response` của Ollama trả về.

    Returns:
        dict: Từ điển đã cắt khoảng trắng gồm `cause`, `risk`, `recommendation`.

    Raises:
        ValueError: Nếu chuỗi không phải JSON object hợp lệ hoặc thiếu/dư trường.
    """
    if not isinstance(raw, str):
        raise ValueError(
            "Phản hồi AI phải là một chuỗi văn bản."
        )

    analysis = json.loads(raw)

    if not isinstance(analysis, dict):
        raise ValueError(
            "Phản hồi AI phải là một đối tượng JSON."
        )

    # Yêu cầu khớp chính xác tập khóa để ngăn mô hình tự thêm trường lạ.
    if set(analysis) != set(OUTPUT_FIELDS):
        raise ValueError(
            "Phản hồi AI phải chứa đúng ba trường: "
            "cause, risk và recommendation."
        )

    result = {}

    for field in OUTPUT_FIELDS:
        value = analysis[field]

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Trường dữ liệu AI không hợp lệ: {field}"
            )

        value = value.strip()

        # Kiểm tra lại giới hạn của JSON Schema phía Python.
        if not MIN_FIELD_LENGTH <= len(value) <= MAX_FIELD_LENGTH:
            raise ValueError(
                f"Độ dài trường {field} nằm ngoài "
                f"[{MIN_FIELD_LENGTH}, {MAX_FIELD_LENGTH}]."
            )

        result[field] = value

    return result


# Kiem tra Ollama dang chay va da co model duoc phep.
def check_ollama():
    """Preflight: Ollama phản hồi và đã cài đúng MODEL; nếu không thì dừng ngay."""
    try:
        response = requests.get(
            OLLAMA_TAGS_URL,
            timeout=PREFLIGHT_TIMEOUT
        )
        response.raise_for_status()
        data = response.json()

    except (requests.exceptions.RequestException, ValueError) as error:
        raise OllamaUnavailableError(
            f"Ollama không hoạt động tại {OLLAMA_BASE_URL}: {error}"
        ) from error

    names = {
        item.get("name")
        for item in data.get("models", [])
        if isinstance(item, dict)
    } if isinstance(data, dict) else set()

    if MODEL not in names:
        raise OllamaUnavailableError(
            f"Ollama chưa có model {MODEL}. Chạy: ollama pull {MODEL}"
        )


# Goi Ollama mot lan va kiem tra phan hoi.
def request_analysis(prompt, seed):
    """Gửi một yêu cầu tới Ollama với JSON Schema và trả về dict đã kiểm tra."""
    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False,
            "format": AI_OUTPUT_SCHEMA,
            "keep_alive": "10m",
            "options": {**MODEL_OPTIONS, "seed": seed}
        },
        timeout=REQUEST_TIMEOUT
    )

    response.raise_for_status()

    response_data = response.json()

    if not isinstance(response_data, dict):
        raise ValueError(
            "Phản hồi từ Ollama không hợp lệ."
        )

    if response_data.get("done") is not True:
        raise ValueError(
            "Phản hồi từ Ollama chưa hoàn chỉnh."
        )

    # Từ chối phản hồi bị cắt giữa chừng do chạm ngưỡng num_predict.
    if response_data.get("done_reason") == "length":
        raise ValueError(
            "Phản hồi AI bị cắt do vượt giới hạn độ dài."
        )

    if response_data.get("model", MODEL) != MODEL:
        raise ValueError("Ollama trả lời bằng model khác model yêu cầu.")

    return parse_ai_response(
        response_data.get("response")
    )


# Xay dung prompt, goi Ollama (co retry gioi han) va tong hop ket qua phan tich.
def analyze_finding(finding, stats=None):
    """Phân tích một finding bằng Ollama và ghép kết quả với metadata kiểm toán.

    Thử lại tối đa `MAX_ATTEMPTS` lần (seed khác nhau) khi phản hồi sai schema,
    bị cắt hoặc timeout. Lỗi kết nối/HTTP (Ollama không chạy, thiếu model) dừng ngay.

    Args:
        finding (dict): Bản ghi finding gốc hoặc ngữ cảnh đã chuẩn hóa.
        stats (dict | None): Nếu truyền vào, cộng dồn số lần gọi vào `attempts`.

    Returns:
        dict: Metadata gốc của Audit Engine và ba trường phân tích từ AI.

    Raises:
        ValueError: Phản hồi vẫn không hợp lệ sau khi đã thử lại.
        requests.exceptions.RequestException: Lỗi kết nối/HTTP/timeout.
    """
    context = build_diagnosis_context(finding)

    prompt = generate_diagnosis_prompt(context)

    last_error = None

    for attempt in range(MAX_ATTEMPTS):

        if stats is not None:
            stats["attempts"] = stats.get("attempts", 0) + 1

        try:
            analysis = request_analysis(
                prompt,
                BASE_SEED + attempt
            )
            break

        except (ValueError, requests.exceptions.Timeout) as error:
            last_error = error

    else:
        # Không tạo nội dung thay thế: báo lỗi đúng loại để pipeline dừng.
        if isinstance(last_error, requests.exceptions.Timeout):
            raise last_error

        raise ValueError(
            f"AI không trả về kết quả hợp lệ sau {MAX_ATTEMPTS} lần: "
            f"{last_error}"
        ) from last_error

    # Định danh và điểm rủi ro lấy trực tiếp từ Audit Engine; AI không ghi đè.
    return {
        "finding_id": context["FindingId"],
        "rule_id": context["RuleId"],
        "group_id": context["GroupId"],
        "direction": context["Direction"],
        "protocol": context["Protocol"],
        "from_port": context["FromPort"],
        "to_port": context["ToPort"],
        "port": context["Port"],
        "service": context["Service"],
        "severity": context["Severity"],
        "risk_score": context["RiskScore"],
        "sources": context["Sources"],
        "issue": context["Issue"],
        "cause": analysis["cause"],
        "risk": analysis["risk"],
        "recommendation": analysis["recommendation"]
    }


# Ghi file JSON tam truoc khi thay the file dich.
def write_json_atomic(output_file, data):
    """Ghi dữ liệu JSON ra file tạm rồi thay thế nguyên tử để tránh hỏng file đích."""
    output_file.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_file = output_file.with_suffix(".json.tmp")

    try:
        temp_file.write_text(
            json.dumps(
                data,
                indent=4,
                ensure_ascii=False
            ),
            encoding="utf-8"
        )

        temp_file.replace(output_file)

    finally:
        temp_file.unlink(missing_ok=True)


# Dieu phoi qua trinh phan tich AI cho toan bo finding.
def main(mode):
    """Thực thi quy trình AI Generator 2.1 cho toàn bộ findings ở chế độ TEST hoặc LIVE.

    Args:
        mode (str): Chế độ chạy ("TEST" hoặc "LIVE").
    """
    if mode not in FILES:
        raise ValueError(
            "Hệ thống chỉ hỗ trợ chế độ TEST hoặc LIVE."
        )

    input_file = FILES[mode]["input"]
    output_file = FILES[mode]["output"]

    # Ngăn hệ thống sử dụng lại kết quả AI cũ
    output_file.unlink(missing_ok=True)

    if not input_file.is_file():
        raise FileNotFoundError(
            f"Không tìm thấy dữ liệu kiểm toán: {input_file}"
        )

    raw_input = input_file.read_bytes()

    # Tính SHA-256 trên bytes gốc để Validator đối chiếu tính toàn vẹn đầu vào.
    input_sha256 = hashlib.sha256(
        raw_input
    ).hexdigest()

    findings = json.loads(
        raw_input.decode("utf-8-sig")
    )

    if not isinstance(findings, list):
        raise ValueError(
            "Dữ liệu phát hiện kiểm toán phải là một danh sách."
        )

    # Kiểm tra trước toàn bộ findings và phát hiện FindingId trùng lặp trước khi gọi AI.
    contexts = [
        build_diagnosis_context(finding)
        for finding in findings
    ]

    finding_ids = [
        context["FindingId"]
        for context in contexts
    ]

    if len(finding_ids) != len(set(finding_ids)):
        raise ValueError(
            "Phát hiện mã FindingId bị trùng lặp."
        )

    results = []
    stats = {"attempts": 0}

    # Kiểm tra Ollama trước khi phân tích để báo lỗi rõ ràng, không chạy dở dang.
    if contexts:
        check_ollama()

    print("=" * 60, flush=True)
    print(
        "PHÂN TÍCH BẢO MẬT BẰNG AI (GENERATOR 2.1)",
        flush=True
    )

    print(
        "Chế độ:",
        MODE_LABELS[mode],
        flush=True
    )

    print("Mô hình AI:", MODEL, flush=True)
    print("Số phát hiện:", len(contexts), flush=True)
    print("=" * 60, flush=True)

    for index, context in enumerate(contexts, 1):

        print(
            f"Đang phân tích {index}/{len(contexts)} "
            f"- {context['RuleId']} "
            f"- {context['Service']}",
            flush=True
        )

        result = analyze_finding(context, stats)

        results.append(result)

    output = {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "model": MODEL,
        "status": "SUCCESS",
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "input_sha256": input_sha256,
        "total_findings": len(findings),
        "total_analyses": len(results),
        "generation": {
            "generator_version": GENERATOR_VERSION,
            "model": MODEL,
            "output_schema": AI_OUTPUT_SCHEMA,
            "options": {**MODEL_OPTIONS, "seed": BASE_SEED},
            "max_attempts_per_finding": MAX_ATTEMPTS,
            "total_attempts": stats["attempts"],
            "prompt_sha256": hashlib.sha256(
                Path(sys.modules[generate_diagnosis_prompt.__module__].__file__)
                .read_bytes()
            ).hexdigest(),
            "advisory_only": True
        },
        "analyses": results
    }

    write_json_atomic(output_file, output)

    print("\n" + "=" * 60)
    print("PHÂN TÍCH AI HOÀN TẤT")
    print("Tổng số phát hiện:", len(findings))
    print("Tổng số kết quả phân tích:", len(results))
    print("Đã lưu kết quả tại:", output_file)
    print("=" * 60)


if __name__ == "__main__":
    try:
        mode = (
            sys.argv[1].upper()
            if len(sys.argv) > 1
            else "TEST"
        )

        main(mode)

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        requests.exceptions.RequestException
    ) as error:

        print("LỖI PHÂN TÍCH AI:", error)

        sys.exit(1)
