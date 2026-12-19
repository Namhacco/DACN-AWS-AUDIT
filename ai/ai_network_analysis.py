"""Module phân tích báo cáo bảo mật mạng AWS trên dữ liệu kiểm thử (TEST) bằng Ollama AI.

Đọc kết quả kiểm toán mô phỏng từ `network_audit_test_results.json`, gửi tới
Ollama API (`/api/generate`) để sinh báo cáo phân tích tiếng Việt dạng văn bản
và lưu ra `ai_network_test_report.txt`.
"""

import sys as _sys
from pathlib import Path as _Path

# Thêm thư mục gốc dự án vào sys.path khi chạy trực tiếp trong gói ai/.
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import json
import requests
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_FILE = BASE_DIR / "network_audit_test_results.json"
OUTPUT_FILE = BASE_DIR / "ai_network_test_report.txt"

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL = "qwen2.5:3b"


def analyze_network():
    """Đọc dữ liệu kiểm toán TEST, gọi Ollama sinh báo cáo và ghi ra file kết quả."""
    if not INPUT_FILE.exists():
        print("Khong tim thay file ket qua kiem toan.")
        return

    with INPUT_FILE.open("r", encoding="utf-8") as f:
        findings = json.load(f)

    if not isinstance(findings, list):
        print("Du lieu kiem toan khong hop le.")
        return

    # Prompt yêu cầu AI tóm tắt, đánh giá rủi ro và đề xuất khắc phục dựa trên findings TEST.
    prompt = f"""
Ban la chuyen gia kiem toan bao mat mang AWS.

Hay phan tich ket qua kiem toan Security Group sau:

{json.dumps(findings, ensure_ascii=False, indent=2)}

Yeu cau:
1. Tom tat ket qua kiem toan.
2. Danh gia muc do rui ro.
3. Giai thich cac nguy co bao mat.
4. De xuat bien phap khac phuc.
5. Dua ra ket luan bang tieng Viet.

Quy tac:
- Chi dua ra nhan dinh dua tren du lieu duoc cung cap.
- Neu khong co phat hien, khong tu tao lo hong.
- Khong ket luan toan bo he thong AWS an toan.
- Khong de xuat AWS WAF de bao ve SSH.
- Uu tien gioi han IP nguon cho SSH va RDP.
- Khong yeu cau nguoi dung cung cap AWS Access Key.
"""

    print("Dang gui ket qua kiem toan den Ollama...")

    try:
        # Gọi Ollama API không stream với giới hạn timeout 180 giây.
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "prompt": prompt,
                "stream": False
            },
            timeout=180
        )

        response.raise_for_status()
        report = response.json()["response"]

        OUTPUT_FILE.write_text(
            report,
            encoding="utf-8"
        )

        print("===== AI NETWORK ANALYSIS =====")
        print(report)
        print("\nDa luu bao cao:", OUTPUT_FILE)

    except requests.exceptions.RequestException as e:
        print("Loi ket noi Ollama:", e)

    except (KeyError, ValueError) as e:
        print("Loi du lieu phan hoi AI:", e)


if __name__ == "__main__":
    analyze_network()
