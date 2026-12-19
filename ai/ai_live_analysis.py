"""Module phân tích báo cáo bảo mật mạng AWS trực tiếp (LIVE) bằng Ollama AI.

Đọc kết quả kiểm toán Security Group từ dữ liệu AWS thật (`results/live/network_audit_results.json`),
gửi toàn bộ danh sách phát hiện lên API `/api/generate` của Ollama và lưu báo cáo văn bản
tiếng Việt ra `results/live/ai_network_report.txt`.
"""

import sys as _sys
from pathlib import Path as _Path

# Thêm thư mục gốc dự án vào sys.path khi chạy trực tiếp trong gói ai/.
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))


import json
import sys
import requests
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LIVE_DIR = BASE_DIR / "results" / "live"

INPUT_FILE = LIVE_DIR / "network_audit_results.json"
OUTPUT_FILE = LIVE_DIR / "ai_network_report.txt"

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL = "qwen2.5:3b"


def analyze_live():
    """Đọc kết quả kiểm toán LIVE, gọi Ollama API và xuất báo cáo phân tích dạng văn bản."""
    if not INPUT_FILE.exists():
        print("LOI: Chua co ket qua kiem toan LIVE.")
        sys.exit(1)

    try:
        with INPUT_FILE.open("r", encoding="utf-8") as f:
            findings = json.load(f)

        if not isinstance(findings, list):
            raise ValueError("Du lieu kiem toan phai la danh sach.")

        # Prompt tổng hợp yêu cầu AI viết báo cáo 5 phần dựa hoàn toàn trên dữ liệu đầu vào.
        prompt = f"""
Ban la chuyen gia kiem toan bao mat mang AWS.

Day la ket qua kiem toan Security Group tren AWS that:

{json.dumps(findings, ensure_ascii=False, indent=2)}

Hay viet bao cao bang tieng Viet, gom:

1. Tong quan ket qua kiem toan.
2. Phan tich tung phat hien bao mat.
3. Danh gia muc do rui ro.
4. De xuat bien phap khac phuc.
5. Ket luan va cac buoc kiem tra tiep theo.

Quy tac bat buoc:
- Chi dua ra nhan dinh dua tren du lieu duoc cung cap.
- Khong tu tao lo hong hoac tai nguyen AWS.
- Neu danh sach rong, neu ro khong co phat hien
  trong pham vi cac quy tac da kiem tra.
- Khong ket luan toan bo AWS an toan.
- Security Group cho phep nguon cong khai
  khong dong nghia dich vu chac chan truy cap
  duoc tu Internet.
- SSH va RDP nen gioi han IP nguon tin cay.
- Co the de xuat AWS Systems Manager
  Session Manager cho SSH neu phu hop.
- Khong de xuat AWS WAF de bao ve SSH/RDP.
- HTTP va HTTPS cong khai co the la hop le.
- Khong yeu cau AWS Access Key hay Secret Key.
"""

        print("===== AI LIVE NETWORK ANALYSIS =====")
        print("Model:", MODEL)
        print("So phat hien:", len(findings))
        print("Dang phan tich bang Ollama...", flush=True)

        # Gửi yêu cầu đồng bộ (stream=False) với temperature thấp (0.2) để ổn định nội dung.
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": 0.2
                }
            },
            timeout=300
        )

        response.raise_for_status()

        report = response.json()["response"]

        if not report.strip():
            raise ValueError("AI tra ve bao cao rong.")

        OUTPUT_FILE.write_text(report, encoding="utf-8")

        print("\n===== BAO CAO AI =====")
        print(report)
        print("\nDa luu:", OUTPUT_FILE)

    except (
        OSError,
        ValueError,
        KeyError,
        requests.exceptions.RequestException
    ) as e:
        print("LOI PHAN TICH AI:", e)
        sys.exit(1)


if __name__ == "__main__":
    analyze_live()
