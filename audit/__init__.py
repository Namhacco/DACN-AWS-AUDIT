"""
Package khởi tạo cho phân hệ kiểm toán (audit) trong hệ thống AWS Security Audit System.

Thiết lập lại đường dẫn gốc (BASE_DIR) và tệp Ground Truth mặc định cho engine v2.0
để bảo đảm việc import theo dạng package luôn trỏ đúng tới thư mục gốc dự án.
"""

from pathlib import Path
from . import security_audit_engine

# Ghi đè BASE_DIR từ thư mục audit/ lên thư mục gốc dự án để tìm đúng thư mục ground_truth/
security_audit_engine.BASE_DIR = Path(__file__).resolve().parent.parent
security_audit_engine.GROUND_TRUTH_FILE = (
    security_audit_engine.BASE_DIR / "ground_truth" /
    "security_ground_truth_v2.json"
)
