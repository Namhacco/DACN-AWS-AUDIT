"""Module chuyển tiếp tương thích ngược cho engine kiểm toán bảo mật.

Giữ lại đường dẫn import cũ ở thư mục gốc (`import security_audit_engine`)
bằng cách ánh xạ sang `audit.security_audit_engine`, đồng thời hỗ trợ chạy
trực tiếp để kiểm tra nhanh số lượng quy tắc Ground Truth.
"""

import sys
from audit import security_audit_engine as _implementation

if __name__ == "__main__":
    # Chạy trực tiếp để xác nhận nạp thành công danh sách quy tắc Ground Truth.
    print("Ground Truth rules:", len(_implementation.load_ground_truth()))
else:
    # Khi được import như module, trỏ trực tiếp sang cài đặt trong gói audit.
    sys.modules[__name__] = _implementation
