"""Module chuyển tiếp tương thích ngược cho bộ kiểm chứng nội dung AI.

Giữ lại đường dẫn import cũ ở thư mục gốc (`import ai_content_validator`)
bằng cách ánh xạ trực tiếp sang `ai.ai_content_validator`.
"""

import sys
from ai import ai_content_validator as _implementation

# Thay thế đối tượng module hiện tại bằng module cài đặt thực tế trong gói ai.
sys.modules[__name__] = _implementation
