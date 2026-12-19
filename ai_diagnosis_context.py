"""Module chuyển tiếp tương thích ngược cho bộ tạo ngữ cảnh chẩn đoán AI.

Giữ lại đường dẫn import cũ ở thư mục gốc (`import ai_diagnosis_context`)
bằng cách ánh xạ trực tiếp sang `ai.ai_diagnosis_context`.
"""

import sys
from ai import ai_diagnosis_context as _implementation

# Thay thế đối tượng module hiện tại bằng module cài đặt thực tế trong gói ai.
sys.modules[__name__] = _implementation
