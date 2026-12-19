"""DACN AWS Management: cấu hình AWS tập trung, Inventory read-only và Execution Engine.

- `config`: Account/Region/Profile duy nhất của dự án.
- `aws_session`: tạo Boto3 Session theo mục đích (audit | remediation) và xác minh STS.
- `inventory`: thu thập tài nguyên mạng bằng profile audit (read-only).
- `actions`, `safety`, `execution_engine`: chính sách hành động, kiểm tra an toàn và thực thi.
"""
