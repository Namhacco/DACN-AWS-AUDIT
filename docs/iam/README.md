# IAM policy cho DACN (AWS Account 326204937233, region ap-southeast-2)

Hệ thống KHÔNG tự sửa IAM. Quản trị viên AWS tự gắn các policy này bằng tài khoản có quyền IAM.

| File | Gắn cho IAM user | Profile | Mục đích |
|---|---|---|---|
| `aws-audit-readonly-policy.json` | `dacn-limited-user` | `aws-audit` | Live Collector / Inventory / Safety Check (chỉ Describe) |
| `aws-remediation-least-privilege-policy.json` | `dacn-remediation-service` | `aws-remediation` | Execution Engine (chỉ các API trong Action Policy) + đọc lại để xác minh |

Nguyên tắc:
- Audit identity chỉ có quyền `Describe*` cần thiết, giới hạn region ap-southeast-2.
- Remediation identity chỉ có đúng các API mà `aws_management/actions.py` gọi
  (test `test_37_remediation_policy_covers_action_policy` kiểm tra đồng bộ), có Deny tường minh với
  IAM, CloudTrail, GuardDuty, Config, Flow Logs, EC2 instance, KMS, S3 và mọi region khác.
- Khi chưa gắn policy, hệ thống báo trung thực `ACCESS_DENIED` / `FAILED (UnauthorizedOperation)`,
  không bao giờ báo SUCCESS.

Kiểm tra sau khi gắn (chạy tại thư mục dự án, PowerShell):

```powershell
.\.venv\Scripts\python.exe -c "from aws_management.inventory import collect_inventory as c; r=c(); print(r['complete'], r['missing_permissions'])"
```

Kết quả mong đợi: `True []`.
