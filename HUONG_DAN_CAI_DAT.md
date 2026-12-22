# Hướng dẫn cài đặt và chạy AWS Security Audit Platform trên máy mới

Tài liệu này dành cho **Windows 10/11**. Mọi lệnh đều chạy trong **PowerShell**. Mỗi bước ghi rõ thư mục cần đứng; làm xong bước nào thì kiểm tra kết quả rồi mới sang bước tiếp theo.

> **Không có mật khẩu hay khóa AWS nào trong tài liệu này hoặc trong mã nguồn.** Ở những chỗ cần thông tin bí mật, bạn tự nhập trên máy của mình và không gửi cho ai.

## Thành phần cần có

| Thành phần | Phiên bản đã kiểm thử | Dùng để |
|---|---|---|
| Python | 3.13 (64-bit) | Chạy web và bộ kiểm toán |
| SQL Server Express | 2019 trở lên | Lưu kết quả kiểm toán, tài khoản, nhật ký |
| ODBC Driver 18 for SQL Server và `sqlcmd` | 18 | Python kết nối SQL Server |
| AWS CLI v2 | 2.x | Tạo 2 profile AWS |
| Ollama + model `qwen2.5:3b` | Ollama 0.40 | AI chẩn đoán |
| Git | 2.x | Tải mã nguồn |

---

## Bước 1. Cài phần mềm nền

Mở **PowerShell** (không cần quyền Admin, trừ khi `winget` yêu cầu) và chạy lần lượt:

```powershell
winget install --id Python.Python.3.13 -e
```

```powershell
winget install --id Git.Git -e
```

```powershell
winget install --id Amazon.AWSCLI -e
```

```powershell
winget install --id Ollama.Ollama -e
```

```powershell
winget install --id Microsoft.SQLServer.2022.Express -e
```

```powershell
winget install --id Microsoft.msodbcsql.18 -e
```

```powershell
winget install --id Microsoft.Sqlcmd -e
```

**Đóng PowerShell và mở lại** để Windows nhận các lệnh mới. Sau đó kiểm tra:

```powershell
python --version; git --version; aws --version; ollama --version; sqlcmd -?
```

Mỗi lệnh phải in ra số phiên bản. Nếu lệnh nào báo "not recognized", cài lại phần mềm đó.

> Nếu `winget` không cài được SQL Server Express, tải bộ cài từ trang Microsoft SQL Server Express và chọn kiểu cài **Basic**.

---

## Bước 2. Tải mã nguồn

Chọn thư mục đặt dự án, ví dụ `E:\`:

```powershell
cd E:\
```

```powershell
git clone https://github.com/Namhacco/DACN-AWS-AUDIT.git AWS-Audit-Project
```

```powershell
cd E:\AWS-Audit-Project
```

**Từ bước này trở đi, mọi lệnh đều chạy trong thư mục `E:\AWS-Audit-Project`** (trừ khi có ghi chú khác).

---

## Bước 3. Tạo môi trường Python và cài thư viện

```powershell
python -m venv .venv
```

```powershell
.\.venv\Scripts\python.exe -m pip install --upgrade pip
```

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Kiểm tra:

```powershell
.\.venv\Scripts\python.exe -c "import flask, boto3, pyodbc, apscheduler, jsonschema, reportlab; print('OK')"
```

Phải in ra `OK`.

---

## Bước 4. Tạo database

### 4.1. Tìm tên SQL Server trên máy

```powershell
Get-Service | Where-Object { $_.Name -like 'MSSQL*' } | Select-Object Name, Status
```

- Nếu thấy `MSSQL$SQLEXPRESS` thì tên server là `.\SQLEXPRESS`.
- Nếu thấy `MSSQL$TEN_KHAC` thì tên server là `.\TEN_KHAC`.

Trạng thái phải là `Running`. Nếu là `Stopped`, chạy (thay `SQLEXPRESS` bằng tên của bạn):

```powershell
Start-Service 'MSSQL$SQLEXPRESS'
```

### 4.2. Khai báo tên server cho ứng dụng

Thay `.\SQLEXPRESS` bằng tên bạn tìm được ở 4.1. Lệnh này lưu lâu dài cho tài khoản Windows của bạn:

```powershell
[Environment]::SetEnvironmentVariable("AUDIT_SQL_SERVER", ".\SQLEXPRESS", "User")
```

```powershell
$env:AUDIT_SQL_SERVER = ".\SQLEXPRESS"
```

(Lệnh thứ hai áp dụng ngay cho cửa sổ PowerShell đang mở.)

### 4.3. Tạo database rỗng

```powershell
sqlcmd -S $env:AUDIT_SQL_SERVER -E -C -Q "CREATE DATABASE AWS_Security_Audit"
```

### 4.4. Tạo toàn bộ bảng

Script `database\schema\000_full_schema.sql` tạo đủ 16 bảng, ràng buộc, chỉ mục, trigger chống sửa nhật ký và dữ liệu danh mục (quyền, vai trò, tài khoản AWS của dự án). Script đã bao gồm các migration 001–006, **không cần chạy lại migration**.

```powershell
sqlcmd -S $env:AUDIT_SQL_SERVER -E -C -d AWS_Security_Audit -b -f 65001 -i database\schema\000_full_schema.sql
```

`-f 65001` để đọc đúng chữ tiếng Việt. Các dòng `(1 rows affected)` là bình thường; không có dòng báo lỗi là thành công. Kiểm tra kết nối từ Python:

```powershell
.\.venv\Scripts\python.exe database\database.py
```

Phải thấy `Ket noi SQL Server thanh cong!` và danh sách bảng.

> **Muốn mang theo dữ liệu cũ** (tài khoản, lịch sử kiểm toán) thay vì database rỗng: chép file `.bak` mới nhất trong thư mục `backups\` của máy cũ sang máy mới bằng USB (file này **không** có trên GitHub vì chứa mã băm mật khẩu), rồi bỏ qua 4.3–4.4 và chạy:
>
> ```powershell
> sqlcmd -S $env:AUDIT_SQL_SERVER -E -C -Q "RESTORE DATABASE AWS_Security_Audit FROM DISK = N'C:\DuongDan\TenFile.bak' WITH REPLACE"
> ```
>
> Nếu báo lỗi đường dẫn tệp dữ liệu, thêm `MOVE` theo thông báo lỗi. Khi khôi phục từ bản sao lưu thì bỏ qua Bước 5.

---

## Bước 5. Tạo tài khoản Quản trị viên đầu tiên

```powershell
.\.venv\Scripts\python.exe tools\create_admin.py
```

Nhập tên đăng nhập, họ tên, rồi tự gõ mật khẩu (ít nhất 12 ký tự, không hiện trên màn hình). Tài khoản nhân viên được tạo sau này trong web, ở mục **Người dùng & phân quyền**.

---

## Bước 6. Cấu hình 2 profile AWS

Dự án chỉ làm việc với **AWS Account `326204937233`, Region `ap-southeast-2`**, và **không dùng profile `default`**.

| Profile | IAM user | Quyền | Policy mẫu |
|---|---|---|---|
| `aws-audit` | `dacn-limited-user` | Chỉ đọc | `docs\iam\aws-audit-readonly-policy.json` |
| `aws-remediation` | `dacn-remediation-service` | Ghi giới hạn (Least Privilege) | `docs\iam\aws-remediation-least-privilege-policy.json` |

Access Key được tạo trong **AWS Console → IAM → Users → (user) → Security credentials → Create access key**. Chạy từng lệnh dưới đây; khi được hỏi, **tự dán Access Key ID và Secret Access Key** của đúng user đó, Region nhập `ap-southeast-2`, Output nhập `json`:

```powershell
aws configure --profile aws-audit
```

```powershell
aws configure --profile aws-remediation
```

Kiểm tra cả hai profile đều trỏ đúng tài khoản `326204937233`:

```powershell
aws sts get-caller-identity --profile aws-audit
```

```powershell
aws sts get-caller-identity --profile aws-remediation
```

Trường `Account` phải là `326204937233`; trường `Arn` lần lượt kết thúc bằng `user/dacn-limited-user` và `user/dacn-remediation-service`. Nếu sai tài khoản, hệ thống sẽ tự dừng mọi thao tác.

> Khóa AWS được AWS CLI lưu trong `%USERPROFILE%\.aws\credentials` trên máy của bạn, không nằm trong thư mục dự án. Không chép file đó vào dự án hay gửi cho người khác.

---

## Bước 7. Cài model AI

Ollama tự chạy nền sau khi cài. Tải model (khoảng 2 GB):

```powershell
ollama pull qwen2.5:3b
```

Kiểm tra:

```powershell
ollama list
```

Phải thấy `qwen2.5:3b`. Kiểm tra dịch vụ Ollama đang chạy:

```powershell
Invoke-RestMethod http://127.0.0.1:11434/api/tags | Select-Object -ExpandProperty models | Select-Object name
```

Nếu báo lỗi kết nối, mở ứng dụng **Ollama** từ menu Start rồi thử lại.

---

## Bước 8. Kiểm thử (khuyến nghị)

```powershell
cd E:\AWS-Audit-Project\tests
```

```powershell
..\.venv\Scripts\python.exe -m unittest discover -s . -p "test_*.py"
```

Mất khoảng 1–2 phút. Kết quả cuối phải là `OK`.

```powershell
cd E:\AWS-Audit-Project
```

---

## Bước 9. Chạy web

```powershell
.\.venv\Scripts\python.exe web_app.py
```

Mở trình duyệt tới **http://127.0.0.1:5000** và đăng nhập bằng tài khoản tạo ở Bước 5. Giữ nguyên cửa sổ PowerShell trong lúc dùng web; nhấn `Ctrl + C` để tắt.

Lần đầu vào, bấm **Kiểm toán bảo mật → Chạy kiểm toán** để quét AWS bằng profile chỉ đọc.

---

## Những lần sau

Chỉ cần mở PowerShell và chạy:

```powershell
cd E:\AWS-Audit-Project
```

```powershell
.\.venv\Scripts\python.exe web_app.py
```

Sau khi cập nhật mã nguồn mới từ GitHub:

```powershell
git pull
```

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Nếu bản cập nhật có migration mới trong `database\migrations\` mà database của bạn chưa chạy, chạy migration đó. Công cụ này tự sao lưu database trước khi đổi. Ví dụ, máy cài trước ngày 22/12/2026 cần chạy migration 006 (bảng phương án AI đề xuất):

```powershell
.\.venv\Scripts\python.exe database\run_migration.py database\migrations\006_change_proposals.sql
```

---

## Xử lý lỗi thường gặp

| Hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| `Data source name not found` khi kết nối SQL | Chưa cài ODBC Driver 18 | Cài lại `Microsoft.msodbcsql.18` (Bước 1) |
| `Login timeout expired` / `server was not found` | Sai tên server hoặc SQL Server chưa chạy | Làm lại 4.1–4.2, mở PowerShell mới |
| `Cannot open database "AWS_Security_Audit"` | Chưa tạo database | Làm lại 4.3–4.4 |
| Web báo "Phiên yêu cầu không hợp lệ" khi đăng nhập | Phiên cũ trong trình duyệt | Tải lại trang bằng `Ctrl + F5` rồi đăng nhập lại |
| Kiểm toán báo sai tài khoản AWS | Profile trỏ sai account | Làm lại Bước 6, kiểm tra `get-caller-identity` |
| AI chẩn đoán không phản hồi | Ollama chưa chạy hoặc chưa có model | Làm lại Bước 7 |
| `ModuleNotFoundError` | Chưa cài thư viện hoặc chạy sai Python | Chạy bằng `.\.venv\Scripts\python.exe`, làm lại Bước 3 |
| Tên quyền lỗi dấu, ví dụ `Chạy kiá»ƒm toÃ¡n` | File schema từng được chạy mà không đọc theo UTF-8 (thiếu `-f 65001`, hoặc mở bằng công cụ khác) | Chạy `.\.venv\Scripts\python.exe tools\repair_permission_text.py` để xem, rồi thêm `--apply` để sửa. Chỉ sửa tên và mô tả quyền |
| Thông báo `Không thể xử lý yêu cầu quản trị (mã lỗi XXXXXXXX)` | Lỗi bên trong máy chủ | Tìm mã lỗi đó trong cửa sổ PowerShell đang chạy `web_app.py`; các dòng ngay dưới là nguyên nhân |

## Tham khảo

- Giải thích chi tiết quyền IAM: `docs\iam\README.md`
- Tạo lại script lược đồ sau khi đổi database: `.\.venv\Scripts\python.exe tools\export_schema.py`
