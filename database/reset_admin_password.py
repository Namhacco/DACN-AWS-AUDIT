"""Đặt lại mật khẩu tài khoản ADMIN khi quên mật khẩu (chạy CỤC BỘ trên máy chủ).

An toàn:
- Chỉ người có quyền Windows Authentication vào SQL Server mới chạy được.
- Mật khẩu nhập bằng getpass (không hiển thị, không ghi log, không in ra).
- Băm scrypt giống create_admin.py; chính sách tối thiểu 12 ký tự giống web.
- Mọi phiên đăng nhập cũ tự bị thu hồi (dấu vân tay mật khẩu thay đổi).
- Ghi sự kiện ADMIN_PASSWORD_RESET_CLI vào dbo.UserActivityLogs (hash chain) trong CÙNG transaction.

Cách chạy (tại thư mục dự án):
    .\\.venv\\Scripts\\python.exe database\\reset_admin_password.py
"""

import json
import sys

from contextlib import closing
from getpass import getpass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from werkzeug.security import generate_password_hash

from database.database import get_connection
from web.web_access import _utc_now, append_activity


def main():
    username = input("Ten dang nhap ADMIN can dat lai: ").strip()

    if not username or len(username) > 50:
        raise SystemExit("Ten dang nhap khong hop le.")

    password = getpass("Mat khau moi (khong hien thi, toi thieu 12 ky tu): ")
    confirm = getpass("Nhap lai mat khau moi: ")

    if len(password) < 12 or len(password) > 1024:
        raise SystemExit("Mat khau phai tu 12 den 1024 ky tu. Chua thay doi gi.")

    if password != confirm:
        raise SystemExit("Mat khau xac nhan khong khop. Chua thay doi gi.")

    password_hash = generate_password_hash(password, method="scrypt")

    with closing(get_connection()) as connection:
        connection.autocommit = False

        try:
            with closing(connection.cursor()) as cursor:
                cursor.execute(
                    "SELECT UserID, Role, IsActive FROM dbo.Users WITH (UPDLOCK) WHERE Username = ?",
                    (username,)
                )
                row = cursor.fetchone()

                if row is None or row.Role != "ADMIN":
                    raise SystemExit("Khong tim thay tai khoan ADMIN nay. Chua thay doi gi.")

                cursor.execute(
                    """
                    UPDATE dbo.Users
                    SET PasswordHash = ?, MustChangePassword = 0, UpdatedAt = SYSDATETIMEOFFSET()
                    WHERE UserID = ?
                    """,
                    (password_hash, row.UserID)
                )

                append_activity(cursor, [
                    row.UserID, username, "ADMIN", "ADMIN_PASSWORD_RESET_CLI",
                    "CLI", "database/reset_admin_password.py", None,
                    json.dumps({"target_user_id": row.UserID, "was_active": bool(row.IsActive)}),
                    "127.0.0.1", "local-cli", _utc_now().isoformat()
                ])

            connection.commit()

        except BaseException:
            connection.rollback()
            raise

    print("\nDA DAT LAI MAT KHAU THANH CONG cho:", username)
    if not row.IsActive:
        print("Luu y: tai khoan dang bi VO HIEU HOA (IsActive = 0), van chua dang nhap duoc.")
    print("Cac phien dang nhap cu da bi thu hoi. Hay dang nhap lai tren web.")


if __name__ == "__main__":
    main()
