"""Công cụ CLI khởi tạo tài khoản quản trị viên (ADMIN) ban đầu trong bảng ``dbo.Users``."""

import sys
from pathlib import Path

# Thêm thư mục gốc dự án vào sys.path để import được module database khi chạy trực tiếp trong tools/
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from getpass import getpass
from contextlib import closing

from werkzeug.security import generate_password_hash
from database.database import get_connection


def create_admin():
    """Thu thập thông tin từ dòng lệnh, kiểm tra hợp lệ và tạo tài khoản ADMIN mới trong CSDL.

    Mật khẩu được nhập ẩn qua ``getpass``, bắt buộc tối thiểu 12 ký tự và được băm
    bằng thuật toán ``scrypt`` trước khi chèn vào ``dbo.Users`` trong một transaction.
    """
    print("=" * 50)
    print("KHOI TAO TAI KHOAN QUAN TRI VIEN")
    print("=" * 50)

    username = input("Ten dang nhap: ").strip()
    full_name = input("Ho va ten: ").strip()

    if not username or len(username) > 50:
        raise ValueError("Ten dang nhap khong hop le.")

    if not full_name or len(full_name) > 100:
        raise ValueError("Ho va ten khong hop le.")

    password = getpass("Mat khau: ")
    confirm_password = getpass("Nhap lai mat khau: ")

    if len(password) < 12:
        raise ValueError(
            "Mat khau phai co it nhat 12 ky tu."
        )

    if password != confirm_password:
        raise ValueError("Mat khau khong trung khop.")

    # Băm mật khẩu bằng scrypt thay vì lưu plain text
    password_hash = generate_password_hash(
        password,
        method="scrypt"
    )

    with closing(get_connection()) as connection:

        # Tắt autocommit để chủ động rollback nếu kiểm tra trùng lặp hoặc INSERT thất bại
        connection.autocommit = False

        try:

            with closing(connection.cursor()) as cursor:

                cursor.execute(
                    """
                    SELECT UserID
                    FROM dbo.Users
                    WHERE Username = ?
                    """,
                    (username,)
                )

                if cursor.fetchone() is not None:
                    raise ValueError(
                        "Ten dang nhap da ton tai."
                    )

                cursor.execute(
                    """
                    INSERT INTO dbo.Users (
                        Username,
                        PasswordHash,
                        FullName,
                        Role,
                        IsActive
                    )
                    VALUES (?, ?, ?, 'ADMIN', 1)
                    """,
                    (
                        username,
                        password_hash,
                        full_name
                    )
                )

            connection.commit()

        except Exception:

            connection.rollback()
            raise

    print("\nTao tai khoan thanh cong!")
    print("Username:", username)
    print("Role: ADMIN")
    print("Status: ACTIVE")


if __name__ == "__main__":

    try:

        create_admin()

    except Exception as error:

        print("ERROR:", error)
        raise SystemExit(1)