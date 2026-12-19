"""Module xác thực người dùng (ADMIN / EMPLOYEE) và đổi mật khẩu trong SQL Server."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hashlib

from contextlib import closing

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database.database import get_connection


# Hash giả dùng khi username không tồn tại để cân bằng thời gian kiểm tra, chống timing attack
# Tao ma bam gia de giam chenh lech thoi gian khi tai khoan khong ton tai.
DUMMY_HASH = generate_password_hash(
    "invalid-account-placeholder",
    method="scrypt"
)


# Xac thuc mat khau, trang thai tai khoan va Role hop le.
def authenticate_user(username, password):
    """Xác thực thông tin đăng nhập của tài khoản đang hoạt động.

    Args:
        username (str): Tên đăng nhập.
        password (str): Mật khẩu thô người dùng nhập.

    Returns:
        dict | None: Thông tin người dùng nếu hợp lệ, ngược lại trả về None.
    """
    if not isinstance(username, str):
        return None

    if not isinstance(password, str):
        return None

    username = username.strip()

    if not username or len(username) > 50:
        return None

    if not password or len(password) > 1024:
        return None

    with closing(get_connection()) as connection:

        connection.autocommit = False

        try:

            with closing(connection.cursor()) as cursor:

                cursor.execute(
                    """
                    SELECT
                        UserID,
                        Username,
                        PasswordHash,
                        FullName,
                        Role,
                        IsActive,
                        MustChangePassword
                    FROM dbo.Users
                    WHERE Username = ?
                    """,
                    (username,)
                )

                row = cursor.fetchone()

                password_hash = (
                    row.PasswordHash
                    if row is not None
                    else DUMMY_HASH
                )

                # Luôn gọi check_password_hash kể cả khi không tìm thấy user
                # Doi chieu mat khau nguoi dung voi ma bam.
                valid_password = check_password_hash(
                    password_hash,
                    password
                )

                if row is None or not valid_password:
                    return None

                if not row.IsActive:
                    return None

                # Chi chap nhan cac vai tro duoc he thong ho tro.
                if row.Role not in ("ADMIN", "EMPLOYEE"):
                    return None

                # Cập nhật thời điểm đăng nhập gần nhất kèm điều kiện bảo vệ trạng thái tài khoản
                cursor.execute(
                    """
                    UPDATE dbo.Users
                    SET LastLoginAt = SYSDATETIMEOFFSET()
                    WHERE UserID = ?
                      AND IsActive = 1
                      AND Role = ?
                    """,
                    (row.UserID, row.Role)
                )

                if cursor.rowcount != 1:
                    connection.rollback()
                    return None

                user = {
                    "user_id": row.UserID,
                    "username": row.Username,
                    "full_name": row.FullName,
                    "role": row.Role,
                    "must_change_password": bool(row.MustChangePassword),
                    # Dau van tay mat khau: phien bi thu hoi khi mat khau thay doi.
                    "password_fingerprint": hashlib.sha256(
                        row.PasswordHash.encode("utf-8")
                    ).hexdigest()
                }

            connection.commit()

            return user

        except Exception:

            connection.rollback()
            raise


# Kiem tra mat khau cu va cap nhat ma bam mat khau moi bang scrypt.
def change_password(
    user_id,
    current_password,
    new_password,
    confirm_password
):
    """Đổi mật khẩu cho tài khoản ADMIN/EMPLOYEE sau khi kiểm tra mật khẩu cũ và chính sách độ dài.

    Args:
        user_id (int): ID người dùng trong bảng dbo.Users.
        current_password (str): Mật khẩu hiện tại.
        new_password (str): Mật khẩu mới (tối thiểu 12 ký tự).
        confirm_password (str): Mật khẩu xác nhận.

    Returns:
        bool: True nếu cập nhật thành công.
    """
    if type(user_id) is not int or user_id <= 0:
        raise ValueError("Tài khoản không hợp lệ.")

    passwords = (
        current_password,
        new_password,
        confirm_password
    )

    if any(
        not isinstance(value, str)
        or not value
        or len(value) > 1024
        for value in passwords
    ):
        raise ValueError("Dữ liệu mật khẩu không hợp lệ.")

    # Ap dung chinh sach mat khau toi thieu 12 ky tu.
    if len(new_password) < 12:
        raise ValueError(
            "Mật khẩu mới phải có ít nhất 12 ký tự."
        )

    # Kiem tra mat khau moi va mat khau xac nhan.
    if new_password != confirm_password:
        raise ValueError(
            "Mật khẩu xác nhận không khớp."
        )

    if current_password == new_password:
        raise ValueError(
            "Mật khẩu mới phải khác mật khẩu hiện tại."
        )

    with closing(get_connection()) as connection:

        connection.autocommit = False

        try:

            with closing(connection.cursor()) as cursor:

                cursor.execute(
                    """
                    SELECT PasswordHash
                    FROM dbo.Users
                    WHERE UserID = ?
                    AND IsActive = 1
                    AND Role IN ('ADMIN', 'EMPLOYEE')
                    """,
                    (user_id,)
                )

                row = cursor.fetchone()

                if row is None:
                    raise ValueError(
                        "Tài khoản không hợp lệ."
                    )

                old_hash = row.PasswordHash

                if not check_password_hash(
                    old_hash,
                    current_password
                ):
                    raise ValueError(
                        "Mật khẩu hiện tại không chính xác."
                    )

                # Tao ma bam scrypt thay vi luu mat khau dang van ban.
                new_hash = generate_password_hash(
                    new_password,
                    method="scrypt"
                )

                # So khớp cả PasswordHash cũ trong WHERE để tránh ghi đè đồng thời (optimistic lock)
                cursor.execute(
                    """
                    UPDATE dbo.Users
                    SET PasswordHash = ?,
                        MustChangePassword = 0,
                        UpdatedAt = SYSDATETIMEOFFSET()
                    WHERE UserID = ?
                      AND PasswordHash = ?
                      AND IsActive = 1
                      AND Role IN ('ADMIN', 'EMPLOYEE')
                    """,
                    (
                        new_hash,
                        user_id,
                        old_hash
                    )
                )

                if cursor.rowcount != 1:
                    raise ValueError(
                        "Không thể cập nhật mật khẩu."
                    )

            connection.commit()

            return True

        except Exception:

            connection.rollback()
            raise


if __name__ == "__main__":
    # Cho phép kiểm thử đăng nhập trực tiếp từ dòng lệnh
    from getpass import getpass

    try:

        print("=" * 50)
        print("AWS SECURITY - AUTHENTICATION")
        print("=" * 50)

        username = input("Ten dang nhap: ")
        password = getpass("Mat khau: ")

        user = authenticate_user(
            username,
            password
        )

        if user is None:

            print("Dang nhap that bai.")
            raise SystemExit(1)

        print("\nDang nhap thanh cong!")

        for key, value in user.items():
            print(f"{key}: {value}")

    except Exception as error:

        print("ERROR:", error)
        raise SystemExit(1)