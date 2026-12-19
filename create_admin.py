from getpass import getpass
from werkzeug.security import generate_password_hash
from database.database import get_connection
from contextlib import closing

print("=== TAO TAI KHOAN ADMIN ===")

username = input("Username: ").strip()
full_name = input("Ho va ten: ").strip()
password = getpass("Mat khau (khong hien thi): ")
confirm = getpass("Nhap lai mat khau: ")

if not username or len(username) > 50:
    raise SystemExit("Username khong hop le.")

if not full_name or len(full_name) > 100:
    raise SystemExit("Ho ten khong hop le.")

if len(password) < 12 or len(password) > 1024:
    raise SystemExit("Mat khau phai tu 12 den 1024 ky tu.")

if password != confirm:
    raise SystemExit("Mat khau xac nhan khong khop.")

password_hash = generate_password_hash(password, method="scrypt")

with closing(get_connection()) as connection:
    try:
        with closing(connection.cursor()) as cursor:
            cursor.execute(
                "SELECT UserID FROM dbo.Users WHERE Username = ?",
                (username,)
            )
            if cursor.fetchone():
                raise SystemExit("Username da ton tai.")

            cursor.execute("""
                INSERT INTO dbo.Users
                    (Username, PasswordHash, FullName, Role, IsActive)
                OUTPUT INSERTED.UserID
                VALUES (?, ?, ?, 'ADMIN', 1)
            """, (username, password_hash, full_name))

            user_id = cursor.fetchone()[0]

        connection.commit()
        print("\nTAO ADMIN THANH CONG!")
        print("UserID:", user_id)
        print("Username:", username)

    except Exception:
        connection.rollback()
        raise