"""Module quản lý kết nối SQL Server cho hệ thống AWS Security Audit."""

import os

import pyodbc

# Tren may khac, dat bien moi truong AUDIT_SQL_SERVER (vd: .\SQLEXPRESS hoac TEN_MAY\SQLEXPRESS).
SERVER = os.environ.get("AUDIT_SQL_SERVER", r"NAM_KON\SQLEXPRESS01")
DATABASE = os.environ.get("AUDIT_SQL_DATABASE", "AWS_Security_Audit")

# Chuỗi kết nối ODBC sử dụng Windows Authentication và mã hóa TLS cục bộ
CONNECTION_STRING = (
    "DRIVER={ODBC Driver 18 for SQL Server};"
    f"SERVER={SERVER};"
    f"DATABASE={DATABASE};"
    "Trusted_Connection=yes;"
    "Encrypt=yes;"
    "TrustServerCertificate=yes;"
)


def get_connection():
    """Khởi tạo và trả về kết nối pyodbc tới SQL Server (timeout 10 giây)."""
    connection = pyodbc.connect(
        CONNECTION_STRING,
        timeout=10  # thoi gian cho dang nhap
    )
    # Thoi gian cho moi cau lenh (khoa bang...): bao loi sau 30 giay thay vi treo mai.
    connection.timeout = 30
    return connection


if __name__ == "__main__":
    # Kiểm tra nhanh khả năng kết nối và liệt kê các bảng trong cơ sở dữ liệu
    connection = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("SELECT DB_NAME()")
        database_name = cursor.fetchone()[0]

        print("Ket noi SQL Server thanh cong!")
        print("Database:", database_name)

        cursor.execute("""
            SELECT name
            FROM sys.tables
            ORDER BY name
        """)

        print("\nDanh sach bang:")

        for row in cursor.fetchall():
            print("-", row[0])

    except Exception as error:
        print("Loi ket noi:", error)
        raise SystemExit(1)

    finally:
        if connection is not None:
            connection.close()
