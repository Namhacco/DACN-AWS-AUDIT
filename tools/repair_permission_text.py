"""Sua ten/mo ta quyen bi loi font (vi du "Chạy kiá»ƒm toÃ¡n").

Nguyen nhan: file database/schema/000_full_schema.sql tung duoc chay bang
sqlcmd/SSMS ma khong doc theo UTF-8, nen chu tieng Viet trong bang
dbo.Permissions bi luu sai.

Cong cu chi sua 2 cot van ban DisplayName va Description cua dbo.Permissions,
lay gia tri dung tu chinh file schema. Khong dung den ma quyen, vai tro, nguoi
dung hay ket qua kiem toan.

    python tools\\repair_permission_text.py          # chi xem se sua gi
    python tools\\repair_permission_text.py --apply  # sua that (1 transaction)
"""

import re
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from database.database import get_connection  # noqa: E402

SCHEMA = BASE_DIR / "database" / "schema" / "000_full_schema.sql"

ROW = re.compile(
    r"INSERT INTO dbo\.\[Permissions\] \(\[PermissionCode\], \[DisplayName\], "
    r"\[Category\], \[Description\], \[SupportsScope\], \[SortOrder\]\) "
    r"VALUES \(N'((?:[^']|'')*)', N'((?:[^']|'')*)', N'(?:[^']|'')*', "
    r"(NULL|N'((?:[^']|'')*)'), [01], -?\d+\);"
)


def sql_text(value):
    return value.replace("''", "'")


def expected_rows():
    text = SCHEMA.read_text(encoding="utf-8-sig")
    rows = {}
    for match in ROW.finditer(text):
        code = sql_text(match.group(1))
        description = None if match.group(3) == "NULL" else sql_text(match.group(4))
        rows[code] = (sql_text(match.group(2)), description)
    if not rows:
        raise SystemExit("Khong doc duoc danh muc quyen trong file schema.")
    return rows


# Dau hieu chu UTF-8 bi doc nham thanh cp1252/Latin-1 (vi du "Ã¡", "á»", "Ä‘").
MOJIBAKE_MARKERS = ("Ã", "Ä", "Æ", "á»", "áº", "Â")


def looks_broken(value):
    return isinstance(value, str) and any(m in value for m in MOJIBAKE_MARKERS)


def auto_repair(logger=print):
    """Goi khi khoi dong web: chi sua dong co dau hieu loi font ro rang.

    Ten quyen da duoc doi co chu y (khong co dau hieu loi) duoc giu nguyen.
    Tra ve so quyen da sua.
    """
    expected = expected_rows()
    connection = get_connection()
    connection.autocommit = False
    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT PermissionCode, DisplayName, Description FROM dbo.Permissions"
        )
        fixed = 0
        for code, display_name, description in cursor.fetchall():
            if code not in expected:
                continue
            if not (looks_broken(display_name) or looks_broken(description)):
                continue
            good_name, good_description = expected[code]
            cursor.execute(
                "UPDATE dbo.Permissions SET DisplayName = ?, Description = ? "
                "WHERE PermissionCode = ?",
                (good_name, good_description, code),
            )
            if cursor.rowcount != 1:
                raise RuntimeError(f"Khong cap nhat duoc {code}.")
            fixed += 1
        connection.commit()
        if fixed:
            logger(f"Da sua loi font cho {fixed} ten quyen trong dbo.Permissions.")
        return fixed
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def main(argv):
    apply = "--apply" in argv
    expected = expected_rows()

    connection = get_connection()
    connection.autocommit = False
    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT PermissionCode, DisplayName, Description FROM dbo.Permissions"
        )
        changes = []
        for code, display_name, description in cursor.fetchall():
            if code not in expected:
                continue
            good_name, good_description = expected[code]
            if (display_name, description) != (good_name, good_description):
                changes.append((code, display_name, good_name, good_description))

        if not changes:
            print("Ten quyen da dung, khong can sua.")
            connection.rollback()
            return 0

        for code, old_name, new_name, _ in changes:
            print(f"{code}: {old_name!r} -> {new_name!r}")

        if not apply:
            print(f"\n{len(changes)} quyen can sua. Chay lai voi --apply de sua.")
            connection.rollback()
            return 0

        for code, _, new_name, new_description in changes:
            cursor.execute(
                "UPDATE dbo.Permissions SET DisplayName = ?, Description = ? "
                "WHERE PermissionCode = ?",
                (new_name, new_description, code),
            )
            if cursor.rowcount != 1:
                raise RuntimeError(f"Khong cap nhat duoc {code}.")

        connection.commit()
        print(f"\nDa sua {len(changes)} quyen.")
        return 0
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
