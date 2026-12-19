"""Chay migration SQL Server co backup truoc va kiem tra sau.

Cach dung:
    python database/run_migration.py database/migrations/001_phase1_auth_logging.sql

Quy trinh:
    1. Ghi nhan so dong cua tat ca bang hien co.
    2. BACKUP DATABASE (COPY_ONLY, CHECKSUM) + RESTORE VERIFYONLY.
    3. Thuc thi tung batch (tach bang dong 'GO').
    4. Doi chieu so dong cac bang cu: phai khong doi.
"""

import re
import sys
import time

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.database import get_connection, DATABASE

BASE_DIR = Path(__file__).resolve().parent.parent
BACKUP_DIR = BASE_DIR / "backups"


def table_row_counts(cursor):

    cursor.execute(
        """
        SELECT t.name, SUM(p.rows)
        FROM sys.tables t
        JOIN sys.partitions p
          ON p.object_id = t.object_id
         AND p.index_id IN (0, 1)
        GROUP BY t.name
        """
    )

    return {name: int(count) for name, count in cursor.fetchall()}


def drain(cursor):

    while cursor.nextset():
        pass


def backup_database(cursor, label):

    BACKUP_DIR.mkdir(exist_ok=True)

    stamp = time.strftime("%Y%m%d_%H%M%S")

    path = BACKUP_DIR / f"{DATABASE}_before_{label}_{stamp}.bak"

    cursor.execute(
        f"BACKUP DATABASE [{DATABASE}] TO DISK = ? "
        "WITH COPY_ONLY, CHECKSUM, INIT",
        str(path)
    )
    drain(cursor)

    cursor.execute(
        "RESTORE VERIFYONLY FROM DISK = ? WITH CHECKSUM",
        str(path)
    )
    drain(cursor)

    return path


def split_batches(sql_text):

    return [
        batch.strip()
        for batch in re.split(r"^\s*GO\s*$", sql_text, flags=re.M | re.I)
        if batch.strip()
    ]


def run(script_path):

    script_path = Path(script_path).resolve()

    sql_text = script_path.read_text(encoding="utf-8")

    connection = get_connection()
    connection.autocommit = True

    try:

        cursor = connection.cursor()

        before = table_row_counts(cursor)

        backup = backup_database(cursor, script_path.stem)

        print("BACKUP OK:", backup)

        for index, batch in enumerate(split_batches(sql_text), 1):

            cursor.execute(batch)
            drain(cursor)

            print(f"BATCH {index} OK")

        after = table_row_counts(cursor)

        changed = {
            name: (count, after.get(name))
            for name, count in before.items()
            if after.get(name) != count
        }

        if changed:
            raise RuntimeError(
                f"Existing table row counts changed: {changed}"
            )

        new_tables = sorted(set(after) - set(before))

        print("EXISTING TABLES UNCHANGED:", len(before))
        print("NEW TABLES:", new_tables or "none")
        print("MIGRATION SUCCESS")

    finally:

        connection.close()


if __name__ == "__main__":

    if len(sys.argv) != 2:
        raise SystemExit(
            "Usage: python database/run_migration.py <script.sql>"
        )

    run(sys.argv[1])
