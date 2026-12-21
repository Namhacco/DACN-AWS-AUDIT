"""Xuat LUOC DO (khong xuat du lieu nguoi dung) cua database thanh script SQL de cai may moi.

Cach dung (tu thu muc goc du an):
    python tools/export_schema.py

Ket qua: database/schema/000_full_schema.sql gom
    - Bang, cot, IDENTITY, PK/UQ/DEFAULT/CHECK/FK, chi muc.
    - Ham, stored procedure, trigger (lay nguyen dinh nghia tu SQL Server).
    - Du lieu danh muc bat buoc: Permissions, RolePermissions, AwsAccounts.
KHONG co: Users, mat khau, nhat ky, ket qua kiem toan, anh dai dien.
Script chi doc database (SELECT tu sys.*), khong thay doi gi.
"""

import sys
from datetime import date
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from database.database import get_connection  # noqa: E402

OUTPUT = BASE_DIR / "database" / "schema" / "000_full_schema.sql"
SKIP_TABLES = {"sysdiagrams"}
SEED_TABLES = (
    ("Permissions", ["PermissionCode", "DisplayName", "Category", "Description", "SupportsScope", "SortOrder"]),
    ("RolePermissions", ["Role", "PermissionCode"]),
    ("AwsAccounts", ["AccountID", "AccountName", "DefaultRegion", "IsActive"]),
)


def q(name):
    return "[" + name.replace("]", "]]") + "]"


def column_type(row):
    name = row.type_name
    if name in ("varchar", "char", "varbinary", "binary"):
        return f"{name}({'MAX' if row.max_length == -1 else row.max_length})"
    if name in ("nvarchar", "nchar"):
        return f"{name}({'MAX' if row.max_length == -1 else row.max_length // 2})"
    if name in ("decimal", "numeric"):
        return f"{name}({row.precision}, {row.scale})"
    if name in ("datetime2", "datetimeoffset", "time"):
        return f"{name}({row.scale})"
    return name


def sql_literal(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    return "N'" + str(value).replace("'", "''") + "'"


def tables(cursor):
    rows = cursor.execute(
        "SELECT t.object_id, s.name AS schema_name, t.name FROM sys.tables t "
        "JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE t.is_ms_shipped = 0 ORDER BY t.name"
    ).fetchall()
    return [r for r in rows if r.name not in SKIP_TABLES]


def create_table(cursor, table):
    cols = cursor.execute(
        """
        SELECT c.name, ty.name AS type_name, c.max_length, c.precision, c.scale, c.is_nullable,
               c.is_identity, CAST(ic.seed_value AS BIGINT) AS seed, CAST(ic.increment_value AS BIGINT) AS inc,
               c.collation_name
        FROM sys.columns c
        JOIN sys.types ty ON ty.user_type_id = c.user_type_id
        LEFT JOIN sys.identity_columns ic ON ic.object_id = c.object_id AND ic.column_id = c.column_id
        WHERE c.object_id = ? ORDER BY c.column_id
        """,
        table.object_id,
    ).fetchall()
    lines = []
    for c in cols:
        part = f"    {q(c.name)} {column_type(c)}"
        if c.is_identity:
            part += f" IDENTITY({c.seed},{c.inc})"
        part += " NULL" if c.is_nullable else " NOT NULL"
        lines.append(part)
    full = f"{q(table.schema_name)}.{q(table.name)}"
    return (
        f"IF OBJECT_ID(N'{table.schema_name}.{table.name}', N'U') IS NULL\n"
        f"CREATE TABLE {full} (\n" + ",\n".join(lines) + "\n);\nGO\n"
    )


def index_columns(cursor, object_id, index_id, included):
    rows = cursor.execute(
        """
        SELECT c.name, ic.is_descending_key FROM sys.index_columns ic
        JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id
        WHERE ic.object_id = ? AND ic.index_id = ? AND ic.is_included_column = ?
        ORDER BY ic.key_ordinal, ic.index_column_id
        """,
        object_id, index_id, 1 if included else 0,
    ).fetchall()
    if included:
        return ", ".join(q(r.name) for r in rows)
    return ", ".join(q(r.name) + (" DESC" if r.is_descending_key else "") for r in rows)


def constraints(cursor, table):
    full = f"{q(table.schema_name)}.{q(table.name)}"
    out = []

    for ix in cursor.execute(
        "SELECT name, index_id, type_desc, is_primary_key, is_unique_constraint, is_unique, has_filter, filter_definition "
        "FROM sys.indexes WHERE object_id = ? AND type > 0 ORDER BY is_primary_key DESC, index_id",
        table.object_id,
    ).fetchall():
        keys = index_columns(cursor, table.object_id, ix.index_id, False)
        kind = "CLUSTERED" if ix.type_desc == "CLUSTERED" else "NONCLUSTERED"
        if ix.is_primary_key or ix.is_unique_constraint:
            ctype = "PRIMARY KEY" if ix.is_primary_key else "UNIQUE"
            out.append(f"ALTER TABLE {full} ADD CONSTRAINT {q(ix.name)} {ctype} {kind} ({keys});")
        else:
            include = index_columns(cursor, table.object_id, ix.index_id, True)
            stmt = f"CREATE {'UNIQUE ' if ix.is_unique else ''}{kind} INDEX {q(ix.name)} ON {full} ({keys})"
            if include:
                stmt += f" INCLUDE ({include})"
            if ix.has_filter:
                stmt += f" WHERE {ix.filter_definition}"
            out.append(stmt + ";")

    for d in cursor.execute(
        "SELECT dc.name, c.name AS col, dc.definition FROM sys.default_constraints dc "
        "JOIN sys.columns c ON c.object_id = dc.parent_object_id AND c.column_id = dc.parent_column_id "
        "WHERE dc.parent_object_id = ?",
        table.object_id,
    ).fetchall():
        out.append(f"ALTER TABLE {full} ADD CONSTRAINT {q(d.name)} DEFAULT {d.definition} FOR {q(d.col)};")

    for ck in cursor.execute(
        "SELECT name, definition FROM sys.check_constraints WHERE parent_object_id = ? ORDER BY name",
        table.object_id,
    ).fetchall():
        out.append(f"ALTER TABLE {full} ADD CONSTRAINT {q(ck.name)} CHECK {ck.definition};")

    return out


def foreign_keys(cursor, table):
    full = f"{q(table.schema_name)}.{q(table.name)}"
    out = []
    for fk in cursor.execute(
        "SELECT fk.object_id, fk.name, OBJECT_SCHEMA_NAME(fk.referenced_object_id) AS rs, "
        "OBJECT_NAME(fk.referenced_object_id) AS rt, fk.delete_referential_action_desc AS od, "
        "fk.update_referential_action_desc AS ou FROM sys.foreign_keys fk WHERE fk.parent_object_id = ? ORDER BY fk.name",
        table.object_id,
    ).fetchall():
        cols = cursor.execute(
            "SELECT pc.name AS pcol, rc.name AS rcol FROM sys.foreign_key_columns k "
            "JOIN sys.columns pc ON pc.object_id = k.parent_object_id AND pc.column_id = k.parent_column_id "
            "JOIN sys.columns rc ON rc.object_id = k.referenced_object_id AND rc.column_id = k.referenced_column_id "
            "WHERE k.constraint_object_id = ? ORDER BY k.constraint_column_id",
            fk.object_id,
        ).fetchall()
        stmt = (
            f"ALTER TABLE {full} ADD CONSTRAINT {q(fk.name)} FOREIGN KEY ({', '.join(q(c.pcol) for c in cols)}) "
            f"REFERENCES {q(fk.rs)}.{q(fk.rt)} ({', '.join(q(c.rcol) for c in cols)})"
        )
        if fk.od != "NO_ACTION":
            stmt += " ON DELETE " + fk.od.replace("_", " ")
        if fk.ou != "NO_ACTION":
            stmt += " ON UPDATE " + fk.ou.replace("_", " ")
        out.append(stmt + ";")
    return out


def modules(cursor):
    # Ham truoc, roi procedure, cuoi cung trigger (trigger phu thuoc bang).
    rows = cursor.execute(
        """
        SELECT o.type, OBJECT_SCHEMA_NAME(o.object_id) AS s, o.name, m.definition
        FROM sys.objects o JOIN sys.sql_modules m ON m.object_id = o.object_id
        WHERE o.is_ms_shipped = 0 AND o.type IN ('FN', 'IF', 'TF', 'V', 'P', 'TR')
          AND o.name NOT LIKE 'sp[_]%diagram%' AND o.name NOT LIKE 'fn[_]diagramobjects'
        ORDER BY CASE o.type WHEN 'FN' THEN 1 WHEN 'IF' THEN 1 WHEN 'TF' THEN 1 WHEN 'V' THEN 2 WHEN 'P' THEN 3 ELSE 4 END, o.name
        """
    ).fetchall()
    return [f"-- {r.type.strip()} {r.s}.{r.name}\n{r.definition.strip()}\nGO\n" for r in rows]


def seed(cursor):
    out = []
    for table, cols in SEED_TABLES:
        rows = cursor.execute(f"SELECT {', '.join(q(c) for c in cols)} FROM dbo.{q(table)} ORDER BY 1").fetchall()
        if not rows:
            continue
        out.append(f"IF NOT EXISTS (SELECT 1 FROM dbo.{q(table)})\nBEGIN")
        for r in rows:
            out.append(
                f"    INSERT INTO dbo.{q(table)} ({', '.join(q(c) for c in cols)}) VALUES "
                f"({', '.join(sql_literal(v) for v in r)});"
            )
        out.append("END\nGO\n")
    return out


def main():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        all_tables = tables(cursor)
        parts = [
            "/*\n  Luoc do day du cua database AWS_Security_Audit (tu dong xuat bang tools/export_schema.py).\n"
            f"  Ngay xuat: {date.today().isoformat()}. Da bao gom migration 001-005.\n"
            "  Chi co cau truc va du lieu danh muc; KHONG co tai khoan, mat khau hay ket qua kiem toan.\n"
            "  Chay tren database RONG: sqlcmd -S <server> -E -C -d AWS_Security_Audit -b -f 65001 -i 000_full_schema.sql\n*/\n",
            "SET ANSI_NULLS ON;\nSET QUOTED_IDENTIFIER ON;\nGO\n",
        ]
        parts += [create_table(cursor, t) for t in all_tables]
        for t in all_tables:
            stmts = constraints(cursor, t)
            if stmts:
                parts.append("\n".join(stmts) + "\nGO\n")
        for t in all_tables:
            stmts = foreign_keys(cursor, t)
            if stmts:
                parts.append("\n".join(stmts) + "\nGO\n")
        parts += modules(cursor)
        parts += seed(cursor)
    finally:
        connection.close()

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    # utf-8-sig: co BOM de sqlcmd/SSMS luon doc dung tieng Viet, ke ca khi thieu -f 65001.
    OUTPUT.write_text("\n".join(parts), encoding="utf-8-sig")
    print(f"Da xuat: {OUTPUT} ({len(all_tables)} bang)")


if __name__ == "__main__":
    main()
