"""Kiem tra toan ven he thong - CHI DOC, khong sua gi.

    python tools\\check_integrity.py

Kiem tra 3 thu:
  1. Algorithm Registry: ma nguon thuat toan da luu khop SHA-256.
  2. Nhat ky hoat dong (UserActivityLogs): chuoi hash chain lien mach.
  3. Snapshot kiem toan LIVE moi nhat: SHA256SUMS, du lieu goc, findings.
Ma thoat 0 = tat ca PASS, 1 = co muc FAIL.
"""

import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))


def check_registry():
    from audit.algorithm_registry import verify_registry
    result = verify_registry()
    ok = result.get("object_integrity") == "PASS"
    return ok, f"{result.get('verified_objects')}/{result.get('object_count')} doi tuong khop"


def check_activity_chain():
    from web.web_access import verify_activity_chain
    ok, count, first_bad = verify_activity_chain()
    detail = f"{count} dong" if ok else f"dut tai ActivityID {first_bad}"
    return ok, detail


def check_latest_snapshot():
    from audit.audit_snapshot_integrity import verify_snapshot
    root = BASE_DIR / "results" / "history" / "LIVE"
    folders = sorted(p for p in root.iterdir() if p.is_dir()) if root.is_dir() else []
    if not folders:
        return None, "chua co snapshot LIVE nao (chay kiem toan truoc)"
    verify_snapshot(folders[-1], "LIVE")
    return True, folders[-1].name


def main():
    checks = (
        ("Algorithm Registry", check_registry),
        ("Nhat ky hash chain", check_activity_chain),
        ("Snapshot LIVE moi nhat", check_latest_snapshot),
    )
    failed = False
    for name, check in checks:
        try:
            ok, detail = check()
        except Exception as error:
            ok, detail = False, f"{type(error).__name__}: {error}"
        status = "BO QUA" if ok is None else ("PASS" if ok else "FAIL")
        failed = failed or ok is False
        print(f"[{status}] {name}: {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
