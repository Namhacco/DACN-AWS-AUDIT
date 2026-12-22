"""Kiem tra file schema doc dung tieng Viet va cong cu sua ten quyen."""

import sys
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from tools import repair_permission_text  # noqa: E402

SCHEMA = BASE_DIR / "database" / "schema" / "000_full_schema.sql"


class SchemaEncodingTests(unittest.TestCase):

    def test_schema_has_utf8_bom(self):
        # BOM giup sqlcmd/SSMS doc UTF-8 ca khi thieu -f 65001.
        self.assertEqual(SCHEMA.read_bytes()[:3], b"\xef\xbb\xbf")

    def test_repair_tool_reads_all_permissions(self):
        rows = repair_permission_text.expected_rows()
        self.assertEqual(len(rows), 19)
        self.assertEqual(rows["ACKNOWLEDGE_ALERTS"][0], "Xác nhận cảnh báo")
        self.assertEqual(rows["VIEW_REPORTS"][1], "Xem và tải báo cáo kiểm toán.")

    def test_repair_tool_has_no_mojibake_source(self):
        for name, description in repair_permission_text.expected_rows().values():
            for text in (name, description or ""):
                self.assertNotIn("Ã", text)
                self.assertNotIn("á»", text)

    def test_auto_repair_detects_only_broken_text(self):
        broken = "Xem bÃ¡o cÃ¡o"
        self.assertTrue(repair_permission_text.looks_broken(broken))
        self.assertTrue(repair_permission_text.looks_broken("Cháº¡y kiá»ƒm toÃ¡n"))
        # Ten dung, ke ca ten da doi co chu y, khong bi coi la loi.
        for name, description in repair_permission_text.expected_rows().values():
            self.assertFalse(repair_permission_text.looks_broken(name))
            self.assertFalse(repair_permission_text.looks_broken(description))
        self.assertFalse(repair_permission_text.looks_broken("Quyền tùy chỉnh"))


if __name__ == "__main__":
    unittest.main()
