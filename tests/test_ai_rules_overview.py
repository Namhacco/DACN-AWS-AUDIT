"""Kiểm thử bảng tổng hợp luật AI (ai/ai_rules_overview.py).

Quan trọng nhất: mọi mã luật xuất hiện trong các Validator gốc phải có lời giải thích
trong bảng tổng hợp, và ngược lại, để bảng không bị lệch khỏi code đang chạy.
"""

import io
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ai import ai_rules_overview as overview  # noqa: E402
from ai import validate_ai_structured_v31 as v31  # noqa: E402

VALIDATOR_FILES = (
    "ai/ai_content_validator.py",
    "ai/validate_ai_structured_v31.py",
    "ai/validate_ai_structured_v3.py",
    "validate_ai_structured.py",
    "ai/ai_change_proposal.py",
    "aws_management/proposals.py",
)

CODE_PATTERN = re.compile(r'"\[?((?:PA|V|P|M|G|G3|R3)-\d{2})\b')


def codes_in_validators():
    codes = set()

    for name in VALIDATOR_FILES:
        codes |= set(CODE_PATTERN.findall((ROOT / name).read_text(encoding="utf-8")))

    return codes


class AiRulesOverviewTests(unittest.TestCase):

    def test_every_validator_code_is_explained(self):
        listed = {luat["ma"] for luat in overview.LUAT_AI}

        # V-02 la buoc chuan hoa, khong sinh ma loi nen khong xuat hien trong code.
        self.assertEqual(codes_in_validators(), listed - {"V-02"})

    def test_codes_are_unique_and_complete(self):
        codes = [luat["ma"] for luat in overview.LUAT_AI]

        self.assertEqual(len(codes), len(set(codes)))

        for prefix, count in (("V", 12), ("P", 5), ("G3", 5), ("R3", 8), ("PA", 13)):
            self.assertEqual(
                sum(1 for code in codes if code.split("-")[0] == prefix), count, prefix
            )

    def test_numbers_come_from_validator(self):
        data = overview.tong_hop_luat_ai()

        self.assertEqual(data["validator_version"], v31.VALIDATOR_VERSION)

        p01 = next(luat for luat in data["luat"] if luat["ma"] == "P-01")

        self.assertIn(f"{v31.MIN_FIELD_LENGTH}..{v31.MAX_FIELD_LENGTH}", p01["kiem_tra"])

        for model in v31.ALLOWED_MODELS:
            self.assertTrue(any(model in line for line in data["dieu_kien_sinh_noi_dung"]))

    def test_explain_code_and_validator_reasons(self):
        self.assertTrue(overview.giai_thich_ma("[g3-01]").startswith("G3-01 –"))
        self.assertIn("không có trong", overview.giai_thich_ma("X-99"))

        explained = overview.giai_thich_ket_qua([
            "[R3-02] Risk assessment mismatch.",
            "Dong khong co ma",
        ])

        self.assertTrue(explained[0].startswith("R3-02 – Sai kết quả tính điểm"))
        self.assertEqual(explained[1], "Dong khong co ma")

    def test_print_overview(self):
        buffer = io.StringIO()

        overview.in_luat_ai(buffer)

        text = buffer.getvalue()

        for code in ("[V-01]", "[P-05]", "[R3-08]", "AI KHÔNG ĐƯỢC"):
            self.assertIn(code, text)


if __name__ == "__main__":
    unittest.main()
