"""Cho phép chạy `python -m unittest tests.test_x`: các test import lẫn nhau theo tên trần."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
